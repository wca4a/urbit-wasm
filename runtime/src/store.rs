//! One SQLite file per ship. The file is the ship's source of truth.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::serialize::{Data, OwnedData};
use rusqlite::{params, Connection, DatabaseName, OpenFlags, OptionalExtension, Row};

use ship_proto::{CheckpointBody, Device, Fault, Kind, LogNews, Message, PeerMessage, Receipt, Verdict};

use crate::moon::PROOF_BYTES;
use crate::{signed_bytes, AuditEntry, ChainCheck, Config, Durability, Effect, Error, CHECKPOINT_DOMAIN};

const SCHEMA_VERSION: i64 = 13;

/// The version of a file that holds the tables for apps' pages (`PAGE_TABLES`). A file is made
/// at `SCHEMA_VERSION` and stays there until a module carrying a page is first installed on the
/// ship; that install adds the tables and this number in its own transaction (`add_page_tables`).
const PAGES_VERSION: i64 = 14;

// The schema and one query name a command by its number, where SQLite needs to see it written out.
const _: () = assert!(Kind::Command as i32 == 1);
// And the index on queued answers names an answer by its number.
const _: () = assert!(Kind::Answer as i32 == 7);

/// Each pending message counts as its payload plus this, so empty messages still use up quota.
pub const MESSAGE_OVERHEAD: u64 = 64;

const MAX_INTERFACE_BYTES: usize = 128;

/// Whether this can be the name of an interface, and so of a log. Not too long, and not `.` or
/// `..`: those mean "here" and "up one" in an address, so a browser rewrites any address that
/// contains them and a log by that name could never be asked for.
pub fn interface_ok(name: &str) -> bool {
    name.len() <= MAX_INTERFACE_BYTES && name != "." && name != ".."
}

/// How many logs one agent may follow. Notifications are not counted against the inbox quota;
/// this is what bounds them, since at most one is ever queued per follower and log.
pub const MAX_FOLLOWS: usize = 64;

/// How many times in a row a follower's notify handler may fail before the runtime stops
/// prompting it. A new entry in the log, or the follower asking to follow again, starts it off
/// afresh.
const MAX_NOTIFY_FAILURES: i64 = 3;

/// A command one agent sent another, or a notification that a log has new entries, waiting to
/// run as its own event.
pub struct Queued {
    pub seq: i64,
    /// `Kind::Command`, `Kind::Notify`, or `Kind::Checkpoint`, as a number.
    pub kind: i32,
    pub source: String,
    pub agent: String,
    pub interface: String,
    pub payload: Vec<u8>,
    /// The ship the sending agent is on, if it is another ship. Empty for this one.
    pub ship: String,
    /// For a command from another ship: the number that ship gave it, which the receipt for
    /// it will carry back. For an answer: the number of the question it answers.
    pub ship_seq: u64,
    /// For a command from another ship: the largest handler's reply that ship takes back with
    /// the receipt, 0 for none wanted.
    pub reply: u64,
}

impl Queued {
    /// What this takes of the inbox quota. Commands, receipts and answers count; see
    /// `MAX_FOLLOWS` for why the rest need not.
    pub fn cost(&self) -> u64 {
        let counted = self.kind == Kind::Command as i32 || self.kind == Kind::Receipt as i32 || self.kind == Kind::Answer as i32;
        if counted { self.payload.len() as u64 + MESSAGE_OVERHEAD } else { 0 }
    }
}

/// The most a receipt says about why a command did not run.
pub const MAX_REASON_BYTES: usize = 200;

/// The most a fault's code may be, in bytes. A code is 1 to this many bytes, each printable
/// ASCII other than space (0x21 to 0x7E). An agent's refusal with any other code is an ordinary
/// failure, and another ship's fault with one is let go.
pub const MAX_FAULT_CODE_BYTES: usize = 64;

/// The most a fault's message may be, in bytes: the bound a receipt's reason has. The runtime
/// cuts a refusing agent's message to it, at a character boundary, and turns each control
/// character into a space.
pub const MAX_FAULT_MESSAGE_BYTES: usize = MAX_REASON_BYTES;

/// The words a receipt carries as its reason with `Verdict::Refused`, on the wire and in the
/// copy handed to the agent that sent the command: the agent's own words are in its fault.
pub const REFUSED_WORDS: &str = "the agent refused it";

/// What an agent is told, and the audit log says, when a fault came with a receipt and was not
/// taken: with a verdict other than REFUSED, or breaking the rules on a fault.
pub const FAULT_NOT_TAKEN: &str = "the fault that came with this receipt was not one this ship takes, and was let go";

/// More than any receipt takes up, whatever names it carries, apart from a handler's reply or an
/// agent's fault. A receipt is the runtime's own record and not an agent's payload, so its size
/// has a bound of its own, apart from `max_event_bytes`. A receipt for a command sent with `reply`
/// set may also carry the handler's reply, of at most `max_receipt_reply_bytes` (see
/// `reply_most`), and a receipt saying REFUSED the agent's fault, of at most `FAULT_FIELD_BYTES`.
/// A reply comes only with RAN and a fault only with REFUSED, so a receipt never carries both.
pub const MAX_RECEIPT_BYTES: usize = 512;

/// What a reply adds to a receipt at most, beyond the reply itself: its field's tag and length.
pub const REPLY_FIELD_BYTES: usize = 16;

/// The bytes a varint of `n` takes.
const fn varint_bytes(n: usize) -> usize {
    let (mut bytes, mut rest) = (1, n >> 7);
    while rest > 0 {
        bytes += 1;
        rest >>= 7;
    }
    bytes
}

/// The bytes a length-delimited field of `len` bytes takes, with a field number under 16: its
/// tag, its length and itself.
const fn field_bytes(len: usize) -> usize {
    1 + varint_bytes(len) + len
}

/// The most a fault adds to a receipt (`Receipt.fault`): its field's tag and length, and the
/// largest fault there may be (a code of `MAX_FAULT_CODE_BYTES` and a message of
/// `MAX_FAULT_MESSAGE_BYTES`, each with its own tag and length). 272 bytes; a test encodes the
/// largest fault with prost and pins it. A receipt carrying a fault may be up to
/// `MAX_RECEIPT_BYTES` plus this, as one carrying a reply may be up to `MAX_RECEIPT_BYTES` plus
/// the reply and `REPLY_FIELD_BYTES`. None of the room ships keep for each other's receipts
/// counts it: the receipt that goes back with a fault is the bare one, with the fixed
/// `REFUSED_WORDS` and no names, which is far inside `MAX_RECEIPT_BYTES` with it (306 bytes at
/// the most); only the copy handed to the sending agent, which adds the names, can need it.
pub const FAULT_FIELD_BYTES: usize = field_bytes(field_bytes(MAX_FAULT_CODE_BYTES) + field_bytes(MAX_FAULT_MESSAGE_BYTES));

/// Whether a fault's code keeps the rule: 1 to `MAX_FAULT_CODE_BYTES` bytes, every one printable
/// ASCII other than space.
pub fn fault_code_ok(code: &str) -> bool {
    !code.is_empty() && code.len() <= MAX_FAULT_CODE_BYTES && code.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// A refusing agent's message as the runtime keeps it: cut to `MAX_FAULT_MESSAGE_BYTES` at a
/// character boundary, and each control character turned into a space, as a receipt's reason is.
pub fn fault_message(message: &str) -> String {
    let mut end = message.len().min(MAX_FAULT_MESSAGE_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Whether a fault is one this runtime keeps as it is: a code that keeps the rule, and a message
/// of at most `MAX_FAULT_MESSAGE_BYTES` with no control character in it.
pub fn fault_ok(fault: &Fault) -> bool {
    fault_code_ok(&fault.code) && fault.message.len() <= MAX_FAULT_MESSAGE_BYTES && !fault.message.chars().any(char::is_control)
}

/// The largest receipt reply any configuration allows (`max_receipt_reply_bytes` is held to it
/// when a runtime opens). A command keeps the bound it was sent with, which a later, lower
/// setting does not shrink; import checks kept bounds, and receipts with replies, against this
/// and not the current setting, so a ship's own export comes in under its own settings whatever
/// they were when its commands were sent.
pub const MOST_RECEIPT_REPLY_BYTES: usize = 1 << 20;

/// The largest question payload any configuration allows (`max_ask_bytes` is held to it).
pub const MOST_ASK_BYTES: usize = 1 << 20;

/// The largest answer any configuration allows (`max_answer_bytes` is held to it). As for
/// receipts, import checks a queued answer against this, not the current setting.
pub const MOST_ANSWER_BYTES: usize = 4 << 20;

/// The most a receipt may take under any configuration, reply and all.
pub const MOST_RECEIPT_BYTES: usize = MAX_RECEIPT_BYTES + MOST_RECEIPT_REPLY_BYTES + REPLY_FIELD_BYTES;

/// The largest reply a receipt carries: `max_receipt_reply_bytes`, but never more than a
/// command may carry (`max_event_bytes`), nor more than a ship takes from another ship as one
/// message (its queue, and a quarter of its file, with the receipt itself). So a receipt with
/// its reply is never larger than the largest command with its receipt: it fits one message
/// whenever a command does (`Network::start` sees that one does), and every room kept for
/// taking a command back and finishing with it is room for such a receipt too.
pub fn reply_most(cfg: &Config) -> usize {
    let taken = cfg.max_inbox_bytes.min(cfg.max_ship_bytes / 4);
    let room = taken.saturating_sub(MESSAGE_OVERHEAD + (MAX_RECEIPT_BYTES + REPLY_FIELD_BYTES) as u64);
    cfg.max_receipt_reply_bytes.min(MOST_RECEIPT_REPLY_BYTES).min(cfg.max_event_bytes).min(usize::try_from(room).unwrap_or(usize::MAX))
}

/// More than what an answer to a question (`Answered`) takes beyond its reply: the number, the
/// ship's, agent's and interface's names (at most 64, 64 and 128 bytes), the outcome and the
/// reason (at most `MAX_REASON_BYTES`), with their tags and lengths.
pub const ANSWER_ENVELOPE_BYTES: usize = 1024;

/// The most a queued answer may take under any configuration, reply and all.
pub const MOST_ANSWER_QUEUED_BYTES: usize = MOST_ANSWER_BYTES + ANSWER_ENVELOPE_BYTES;

/// The most messages that go to another ship in one delivery.
pub const MAX_BATCH_MESSAGES: usize = 256;

/// Far below the point where SQLite refuses to hand out another AUTOINCREMENT value.
const MAX_SEQ: i64 = 1 << 62;

/// The highest entry number this ship will believe of a log on another ship. No log gets
/// there by being written to, and a number beyond it could not be kept in the ship's file.
pub const MAX_LOG_SEQ: u64 = (MAX_SEQ / 2) as u64;

const SCHEMA: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value) WITHOUT ROWID;
CREATE TABLE kv (
    agent TEXT NOT NULL,
    key BLOB NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (agent, key)
) WITHOUT ROWID;
CREATE TABLE outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    agent TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE inbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind INTEGER NOT NULL,
    source TEXT NOT NULL,
    agent TEXT NOT NULL,
    interface TEXT NOT NULL,
    payload BLOB NOT NULL,
    ship TEXT NOT NULL DEFAULT '',
    ship_seq INTEGER NOT NULL DEFAULT 0,
    reply INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX inbox_from ON inbox (ship) WHERE ship != '' AND kind = 1;
CREATE INDEX inbox_answers ON inbox (agent, ship_seq) WHERE kind = 7;
CREATE TABLE peers (
    peer TEXT PRIMARY KEY,
    sent INTEGER NOT NULL,
    received INTEGER NOT NULL,
    out_bytes INTEGER NOT NULL,
    resync INTEGER NOT NULL,
    epoch INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE peer_out (
    peer TEXT NOT NULL,
    seq INTEGER NOT NULL,
    source TEXT NOT NULL,
    agent TEXT NOT NULL,
    interface TEXT NOT NULL,
    payload BLOB NOT NULL,
    receipt INTEGER NOT NULL DEFAULT 0,
    reply INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (peer, seq)
) WITHOUT ROWID;
CREATE TABLE peer_wait (
    peer TEXT NOT NULL,
    seq INTEGER NOT NULL,
    source TEXT NOT NULL,
    agent TEXT NOT NULL,
    interface TEXT NOT NULL,
    tell INTEGER NOT NULL,
    reply INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (peer, seq)
) WITHOUT ROWID;
CREATE TABLE asks (
    seq INTEGER PRIMARY KEY,
    agent TEXT NOT NULL,
    ship TEXT NOT NULL,
    target TEXT NOT NULL,
    interface TEXT NOT NULL,
    payload BLOB NOT NULL,
    within INTEGER NOT NULL,
    deadline INTEGER NOT NULL
);
CREATE TABLE logs (
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    head INTEGER NOT NULL,
    head_hash BLOB NOT NULL,
    bytes INTEGER NOT NULL,
    base INTEGER NOT NULL,
    tail_bytes INTEGER NOT NULL,
    asked INTEGER NOT NULL,
    history INTEGER NOT NULL,
    marked INTEGER NOT NULL,
    PRIMARY KEY (agent, name)
) WITHOUT ROWID;
CREATE TABLE checkpoints (
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    body BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (agent, name)
) WITHOUT ROWID;
CREATE TABLE log_entries (
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    body BLOB NOT NULL,
    signature BLOB NOT NULL,
    PRIMARY KEY (agent, name, seq)
) WITHOUT ROWID;
CREATE TABLE follows (
    follower TEXT NOT NULL,
    ship TEXT NOT NULL,
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    cursor INTEGER NOT NULL,
    notified INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    PRIMARY KEY (follower, ship, agent, name)
) WITHOUT ROWID;
CREATE TABLE remote_logs (
    peer TEXT NOT NULL,
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    follower TEXT NOT NULL,
    head INTEGER NOT NULL,
    head_hash BLOB NOT NULL,
    announced INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    joined INTEGER NOT NULL,
    stopped TEXT NOT NULL,
    gen INTEGER NOT NULL,
    seen BLOB NOT NULL,
    PRIMARY KEY (peer, agent, name, follower)
) WITHOUT ROWID;
CREATE TABLE remote_entries (
    peer TEXT NOT NULL,
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    follower TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY (peer, agent, name, follower, seq)
) WITHOUT ROWID;
CREATE TABLE remote_checkpoints (
    peer TEXT NOT NULL,
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    follower TEXT NOT NULL,
    seq INTEGER NOT NULL,
    state BLOB NOT NULL,
    PRIMARY KEY (peer, agent, name, follower)
) WITHOUT ROWID;
CREATE TABLE log_shares (
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    peer TEXT NOT NULL,
    PRIMARY KEY (agent, name, peer)
) WITHOUT ROWID;
CREATE TABLE log_peers (
    agent TEXT NOT NULL,
    name TEXT NOT NULL,
    peer TEXT NOT NULL,
    due INTEGER NOT NULL,
    kicked INTEGER NOT NULL,
    gen INTEGER NOT NULL,
    PRIMARY KEY (agent, name, peer)
) WITHOUT ROWID;
CREATE INDEX log_peers_due ON log_peers (due, peer);
CREATE TABLE audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    agent TEXT NOT NULL,
    event BLOB NOT NULL,
    ok INTEGER NOT NULL
);
CREATE TABLE devices (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE signin_codes (
    code_hash BLOB PRIMARY KEY,
    expires_ms INTEGER NOT NULL,
    reusable INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE uploads (
    dir BLOB PRIMARY KEY,
    agent TEXT NOT NULL,
    length INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    touched INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE files (
    id BLOB PRIMARY KEY,
    dir BLOB NOT NULL,
    length INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    added INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE file_claims (
    agent TEXT NOT NULL,
    id BLOB NOT NULL,
    open INTEGER NOT NULL,
    PRIMARY KEY (agent, id)
) WITHOUT ROWID;
CREATE INDEX file_claims_id ON file_claims (id);
CREATE TABLE file_chunks (
    dir BLOB NOT NULL,
    n INTEGER NOT NULL,
    gen BLOB NOT NULL,
    hash BLOB NOT NULL,
    PRIMARY KEY (dir, n)
) WITHOUT ROWID;
CREATE TABLE file_trash (
    dir BLOB NOT NULL,
    n INTEGER NOT NULL,
    gen BLOB NOT NULL,
    bytes INTEGER NOT NULL,
    pool INTEGER NOT NULL,
    PRIMARY KEY (dir, n, gen)
) WITHOUT ROWID;
CREATE TABLE kept (
    id BLOB PRIMARY KEY,
    dir BLOB NOT NULL,
    length INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    used INTEGER NOT NULL,
    held INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE kept_chunks (
    dir BLOB NOT NULL,
    n INTEGER NOT NULL,
    hash BLOB NOT NULL,
    gen BLOB,
    PRIMARY KEY (dir, n)
) WITHOUT ROWID;
CREATE TABLE saves (
    id BLOB NOT NULL,
    agent TEXT NOT NULL,
    touched INTEGER NOT NULL,
    PRIMARY KEY (id, agent)
) WITHOUT ROWID;
";

/// The tables a file gains with its first page (version 14): the agents installed with a page
/// (so that the ship's own page can list them), the one-time codes that open a page, and the
/// sessions a page holds, each for one agent and made from one device's code. The codes and the
/// sessions keep SQLite's row numbers, which tell the oldest when there are too many. They take
/// six pages of the file (24 KiB), within `max_ship_bytes`.
const PAGE_TABLES: &str = "
CREATE TABLE page_agents (
    agent TEXT PRIMARY KEY
) WITHOUT ROWID;
CREATE TABLE page_codes (
    code_hash BLOB PRIMARY KEY,
    agent TEXT NOT NULL,
    device INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL
);
CREATE TABLE page_sessions (
    token_hash BLOB PRIMARY KEY,
    agent TEXT NOT NULL,
    device INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
);
";

/// Why a question that was waiting when a ship was exported was answered as having had no answer
/// when the copy was brought in.
pub const NOT_ASKED_AGAIN: &str = "this ship was brought in from a copy, and questions waiting in it are not asked again";

/// The longest label a device may carry.
pub const MAX_LABEL_BYTES: usize = 64;

/// Create a ship file at `path`, which must not exist. The caller creates it under a private
/// name and publishes it afterwards, so a failure here never leaves a half-made ship behind.
pub fn create(
    path: &Path,
    name: &str,
    kernel: &str,
    max_bytes: u64,
    incarnation: &[u8; 16],
    file_key: &[u8; 32],
    recovery: Option<&[u8; 32]>,
    moon_proof: Option<&[u8; PROOF_BYTES]>,
) -> Result<(), Error> {
    // create_new makes "does this ship already exist" atomic.
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(Error::ShipExists(name.to_string()))
        }
        Err(e) => return Err(e.into()),
    }
    let conn = open(path, Durability::Full, max_bytes, file_key)?;
    // Not WAL while the file is being built: a commit must put the data in the file itself,
    // because only that file is published.
    let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(Error::BadShipFile(format!("{name}: could not prepare a new ship file")));
    }
    conn.execute_batch("BEGIN")?;
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT INTO meta VALUES ('schema', ?1), ('name', ?2), ('kernel', ?3), ('incarnation', ?4)",
        params![SCHEMA_VERSION, name, kernel, &incarnation[..]],
    )?;
    // With everything else, so that a ship that is to have a recovery key never exists
    // without it.
    if let Some(public) = recovery {
        recovery_set(&conn, public)?;
    }
    // Likewise a moon and its parent's word for its key.
    if let Some(proof) = moon_proof {
        conn.execute("INSERT INTO meta VALUES ('moon', ?1)", [&proof[..]])?;
    }
    conn.execute_batch("COMMIT")?;
    Ok(())
}

/// For a moon: its parent's word for its key, which it shows to other ships. It is not a
/// secret. `None` for a ship that has none, or whose file holds something else there.
pub fn moon_proof(conn: &Connection) -> rusqlite::Result<Option<[u8; PROOF_BYTES]>> {
    let stored: Option<Vec<u8>> = conn.query_row("SELECT value FROM meta WHERE key = 'moon'", [], |r| r.get(0)).optional()?;
    Ok(stored.and_then(|proof| <[u8; PROOF_BYTES]>::try_from(proof).ok()))
}

/// The mark this copy of the ship was given when it was made or brought in. Every ship file
/// made by this runtime has one. It is a way to tell that a ship has been brought back from
/// a saved copy of itself, and so may have forgotten things it knew: it changes on every
/// import. It is not a secret, and proves nothing.
pub fn incarnation(conn: &Connection) -> rusqlite::Result<[u8; 16]> {
    let stored: Option<Vec<u8>> = conn.query_row("SELECT value FROM meta WHERE key = 'incarnation'", [], |r| r.get(0)).optional()?;
    Ok(stored.and_then(|mark| <[u8; 16]>::try_from(mark).ok()).unwrap_or_default())
}

/// Give a connection the key its file is encrypted under. This comes before anything else is
/// asked of the file: every page of it, and of the files SQLite keeps beside it while it is
/// open, is encrypted, and nothing can be read until the key is there. A wrong key shows as
/// the file not being a database at all.
///
/// The key is given as it is, with nothing derived from it: it is thirty-two random bytes,
/// so there is no weak passphrase to stretch.
fn unlock(conn: &Connection, file_key: &[u8; 32]) -> Result<(), Error> {
    let hex: String = file_key.iter().map(|byte| format!("{byte:02x}")).collect();
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))?;
    // Whatever SQLite needs to set aside while working is kept in memory, not in a file of
    // its own, which would not be encrypted.
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // Read something, so that a file this key does not open is reported here, as that, and
    // not later as whatever the first query happens to make of it.
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
        Err(rusqlite::Error::SqliteFailure(failure, _)) if failure.code == rusqlite::ErrorCode::NotADatabase => {
            Err(Error::BadShipFile("not a ship's file that this runtime's storage key opens".into()))
        }
        other => Ok(other?),
    }
}

/// A setting that is a number. With the file encrypted, some of these come back as text.
fn pragma_number(conn: &Connection, name: &str) -> rusqlite::Result<i64> {
    conn.query_row(&format!("PRAGMA {name}"), [], |r| match r.get_ref(0)? {
        ValueRef::Integer(number) => Ok(number),
        ValueRef::Text(text) => Ok(std::str::from_utf8(text).ok().and_then(|text| text.parse().ok()).unwrap_or(0)),
        _ => Ok(0),
    })
}

pub fn open(path: &Path, durability: Durability, max_bytes: u64, file_key: &[u8; 32]) -> Result<Connection, Error> {
    Ok(open_with(path, durability, max_bytes, file_key, true)?.0)
}

/// `open`, also saying whether the file is still not in WAL (the switch did not take: SQLite
/// keeps the old mode, with no error, where it cannot use WAL), for the switch to be tried again
/// at the next use (`Ship::journal_owed`).
pub fn open_switching(path: &Path, durability: Durability, max_bytes: u64, file_key: &[u8; 32]) -> Result<(Connection, bool), Error> {
    open_with(path, durability, max_bytes, file_key, true)
}

/// `open`, for a question from another ship, which stores no application data on the ship: the
/// file is not switched to WAL if it is not in it already (a ship's file is published in
/// DELETE mode, and the switch writes the file's header). Also says whether it was left
/// unswitched, for the next ordinary use to switch (`Ship::journal_owed`). The connection can
/// write, so opening it can do SQLite's own housekeeping, as any open does: recover a
/// transaction a crash interrupted (a hot journal), and, when it is the last to close, copy pages
/// ordinary work already committed from the `-wal` into the file.
pub fn open_for_question(path: &Path, durability: Durability, max_bytes: u64, file_key: &[u8; 32]) -> Result<(Connection, bool), Error> {
    open_with(path, durability, max_bytes, file_key, false)
}

/// Switch a connection's file to WAL, as `open` does. Whether it is in WAL now: the mode SQLite
/// says it is in after the switch, which keeps the old mode, with no error, where it cannot use
/// WAL.
pub fn to_wal(conn: &Connection) -> Result<bool, Error> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    Ok(mode.eq_ignore_ascii_case("wal"))
}

fn open_with(path: &Path, durability: Durability, max_bytes: u64, file_key: &[u8; 32], switch: bool) -> Result<(Connection, bool), Error> {
    // NO_MUTEX: the runtime guarantees one thread at a time per ship.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    unlock(&conn, file_key)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    // The ship's storage limit. A write that would grow the file past it fails as "full".
    let page = pragma_number(&conn, "page_size")?;
    let pages = (max_bytes / page.max(1) as u64).clamp(1, u32::MAX as u64);
    conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |r| r.get::<_, i64>(0))?;
    // Read first: setting it to what it already is writes nothing, but switching writes.
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    let wal = mode.eq_ignore_ascii_case("wal") || (switch && to_wal(&conn)?);
    let owed = !wal;
    match durability {
        Durability::Full => {
            conn.pragma_update(None, "synchronous", "FULL")?;
            // On macOS a plain fsync does not reach the platter; this is a no-op elsewhere.
            conn.pragma_update(None, "fullfsync", "ON")?;
        }
        Durability::Normal => conn.pragma_update(None, "synchronous", "NORMAL")?,
    }
    Ok((conn, owed))
}

/// Check that a file is this ship's, and of a schema version this runtime opens: 13, or 14 for a
/// file that holds the tables for apps' pages. Whether it holds them.
pub fn check_meta(conn: &Connection, name: &str) -> Result<bool, Error> {
    let read = |key: &str| -> Result<Option<rusqlite::types::Value>, rusqlite::Error> {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()
    };
    let bad = |why: &str| Error::BadShipFile(format!("{name}: {why}"));
    let pages = match read("schema").map_err(|_| bad("not a ship file"))? {
        Some(rusqlite::types::Value::Integer(SCHEMA_VERSION)) => false,
        Some(rusqlite::types::Value::Integer(PAGES_VERSION)) => true,
        _ => return Err(bad("unsupported schema version")),
    };
    match read("name")? {
        Some(rusqlite::types::Value::Text(stored)) if stored == name => Ok(pages),
        _ => Err(bad("file belongs to a different ship")),
    }
}

/// Whether a ship's file holds the tables for apps' pages (its version is 14). Only read: a file
/// without them answers every question about pages with none.
pub fn has_page_tables(conn: &Connection) -> rusqlite::Result<bool> {
    let version: Option<i64> = conn.prepare_cached("SELECT value FROM meta WHERE key = 'schema'")?.query_row([], |r| r.get(0)).optional()?;
    Ok(version == Some(PAGES_VERSION))
}

/// A write that found the file full, as every growth past `max_ship_bytes` is refused.
fn full_as_limit(e: rusqlite::Error) -> Error {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        Error::Rejected(crate::Rejection::Limit("the ship's storage is full".into()))
    } else {
        Error::Store(e)
    }
}

/// Give a file the tables for apps' pages and the version 14, inside the caller's transaction
/// (the install of the ship's first module with a page). A file that has them is left as it is.
/// A file without room for them is refused as any growth is, and the caller's transaction undoes
/// everything.
pub fn add_page_tables(conn: &Connection) -> Result<(), Error> {
    if has_page_tables(conn)? {
        return Ok(());
    }
    conn.execute_batch(PAGE_TABLES).map_err(full_as_limit)?;
    conn.execute("UPDATE meta SET value = ?1 WHERE key = 'schema'", [PAGES_VERSION]).map_err(full_as_limit)?;
    Ok(())
}

/// Open a ship file without changing anything about it, not even its journal mode.
pub fn open_read_only(path: &Path, file_key: &[u8; 32]) -> Result<Connection, Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    unlock(&conn, file_key)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(conn)
}

/// The public half of the key pair made from the owner's recovery code, if the ship has
/// been given one. An exported copy of the ship is sealed to it.
pub fn recovery_public(conn: &Connection) -> rusqlite::Result<Option<[u8; 32]>> {
    let stored: Option<Vec<u8>> = conn.query_row("SELECT value FROM meta WHERE key = 'recovery'", [], |r| r.get(0)).optional()?;
    Ok(stored.and_then(|public| <[u8; 32]>::try_from(public).ok()))
}

pub fn recovery_set(conn: &Connection, public: &[u8; 32]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO meta VALUES ('recovery', ?1)")?.execute([&public[..]]).map(drop)
}

/// The content hash of the ship's kernel module.
pub fn kernel(conn: &Connection) -> Result<String, Error> {
    let stored = conn.query_row("SELECT value FROM meta WHERE key = 'kernel'", [], |r| r.get(0)).optional()?;
    match stored {
        Some(rusqlite::types::Value::Text(hash)) => Ok(hash),
        _ => Err(Error::BadShipFile("ship file names no kernel".into())),
    }
}

pub fn inbox_push(conn: &Connection, kind: Kind, source: &str, agent: &str, interface: &str, payload: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO inbox (kind, source, agent, interface, payload) VALUES (?1, ?2, ?3, ?4, ?5)")?
        .execute(params![kind as i32, source, agent, interface, payload])
        .map(drop)
}

/// Queue a command that came from an agent on another ship, which numbered it `ship_seq`.
/// `reply` is the largest handler's reply that ship takes back with the receipt (0: none).
#[allow(clippy::too_many_arguments)]
pub fn inbox_push_from(
    conn: &Connection,
    ship: &str,
    ship_seq: u64,
    source: &str,
    agent: &str,
    interface: &str,
    payload: &[u8],
    reply: u64,
) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO inbox (kind, source, agent, interface, payload, ship, ship_seq, reply) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?
        .execute(params![Kind::Command as i32, source, agent, interface, payload, ship, ship_seq as i64, reply.min(MAX_SEQ as u64) as i64])
        .map(drop)
}

/// Queue, for `agent`, what came of the question numbered `about` that it put to `target`'s
/// `interface` on `ship`: an encoded `Answered`.
pub fn inbox_push_answer(conn: &Connection, ship: &str, target: &str, agent: &str, interface: &str, about: u64, answered: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO inbox (kind, source, agent, interface, payload, ship, ship_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?
        .execute(params![Kind::Answer as i32, target, agent, interface, answered, ship, about as i64])
        .map(drop)
}

// Questions this ship's agents have put to other ships and that have no answer yet. Each is
// numbered from `meta.ask_gen`, so a number is never given twice within one incarnation's
// history, through restarts; an import carries the copy's count on, so a copy restored from an
// older export can give again numbers the original gave out after that export was made. `deadline` is when its time runs out, in milliseconds since 1970: 0 until the event
// that asked commits, when it is set to that moment and `within`.

/// A question waiting for its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskRow {
    pub seq: u64,
    pub agent: String,
    pub ship: String,
    pub target: String,
    pub interface: String,
    pub payload: Vec<u8>,
    pub deadline: u64,
}

/// Write down a question from `agent` and return its number.
pub fn ask_add(conn: &Connection, agent: &str, ship: &str, target: &str, interface: &str, payload: &[u8], within: u64) -> rusqlite::Result<u64> {
    let seq = fresh_mark(conn, "ask_gen")?;
    conn.prepare_cached("INSERT INTO asks VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)")?
        .execute(params![seq as i64, agent, ship, target, interface, payload, within.min(MAX_SEQ as u64) as i64])?;
    Ok(seq)
}

/// Start the time of the questions written by the event about to commit: `now` and their
/// `within`, in milliseconds since 1970.
pub fn asks_stamp(conn: &Connection, now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE asks SET deadline = MIN(?1 + within, ?2) WHERE deadline = 0")?.execute(params![now.min(MAX_SEQ as u64) as i64, MAX_SEQ]).map(drop)
}

/// How many questions count against `max_asks_waiting`: those waiting, and those whose
/// answers are queued and have yet to be handed over.
pub fn asks_waiting(conn: &Connection) -> rusqlite::Result<usize> {
    let rows: i64 = conn.prepare_cached("SELECT COUNT(*) FROM asks")?.query_row([], |r| r.get(0))?;
    let queued: i64 = conn.prepare_cached("SELECT COUNT(*) FROM inbox WHERE kind = 7")?.query_row([], |r| r.get(0))?;
    Ok((rows + queued) as usize)
}

/// Whether any question is waiting.
pub fn asks_any(conn: &Connection) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM asks)")?.query_row([], |r| r.get(0))
}

/// The questions waiting, by number, with when each runs out (0 for none yet: none is left so
/// once its event has committed).
pub fn asks_list(conn: &Connection) -> rusqlite::Result<Vec<(u64, u64)>> {
    conn.prepare_cached("SELECT seq, deadline FROM asks ORDER BY seq")?
        .query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))?
        .collect()
}

pub fn ask_get(conn: &Connection, seq: u64) -> rusqlite::Result<Option<AskRow>> {
    conn.prepare_cached("SELECT seq, agent, ship, target, interface, payload, deadline FROM asks WHERE seq = ?1")?
        .query_row([seq as i64], |r| {
            Ok(AskRow {
                seq: r.get::<_, i64>(0)? as u64,
                agent: r.get(1)?,
                ship: r.get(2)?,
                target: r.get(3)?,
                interface: r.get(4)?,
                payload: r.get(5)?,
                deadline: r.get::<_, i64>(6)? as u64,
            })
        })
        .optional()
}

/// Strike a question off. Whether it was there.
pub fn ask_remove(conn: &Connection, seq: u64) -> rusqlite::Result<bool> {
    Ok(conn.prepare_cached("DELETE FROM asks WHERE seq = ?1")?.execute([seq as i64])? > 0)
}

/// `agent` gives up on its question `seq`: strike it off, and its answer too if that is queued
/// and not yet handed over. Returns whether there was anything to strike off, and the inbox
/// room given back: the question's reservation, or the queued answer's room.
pub fn ask_drop(conn: &Connection, agent: &str, seq: u64) -> rusqlite::Result<(bool, u64)> {
    let Ok(seq) = i64::try_from(seq) else { return Ok((false, 0)) };
    let named: Option<(String, String, String)> = conn
        .prepare_cached("SELECT ship, target, interface FROM asks WHERE seq = ?1 AND agent = ?2")?
        .query_row(params![seq, agent], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let reserved = named.as_ref().map_or(0, |(ship, target, interface)| ask_reserve(ship, target, interface));
    let row = conn.prepare_cached("DELETE FROM asks WHERE seq = ?1 AND agent = ?2")?.execute(params![seq, agent])? > 0;
    let queued: Option<i64> = conn
        .prepare_cached("SELECT LENGTH(payload) FROM inbox WHERE kind = 7 AND agent = ?1 AND ship_seq = ?2")?
        .query_row(params![agent, seq], |r| r.get(0))
        .optional()?;
    if queued.is_some() {
        conn.prepare_cached("DELETE FROM inbox WHERE kind = 7 AND agent = ?1 AND ship_seq = ?2")?.execute(params![agent, seq])?;
    }
    Ok((row || queued.is_some(), reserved + queued.map_or(0, |len| len as u64 + MESSAGE_OVERHEAD)))
}

/// Queue, for `agent`, the receipt for a command it sent to `target` on another ship.
pub fn inbox_push_receipt(conn: &Connection, ship: &str, target: &str, agent: &str, interface: &str, receipt: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO inbox (kind, source, agent, interface, payload, ship) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?
        .execute(params![Kind::Receipt as i32, target, agent, interface, receipt, ship])
        .map(drop)
}

// Commands between ships, and the receipts for them. For each other ship this one talks to,
// `peers` holds the number of the last message sent to it, the number of the last message
// taken from it, and how much is waiting to go to it. `peer_out` holds the messages waiting,
// each until the other ship says it has it: commands, and receipts for commands that ship
// sent here. `peer_wait` holds, for each command sent, who sent it, until its receipt comes.

/// How many other ships this ship has exchanged commands with.
pub fn peer_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM peers")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

fn peer_row(conn: &Connection, peer: &str) -> rusqlite::Result<Option<(u64, u64, u64)>> {
    conn.prepare_cached("SELECT sent, received, out_bytes FROM peers WHERE peer = ?1")?
        .query_row([peer], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))
        .optional()
}

/// Whether this ship has a record for `peer`.
pub fn peer_known(conn: &Connection, peer: &str) -> rusqlite::Result<bool> {
    Ok(peer_row(conn, peer)?.is_some())
}

/// How much is waiting to go to `peer`, counted like any other queue.
pub fn peer_out_bytes(conn: &Connection, peer: &str) -> rusqlite::Result<u64> {
    Ok(peer_row(conn, peer)?.map_or(0, |(_, _, bytes)| bytes))
}

/// The number of the last command taken from `peer`.
pub fn peer_received(conn: &Connection, peer: &str) -> rusqlite::Result<u64> {
    Ok(peer_row(conn, peer)?.map_or(0, |(_, received, _)| received))
}

pub fn peer_set_received(conn: &Connection, peer: &str, received: u64) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "INSERT INTO peers VALUES (?1, 0, ?2, 0, 0, 0) ON CONFLICT (peer) DO UPDATE SET received = excluded.received",
    )?
    .execute(params![peer, received as i64])
    .map(drop)
}

/// Queue a command for an agent on another ship, giving it the next number for that ship.
/// Put a message at the end of what is waiting to go to `peer`, and return its number.
#[allow(clippy::too_many_arguments)]
fn peer_out_push(conn: &Connection, peer: &str, source: &str, agent: &str, interface: &str, payload: &[u8], receipt: bool, reply: u64) -> rusqlite::Result<u64> {
    let cost = (payload.len() as u64 + MESSAGE_OVERHEAD) as i64;
    conn.prepare_cached(
        "INSERT INTO peers VALUES (?1, 1, 0, ?2, 0, 0) ON CONFLICT (peer) DO UPDATE SET sent = sent + 1, out_bytes = out_bytes + ?2",
    )?
    .execute(params![peer, cost])?;
    let (seq, _, _) = peer_row(conn, peer)?.expect("written above");
    conn.prepare_cached("INSERT INTO peer_out VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?
        .execute(params![peer, seq as i64, source, agent, interface, payload, receipt, reply.min(MAX_SEQ as u64) as i64])?;
    Ok(seq)
}

/// Queue a command from `source` for an agent on `peer`, and return its number. `tell` says
/// whether `source` is to be handed the receipt when it comes, and `reply` the largest
/// handler's reply this ship takes back with it (0: none wanted), kept with the command so
/// that a later change of settings cannot shrink it.
#[allow(clippy::too_many_arguments)]
pub fn peer_send(conn: &Connection, peer: &str, source: &str, agent: &str, interface: &str, payload: &[u8], tell: bool, reply: u64) -> rusqlite::Result<u64> {
    let seq = peer_out_push(conn, peer, source, agent, interface, payload, false, reply)?;
    conn.prepare_cached("INSERT INTO peer_wait VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?
        .execute(params![peer, seq as i64, source, agent, interface, tell, reply.min(MAX_SEQ as u64) as i64])?;
    Ok(seq)
}

/// How many commands sent to `peer` have had no receipt yet.
pub fn peer_unanswered(conn: &Connection, peer: &str) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM peer_wait WHERE peer = ?1")?.query_row([peer], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// How many commands sent to other ships have had no receipt yet.
pub fn peer_wait_len(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM peer_wait")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// A command sent to `peer` that has had no receipt yet.
pub struct Unanswered {
    pub source: String,
    pub agent: String,
    pub interface: String,
    pub tell: bool,
    /// The largest handler's reply this ship takes back with the receipt; 0 if none was asked for.
    pub reply: u64,
}

pub fn peer_wait_get(conn: &Connection, peer: &str, seq: u64) -> rusqlite::Result<Option<Unanswered>> {
    conn.prepare_cached("SELECT source, agent, interface, tell, reply FROM peer_wait WHERE peer = ?1 AND seq = ?2")?
        .query_row(params![peer, seq as i64], |r| {
            Ok(Unanswered { source: r.get(0)?, agent: r.get(1)?, interface: r.get(2)?, tell: r.get(3)?, reply: r.get::<_, i64>(4)?.max(0) as u64 })
        })
        .optional()
}

/// The receipt for a command has come, so it is no longer waited for.
pub fn peer_wait_done(conn: &Connection, peer: &str, seq: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM peer_wait WHERE peer = ?1 AND seq = ?2")?.execute(params![peer, seq as i64]).map(drop)
}

/// `reason`, cut to what a receipt may carry.
pub fn short_reason(reason: &str) -> &str {
    let mut end = reason.len().min(MAX_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    &reason[..end]
}

/// Queue, for `peer`, the receipt for the command it numbered `about`, with the handler's
/// reply if there is one to send (only for `Verdict::Ran`, and only when it was asked for: the
/// caller sees to that), or the agent's fault (only for `Verdict::Refused`, and only one that
/// keeps the rules: the caller sees to that too). A receipt takes no notice of how much is
/// already waiting to go there: the command has run, or been refused, and saying so must not be
/// what fails. `peer_owed` is what keeps their number down.
///
/// `reply` is `Some` (perhaps empty) exactly when the receipt carries the handler's reply, which
/// marks it `replied`.
pub fn receipt_push(conn: &Connection, peer: &str, about: u64, verdict: Verdict, reason: &str, reply: Option<&[u8]>, fault: Option<&Fault>) -> rusqlite::Result<()> {
    let receipt = Receipt {
        about,
        verdict: verdict as i32,
        reason: short_reason(reason).to_string(),
        reply: reply.unwrap_or_default().to_vec(),
        replied: reply.is_some(),
        fault: fault.cloned(),
        ..Receipt::default()
    };
    peer_out_push(conn, peer, "", "", "", &receipt.encode_to_vec(), true, 0).map(drop)
}

/// How many receipts this ship owes `peer` or soon will, as two counts: those written and
/// waiting to go to it, and the commands from it that are queued and have yet to run.
pub fn peer_owed(conn: &Connection, peer: &str) -> rusqlite::Result<(usize, usize)> {
    let waiting = conn
        .prepare_cached("SELECT COUNT(*) FROM peer_out WHERE peer = ?1 AND receipt")?
        .query_row([peer], |r| r.get::<_, i64>(0))?;
    let queued = conn
        // (Written out as the index on commands from other ships has it, so that it is used.)
        .prepare_cached("SELECT COUNT(*) FROM inbox WHERE ship = ?1 AND ship != '' AND kind = 1")?
        .query_row(params![peer], |r| r.get::<_, i64>(0))?;
    Ok((waiting as usize, queued as usize))
}

/// Where this ship stands with another: what it has sent it, what it holds of what that
/// ship sent, and which of that ship's commands it has yet to answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stand {
    pub sent: u64,
    pub received: u64,
    /// The oldest message still waiting to go: one more than the last that ship said it
    /// held. One more than `sent` if nothing is waiting.
    pub oldest: u64,
    /// That ship's commands held here and not yet answered, or answered in a receipt still
    /// waiting to go: lowest first.
    pub owed: Vec<u64>,
    /// Whether `owed` is all of them. If not, nothing is said about any above the last.
    pub owed_complete: bool,
    /// Not sent: the mark on this ship's record of the other when this was read. Nothing
    /// if the other ship is up to date with where this ship stands. See `resync_heard`.
    pub mark: i64,
    /// Not sent: which round of comparing notes the record was of when this was read.
    pub epoch: i64,
}

/// The highest number either ship's account of the other is moved to on the other's word.
/// A ship whose account is moved there still has as far again to go before its numbers pass
/// what an import accepts, so another ship cannot talk it into a file it could not read back.
pub const MAX_RESYNC_SEQ: u64 = (MAX_SEQ / 4) as u64;

/// Where this ship stands with `peer`, listing at most `most_owed` commands as owed.
pub fn standing(conn: &Connection, peer: &str, most_owed: usize) -> rusqlite::Result<Stand> {
    let (sent, received, _) = peer_row(conn, peer)?.unwrap_or_default();
    let mark = resync_mark_of(conn, peer)?;
    let oldest = conn
        .prepare_cached("SELECT MIN(seq) FROM peer_out WHERE peer = ?1")?
        .query_row([peer], |r| r.get::<_, Option<i64>>(0))?
        .map_or(sent + 1, |seq| seq as u64);
    // Commands from that ship still queued, and those answered in receipts not yet gone.
    let mut owed: Vec<u64> = conn
        .prepare_cached("SELECT ship_seq FROM inbox WHERE ship = ?1 AND ship != '' AND kind = 1")?
        .query_map([peer], |r| r.get::<_, i64>(0).map(|seq| seq as u64))?
        .collect::<rusqlite::Result<_>>()?;
    let mut stmt = conn.prepare_cached("SELECT payload FROM peer_out WHERE peer = ?1 AND receipt")?;
    let mut rows = stmt.query([peer])?;
    while let Some(row) = rows.next()? {
        // Written by this runtime, or checked when the ship was imported.
        if let Ok(receipt) = Receipt::decode(&*row.get::<_, Vec<u8>>(0)?) {
            owed.push(receipt.about);
        }
    }
    owed.sort_unstable();
    owed.dedup();
    let owed_complete = owed.len() <= most_owed;
    owed.truncate(most_owed);
    Ok(Stand { sent, received, oldest, owed, owed_complete, mark, epoch: peer_epoch(conn, peer)? })
}

/// The mark on this ship's record of `peer`: nothing if that ship is up to date with where
/// this ship stands, and otherwise a number given when this ship's account last moved.
fn resync_mark_of(conn: &Connection, peer: &str) -> rusqlite::Result<i64> {
    conn.prepare_cached("SELECT resync FROM peers WHERE peer = ?1")?.query_row([peer], |r| r.get(0)).optional().map(|mark| mark.unwrap_or(0))
}

/// A command this ship sent whose answer will never come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Orphan {
    pub seq: u64,
    pub source: String,
    pub agent: String,
    pub interface: String,
    pub tell: bool,
}

/// Bring this ship's account of `peer` into line with where `peer` says it stands, and
/// return the commands this ship sent it whose answers will never come. `None` if what the
/// other ship says cannot be so, in which case nothing is changed.
///
/// Three things are put right, each only ever moving forward, so that doing it again with
/// the same or a later account changes nothing more:
///
/// - That ship holds messages numbered beyond the last this ship remembers sending. This
///   ship went back to an earlier state. Its next message is numbered after those, or it
///   would be taken for one of them and dropped.
/// - That ship's oldest waiting message is numbered beyond the next one this ship expects.
///   The ones between went to this ship in a state it has since gone back on, and that ship
///   let go of them. They are gone. This ship takes up from where that ship now starts.
/// - Whatever that ship says it holds is done with here, as when it acknowledges a delivery.
///
/// A command is an orphan if that ship has held it and does not list it as owed: it was
/// answered, and the answer went to a state of this ship that is gone, or it was taken by a
/// state of that ship that is gone. Either way no answer is coming.
///
/// Sets the mark that says the other ship has yet to hear where this ship now stands, if
/// anything moved.
pub fn reconcile(conn: &Connection, peer: &str, theirs: &Stand) -> rusqlite::Result<Option<Vec<Orphan>>> {
    let sound = theirs.sent <= MAX_RESYNC_SEQ
        && theirs.received <= MAX_RESYNC_SEQ
        && theirs.oldest >= 1
        && theirs.oldest <= theirs.sent + 1
        && theirs.owed.windows(2).all(|pair| pair[0] < pair[1])
        && theirs.owed.last().is_none_or(|last| *last <= MAX_RESYNC_SEQ);
    if !sound {
        return Ok(None);
    }
    let known = peer_row(conn, peer)?;
    let (mut sent, mut received, _) = known.unwrap_or_default();
    let before = (sent, received);
    sent = sent.max(theirs.received);
    received = received.max(theirs.oldest - 1);
    if known.is_some() || (sent, received) != before {
        // If the account moved, the other ship has to hear the new one. The record is given
        // a mark no earlier state of it has had, so that an answer to where this ship stood
        // before cannot be taken as the other ship having heard where it stands now.
        //
        // The record is also given a new `epoch` every time, moved or not. A delivery that
        // was under way when the two compared notes was acknowledged by the other ship as
        // it was before: that acknowledgement is of the epoch before, and is not acted on.
        let moved = (sent, received) != before;
        let mark = fresh_mark(conn, "resync_gen")? as i64;
        conn.prepare_cached(
            "INSERT INTO peers VALUES (?1, ?2, ?3, 0, CASE WHEN ?5 THEN ?4 ELSE 0 END, ?4) ON CONFLICT (peer) DO UPDATE
             SET sent = excluded.sent, received = excluded.received, epoch = ?4, resync = CASE WHEN ?5 THEN ?4 ELSE resync END",
        )?
        .execute(params![peer, sent as i64, received as i64, mark, moved])?;
        // The call cannot fail to find the row: it was written, or was there already.
        peer_acked(conn, peer, theirs.received.min(sent))?;
    }
    let oldest = conn
        .prepare_cached("SELECT MIN(seq) FROM peer_out WHERE peer = ?1")?
        .query_row([peer], |r| r.get::<_, Option<i64>>(0))?
        .map_or(sent + 1, |seq| seq as u64);
    // Commands that ship has held: numbered up to what it holds now, and no longer waiting
    // to go from here. Of those, the ones it does not owe an answer to.
    let listed_to = if theirs.owed_complete { u64::MAX } else { theirs.owed.last().copied().unwrap_or(0) };
    let mut stmt = conn.prepare_cached("SELECT seq, source, agent, interface, tell FROM peer_wait WHERE peer = ?1 AND seq < ?2 AND seq <= ?3 ORDER BY seq")?;
    let waiting = stmt.query_map(params![peer, oldest as i64, theirs.received as i64], |r| {
        Ok(Orphan { seq: r.get::<_, i64>(0)? as u64, source: r.get(1)?, agent: r.get(2)?, interface: r.get(3)?, tell: r.get(4)? })
    })?;
    let mut orphans = Vec::new();
    for wait in waiting {
        let wait = wait?;
        if wait.seq <= listed_to && theirs.owed.binary_search(&wait.seq).is_err() {
            orphans.push(wait);
        }
    }
    Ok(Some(orphans))
}

/// Not everything could be settled just now, so the two ships have to go over it again.
pub fn resync_mark(conn: &Connection, peer: &str) -> rusqlite::Result<()> {
    let mark = fresh_mark(conn, "resync_gen")? as i64;
    conn.prepare_cached("UPDATE peers SET resync = ?2 WHERE peer = ?1")?.execute(params![peer, mark]).map(drop)
}

/// Whether the other ship has yet to hear where this ship stands since its account moved.
pub fn resync_due(conn: &Connection, peer: &str) -> rusqlite::Result<bool> {
    Ok(resync_mark_of(conn, peer)? != 0)
}

/// The other ship has heard where this ship stood when its record carried `mark`. If the
/// record carries another mark by now, the account has moved since, and that ship has yet
/// to hear of it. Commands going back and forth in the ordinary way do not change the mark,
/// so they do not keep two busy ships from ever being done with this.
pub fn resync_heard(conn: &Connection, peer: &str, mark: i64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE peers SET resync = 0 WHERE peer = ?1 AND resync = ?2")?.execute(params![peer, mark]).map(drop)
}

/// The ships that have yet to answer commands this ship sent them.
pub fn wait_peers(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT DISTINCT peer FROM peer_wait")?.query_map([], |r| r.get(0))?.collect()
}

/// The ships on which agents here follow logs.
pub fn follow_peers(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT DISTINCT peer FROM remote_logs")?.query_map([], |r| r.get(0))?.collect()
}

/// The ship `peer` shows the mark `now`. Every copy of its logs here that last heard from a
/// ship showing another mark, or has yet to hear from it at all, asks afresh: that ship has
/// been brought back from a saved copy and may no longer know that this ship follows it.
/// A copy that is already asking is numbered anew as well: the answer on its way may be
/// from the ship as it was before, and must not be taken for an answer from the ship as it
/// is. Returns how many copies there are of that ship's logs, and whether any now has to ask.
pub fn replica_reborn(conn: &Connection, peer: &str, now: &[u8; 16]) -> rusqlite::Result<(usize, bool)> {
    let copies: i64 = conn.prepare_cached("SELECT COUNT(*) FROM remote_logs WHERE peer = ?1")?.query_row([peer], |r| r.get(0))?;
    let stale: bool = conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM remote_logs WHERE peer = ?1 AND stopped = '' AND seen != ?2)")?
        .query_row(params![peer, &now[..]], |r| r.get(0))?;
    if stale {
        let gen = fresh_mark(conn, "follow_gen")?;
        conn.prepare_cached("UPDATE remote_logs SET joined = 0, gen = ?3 WHERE peer = ?1 AND stopped = '' AND seen != ?2")?
            .execute(params![peer, &now[..], gen as i64])?;
    }
    Ok((copies as usize, stale))
}

/// What a ship has to take up with another ship.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerWork {
    /// Commands or receipts waiting to go to it.
    pub messages: bool,
    /// News of this ship's logs for it, or entries of its logs to ask it for.
    pub logs: bool,
}

/// The other ships this ship has something to take up with, and what. `max_follow_bytes` is
/// how much of another ship's log is held for an agent before no more is asked for.
pub fn peers_waiting(conn: &Connection, max_follow_bytes: u64) -> rusqlite::Result<BTreeMap<String, PeerWork>> {
    let mut found: BTreeMap<String, PeerWork> = BTreeMap::new();
    let mut stmt = conn.prepare_cached("SELECT peer FROM peers WHERE out_bytes > 0 OR resync != 0")?;
    for peer in stmt.query_map([], |r| r.get::<_, String>(0))? {
        found.entry(peer?).or_default().messages = true;
    }
    let mut stmt = conn.prepare_cached("SELECT DISTINCT peer FROM log_peers WHERE due = 1")?;
    for peer in stmt.query_map([], |r| r.get::<_, String>(0))? {
        found.entry(peer?).or_default().logs = true;
    }
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT peer FROM remote_logs WHERE stopped = '' AND (joined = 0 OR head < announced) AND bytes < ?1",
    )?;
    for peer in stmt.query_map([max_follow_bytes.min(i64::MAX as u64) as i64], |r| r.get::<_, String>(0))? {
        found.entry(peer?).or_default().logs = true;
    }
    Ok(found)
}

/// How many messages are waiting to go to other ships.
pub fn peer_out_len(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM peer_out")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// The oldest messages waiting to go to `peer`: at most `max_bytes` as they will be sent,
/// names and framing included, except that one is always returned if there is one, and at
/// most a few hundred.
pub fn peer_batch(conn: &Connection, peer: &str, max_bytes: usize) -> rusqlite::Result<Vec<PeerMessage>> {
    let mut stmt = conn.prepare_cached(
        "SELECT seq, LENGTH(payload), source, agent, interface, payload, receipt, reply FROM peer_out WHERE peer = ?1 ORDER BY seq",
    )?;
    let mut rows = stmt.query([peer])?;
    let (mut batch, mut bytes) = (Vec::new(), 0usize);
    while let Some(row) = rows.next()? {
        let (seq, payload) = (row.get::<_, i64>(0)? as u64, row.get::<_, Vec<u8>>(5)?);
        let message = if row.get::<_, bool>(6)? {
            // Written by this runtime, or checked when the ship was imported.
            PeerMessage { seq, receipt: Some(Receipt::decode(&*payload).unwrap_or_default()), ..PeerMessage::default() }
        } else {
            PeerMessage { seq, from_agent: row.get(2)?, agent: row.get(3)?, interface: row.get(4)?, payload, receipt: None, reply_most: row.get::<_, i64>(7)?.max(0) as u64 }
        };
        // Its size as it will be sent, with the few bytes that mark where it starts and ends.
        // Counting payloads alone would let long names carry a batch past what can be sent,
        // and the same batch would then be tried, and refused, for ever.
        let len = message.encoded_len() + 8;
        if batch.len() >= MAX_BATCH_MESSAGES || (!batch.is_empty() && bytes + len > max_bytes) {
            break;
        }
        bytes += len;
        batch.push(message);
    }
    Ok(batch)
}

/// Which round of comparing notes this ship's record of `peer` is of. It changes every time
/// the two compare notes, and a delivery is acknowledged only within the round it was
/// made in.
pub fn peer_epoch(conn: &Connection, peer: &str) -> rusqlite::Result<i64> {
    conn.prepare_cached("SELECT epoch FROM peers WHERE peer = ?1")?.query_row([peer], |r| r.get(0)).optional().map(|epoch| epoch.unwrap_or(0))
}

/// The other ship says it holds every message up to `last`. Those are done with. `None` if
/// that cannot be: it names a message this ship never sent.
pub fn peer_acked(conn: &Connection, peer: &str, last: u64) -> rusqlite::Result<Option<()>> {
    let Some((sent, _, _)) = peer_row(conn, peer)? else { return Ok((last == 0).then_some(())) };
    if last > sent {
        return Ok(None);
    }
    conn.prepare_cached("DELETE FROM peer_out WHERE peer = ?1 AND seq <= ?2")?.execute(params![peer, last as i64])?;
    // Counted afresh from what is left, so it cannot drift.
    conn.prepare_cached(
        "UPDATE peers SET out_bytes = (SELECT COALESCE(SUM(LENGTH(payload) + ?2), 0) FROM peer_out WHERE peer = ?1) WHERE peer = ?1",
    )?
    .execute(params![peer, MESSAGE_OVERHEAD as i64])?;
    Ok(Some(()))
}

/// Remove and return the oldest queued command. Call inside the transaction that will run it,
/// so that taking it and its effects land together.
///
/// For a notification about a log on another ship, also returns how much room the file had
/// before it was taken off the queue. See `Ship::execute`.
pub fn inbox_pop(conn: &Connection) -> rusqlite::Result<Option<(Queued, Option<u64>)>> {
    let oldest = conn
        .prepare_cached("SELECT seq, kind, source, agent, interface, payload, ship, ship_seq, reply FROM inbox ORDER BY seq LIMIT 1")?
        .query_row([], |r| {
            Ok(Queued {
                seq: r.get(0)?,
                kind: r.get(1)?,
                source: r.get(2)?,
                agent: r.get(3)?,
                interface: r.get(4)?,
                payload: r.get(5)?,
                ship: r.get(6)?,
                ship_seq: r.get::<_, i64>(7)? as u64,
                reply: r.get::<_, i64>(8)?.max(0) as u64,
            })
        })
        .optional()?;
    let Some(queued) = oldest else { return Ok(None) };
    let from_elsewhere = queued.kind == Kind::Notify as i32 && !queued.ship.is_empty();
    let spare_before = if from_elsewhere { Some(spare_bytes(conn)?) } else { None };
    inbox_delete(conn, queued.seq)?;
    Ok(Some((queued, spare_before)))
}

pub fn inbox_delete(conn: &Connection, seq: i64) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM inbox WHERE seq = ?1")?.execute([seq]).map(drop)
}

/// What the queue's quota holds: the commands, receipts and answers queued, each its payload
/// and `MESSAGE_OVERHEAD`, and for every question waiting the room held for its answer
/// (`ask_reserve`).
pub fn inbox_bytes(conn: &Connection) -> Result<u64, Error> {
    let commands = conn.query_row(
        "SELECT COALESCE(SUM(LENGTH(payload) + ?1), 0) FROM inbox WHERE kind IN (?2, ?3, ?4)",
        params![MESSAGE_OVERHEAD as i64, Kind::Command as i32, Kind::Receipt as i32, Kind::Answer as i32],
        |r| r.get::<_, i64>(0),
    )?;
    Ok(commands as u64 + asks_reserved(conn)?)
}

/// The room held in the queue's quota for the answers of every question waiting.
pub fn asks_reserved(conn: &Connection) -> rusqlite::Result<u64> {
    let mut stmt = conn.prepare_cached("SELECT ship, target, interface FROM asks")?;
    let mut rows = stmt.query([])?;
    let mut total = 0u64;
    while let Some(row) = rows.next()? {
        total += ask_reserve(&row.get::<_, String>(0)?, &row.get::<_, String>(1)?, &row.get::<_, String>(2)?);
    }
    Ok(total)
}

/// The room a question waiting holds in the queue's quota, from the moment the event that put
/// it commits until its answer is queued: as much as any answer to it without a reply takes,
/// counted as the queue counts (its encoding and `MESSAGE_OVERHEAD`). Worked out for the
/// question's own names with the largest number (ten bytes), the largest outcome, and a reason
/// of `MAX_REASON_BYTES`, the most any reason is cut to. So an answer with no reply always
/// fits in the room its question held, and one with a reply that does not is handed over as
/// LIMIT, with no reply.
pub fn ask_reserve(ship: &str, target: &str, interface: &str) -> u64 {
    let largest = ship_proto::Answered {
        about: u64::MAX,
        ship: ship.to_string(),
        agent: target.to_string(),
        interface: interface.to_string(),
        outcome: ship_proto::Outcome::NotUnderstood as i32,
        reply: Vec::new(),
        reason: "x".repeat(MAX_REASON_BYTES),
    };
    largest.encoded_len() as u64 + MESSAGE_OVERHEAD
}

/// An entry as it sits in a log.
pub struct StoredEntry {
    pub seq: u64,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What an entry counts for against its log's limit.
pub fn entry_cost(body_len: usize) -> u64 {
    body_len as u64 + 64 + MESSAGE_OVERHEAD
}

/// A log's newest entry number and that entry's hash: `(0, empty)` while the log has no entries.
pub fn log_head(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<(u64, Vec<u8>)> {
    let head = conn
        .prepare_cached("SELECT head, head_hash FROM logs WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .optional()?;
    Ok(head.unwrap_or_default())
}

pub fn log_append(conn: &Connection, agent: &str, name: &str, seq: u64, body: &[u8], signature: &[u8], hash: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO log_entries VALUES (?1, ?2, ?3, ?4, ?5)")?
        .execute(params![agent, name, seq as i64, body, signature])?;
    // Columns: head, head_hash, bytes held, base (entries up to here are dropped), tail_bytes
    // (entries since the last checkpoint), asked (a checkpoint request is queued), history
    // (the publisher has said this log must never be trimmed), marked (every ship that
    // follows this log is already down as needing to be told it has grown).
    conn.prepare_cached(
        "INSERT INTO logs VALUES (?1, ?2, ?3, ?4, ?5, 0, ?5, 0, 0, 0) ON CONFLICT (agent, name) DO UPDATE
         SET head = excluded.head, head_hash = excluded.head_hash, bytes = bytes + excluded.bytes,
             tail_bytes = tail_bytes + excluded.tail_bytes",
    )?
    .execute(params![agent, name, seq as i64, hash, entry_cost(body.len()) as i64])
    .map(drop)
}

/// Entries after `after`, oldest first: at most `max_entries`, and at most `max_bytes` of bodies
/// in total, except that one entry is always returned if there is one.
pub fn log_range(conn: &Connection, agent: &str, name: &str, after: u64, max_entries: usize, max_bytes: usize) -> rusqlite::Result<Vec<StoredEntry>> {
    let mut stmt = conn.prepare_cached(
        "SELECT seq, LENGTH(body), body, signature FROM log_entries WHERE agent = ?1 AND name = ?2 AND seq > ?3 ORDER BY seq",
    )?;
    // A position beyond what SQLite can hold is simply past the end.
    let mut rows = stmt.query(params![agent, name, i64::try_from(after).unwrap_or(i64::MAX)])?;
    let (mut entries, mut bytes) = (Vec::new(), 0usize);
    while let Some(row) = rows.next()? {
        let len = row.get::<_, i64>(1)? as usize;
        if entries.len() >= max_entries || (!entries.is_empty() && bytes + len > max_bytes) {
            break;
        }
        bytes += len;
        entries.push(StoredEntry { seq: row.get::<_, i64>(0)? as u64, body: row.get(2)?, signature: row.get(3)? });
    }
    Ok(entries)
}

/// The number of the newest entry that has been dropped: 0 if the log still starts at entry 1.
pub fn log_base(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<u64> {
    let base = conn
        .prepare_cached("SELECT base FROM logs WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .optional()?;
    Ok(base.unwrap_or(0) as u64)
}

/// A checkpoint as it sits in the file.
pub struct StoredCheckpoint {
    pub seq: u64,
    pub body: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The entry a log's checkpoint stands for, if it has a checkpoint.
pub fn checkpoint_seq(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<Option<u64>> {
    conn.prepare_cached("SELECT seq FROM checkpoints WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .optional()
        .map(|seq| seq.map(|seq| seq as u64))
}

/// What a log's entries count for against its limit.
pub fn log_size(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<u64> {
    let bytes = conn
        .prepare_cached("SELECT bytes FROM logs WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .optional()?;
    Ok(bytes.unwrap_or(0) as u64)
}

pub fn checkpoint(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<Option<StoredCheckpoint>> {
    conn.prepare_cached("SELECT seq, body, signature FROM checkpoints WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| {
            Ok(StoredCheckpoint { seq: r.get::<_, i64>(0)? as u64, body: r.get(1)?, signature: r.get(2)? })
        })
        .optional()
}

/// Whether a log has grown enough since its last checkpoint to be worth another. The entries
/// since then must outweigh both `min_tail` and the last checkpoint itself, which keeps what a
/// log holds to about twice its state. Never while a request is already queued, and never for
/// a log its publisher has declared a history.
pub fn checkpoint_due(conn: &Connection, agent: &str, name: &str, min_tail: u64) -> rusqlite::Result<bool> {
    let row = conn
        .prepare_cached(
            "SELECT l.tail_bytes, l.asked, l.history, LENGTH(c.body)
             FROM logs l LEFT JOIN checkpoints c ON c.agent = l.agent AND c.name = l.name
             WHERE l.agent = ?1 AND l.name = ?2",
        )?
        .query_row(params![agent, name], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<i64>>(3)?))
        })
        .optional()?;
    Ok(row.is_some_and(|(tail, asked, history, last)| {
        // Both sides are counted the way a log's limit counts entries.
        let last = last.map_or(0, |body| entry_cost(body as usize));
        asked == 0 && history == 0 && tail > min_tail.max(last)
    }))
}

/// An append to this log was refused for lack of room. If the log has entries that no
/// checkpoint covers yet, ask for one whatever the usual threshold says: once it exists, the
/// entries it covers can go.
pub fn ask_checkpoint_when_full(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    let behind = conn
        .prepare_cached("SELECT 1 FROM logs WHERE agent = ?1 AND name = ?2 AND asked = 0 AND history = 0 AND tail_bytes > 0")?
        .query_row(params![agent, name], |_| Ok(()))
        .optional()?
        .is_some();
    if behind {
        ask_checkpoint(conn, agent, name)?;
    }
    Ok(())
}

/// How many logs this ship has.
pub fn log_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM logs")?.query_row([], |r| r.get::<_, i64>(0)).map(|count| count as usize)
}

/// Work out afresh what a log's entries count for, from the entries that are actually there.
fn recount(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "UPDATE logs SET bytes =
             (SELECT COALESCE(SUM(LENGTH(body) + ?3), 0) FROM log_entries WHERE agent = ?1 AND name = ?2)
         WHERE agent = ?1 AND name = ?2",
    )?
    .execute(params![agent, name, entry_cost(0) as i64])
    .map(drop)
}

/// Drop every entry that a log's checkpoint already covers, where normally those back to the
/// checkpoint before are kept. Does nothing for a log with no checkpoint, or one its publisher
/// has declared a history.
pub fn trim_to_checkpoint(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    let found = conn
        .prepare_cached(
            "SELECT c.seq FROM logs l JOIN checkpoints c ON c.agent = l.agent AND c.name = l.name
             WHERE l.agent = ?1 AND l.name = ?2 AND l.history = 0 AND l.base < c.seq",
        )?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .optional()?;
    let Some(seq) = found else { return Ok(()) };
    conn.prepare_cached("DELETE FROM log_entries WHERE agent = ?1 AND name = ?2 AND seq <= ?3")?
        .execute(params![agent, name, seq])?;
    conn.prepare_cached("UPDATE logs SET base = ?3 WHERE agent = ?1 AND name = ?2")?.execute(params![agent, name, seq])?;
    recount(conn, agent, name)
}

/// Queue a request to the publisher for a checkpoint of one of its logs. At most one is ever
/// queued per log, so like notifications these need no room in the command queue.
pub fn ask_checkpoint(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    let marked = conn
        .prepare_cached("UPDATE logs SET asked = 1 WHERE agent = ?1 AND name = ?2 AND asked = 0")?
        .execute(params![agent, name])?;
    if marked == 1 {
        inbox_push(conn, Kind::Checkpoint, agent, agent, name, name.as_bytes())?;
    }
    Ok(())
}

/// A checkpoint request has been taken off the queue, so a later append may queue another.
pub fn checkpoint_answered(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE logs SET asked = 0 WHERE agent = ?1 AND name = ?2")?
        .execute(params![agent, name])
        .map(drop)
}

/// The publisher has said this log is a history: every entry matters and none may be dropped.
pub fn mark_history(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE logs SET history = 1 WHERE agent = ?1 AND name = ?2")?
        .execute(params![agent, name])
        .map(drop)
}

/// Store a checkpoint for the log's present end, and drop the entries up to the checkpoint
/// before it. Keeping entries back to the previous checkpoint means a follower that is only a
/// little behind still catches up entry by entry. All of it lands in the caller's transaction.
///
/// What always holds for a log with a checkpoint: `base <= checkpoint <= head`, and the
/// entries held are exactly those after `base`. A log can hold none (`base == head`), but only
/// when its checkpoint stands for its newest entry.
pub fn checkpoint_write(conn: &Connection, agent: &str, name: &str, seq: u64, body: &[u8], signature: &[u8]) -> rusqlite::Result<()> {
    // The entries go first, so that their room is free for the new checkpoint. In a ship whose
    // file is nearly full the other order can fail for want of the very room this frees.
    if let Some(previous) = checkpoint_seq(conn, agent, name)? {
        conn.prepare_cached("DELETE FROM log_entries WHERE agent = ?1 AND name = ?2 AND seq <= ?3")?
            .execute(params![agent, name, previous as i64])?;
        conn.prepare_cached("UPDATE logs SET base = MAX(base, ?3) WHERE agent = ?1 AND name = ?2")?
            .execute(params![agent, name, previous as i64])?;
    }
    conn.prepare_cached("INSERT OR REPLACE INTO checkpoints VALUES (?1, ?2, ?3, ?4, ?5)")?
        .execute(params![agent, name, seq as i64, body, signature])?;
    conn.prepare_cached("UPDATE logs SET tail_bytes = 0 WHERE agent = ?1 AND name = ?2")?.execute(params![agent, name])?;
    recount(conn, agent, name)
}

/// The ship's file is full. Drop, from every log, the entries its checkpoint already covers,
/// which are normally kept a while for followers that are only a little behind. A log whose
/// checkpoint covers everything is left with no entries at all: its checkpoint and its
/// recorded end are enough to carry on from. A ship with nothing to let go of pays one query
/// over its logs; otherwise each log that gives something up is counted afresh.
pub fn reclaim(conn: &Connection) -> rusqlite::Result<()> {
    let covered: Vec<(String, String, i64)> = conn
        .prepare_cached(
            "SELECT l.agent, l.name, c.seq
             FROM logs l JOIN checkpoints c ON c.agent = l.agent AND c.name = l.name
             WHERE l.history = 0 AND l.base < c.seq",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (agent, name, upto) in &covered {
        conn.prepare_cached("DELETE FROM log_entries WHERE agent = ?1 AND name = ?2 AND seq <= ?3")?
            .execute(params![agent, name, upto])?;
        conn.prepare_cached("UPDATE logs SET base = ?3 WHERE agent = ?1 AND name = ?2")?.execute(params![agent, name, upto])?;
        recount(conn, agent, name)?;
    }
    Ok(())
}

/// The time now, in milliseconds since 1970.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// Signing in. A device proves the owner wants it connected by presenting a sign-in code, and is
// given a token of its own. The ship keeps only hashes: of each device's token, of each
// one-time code until it is used or expires, and of the one reusable access code.

/// Record a new device and return its number. Numbers are never reused.
pub fn device_add(conn: &Connection, token_hash: &[u8; 32], label: &str, now: u64) -> rusqlite::Result<u64> {
    conn.prepare_cached("INSERT INTO devices (token_hash, label, created_ms) VALUES (?1, ?2, ?3)")?
        .execute(params![&token_hash[..], label, now as i64])?;
    Ok(conn.last_insert_rowid() as u64)
}

fn device_row(r: &Row) -> rusqlite::Result<Device> {
    Ok(Device { id: r.get::<_, i64>(0)? as u64, label: r.get(1)?, created_ms: r.get::<_, i64>(2)? as u64 })
}

/// The device that holds the token with this hash, if any does.
pub fn device_by_token(conn: &Connection, token_hash: &[u8; 32]) -> rusqlite::Result<Option<Device>> {
    conn.prepare_cached("SELECT seq, label, created_ms FROM devices WHERE token_hash = ?1")?
        .query_row([&token_hash[..]], device_row)
        .optional()
}

pub fn devices(conn: &Connection) -> rusqlite::Result<Vec<Device>> {
    conn.prepare_cached("SELECT seq, label, created_ms FROM devices ORDER BY seq")?.query_map([], device_row)?.collect()
}

pub fn device_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM devices")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// Forget a device, so its token stops working, and with it every page session made from its
/// codes and every page code it was given. Returns whether there was one.
pub fn device_revoke(conn: &Connection, id: u64) -> rusqlite::Result<bool> {
    // A number too large for SQLite to hold names no device.
    let Ok(id) = i64::try_from(id) else { return Ok(false) };
    if has_page_tables(conn)? {
        conn.prepare_cached("DELETE FROM page_sessions WHERE device = ?1")?.execute([id])?;
        conn.prepare_cached("DELETE FROM page_codes WHERE device = ?1")?.execute([id])?;
    }
    conn.prepare_cached("DELETE FROM devices WHERE seq = ?1")?.execute([id]).map(|gone| gone == 1)
}

// Apps' pages. The agents installed with a page are listed, so that the ship's own page can
// offer to open them; a page is opened with a one-time code that page makes, bound to one agent
// and to the device that asked; and a page holds a session of its own, good for that one agent.
// Only hashes of codes and session tokens are kept.

/// Note that `agent` was installed with a page (`has`), or without one. Without one, its codes
/// and its sessions go too. With one, its codes and sessions go unless it was listed and its
/// module before had a page that could be read (`kept`: a page-to-page replacement keeps them);
/// and when `most` agents are listed already and it is not among them, the listings in `stale`
/// (agents with no page-bearing module now) are dropped first, with their codes and sessions,
/// and only then is the install refused if there is still no place.
pub fn page_agent_set(conn: &Connection, agent: &str, has: bool, kept: bool, stale: &[String], most: usize) -> Result<(), Error> {
    if !has {
        // A file with no tables for pages has nothing to forget.
        if has_page_tables(conn)? {
            conn.prepare_cached("DELETE FROM page_agents WHERE agent = ?1")?.execute([agent])?;
            page_end_agent(conn, agent)?;
        }
        return Ok(());
    }
    // The ship's first page: the tables are made now, in this install's transaction.
    add_page_tables(conn)?;
    let listed: bool = conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM page_agents WHERE agent = ?1)")?.query_row([agent], |r| r.get(0))?;
    // A first page (or one after a module without a readable page): nothing opened before, for
    // whatever was there, opens it.
    if !listed || !kept {
        page_end_agent(conn, agent)?;
    }
    let count = |conn: &Connection| -> rusqlite::Result<usize> { conn.prepare_cached("SELECT COUNT(*) FROM page_agents")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize) };
    if !listed && count(conn)? >= most {
        for gone in stale {
            conn.prepare_cached("DELETE FROM page_agents WHERE agent = ?1")?.execute([gone])?;
            page_end_agent(conn, gone)?;
        }
        if count(conn)? >= most {
            return Err(Error::TooMany("apps with pages"));
        }
    }
    conn.prepare_cached("INSERT OR IGNORE INTO page_agents VALUES (?1)")?.execute([agent]).map_err(full_as_limit)?;
    Ok(())
}

/// Whether the ship lists `agent` as installed with a page.
pub fn page_listed(conn: &Connection, agent: &str) -> rusqlite::Result<bool> {
    if !has_page_tables(conn)? {
        return Ok(false);
    }
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM page_agents WHERE agent = ?1)")?.query_row([agent], |r| r.get(0))
}

/// Whether a device of this number is signed in.
pub fn device_known(conn: &Connection, id: u64) -> rusqlite::Result<bool> {
    let Ok(id) = i64::try_from(id) else { return Ok(false) };
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM devices WHERE seq = ?1)")?.query_row([id], |r| r.get(0))
}

/// The agents installed with a page, by name, at most `most` of them.
pub fn page_agents(conn: &Connection, most: usize) -> rusqlite::Result<Vec<String>> {
    if !has_page_tables(conn)? {
        return Ok(Vec::new());
    }
    conn.prepare_cached("SELECT agent FROM page_agents ORDER BY agent LIMIT ?1")?.query_map([most.min(i64::MAX as usize) as i64], |r| r.get(0))?.collect()
}

/// Keep a code that opens `agent`'s page for `device` until `expires`, dropping first the codes
/// whose time has passed and then, while `most` are waiting, the oldest made.
pub fn page_code_add(conn: &Connection, code_hash: &[u8; 32], agent: &str, device: u64, now: u64, expires: u64, most: usize) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM page_codes WHERE expires_ms <= ?1")?.execute([now.min(i64::MAX as u64) as i64])?;
    let count: i64 = conn.prepare_cached("SELECT COUNT(*) FROM page_codes")?.query_row([], |r| r.get(0))?;
    let over = (count as usize + 1).saturating_sub(most);
    if over > 0 {
        conn.prepare_cached("DELETE FROM page_codes WHERE rowid IN (SELECT rowid FROM page_codes ORDER BY rowid LIMIT ?1)")?.execute([over as i64])?;
    }
    conn.prepare_cached("INSERT INTO page_codes VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![&code_hash[..], agent, device.min(i64::MAX as u64) as i64, expires.min(i64::MAX as u64) as i64])
        .map(drop)
}

/// Use up the code with this hash, whatever comes of it: it is gone once presented. The agent
/// and device it was made for, if it was still in time and its device is still signed in.
pub fn page_code_take(conn: &Connection, code_hash: &[u8; 32], now: u64) -> rusqlite::Result<Option<(String, u64)>> {
    if !has_page_tables(conn)? {
        return Ok(None);
    }
    let found = conn
        .prepare_cached("SELECT page_codes.agent, page_codes.device, page_codes.expires_ms FROM page_codes JOIN devices ON devices.seq = page_codes.device WHERE page_codes.code_hash = ?1")?
        .query_row([&code_hash[..]], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))
        .optional()?;
    conn.prepare_cached("DELETE FROM page_codes WHERE code_hash = ?1")?.execute([&code_hash[..]])?;
    Ok(found.filter(|(_, _, expires)| now < *expires).map(|(agent, device, _)| (agent, device)))
}

/// Record a page session for `agent`, made from `device`'s code, dropping the oldest while
/// `most` are held.
pub fn page_session_add(conn: &Connection, token_hash: &[u8; 32], agent: &str, device: u64, now: u64, most: usize) -> rusqlite::Result<()> {
    let count: i64 = conn.prepare_cached("SELECT COUNT(*) FROM page_sessions")?.query_row([], |r| r.get(0))?;
    let over = (count as usize + 1).saturating_sub(most);
    if over > 0 {
        conn.prepare_cached("DELETE FROM page_sessions WHERE rowid IN (SELECT rowid FROM page_sessions ORDER BY rowid LIMIT ?1)")?.execute([over as i64])?;
    }
    conn.prepare_cached("INSERT INTO page_sessions VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![&token_hash[..], agent, device.min(i64::MAX as u64) as i64, now.min(i64::MAX as u64) as i64])
        .map(drop)
}

/// The agent and device of the page session whose token has this hash, if there is one and its
/// device is still signed in.
pub fn page_session_find(conn: &Connection, token_hash: &[u8; 32]) -> rusqlite::Result<Option<(String, u64)>> {
    if !has_page_tables(conn)? {
        return Ok(None);
    }
    conn.prepare_cached("SELECT page_sessions.agent, page_sessions.device FROM page_sessions JOIN devices ON devices.seq = page_sessions.device WHERE page_sessions.token_hash = ?1")?
        .query_row([&token_hash[..]], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))
        .optional()
}

/// End the page session whose token has this hash, if it is `agent`'s. Whether there was one.
pub fn page_session_end(conn: &Connection, token_hash: &[u8; 32], agent: &str) -> rusqlite::Result<bool> {
    if !has_page_tables(conn)? {
        return Ok(false);
    }
    conn.prepare_cached("DELETE FROM page_sessions WHERE token_hash = ?1 AND agent = ?2")?.execute(params![&token_hash[..], agent]).map(|gone| gone == 1)
}

/// End every page session of `agent`, and drop its codes. How many sessions there were.
pub fn page_end_agent(conn: &Connection, agent: &str) -> rusqlite::Result<usize> {
    if !has_page_tables(conn)? {
        return Ok(0);
    }
    conn.prepare_cached("DELETE FROM page_codes WHERE agent = ?1")?.execute([agent])?;
    conn.prepare_cached("DELETE FROM page_sessions WHERE agent = ?1")?.execute([agent])
}

/// Every page session held, as (agent, device, created), oldest first.
pub fn page_sessions(conn: &Connection) -> rusqlite::Result<Vec<(String, u64, u64)>> {
    if !has_page_tables(conn)? {
        return Ok(Vec::new());
    }
    conn.prepare_cached("SELECT agent, device, created_ms FROM page_sessions ORDER BY rowid")?
        .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))?
        .collect()
}

/// How many page codes are waiting.
pub fn page_code_count(conn: &Connection) -> rusqlite::Result<usize> {
    if !has_page_tables(conn)? {
        return Ok(0);
    }
    conn.prepare_cached("SELECT COUNT(*) FROM page_codes")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// Drop the one-time codes whose time has passed.
pub fn codes_purge(conn: &Connection, now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM signin_codes WHERE reusable = 0 AND expires_ms <= ?1")?.execute([now as i64]).map(drop)
}

/// How many one-time codes are waiting to be used.
pub fn code_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM signin_codes WHERE reusable = 0")?
        .query_row([], |r| r.get::<_, i64>(0))
        .map(|n| n as usize)
}

/// Keep a one-time code until `expires`.
pub fn code_add(conn: &Connection, code_hash: &[u8; 32], expires: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO signin_codes VALUES (?1, ?2, 0)")?
        .execute(params![&code_hash[..], i64::try_from(expires).unwrap_or(i64::MAX)])
        .map(drop)
}

/// Replace the ship's reusable access code, or with `None` leave it with none.
pub fn access_code_set(conn: &Connection, code_hash: Option<&[u8; 32]>) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM signin_codes WHERE reusable = 1")?.execute([])?;
    if let Some(hash) = code_hash {
        conn.prepare_cached("INSERT INTO signin_codes VALUES (?1, 0, 1)")?.execute([&hash[..]])?;
    }
    Ok(())
}

/// Whether a sign-in code is good at this moment, and if so whether it is the reusable access
/// code (`Some(true)`) or a one-time code (`Some(false)`). Nothing is used up by asking.
pub fn code_find(conn: &Connection, code_hash: &[u8; 32], now: u64) -> rusqlite::Result<Option<bool>> {
    let found = conn
        .prepare_cached("SELECT expires_ms, reusable FROM signin_codes WHERE code_hash = ?1")?
        .query_row([&code_hash[..]], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? != 0)))
        .optional()?;
    Ok(match found {
        Some((_, true)) => Some(true),
        Some((expires, false)) if now < expires => Some(false),
        _ => None,
    })
}

/// A one-time code has been used, so it is gone. The reusable access code stays.
pub fn code_use(conn: &Connection, code_hash: &[u8; 32]) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM signin_codes WHERE code_hash = ?1 AND reusable = 0")?.execute([&code_hash[..]]).map(drop)
}

fn meta_number(conn: &Connection, key: &str) -> rusqlite::Result<u64> {
    let value = conn.prepare_cached("SELECT value FROM meta WHERE key = ?1")?.query_row([key], |r| r.get::<_, i64>(0)).optional()?;
    Ok(value.unwrap_or(0) as u64)
}

fn meta_set(conn: &Connection, key: &str, value: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO meta VALUES (?1, ?2)")?
        .execute(params![key, i64::try_from(value).unwrap_or(i64::MAX)])
        .map(drop)
}

/// A number this ship has not used before for the purpose `key` names, and will not use
/// again: one more than the last. It marks one state of a record apart from every other
/// state that record, or a later record in its place, will ever be in, so that something
/// decided about one cannot be carried out on another.
fn fresh_mark(conn: &Connection, key: &str) -> rusqlite::Result<u64> {
    let mark = meta_number(conn, key)? + 1;
    // No ship gets through these. But one that somehow had must stop here: carrying on
    // would hand the same number out again and again.
    if mark > MAX_SEQ as u64 {
        return Err(rusqlite::Error::IntegralValueOutOfRange(0, MAX_SEQ));
    }
    meta_set(conn, key, mark)?;
    Ok(mark)
}

/// Until when signing in to this ship is locked after too many wrong codes, or 0.
pub fn signin_locked_until(conn: &Connection) -> rusqlite::Result<u64> {
    meta_number(conn, "signin_locked_until")
}

/// A wrong code was offered. After `max` in a row, nothing can sign in for `lock_ms`.
pub fn signin_failed(conn: &Connection, now: u64, max: u32, lock_ms: u64) -> rusqlite::Result<()> {
    let failures = meta_number(conn, "signin_failures")? + 1;
    if failures >= max as u64 {
        meta_set(conn, "signin_locked_until", now.saturating_add(lock_ms))?;
        return meta_set(conn, "signin_failures", 0);
    }
    meta_set(conn, "signin_failures", failures)
}

/// A good code was offered, so the count of wrong ones starts again.
pub fn signin_succeeded(conn: &Connection) -> rusqlite::Result<()> {
    meta_set(conn, "signin_failures", 0)
}

/// A log that an agent follows: one on this ship when `ship` is empty, and otherwise one on
/// that ship, which this ship keeps a copy of the part its agent has yet to take.
#[derive(Clone, Copy, Debug)]
pub struct Followed<'a> {
    pub ship: &'a str,
    pub agent: &'a str,
    pub name: &'a str,
}

impl<'a> Followed<'a> {
    pub fn here(agent: &'a str, name: &'a str) -> Self {
        Followed { ship: "", agent, name }
    }
}

/// Record that `follower` follows a log, starting before its first entry. Returns false if it
/// already did.
pub fn follow(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<bool> {
    conn.prepare_cached("INSERT OR IGNORE INTO follows VALUES (?1, ?2, ?3, ?4, 0, 0, 0)")?
        .execute(params![follower, log.ship, log.agent, log.name])
        .map(|added| added == 1)
}

pub fn follow_count(conn: &Connection, follower: &str) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM follows WHERE follower = ?1")?
        .query_row([follower], |r| r.get::<_, i64>(0))
        .map(|count| count as usize)
}

/// The number of the last entry `follower` has taken from a log, if it follows that log.
pub fn cursor(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<Option<u64>> {
    conn.prepare_cached("SELECT cursor FROM follows WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .query_row(params![follower, log.ship, log.agent, log.name], |r| r.get::<_, i64>(0))
        .optional()
        .map(|cursor| cursor.map(|seq| seq as u64))
}

pub fn set_cursor(conn: &Connection, follower: &str, log: Followed, cursor: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE follows SET cursor = ?5 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .execute(params![follower, log.ship, log.agent, log.name, cursor as i64])
        .map(drop)
}

/// Where the log ends, as far as this ship holds it: for a log on another ship, the newest
/// entry fetched.
fn followed_head(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<u64> {
    if log.ship.is_empty() {
        return Ok(log_head(conn, log.agent, log.name)?.0);
    }
    Ok(replica(conn, follower, log)?.map_or(0, |held| held.head))
}

/// Queue a notification for one follower, unless one is already waiting. At most one is ever
/// queued per follower and log, however many entries arrive and whatever the follower's own
/// handler does; that bound is why notifications need no room in the command queue.
pub fn notify(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    let marked = conn
        .prepare_cached(
            "UPDATE follows SET notified = 1 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4 AND notified = 0",
        )?
        .execute(params![follower, log.ship, log.agent, log.name])?;
    if marked == 1 {
        conn.prepare_cached("INSERT INTO inbox (kind, source, agent, interface, payload, ship) VALUES (?1, ?2, ?3, ?4, x'', ?5)")?
            .execute(params![Kind::Notify as i32, log.agent, follower, log.name, log.ship])?;
    }
    Ok(())
}

/// The number of the newest event waiting to run on this ship, or 0 if there is none.
pub fn inbox_newest(conn: &Connection) -> rusqlite::Result<i64> {
    conn.prepare_cached("SELECT COALESCE(MAX(seq), 0) FROM inbox")?.query_row([], |r| r.get(0))
}

/// The number of the oldest event waiting to run on this ship: the next to run.
pub fn inbox_oldest(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    conn.prepare_cached("SELECT MIN(seq) FROM inbox")?.query_row([], |r| r.get(0))
}

/// How much more the ship's file may hold before it reaches its limit.
pub fn spare_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    let pragma = |name: &str| pragma_number(conn, name);
    let (size, most, used, unused) = (pragma("page_size")?, pragma("max_page_count")?, pragma("page_count")?, pragma("freelist_count")?);
    Ok(((most - used).max(0) + unused).max(0) as u64 * size.max(0) as u64)
}

/// How many events are waiting to run on this ship.
pub fn inbox_len(conn: &Connection) -> Result<usize, Error> {
    Ok(conn.query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get::<_, i64>(0))? as usize)
}

/// Notify every follower on this ship of one of its logs that has no notification waiting.
/// Returns how many.
pub fn notify_followers(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<u32> {
    let followers: Vec<String> = conn
        .prepare_cached("SELECT follower FROM follows WHERE ship = '' AND agent = ?1 AND name = ?2 AND notified = 0")?
        .query_map(params![agent, name], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    // A new entry starts a follower off afresh, including one that had been given up on.
    conn.prepare_cached("UPDATE follows SET failures = 0 WHERE ship = '' AND agent = ?1 AND name = ?2 AND notified = 0")?
        .execute(params![agent, name])?;
    for follower in &followers {
        notify(conn, follower, Followed::here(agent, name))?;
    }
    Ok(followers.len() as u32)
}

/// A follower's notification has been taken off the queue, so the next new entry may queue another.
pub fn clear_notified(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE follows SET notified = 0 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .execute(params![follower, log.ship, log.agent, log.name])
        .map(drop)
}

/// A follower's notify handler failed. Its position has not moved, so it is still behind. Try it
/// again a few times, in case the cause was passing, and then stop: an entry it can never
/// handle must not be retried for ever.
pub fn notify_failed(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE follows SET failures = failures + 1 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .execute(params![follower, log.ship, log.agent, log.name])?;
    let failures = conn
        .prepare_cached("SELECT failures FROM follows WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .query_row(params![follower, log.ship, log.agent, log.name], |r| r.get::<_, i64>(0))
        .optional()?;
    if failures.is_some_and(|failures| failures < MAX_NOTIFY_FAILURES) {
        notify(conn, follower, log)?;
    }
    Ok(())
}

/// A follower's notify handler has finished without error. `before` is where it had got to
/// when the handler started. If it is still behind and took nothing, prompting it again would
/// go round for ever, so that counts as a failed round. Otherwise it is started off afresh.
pub fn notify_handled(conn: &Connection, follower: &str, log: Followed, before: Option<u64>) -> rusqlite::Result<()> {
    let head = followed_head(conn, follower, log)?;
    match cursor(conn, follower, log)? {
        Some(now) if now < head && Some(now) == before => notify_failed(conn, follower, log),
        _ => resume(conn, follower, log),
    }
}

/// Start a follower off afresh: forget its past failures and prompt it if it is behind.
pub fn resume(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE follows SET failures = 0 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .execute(params![follower, log.ship, log.agent, log.name])?;
    renotify_if_behind(conn, follower, log)
}

/// After a follower has handled a notification: if entries remain that it has not taken and
/// nothing is queued, queue another.
pub fn renotify_if_behind(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    let head = followed_head(conn, follower, log)?;
    if cursor(conn, follower, log)?.is_some_and(|cursor| cursor < head) {
        notify(conn, follower, log)?;
    }
    Ok(())
}

/// Stop following a log. A notification already queued for it goes too: there would be
/// nothing for it to hand over.
pub fn unfollow(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM follows WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4")?
        .execute(params![follower, log.ship, log.agent, log.name])?;
    conn.prepare_cached("DELETE FROM inbox WHERE kind = ?1 AND agent = ?2 AND ship = ?3 AND source = ?4 AND interface = ?5")?
        .execute(params![Kind::Notify as i32, follower, log.ship, log.agent, log.name])?;
    if !log.ship.is_empty() {
        for table in ["remote_logs", "remote_entries", "remote_checkpoints"] {
            conn.prepare_cached(&format!("DELETE FROM {table} WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4"))?
                .execute(params![log.ship, log.agent, log.name, follower])?;
        }
    }
    Ok(())
}

// Following a log on another ship. For each agent that follows one, `remote_logs` says how
// far this ship has fetched it, how far the publishing ship has said it reaches, and whether
// it has stopped. `remote_entries` holds the entries fetched and not yet taken by the agent,
// and `remote_checkpoints` a checkpoint fetched in place of entries that ship had dropped.
// Only payloads are kept: each entry was checked against that ship's key as it arrived.

/// What this ship holds of a log on another ship, for one of its agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replica {
    /// The newest entry fetched, and its hash, which the next entry must link back to.
    pub head: u64,
    pub head_hash: Vec<u8>,
    /// The newest entry the publishing ship has said the log has.
    pub announced: u64,
    /// What is held and not yet taken, counted like any other queue.
    pub bytes: u64,
    /// Whether the publishing ship has answered since this agent last asked to follow.
    pub joined: bool,
    /// Empty, or why no more of the log will come.
    pub stopped: String,
    /// A number given to this copy each time the agent asks to follow: no two askings on
    /// one ship share one. An answer from the other ship is for the asking it was put under,
    /// and is not taken for a later one.
    pub gen: u64,
    /// The mark the publishing ship showed when it last answered. Empty if it never has.
    pub seen: Vec<u8>,
}

pub fn replica(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<Option<Replica>> {
    conn.prepare_cached(
        "SELECT head, head_hash, announced, bytes, joined, stopped, gen, seen FROM remote_logs
         WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4",
    )?
    .query_row(params![log.ship, log.agent, log.name, follower], |r| {
        Ok(Replica {
            head: r.get::<_, i64>(0)? as u64,
            head_hash: r.get(1)?,
            announced: r.get::<_, i64>(2)? as u64,
            bytes: r.get::<_, i64>(3)? as u64,
            joined: r.get(4)?,
            stopped: r.get(5)?,
            gen: r.get::<_, i64>(6)? as u64,
            seen: r.get(7)?,
        })
    })
    .optional()
}

/// Begin following a log on another ship, or ask afresh for one already followed: it is no
/// longer stopped, and the publishing ship is asked again where it stands.
pub fn replica_start(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<()> {
    // A number no earlier asking on this ship has had, whether or not that one is still
    // followed. An answer still on its way to an earlier asking then fits no copy.
    let gen = fresh_mark(conn, "follow_gen")?;
    conn.prepare_cached(
        "INSERT INTO remote_logs VALUES (?1, ?2, ?3, ?4, 0, x'', 0, 0, 0, '', ?5, x'')
         ON CONFLICT (peer, agent, name, follower) DO UPDATE SET joined = 0, stopped = '', gen = ?5",
    )?
    .execute(params![log.ship, log.agent, log.name, follower, gen as i64])
    .map(drop)
}

pub fn replica_save(conn: &Connection, follower: &str, log: Followed, held: &Replica) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "UPDATE remote_logs SET head = ?5, head_hash = ?6, announced = ?7, bytes = ?8, joined = ?9, stopped = ?10, seen = ?11
         WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4",
    )?
    .execute(params![
        log.ship,
        log.agent,
        log.name,
        follower,
        held.head as i64,
        held.head_hash,
        held.announced as i64,
        held.bytes as i64,
        held.joined,
        held.stopped,
        held.seen
    ])
    .map(drop)
}

/// Keep an entry fetched from another ship until the agent takes it.
pub fn replica_push(conn: &Connection, follower: &str, log: Followed, seq: u64, payload: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO remote_entries VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?
        .execute(params![log.ship, log.agent, log.name, follower, seq as i64, payload])
        .map(drop)
}

/// Keep a checkpoint fetched from another ship in place of entries it had dropped. Whatever
/// entries were being held come before it, so they go: the checkpoint stands for them.
pub fn replica_checkpoint_set(conn: &Connection, follower: &str, log: Followed, seq: u64, state: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM remote_entries WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4")?
        .execute(params![log.ship, log.agent, log.name, follower])?;
    conn.prepare_cached("INSERT OR REPLACE INTO remote_checkpoints VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?
        .execute(params![log.ship, log.agent, log.name, follower, seq as i64, state])
        .map(drop)
}

/// The checkpoint waiting for the agent, if there is one, as (entry number, state).
pub fn replica_checkpoint(conn: &Connection, follower: &str, log: Followed) -> rusqlite::Result<Option<(u64, Vec<u8>)>> {
    conn.prepare_cached("SELECT seq, state FROM remote_checkpoints WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4")?
        .query_row(params![log.ship, log.agent, log.name, follower], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .optional()
}

/// Held entries after `after`, oldest first, as (number, payload): at most `max_entries`, and
/// at most `max_bytes` in total, except that one is always returned if there is one.
pub fn replica_range(
    conn: &Connection,
    follower: &str,
    log: Followed,
    after: u64,
    max_entries: usize,
    max_bytes: usize,
) -> rusqlite::Result<Vec<(u64, Vec<u8>)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT seq, payload FROM remote_entries WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4 AND seq > ?5 ORDER BY seq",
    )?;
    let mut rows = stmt.query(params![log.ship, log.agent, log.name, follower, i64::try_from(after).unwrap_or(i64::MAX)])?;
    let (mut entries, mut bytes) = (Vec::new(), 0usize);
    while let Some(row) = rows.next()? {
        let payload: Vec<u8> = row.get(1)?;
        if entries.len() >= max_entries || (!entries.is_empty() && bytes + payload.len() > max_bytes) {
            break;
        }
        bytes += payload.len();
        entries.push((row.get::<_, i64>(0)? as u64, payload));
    }
    Ok(entries)
}

/// The agent has taken everything up to entry `last`, so its position moves there and what
/// was held up to it is let go.
pub fn replica_taken(conn: &Connection, follower: &str, log: Followed, last: u64) -> rusqlite::Result<()> {
    set_cursor(conn, follower, log, last)?;
    for table in ["remote_entries", "remote_checkpoints"] {
        conn.prepare_cached(&format!("DELETE FROM {table} WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4 AND seq <= ?5"))?
            .execute(params![log.ship, log.agent, log.name, follower, last as i64])?;
    }
    // Counted afresh from what is left, so it cannot drift.
    conn.prepare_cached(
        "UPDATE remote_logs SET bytes =
             (SELECT COALESCE(SUM(LENGTH(payload) + ?5), 0) FROM remote_entries WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4)
           + (SELECT COALESCE(SUM(LENGTH(state) + ?5), 0) FROM remote_checkpoints WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4)
         WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4",
    )?
    .execute(params![log.ship, log.agent, log.name, follower, MESSAGE_OVERHEAD as i64])
    .map(drop)
}

/// The agents on this ship that follow a log on another ship.
pub fn replica_followers(conn: &Connection, peer: &str, agent: &str, name: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT follower FROM remote_logs WHERE peer = ?1 AND agent = ?2 AND name = ?3")?
        .query_map(params![peer, agent, name], |r| r.get(0))?
        .collect()
}

/// The publishing ship says a log is closed to this ship. That is taken as a prompt to ask
/// and no more: every agent here that follows it asks afresh, and it is the answer to that
/// asking which says whether the log has stopped. News can be overtaken on its way, by the
/// log being shared again and followed again, and must not stop a copy on its own.
///
/// An answer that ship gave before it closed the log may still be on its way. Taken now, it
/// would count as the answer to this asking and call it off. So the copies are numbered
/// anew, as they are when an agent asks to follow, and that answer fits none of them.
pub fn replica_recheck(conn: &Connection, peer: &str, agent: &str, name: &str) -> rusqlite::Result<()> {
    let gen = fresh_mark(conn, "follow_gen")?;
    conn.prepare_cached("UPDATE remote_logs SET joined = 0, gen = ?4 WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND stopped = ''")?
        .execute(params![peer, agent, name, gen as i64])
        .map(drop)
}

/// The publishing ship says its log reaches entry `head`. Remembered for every agent here
/// that follows it and has not stopped, never lowered.
pub fn replica_heard(conn: &Connection, peer: &str, agent: &str, name: &str, head: u64) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "UPDATE remote_logs SET announced = MAX(announced, ?4) WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND stopped = ''",
    )?
    .execute(params![peer, agent, name, head as i64])
    .map(drop)
}

/// One thing to ask another ship for: the entries of a log after `after`, for `follower`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchJob {
    pub follower: String,
    pub agent: String,
    pub name: String,
    pub after: u64,
    /// How much more this ship will hold for the follower.
    pub room: u64,
    /// The publishing ship has not answered since the follower last asked to follow.
    pub joining: bool,
    /// Which asking to follow this is for. See `Replica::gen`.
    pub gen: u64,
}

/// What to ask `peer` for: every log on it that an agent here follows, that has not stopped,
/// that this ship has yet to join or knows to have grown, and that it has room to hold more
/// of. An entry is taken whenever less than `max_bytes` is held, so each of these is sure to
/// get somewhere.
pub fn replica_work(conn: &Connection, peer: &str, max_bytes: u64) -> rusqlite::Result<Vec<FetchJob>> {
    conn.prepare_cached(
        "SELECT follower, agent, name, head, bytes, joined, gen FROM remote_logs
         WHERE peer = ?1 AND stopped = '' AND (joined = 0 OR head < announced) AND bytes < ?2",
    )?
    .query_map(params![peer, max_bytes.min(i64::MAX as u64) as i64], |r| {
        Ok(FetchJob {
            follower: r.get(0)?,
            agent: r.get(1)?,
            name: r.get(2)?,
            after: r.get::<_, i64>(3)? as u64,
            room: max_bytes.saturating_sub(r.get::<_, i64>(4)? as u64),
            joining: !r.get::<_, bool>(5)?,
            gen: r.get::<_, i64>(6)? as u64,
        })
    })?
    .collect()
}

/// A log on another ship as one of this ship's agents follows it, for the owner to look at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteFollow {
    pub follower: String,
    pub ship: String,
    pub agent: String,
    pub log: String,
    /// The last entry the agent has taken, the last this ship has fetched, and the last the
    /// publishing ship has said there is.
    pub taken: u64,
    pub fetched: u64,
    pub announced: u64,
    /// Why no more will come, if that is so.
    pub stopped: Option<String>,
}

pub fn remote_follows(conn: &Connection) -> rusqlite::Result<Vec<RemoteFollow>> {
    conn.prepare_cached(
        "SELECT r.follower, r.peer, r.agent, r.name, f.cursor, r.head, r.announced, r.stopped
         FROM remote_logs r JOIN follows f ON f.follower = r.follower AND f.ship = r.peer AND f.agent = r.agent AND f.name = r.name
         ORDER BY r.follower, r.peer, r.agent, r.name",
    )?
    .query_map([], |r| {
        let stopped: String = r.get(7)?;
        Ok(RemoteFollow {
            follower: r.get(0)?,
            ship: r.get(1)?,
            agent: r.get(2)?,
            log: r.get(3)?,
            taken: r.get::<_, i64>(4)? as u64,
            fetched: r.get::<_, i64>(5)? as u64,
            announced: r.get::<_, i64>(6)? as u64,
            stopped: (!stopped.is_empty()).then_some(stopped),
        })
    })?
    .collect()
}

// Letting other ships follow this ship's logs. `log_shares` is who each log's publisher has
// said may follow it: ships by name, or "*" for all. `log_peers` is who does: a ship is put
// there when it first asks, and is told from then on when the log grows. `due` marks a ship
// that has yet to be told of the log's newest entries, `kicked` one that may no longer
// follow and has yet to be told so, and `gen` is given a number never used before whenever
// something changes what the row means, or a row is written in the place of one that was
// struck off, so that an answer to old news cannot undo something newer. The index on `due`
// covers every row, told or not: a row then takes the same room in the file whichever it is,
// and marking rows as untold, as an import does, cannot make the file grow.

/// How many ships, counting "*" as one, a log is shared with.
pub fn share_count(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM log_shares WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .map(|count| count as usize)
}

/// Whether `peer` may follow a log: it is named, or every ship is let in.
pub fn shared_with(conn: &Connection, agent: &str, name: &str, peer: &str) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM log_shares WHERE agent = ?1 AND name = ?2 AND peer IN (?3, '*'))")?
        .query_row(params![agent, name, peer], |r| r.get(0))
}

/// Whether a log is shared with exactly `peer`: that ship by name, or "*" itself.
pub fn shared_exactly(conn: &Connection, agent: &str, name: &str, peer: &str) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM log_shares WHERE agent = ?1 AND name = ?2 AND peer = ?3)")?
        .query_row(params![agent, name, peer], |r| r.get(0))
}

/// The ships a log is shared with, "*" among them if every ship is.
pub fn shares(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT peer FROM log_shares WHERE agent = ?1 AND name = ?2 ORDER BY peer")?
        .query_map(params![agent, name], |r| r.get(0))?
        .collect()
}

/// The ships that follow a log, leaving out any that have been shut out and not yet told.
pub fn log_followers(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT peer FROM log_peers WHERE agent = ?1 AND name = ?2 AND kicked = 0 ORDER BY peer")?
        .query_map(params![agent, name], |r| r.get(0))?
        .collect()
}

/// Let `peer` (a ship, or "*") follow a log. A ship that was shut out and has not been told
/// yet is simply let back in. Returns whether anything changed.
pub fn share_add(conn: &Connection, agent: &str, name: &str, peer: &str) -> rusqlite::Result<bool> {
    let added = conn.prepare_cached("INSERT OR IGNORE INTO log_shares VALUES (?1, ?2, ?3)")?.execute(params![agent, name, peer])?;
    let back = conn
        .prepare_cached("UPDATE log_peers SET kicked = 0, gen = ?4 WHERE agent = ?1 AND name = ?2 AND kicked = 1 AND (peer = ?3 OR ?3 = '*')")?
        .execute(params![agent, name, peer, fresh_mark(conn, "peer_gen")? as i64])?;
    Ok(added + back > 0)
}

/// Stop letting `peer` (a ship, or "*") follow a log. Every ship that follows it and is no
/// longer let in is marked to be told so. Returns how many were.
pub fn share_remove(conn: &Connection, agent: &str, name: &str, peer: &str) -> rusqlite::Result<usize> {
    conn.prepare_cached("DELETE FROM log_shares WHERE agent = ?1 AND name = ?2 AND peer = ?3")?.execute(params![agent, name, peer])?;
    conn.prepare_cached(
        "UPDATE log_peers SET kicked = 1, due = 1, gen = ?3
         WHERE agent = ?1 AND name = ?2 AND kicked = 0
           AND NOT EXISTS (SELECT 1 FROM log_shares s WHERE s.agent = ?1 AND s.name = ?2 AND s.peer IN (log_peers.peer, '*'))",
    )?
    .execute(params![agent, name, fresh_mark(conn, "peer_gen")? as i64])
}

/// How many ships follow a log, counting those shut out and not yet told.
pub fn log_peer_count(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM log_peers WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get::<_, i64>(0))
        .map(|count| count as usize)
}

/// Some followers of this log are no longer all marked as needing to be told.
fn unmark(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE logs SET marked = 0 WHERE agent = ?1 AND name = ?2 AND marked = 1")?.execute(params![agent, name]).map(drop)
}

/// `peer`, which may follow this log, has asked for some of it. Note it as a follower if it
/// is not one, so that it is told when the log grows. It is being given where the log ends
/// along with whatever it asked for, so it has nothing yet to be told. `joining` says it is
/// starting afresh. Says whether it was noted just now, was a follower already, or could
/// not be noted because the log already has `max` followers.
pub fn log_peer_join(conn: &Connection, agent: &str, name: &str, peer: &str, joining: bool, max: usize) -> rusqlite::Result<Joined> {
    let known = conn
        .prepare_cached("SELECT kicked FROM log_peers WHERE agent = ?1 AND name = ?2 AND peer = ?3")?
        .query_row(params![agent, name, peer], |r| r.get::<_, bool>(0))
        .optional()?;
    match known {
        None if log_peer_count(conn, agent, name)? >= max => return Ok(Joined::Full),
        None => {
            conn.prepare_cached("INSERT INTO log_peers VALUES (?1, ?2, ?3, 0, 0, ?4)")?
                .execute(params![agent, name, peer, fresh_mark(conn, "peer_gen")? as i64])?;
            unmark(conn, agent, name)?;
            return Ok(Joined::New);
        }
        // Let back in before it was told it had been shut out: it need not be told now.
        Some(true) => {
            conn.prepare_cached("UPDATE log_peers SET kicked = 0, due = 0, gen = ?4 WHERE agent = ?1 AND name = ?2 AND peer = ?3")?
                .execute(params![agent, name, peer, fresh_mark(conn, "peer_gen")? as i64])?;
        }
        Some(false) if joining => {
            conn.prepare_cached("UPDATE log_peers SET gen = ?4 WHERE agent = ?1 AND name = ?2 AND peer = ?3")?
                .execute(params![agent, name, peer, fresh_mark(conn, "peer_gen")? as i64])?;
            return Ok(Joined::Known);
        }
        Some(false) => return Ok(Joined::Known),
    }
    unmark(conn, agent, name)?;
    Ok(Joined::Known)
}

/// What came of noting a ship as a follower of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joined {
    /// It was one already.
    Known,
    /// It is one now: a new record was written.
    New,
    /// The log has as many followers as it may.
    Full,
}

/// A log has grown. Mark every ship that follows it as needing to be told, and return how
/// many were not marked already. Once all are marked, further entries cost one look at the
/// log's own row until some ship has been told.
pub fn log_peers_mark(conn: &Connection, agent: &str, name: &str) -> rusqlite::Result<usize> {
    let marked: bool = conn
        .prepare_cached("SELECT marked FROM logs WHERE agent = ?1 AND name = ?2")?
        .query_row(params![agent, name], |r| r.get(0))
        .optional()?
        .unwrap_or(false);
    if marked {
        return Ok(0);
    }
    let changed = conn.prepare_cached("UPDATE log_peers SET due = 1 WHERE agent = ?1 AND name = ?2 AND due = 0")?.execute(params![agent, name])?;
    conn.prepare_cached("UPDATE logs SET marked = 1 WHERE agent = ?1 AND name = ?2")?.execute(params![agent, name])?;
    Ok(changed)
}

/// Something to tell a ship that follows one of this ship's logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewsItem {
    pub agent: String,
    pub name: String,
    pub head: u64,
    pub closed: bool,
    /// What the row said when this was read. See `news_heard`.
    pub gen: i64,
}

impl NewsItem {
    pub fn as_sent(&self) -> LogNews {
        LogNews { agent: self.agent.clone(), log: self.name.clone(), head: self.head, closed: self.closed }
    }
}

/// The most logs one ship is told about at once.
pub const MAX_NEWS_LOGS: usize = 256;

/// The most entries of a log that go to another ship in one answer.
pub const MAX_FETCH_ENTRIES: usize = 256;

/// What `peer` has yet to be told about the logs it follows here. A ship that has been shut
/// out of a log is told so and nothing else: where the log ends now is no longer its business.
///
/// They are taken in the order of their names, starting after `after`, the last log this
/// ship was told about, and going round to the beginning. A ship that follows more logs than
/// one piece of news holds, many of them busy, would otherwise hear of the same ones every
/// time, and never of the rest.
pub fn news_for(conn: &Connection, peer: &str, after: Option<(&str, &str)>) -> rusqlite::Result<Vec<NewsItem>> {
    let (agent, name) = after.unwrap_or(("", ""));
    let read = |round: &str, limit: usize| -> rusqlite::Result<Vec<NewsItem>> {
        conn.prepare_cached(&format!(
            "SELECT p.agent, p.name, CASE WHEN p.kicked THEN 0 ELSE COALESCE(l.head, 0) END, p.kicked, p.gen
             FROM log_peers p LEFT JOIN logs l ON l.agent = p.agent AND l.name = p.name
             WHERE p.due = 1 AND p.peer = ?1 AND (p.agent, p.name) {round} (?2, ?3)
             ORDER BY p.agent, p.name LIMIT ?4"
        ))?
        .query_map(params![peer, agent, name, limit as i64], |r| {
            Ok(NewsItem { agent: r.get(0)?, name: r.get(1)?, head: r.get::<_, i64>(2)? as u64, closed: r.get(3)?, gen: r.get(4)? })
        })?
        .collect()
    };
    let mut news = read(">", MAX_NEWS_LOGS)?;
    if after.is_some() && news.len() < MAX_NEWS_LOGS {
        news.extend(read("<=", MAX_NEWS_LOGS - news.len())?);
    }
    Ok(news)
}

/// `peer` has taken in what it was told. `unknown` says, for each item, whether it answered
/// that it does not follow that log.
///
/// A ship told a log is closed to it, or that says it does not follow one, is no longer a
/// follower. One told where a log ends needs no more telling, unless the log has grown since.
/// Each of these holds only if the row still says what it said when the news was read: a
/// ship that has since asked to follow afresh, or been let back in, is not struck off on the
/// strength of an answer to old news.
pub fn news_heard(conn: &Connection, peer: &str, told: &[NewsItem], unknown: &[bool]) -> rusqlite::Result<()> {
    for (index, item) in told.iter().enumerate() {
        if item.closed || unknown.get(index).copied().unwrap_or(false) {
            conn.prepare_cached("DELETE FROM log_peers WHERE agent = ?1 AND name = ?2 AND peer = ?3 AND gen = ?4")?
                .execute(params![item.agent, item.name, peer, item.gen])?;
            continue;
        }
        let settled = conn
            .prepare_cached(
                "UPDATE log_peers SET due = 0 WHERE agent = ?1 AND name = ?2 AND peer = ?3 AND gen = ?4 AND kicked = 0
                   AND ?5 >= COALESCE((SELECT head FROM logs WHERE agent = ?1 AND name = ?2), 0)",
            )?
            .execute(params![item.agent, item.name, peer, item.gen, item.head as i64])?;
        if settled > 0 {
            unmark(conn, &item.agent, &item.name)?;
        }
    }
    Ok(())
}

/// Returns the value's length, and the value itself only when it fits in `cap` bytes.
pub fn kv_get(conn: &Connection, agent: &str, key: &[u8], cap: usize) -> rusqlite::Result<Option<(usize, Option<Vec<u8>>)>> {
    conn.prepare_cached(
        "SELECT LENGTH(value), CASE WHEN LENGTH(value) <= ?3 THEN value END FROM kv WHERE agent = ?1 AND key = ?2",
    )?
    .query_row(params![agent, key, cap as i64], |r| Ok((r.get::<_, i64>(0)? as usize, r.get(1)?)))
    .optional()
}

pub fn kv_put(conn: &Connection, agent: &str, key: &[u8], value: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO kv VALUES (?1, ?2, ?3)")?
        .execute(params![agent, key, value])
        .map(drop)
}

pub fn kv_delete(conn: &Connection, agent: &str, key: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM kv WHERE agent = ?1 AND key = ?2")?
        .execute(params![agent, key])
        .map(drop)
}

pub fn outbox_push(conn: &Connection, agent: &str, payload: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO outbox (agent, payload) VALUES (?1, ?2)")?
        .execute(params![agent, payload])
        .map(drop)
}

pub fn outbox_bytes(conn: &Connection) -> Result<u64, Error> {
    Ok(conn.query_row("SELECT COALESCE(SUM(LENGTH(payload) + ?1), 0) FROM outbox", [MESSAGE_OVERHEAD as i64], |r| r.get::<_, i64>(0))? as u64)
}

/// Remove and return the oldest messages: at most `max_messages`, and at most `max_bytes` in
/// total, except that one message is always returned if any is pending.
pub fn outbox_drain(conn: &Connection, max_messages: usize, max_bytes: usize) -> Result<Vec<Effect>, Error> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let drained = (|| -> rusqlite::Result<Vec<Effect>> {
        let mut stmt = conn.prepare_cached("SELECT seq, agent, LENGTH(payload), payload FROM outbox ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        let (mut effects, mut bytes) = (Vec::new(), 0usize);
        while let Some(row) = rows.next()? {
            let len = row.get::<_, i64>(2)? as usize;
            if effects.len() >= max_messages || (!effects.is_empty() && bytes + len > max_bytes) {
                break;
            }
            bytes += len;
            effects.push(Effect { seq: row.get(0)?, agent: row.get(1)?, payload: row.get(3)? });
        }
        drop(rows);
        if let Some(last) = effects.last() {
            conn.execute("DELETE FROM outbox WHERE seq <= ?1", [last.seq])?;
        }
        Ok(effects)
    })();
    // A failed commit can leave the transaction open, so every failure ends in a rollback.
    match drained.and_then(|effects| conn.execute_batch("COMMIT").map(|()| effects)) {
        Ok(effects) => Ok(effects),
        Err(e) => {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            Err(e.into())
        }
    }
}

/// Record an input and keep only the newest `keep` rows.
pub fn audit(conn: &Connection, agent: &str, event: &[u8], ok: bool, keep: u64) -> rusqlite::Result<()> {
    let at_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    conn.prepare_cached("INSERT INTO audit (at_ms, agent, event, ok) VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![at_ms, agent, event, ok])?;
    conn.prepare_cached("DELETE FROM audit WHERE seq <= (SELECT MAX(seq) FROM audit) - ?1")?
        .execute([keep as i64])?;
    Ok(())
}

/// Record a rejected input in a transaction of its own and, when it was queued, take it off the
/// queue in that same transaction. `notice` names the log when the input was a notification
/// to `agent`, so that the next new entry can notify it again, and says whether the failure
/// is to be counted and the agent prompted once more; `checkpoint`
/// names the log when it was a checkpoint request to `agent`, so that one can be asked for
/// again; `full` names the log of `agent` that an append found full, so that a checkpoint of
/// it is asked for; `storage_full` says the ship's file itself was full, so that entries its
/// logs no longer need are let go; `owed` names the ship and number when the input was a
/// command from another ship, with what to tell it. Leaves no transaction open, whatever
/// happens. `recorded` says whether to write the audit row, the one part of this that can be
/// done without.
#[allow(clippy::too_many_arguments)]
pub fn record_rejection(
    conn: &Connection,
    recorded: bool,
    queued: Option<i64>,
    owed: Option<(&str, u64, Verdict, &str, Option<&Fault>)>,
    notice: Option<(Followed, bool)>,
    checkpoint: Option<&str>,
    full: Option<&str>,
    storage_full: bool,
    agent: &str,
    event: &[u8],
    keep: u64,
) -> rusqlite::Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    // Making room comes first, since everything after it needs some.
    let saved = (if storage_full { reclaim(conn) } else { Ok(()) })
        .and_then(|()| queued.map_or(Ok(()), |seq| inbox_delete(conn, seq)))
        .and_then(|()| owed.map_or(Ok(()), |(peer, about, verdict, reason, fault)| receipt_push(conn, peer, about, verdict, reason, None, fault)))
        .and_then(|()| checkpoint.map_or(Ok(()), |log| checkpoint_answered(conn, agent, log)))
        .and_then(|()| full.map_or(Ok(()), |log| ask_checkpoint_when_full(conn, agent, log)))
        .and_then(|()| {
            notice.map_or(Ok(()), |(log, again)| {
                clear_notified(conn, agent, log)?;
                if again { notify_failed(conn, agent, log) } else { Ok(()) }
            })
        })
        .and_then(|()| if recorded { audit(conn, agent, event, false, keep) } else { Ok(()) })
        .and_then(|()| conn.execute_batch("COMMIT"));
    if saved.is_err() && !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    saved
}

/// Record a rejected input that never reached a handler. Best effort: the caller's rejection
/// is the result that matters, so a failure to log it is not reported.
pub fn audit_failure(conn: &Connection, agent: &str, event: &[u8], keep: u64) {
    let _ = record_rejection(conn, true, None, None, None, None, None, false, agent, event, keep);
}

/// The newest audit rows, newest first.
pub fn audit_tail(conn: &Connection, limit: usize) -> Result<Vec<AuditEntry>, Error> {
    let mut stmt = conn.prepare("SELECT seq, agent, event, ok FROM audit ORDER BY seq DESC LIMIT ?1")?;
    let rows = stmt.query_map([limit as i64], |r| {
        Ok(AuditEntry { seq: r.get(0)?, agent: r.get(1)?, event: r.get(2)?, ok: r.get(3)? })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// Files. The bytes live outside this file, in a directory per upload under the runtime's
// `files/<ship>/`; these rows are the truth about them. A directory is sixteen random bytes,
// made with its upload and never used again, and is how a row names its bytes. Chunk `n` of a
// directory is the file `<n>.<gen>`, where `gen` is sixteen random bytes chosen when that
// copy of the chunk was written: a name on disk is never used for other bytes. `file_chunks` holds
// the generation and hash of each chunk held, for uploads and files alike. `file_trash` holds
// what no row names any more and is still to be removed from disk: whole directories (an empty
// generation) and single chunk copies, each with the bytes it takes, which stay counted
// against the ship's allowance until they are gone; and directories to look through for
// copies no row names (a one-byte generation), left where removing such a copy failed. Those
// copies are of unknown size and are not counted. `meta.file_bytes` is the sum of the
// lengths of the ship's files, kept in step with `files` in every transaction that changes it;
// what open uploads reserve is the sum of their lengths.
//
// Kept files (part 3): a file fetched from another ship that this ship holds some or all of, by
// its id. `kept` has its directory (sixteen random bytes, never reused, like an upload's), its
// length and media type, when it was last opened, and how many bytes of its chunks are held.
// `kept_chunks` has a row for every chunk of it from the moment it is kept, with the chunk's
// hash, checked against the id before the file was kept, and the copy's generation once the
// chunk itself is held (NULL until then). `saves` has the agents for which a kept file is being
// saved. A kept file with no `saves` row is in the cache: its held bytes count against
// `max_cache_bytes`. One with any is being saved: its whole length is reserved against
// `max_file_bytes`, as an upload's is. What is thrown away from the cache is recorded in
// `file_trash` like anything else, in the cache's pool (`pool` 1), and counts against the cache
// until it is gone; everything else there is in the file allowance's pool (`pool` 0).

/// A file the ship holds, as its row has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFile {
    pub dir: [u8; 16],
    pub length: u64,
    pub media_type: String,
    pub added: u64,
    /// Whether the claim it was looked up through is marked open to every ship. Always false
    /// when it was looked up by its id alone, through no claim.
    pub open: bool,
}

/// Which copy of a chunk a row names: sixteen random bytes, part of its name on disk.
pub type Gen = [u8; 16];

/// What is to go in one directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discard {
    /// The whole directory.
    All,
    /// One copy of one chunk.
    Chunk(u64, Gen),
    /// Whatever copies in it no row names.
    Unnamed,
}

/// Something to remove from disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trash {
    pub dir: [u8; 16],
    pub what: Discard,
}

/// How `file_trash` writes a sweep of a directory's unnamed copies: a generation of one byte.
const SWEEP: &[u8] = &[0];

/// Which allowance something waiting to be removed counts against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    /// The ship's file allowance, `max_file_bytes`.
    Files = 0,
    /// The cache of kept files, `max_cache_bytes`.
    Cache = 1,
}

fn dir_of(bytes: Vec<u8>) -> rusqlite::Result<[u8; 16]> {
    <[u8; 16]>::try_from(bytes).map_err(|_| rusqlite::Error::InvalidColumnType(0, "dir".into(), rusqlite::types::Type::Blob))
}

fn hash_of(bytes: Vec<u8>) -> rusqlite::Result<[u8; 32]> {
    <[u8; 32]>::try_from(bytes).map_err(|_| rusqlite::Error::InvalidColumnType(0, "hash".into(), rusqlite::types::Type::Blob))
}

fn gen_of(bytes: Vec<u8>) -> rusqlite::Result<Gen> {
    <Gen>::try_from(bytes).map_err(|_| rusqlite::Error::InvalidColumnType(0, "gen".into(), rusqlite::types::Type::Blob))
}

/// The bytes the ship's files take, by their lengths.
pub fn file_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    meta_number(conn, "file_bytes")
}

fn set_file_bytes(conn: &Connection, bytes: u64) -> rusqlite::Result<()> {
    meta_set(conn, "file_bytes", bytes)
}

/// The bytes open uploads and kept files being saved have reserved: their whole lengths.
pub fn reserved_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    let uploads = conn.prepare_cached("SELECT COALESCE(SUM(length), 0) FROM uploads")?.query_row([], |r| r.get::<_, i64>(0))?.max(0) as u64;
    Ok(uploads.saturating_add(saving_bytes(conn)?))
}

/// The bytes kept files being saved have reserved: their whole lengths.
pub fn saving_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT COALESCE(SUM(length), 0) FROM kept k WHERE EXISTS (SELECT 1 FROM saves s WHERE s.id = k.id)")?
        .query_row([], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as u64)
}

/// The bytes still on disk that no row names, waiting to be removed, that count against the
/// ship's file allowance.
pub fn removing_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    pool_removing(conn, Pool::Files)
}

/// The bytes waiting to be removed that count against `pool`.
pub fn pool_removing(conn: &Connection, pool: Pool) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT COALESCE(SUM(bytes), 0) FROM file_trash WHERE pool = ?1")?
        .query_row([pool as i64], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as u64)
}

/// Held, reserved and still to be removed: what counts against the ship's allowance.
pub fn counted_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    Ok(file_bytes(conn)?.saturating_add(reserved_bytes(conn)?).saturating_add(removing_bytes(conn)?))
}

pub fn upload_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM uploads")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

pub fn file_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM files")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// A whole directory to remove, with the bytes it holds, counted against `pool` until it goes.
fn trash_dir(conn: &Connection, dir: &[u8; 16], bytes: u64, pool: Pool) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO file_trash VALUES (?1, 0, x'', ?2, ?3)")?.execute(params![&dir[..], bytes as i64, pool as i64]).map(drop)
}

/// One copy of one chunk to remove, with its length, counted against `pool` until it goes.
fn trash_chunk(conn: &Connection, dir: &[u8; 16], n: u64, gen: &Gen, bytes: u64, pool: Pool) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO file_trash VALUES (?1, ?2, ?3, ?4, ?5)")?
        .execute(params![&dir[..], n as i64, &gen[..], bytes as i64, pool as i64])
        .map(drop)
}

/// A directory to look through for copies no row names, counted at `bytes` against the file
/// allowance until the sweep is done: a kept file's directory made a file's, charged for the
/// copies its record says may be there.
pub fn trash_sweep_charged(conn: &Connection, dir: &[u8; 16], bytes: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO file_trash VALUES (?1, 0, ?2, ?3, 0)")?.execute(params![&dir[..], SWEEP, bytes as i64]).map(drop)
}

/// A directory to look through for copies no row names, because removing one failed.
pub fn trash_sweep(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO file_trash VALUES (?1, 0, ?2, 0, 0)")?.execute(params![&dir[..], SWEEP]).map(drop)
}

/// Up to `max` things waiting to be removed.
pub fn trash_batch(conn: &Connection, max: usize) -> rusqlite::Result<Vec<Trash>> {
    conn.prepare_cached("SELECT dir, n, gen FROM file_trash LIMIT ?1")?
        .query_map([max as i64], |r| {
            let (dir, n, gen) = (dir_of(r.get(0)?)?, r.get::<_, i64>(1)? as u64, r.get::<_, Vec<u8>>(2)?);
            let what = match gen.len() {
                0 => Discard::All,
                1 => Discard::Unnamed,
                _ => Discard::Chunk(n, gen_of(gen)?),
            };
            Ok(Trash { dir, what })
        })?
        .collect()
}

/// It is gone from disk. A whole directory durably gone takes with it every other entry for
/// what was inside it, and their bytes leave the count.
pub fn trash_done(conn: &Connection, trash: &Trash) -> rusqlite::Result<()> {
    if trash.what == Discard::All {
        return conn.prepare_cached("DELETE FROM file_trash WHERE dir = ?1")?.execute([&trash.dir[..]]).map(drop);
    }
    let (n, gen) = match trash.what {
        Discard::All => (0, Vec::new()),
        Discard::Unnamed => (0, SWEEP.to_vec()),
        Discard::Chunk(n, gen) => (n, gen.to_vec()),
    };
    conn.prepare_cached("DELETE FROM file_trash WHERE dir = ?1 AND n = ?2 AND gen = ?3")?.execute(params![&trash.dir[..], n as i64, gen]).map(drop)
}

/// Whether the trash records the whole of the directory `dir` to be removed.
pub fn trash_whole(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM file_trash WHERE dir = ?1 AND length(gen) = 0)")?.query_row([&dir[..]], |r| r.get(0))
}

/// Whose a directory is, as the rows have it.
#[derive(Debug, PartialEq, Eq)]
pub enum Owner {
    /// A file's: the names (`<n>.<gen>`) of the chunk copies its rows name. They never change.
    File(HashSet<String>),
    /// An open upload's, or a kept file's: copies may be on their way that no row names yet.
    Upload,
    /// No one's.
    Nobody,
}

pub fn dir_owner(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<Owner> {
    let upload: bool = conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM uploads WHERE dir = ?1)")?.query_row([&dir[..]], |r| r.get(0))?;
    let kept: bool = conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM kept WHERE dir = ?1)")?.query_row([&dir[..]], |r| r.get(0))?;
    if upload || kept {
        return Ok(Owner::Upload);
    }
    let file: bool = conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM files WHERE dir = ?1)")?.query_row([&dir[..]], |r| r.get(0))?;
    if !file {
        return Ok(Owner::Nobody);
    }
    let names = conn
        .prepare_cached("SELECT n, gen FROM file_chunks WHERE dir = ?1")?
        .query_map([&dir[..]], |r| {
            let (n, gen) = (r.get::<_, i64>(0)?, gen_of(r.get(1)?)?);
            Ok(format!("{n}.{}", gen.iter().map(|b| format!("{b:02x}")).collect::<String>()))
        })?
        .collect::<rusqlite::Result<HashSet<String>>>()?;
    Ok(Owner::File(names))
}

/// Give up every upload last touched before `before`: its rows go, and its directory is
/// marked to be removed. Returns how many.
pub fn uploads_expire(conn: &Connection, before: u64) -> rusqlite::Result<usize> {
    let dirs: Vec<Vec<u8>> = conn
        .prepare_cached("SELECT dir FROM uploads WHERE touched < ?1")?
        .query_map([before as i64], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for dir in &dirs {
        upload_drop(conn, &dir_of(dir.clone())?)?;
    }
    Ok(dirs.len())
}

pub fn upload_add(conn: &Connection, dir: &[u8; 16], agent: &str, length: u64, media_type: &str, now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO uploads VALUES (?1, ?2, ?3, ?4, ?5)")?
        .execute(params![&dir[..], agent, length as i64, media_type, now as i64])
        .map(drop)
}

/// An upload of this agent's: its length and media type.
pub fn upload_of(conn: &Connection, dir: &[u8; 16], agent: &str) -> rusqlite::Result<Option<(u64, String)>> {
    conn.prepare_cached("SELECT length, media_type FROM uploads WHERE dir = ?1 AND agent = ?2")?
        .query_row(params![&dir[..], agent], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .optional()
}

pub fn upload_touch(conn: &Connection, dir: &[u8; 16], now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE uploads SET touched = ?2 WHERE dir = ?1")?.execute(params![&dir[..], now as i64]).map(drop)
}

/// Strike off an upload and its chunk rows, and mark its directory to be removed. What it
/// reserved is counted as being removed until it is.
pub fn upload_drop(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<()> {
    let length: Option<i64> = conn.prepare_cached("SELECT length FROM uploads WHERE dir = ?1")?.query_row([&dir[..]], |r| r.get(0)).optional()?;
    conn.prepare_cached("DELETE FROM uploads WHERE dir = ?1")?.execute([&dir[..]])?;
    conn.prepare_cached("DELETE FROM file_chunks WHERE dir = ?1")?.execute([&dir[..]])?;
    trash_dir(conn, dir, length.unwrap_or(0).max(0) as u64, Pool::Files)
}

/// Which copy of chunk `n` of `dir` is held, if any.
pub fn chunk_of(conn: &Connection, dir: &[u8; 16], n: u64) -> rusqlite::Result<Option<Gen>> {
    let gen: Option<Vec<u8>> = conn.prepare_cached("SELECT gen FROM file_chunks WHERE dir = ?1 AND n = ?2")?.query_row(params![&dir[..], n as i64], |r| r.get(0)).optional()?;
    gen.map(gen_of).transpose()
}

/// Record that copy `gen` of chunk `n` of `dir` is held, and its hash. A copy it replaces is
/// marked to be removed, counted at `len` bytes until it is.
pub fn chunk_put(conn: &Connection, dir: &[u8; 16], n: u64, gen: &Gen, hash: &[u8; 32], len: u64) -> rusqlite::Result<()> {
    if let Some(old) = chunk_of(conn, dir, n)? {
        trash_chunk(conn, dir, n, &old, len, Pool::Files)?;
    }
    conn.prepare_cached("INSERT OR REPLACE INTO file_chunks VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![&dir[..], n as i64, &gen[..], &hash[..]])
        .map(drop)
}

/// The numbers of the chunks held in `dir`, from `from` on, at most `max` of them.
pub fn chunks_held(conn: &Connection, dir: &[u8; 16], from: u64, max: usize) -> rusqlite::Result<Vec<u64>> {
    conn.prepare_cached("SELECT n FROM file_chunks WHERE dir = ?1 AND n >= ?2 ORDER BY n LIMIT ?3")?
        .query_map(params![&dir[..], from.min(i64::MAX as u64) as i64, max as i64], |r| r.get::<_, i64>(0).map(|n| n as u64))?
        .collect()
}

/// How many chunks are held in `dir`.
pub fn chunk_total(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT COUNT(*) FROM file_chunks WHERE dir = ?1")?.query_row([&dir[..]], |r| r.get::<_, i64>(0)).map(|n| n as u64)
}

/// The hashes and generations of chunks `from` to `from + count - 1` of `dir`, in order, if
/// every one is held.
pub fn chunks(conn: &Connection, dir: &[u8; 16], from: u64, count: u64) -> rusqlite::Result<Option<Vec<([u8; 32], Gen)>>> {
    let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = conn
        .prepare_cached("SELECT n, hash, gen FROM file_chunks WHERE dir = ?1 AND n >= ?2 ORDER BY n LIMIT ?3")?
        .query_map(params![&dir[..], from as i64, count as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if rows.len() as u64 != count || rows.iter().enumerate().any(|(i, (n, _, _))| *n as u64 != from + i as u64) {
        return Ok(None);
    }
    rows.into_iter().map(|(_, hash, gen)| Ok((hash_of(hash)?, gen_of(gen)?))).collect::<rusqlite::Result<Vec<_>>>().map(Some)
}

fn stored_file(r: &Row, at: usize) -> rusqlite::Result<StoredFile> {
    Ok(StoredFile {
        dir: dir_of(r.get(at)?)?,
        length: r.get::<_, i64>(at + 1)? as u64,
        media_type: r.get(at + 2)?,
        added: r.get::<_, i64>(at + 3)? as u64,
        // Only exactly 1 is open: anything else a row could hold is closed.
        open: r.get::<_, i64>(at + 4)? == 1,
    })
}

pub fn file_by_id(conn: &Connection, id: &[u8; 32]) -> rusqlite::Result<Option<StoredFile>> {
    conn.prepare_cached("SELECT dir, length, media_type, added, 0 FROM files WHERE id = ?1")?.query_row([&id[..]], |r| stored_file(r, 0)).optional()
}

/// A file, if `agent` claims it, with whether that claim is marked open.
pub fn file_claimed(conn: &Connection, agent: &str, id: &[u8; 32]) -> rusqlite::Result<Option<StoredFile>> {
    conn.prepare_cached(
        "SELECT f.dir, f.length, f.media_type, f.added, c.open FROM file_claims c JOIN files f ON f.id = c.id WHERE c.agent = ?1 AND c.id = ?2",
    )?
    .query_row(params![agent, &id[..]], |r| stored_file(r, 0))
    .optional()
}

/// Mark `agent`'s claim on a file open to every ship, or take the mark off. Whether the agent
/// claims that file; nothing is changed if it does not.
pub fn claim_mark(conn: &Connection, agent: &str, id: &[u8; 32], open: bool) -> rusqlite::Result<bool> {
    let changed = conn.prepare_cached("UPDATE file_claims SET open = ?3 WHERE agent = ?1 AND id = ?2")?.execute(params![agent, &id[..], i64::from(open)])?;
    Ok(changed > 0)
}

/// The files `agent` claims, by id, after `after`, at most `max`.
pub fn files_claimed(conn: &Connection, agent: &str, after: &[u8], max: usize) -> rusqlite::Result<Vec<([u8; 32], StoredFile)>> {
    conn.prepare_cached(
        "SELECT c.id, f.dir, f.length, f.media_type, f.added, c.open FROM file_claims c JOIN files f ON f.id = c.id
         WHERE c.agent = ?1 AND c.id > ?2 ORDER BY c.id LIMIT ?3",
    )?
    .query_map(params![agent, after, max as i64], |r| Ok((hash_of(r.get(0)?)?, stored_file(r, 1)?)))?
    .collect()
}

/// Make the upload in `dir` a file: its row, the agent's claim, and the count of bytes held.
pub fn file_add(conn: &Connection, id: &[u8; 32], dir: &[u8; 16], length: u64, media_type: &str, agent: &str, now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM uploads WHERE dir = ?1")?.execute([&dir[..]])?;
    conn.prepare_cached("INSERT INTO files VALUES (?1, ?2, ?3, ?4, ?5)")?.execute(params![&id[..], &dir[..], length as i64, media_type, now as i64])?;
    claim_add(conn, agent, id)?;
    set_file_bytes(conn, file_bytes(conn)?.saturating_add(length))
}

/// Let `agent` claim a file the ship holds, not marked open. Claiming it twice is claiming it
/// once, and leaves the mark as it was.
pub fn claim_add(conn: &Connection, agent: &str, id: &[u8; 32]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR IGNORE INTO file_claims (agent, id, open) VALUES (?1, ?2, 0)")?.execute(params![agent, &id[..]]).map(drop)
}

/// Take back `agent`'s claim on a file: `None` if it had none, else whether the file went
/// with it. When no claim is left, the file's rows go and its directory is marked to be
/// removed, its bytes counted as being removed until they are.
pub fn claim_remove(conn: &Connection, agent: &str, id: &[u8; 32]) -> rusqlite::Result<Option<bool>> {
    if conn.prepare_cached("DELETE FROM file_claims WHERE agent = ?1 AND id = ?2")?.execute(params![agent, &id[..]])? == 0 {
        return Ok(None);
    }
    let left: i64 = conn.prepare_cached("SELECT COUNT(*) FROM file_claims WHERE id = ?1")?.query_row([&id[..]], |r| r.get(0))?;
    if left > 0 {
        return Ok(Some(false));
    }
    let Some(file) = file_by_id(conn, id)? else { return Ok(Some(false)) };
    conn.prepare_cached("DELETE FROM files WHERE id = ?1")?.execute([&id[..]])?;
    conn.prepare_cached("DELETE FROM file_chunks WHERE dir = ?1")?.execute([&file.dir[..]])?;
    set_file_bytes(conn, file_bytes(conn)?.saturating_sub(file.length))?;
    trash_dir(conn, &file.dir, file.length, Pool::Files)?;
    Ok(Some(true))
}

/// Every directory a row names: those of open uploads, of files, of kept files, and of what
/// is still to be removed.
pub fn named_dirs(conn: &Connection) -> rusqlite::Result<HashSet<[u8; 16]>> {
    let mut named = HashSet::new();
    for sql in ["SELECT dir FROM uploads", "SELECT dir FROM files", "SELECT dir FROM kept", "SELECT DISTINCT dir FROM file_trash"] {
        let mut stmt = conn.prepare(sql)?;
        for dir in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            named.insert(dir_of(dir?)?);
        }
    }
    Ok(named)
}

/// Every file the ship holds, by id: its directory and length.
pub fn all_files(conn: &Connection) -> rusqlite::Result<Vec<([u8; 32], [u8; 16], u64)>> {
    conn.prepare("SELECT id, dir, length FROM files ORDER BY id")?
        .query_map([], |r| Ok((hash_of(r.get(0)?)?, dir_of(r.get(1)?)?, r.get::<_, i64>(2)? as u64)))?
        .collect()
}

/// A kept file, as its row has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptFile {
    pub dir: [u8; 16],
    pub length: u64,
    pub media_type: String,
    /// When it was last opened, in milliseconds.
    pub used: u64,
    /// The bytes of its chunks held.
    pub held: u64,
    /// Whether any agent is saving it.
    pub saving: bool,
}

const KEPT_COLUMNS: &str = "k.dir, k.length, k.media_type, k.used, k.held, EXISTS (SELECT 1 FROM saves s WHERE s.id = k.id)";

fn kept_file(r: &Row, at: usize) -> rusqlite::Result<KeptFile> {
    Ok(KeptFile {
        dir: dir_of(r.get(at)?)?,
        length: r.get::<_, i64>(at + 1)?.max(0) as u64,
        media_type: r.get(at + 2)?,
        used: r.get::<_, i64>(at + 3)?.max(0) as u64,
        held: r.get::<_, i64>(at + 4)?.max(0) as u64,
        saving: r.get(at + 5)?,
    })
}

/// The kept file with this id, if there is one.
pub fn kept_get(conn: &Connection, id: &[u8; 32]) -> rusqlite::Result<Option<KeptFile>> {
    conn.prepare_cached(&format!("SELECT {KEPT_COLUMNS} FROM kept k WHERE k.id = ?1"))?.query_row([&id[..]], |r| kept_file(r, 0)).optional()
}

/// How many kept files there are, in the cache and being saved.
pub fn kept_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(*) FROM kept")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// How many kept files are being saved.
pub fn saving_count(conn: &Connection) -> rusqlite::Result<usize> {
    conn.prepare_cached("SELECT COUNT(DISTINCT id) FROM saves")?.query_row([], |r| r.get::<_, i64>(0)).map(|n| n as usize)
}

/// What counts against the cache: the held bytes of kept files no agent is saving, and what was
/// thrown away from the cache and is still on disk.
pub fn cache_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    Ok(cache_held(conn)?.saturating_add(pool_removing(conn, Pool::Cache)?))
}

/// The held bytes of kept files no agent is saving.
pub fn cache_held(conn: &Connection) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT COALESCE(SUM(held), 0) FROM kept k WHERE NOT EXISTS (SELECT 1 FROM saves s WHERE s.id = k.id)")?
        .query_row([], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as u64)
}

/// What the rows of kept files in the cache (none saving them) take in the ship's file, by
/// `files::rows_cost`: 128 bytes a chunk and 1 KiB a file, whether or not a byte is held.
pub fn cache_rows(conn: &Connection) -> rusqlite::Result<u64> {
    let (chunk, row) = (crate::files::CHUNK as i64, crate::files::CHUNK_ROW_BYTES as i64);
    conn.prepare_cached(&format!(
        "SELECT COALESCE(SUM(((length + {chunk} - 1) / {chunk}) * {row} + 1024), 0) FROM kept k WHERE NOT EXISTS (SELECT 1 FROM saves s WHERE s.id = k.id)"
    ))?
    .query_row([], |r| r.get::<_, i64>(0))
    .map(|n| n.max(0) as u64)
}

/// The id of the kept file in `dir`, if there is one.
pub fn kept_in_dir(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<Option<[u8; 32]>> {
    let id: Option<Vec<u8>> = conn.prepare_cached("SELECT id FROM kept WHERE dir = ?1")?.query_row([&dir[..]], |r| r.get(0)).optional()?;
    id.map(hash_of).transpose()
}

/// Every kept file's id, in order, after `after`, at most `max`: in the cache and being saved.
pub fn kept_ids_after(conn: &Connection, after: &[u8], max: usize) -> rusqlite::Result<Vec<[u8; 32]>> {
    conn.prepare_cached("SELECT id FROM kept WHERE id > ?1 ORDER BY id LIMIT ?2")?.query_map(params![after, max as i64], |r| hash_of(r.get(0)?))?.collect()
}

/// The names on disk (`<n>.<gen>`) that a kept file's rows, and the trash, name in `dir`; and
/// whether the trash records the whole directory or a sweep of it.
pub fn kept_dir_names(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<(HashSet<String>, bool)> {
    let name = |n: i64, gen: &[u8]| format!("{n}.{}", gen.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let mut names = HashSet::new();
    let mut rows = conn.prepare_cached("SELECT n, gen FROM kept_chunks WHERE dir = ?1 AND gen IS NOT NULL")?;
    for row in rows.query_map([&dir[..]], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))? {
        let (n, gen) = row?;
        names.insert(name(n, &gen));
    }
    let mut whole = false;
    let mut trash = conn.prepare_cached("SELECT n, gen FROM file_trash WHERE dir = ?1")?;
    for row in trash.query_map([&dir[..]], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))? {
        let (n, gen) = row?;
        match gen.len() {
            16 => {
                names.insert(name(n, &gen));
            }
            _ => whole = true,
        }
    }
    Ok((names, whole))
}

/// Keep a file: its row, and a row for every chunk with its hash and no copy yet. `leaves` are
/// every chunk's hash, in order, already checked against the id.
pub fn kept_add(conn: &Connection, id: &[u8; 32], dir: &[u8; 16], length: u64, media_type: &str, now: u64, leaves: &[[u8; 32]]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO kept VALUES (?1, ?2, ?3, ?4, ?5, 0)")?.execute(params![&id[..], &dir[..], length as i64, media_type, now as i64])?;
    let mut put = conn.prepare_cached("INSERT INTO kept_chunks VALUES (?1, ?2, ?3, NULL)")?;
    for (n, hash) in leaves.iter().enumerate() {
        put.execute(params![&dir[..], n as i64, &hash[..]])?;
    }
    Ok(())
}

/// Every chunk hash of the kept file in `dir`, in order, if there are exactly `count`.
pub fn kept_leaves(conn: &Connection, dir: &[u8; 16], count: u64) -> rusqlite::Result<Option<Vec<[u8; 32]>>> {
    let rows: Vec<(i64, Vec<u8>)> = conn
        .prepare_cached("SELECT n, hash FROM kept_chunks WHERE dir = ?1 ORDER BY n LIMIT ?2")?
        .query_map(params![&dir[..], count.saturating_add(1).min(i64::MAX as u64) as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if rows.len() as u64 != count || rows.iter().enumerate().any(|(i, (n, _))| *n as u64 != i as u64) {
        return Ok(None);
    }
    rows.into_iter().map(|(_, hash)| hash_of(hash)).collect::<rusqlite::Result<Vec<_>>>().map(Some)
}

/// Chunk `n` of the kept file in `dir`: its hash, and the copy held, if one is.
pub fn kept_piece(conn: &Connection, dir: &[u8; 16], n: u64) -> rusqlite::Result<Option<([u8; 32], Option<Gen>)>> {
    let row: Option<(Vec<u8>, Option<Vec<u8>>)> = conn
        .prepare_cached("SELECT hash, gen FROM kept_chunks WHERE dir = ?1 AND n = ?2")?
        .query_row(params![&dir[..], n.min(i64::MAX as u64) as i64], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    row.map(|(hash, gen)| Ok((hash_of(hash)?, gen.map(gen_of).transpose()?))).transpose()
}

/// Record that copy `gen` of chunk `n` of the kept file `id` in `dir` is held, `len` bytes. The
/// caller has checked that none was.
pub fn kept_piece_put(conn: &Connection, id: &[u8; 32], dir: &[u8; 16], n: u64, gen: &Gen, len: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE kept_chunks SET gen = ?3 WHERE dir = ?1 AND n = ?2 AND gen IS NULL")?.execute(params![&dir[..], n as i64, &gen[..]])?;
    conn.prepare_cached("UPDATE kept SET held = held + ?2 WHERE id = ?1")?.execute(params![&id[..], len as i64]).map(drop)
}

/// Give up copy `gen` of chunk `n` of the kept file `id` in `dir`: its row no longer names it,
/// and it is recorded to be removed, counted against `pool`. False if that copy was not the one
/// held.
pub fn kept_piece_drop(conn: &Connection, id: &[u8; 32], dir: &[u8; 16], n: u64, gen: &Gen, len: u64, pool: Pool) -> rusqlite::Result<bool> {
    let changed = conn.prepare_cached("UPDATE kept_chunks SET gen = NULL WHERE dir = ?1 AND n = ?2 AND gen = ?3")?.execute(params![&dir[..], n as i64, &gen[..]])?;
    if changed == 0 {
        return Ok(false);
    }
    conn.prepare_cached("UPDATE kept SET held = MAX(held - ?2, 0) WHERE id = ?1")?.execute(params![&id[..], len as i64])?;
    trash_chunk(conn, dir, n, gen, len, pool)?;
    Ok(true)
}

/// The first chunk of the kept file in `dir`, from `from` on, that is not held.
pub fn kept_missing(conn: &Connection, dir: &[u8; 16], from: u64) -> rusqlite::Result<Option<u64>> {
    conn.prepare_cached("SELECT n FROM kept_chunks WHERE dir = ?1 AND n >= ?2 AND gen IS NULL ORDER BY n LIMIT 1")?
        .query_row(params![&dir[..], from.min(i64::MAX as u64) as i64], |r| r.get::<_, i64>(0).map(|n| n as u64))
        .optional()
}

/// How many chunks of the kept file in `dir` are held.
pub fn kept_held_count(conn: &Connection, dir: &[u8; 16]) -> rusqlite::Result<u64> {
    conn.prepare_cached("SELECT COUNT(*) FROM kept_chunks WHERE dir = ?1 AND gen IS NOT NULL")?.query_row([&dir[..]], |r| r.get::<_, i64>(0)).map(|n| n as u64)
}

/// Say a kept file was opened now.
pub fn kept_touch(conn: &Connection, id: &[u8; 32], now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE kept SET used = ?2 WHERE id = ?1")?.execute(params![&id[..], now as i64]).map(drop)
}

/// Throw a kept file away: its rows and its saves go, and its directory is recorded to be
/// removed, its held bytes and `extra` (copies on disk no row names) counted against `pool`
/// until they are. Returns how many chunk rows went, or `None` if there was no such kept file.
pub fn kept_throw(conn: &Connection, id: &[u8; 32], pool: Pool, extra: u64) -> rusqlite::Result<Option<u64>> {
    let Some(kept) = kept_get(conn, id)? else { return Ok(None) };
    conn.prepare_cached("DELETE FROM kept WHERE id = ?1")?.execute([&id[..]])?;
    conn.prepare_cached("DELETE FROM saves WHERE id = ?1")?.execute([&id[..]])?;
    let rows = conn.prepare_cached("DELETE FROM kept_chunks WHERE dir = ?1")?.execute([&kept.dir[..]])?;
    trash_dir(conn, &kept.dir, kept.held.saturating_add(extra), pool)?;
    Ok(Some(rows as u64))
}

/// Kept files in the cache (none saving them), least recently opened first: id, length and
/// bytes held. At most `max`, none of them `except`.
pub fn cached_oldest(conn: &Connection, except: Option<&[u8; 32]>, max: usize) -> rusqlite::Result<Vec<([u8; 32], u64, u64, u64)>> {
    let except = except.map_or(Vec::new(), |id| id.to_vec());
    conn.prepare_cached(
        "SELECT id, length, held, used FROM kept k WHERE id != ?1 AND NOT EXISTS (SELECT 1 FROM saves s WHERE s.id = k.id) ORDER BY used, id LIMIT ?2",
    )?
    .query_map(params![except, max as i64], |r| Ok((hash_of(r.get(0)?)?, r.get::<_, i64>(1)?.max(0) as u64, r.get::<_, i64>(2)?.max(0) as u64, r.get::<_, i64>(3)?.max(0) as u64)))?
    .collect()
}

/// Kept files by id, after `after`, at most `max`: each id and its row.
pub fn kept_list(conn: &Connection, after: &[u8], max: usize) -> rusqlite::Result<Vec<([u8; 32], KeptFile)>> {
    conn.prepare_cached(&format!("SELECT k.id, {KEPT_COLUMNS} FROM kept k WHERE k.id > ?1 ORDER BY k.id LIMIT ?2"))?
        .query_map(params![after, max as i64], |r| Ok((hash_of(r.get(0)?)?, kept_file(r, 1)?)))?
        .collect()
}

/// Say `agent` is saving the kept file `id`, as of `now`.
pub fn save_add(conn: &Connection, agent: &str, id: &[u8; 32], now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO saves VALUES (?1, ?2, ?3)")?.execute(params![&id[..], agent, now as i64]).map(drop)
}

/// Whether `agent` is saving the kept file `id`.
pub fn save_of(conn: &Connection, agent: &str, id: &[u8; 32]) -> rusqlite::Result<bool> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM saves WHERE id = ?1 AND agent = ?2)")?.query_row(params![&id[..], agent], |r| r.get(0))
}

/// Stop `agent`'s save of `id`. Whether there was one.
pub fn save_remove(conn: &Connection, agent: &str, id: &[u8; 32]) -> rusqlite::Result<bool> {
    Ok(conn.prepare_cached("DELETE FROM saves WHERE id = ?1 AND agent = ?2")?.execute(params![&id[..], agent])? > 0)
}

/// The agents saving the kept file `id`.
pub fn save_agents(conn: &Connection, id: &[u8; 32]) -> rusqlite::Result<Vec<String>> {
    conn.prepare_cached("SELECT agent FROM saves WHERE id = ?1 ORDER BY agent")?.query_map([&id[..]], |r| r.get(0))?.collect()
}

/// The saves `agent` has in progress: each id, when it was last touched, and the kept row.
pub fn saves_of(conn: &Connection, agent: &str, max: usize) -> rusqlite::Result<Vec<([u8; 32], u64, KeptFile)>> {
    conn.prepare_cached(&format!("SELECT s.id, s.touched, {KEPT_COLUMNS} FROM saves s JOIN kept k ON k.id = s.id WHERE s.agent = ?1 ORDER BY s.id LIMIT ?2"))?
        .query_map(params![agent, max as i64], |r| Ok((hash_of(r.get(0)?)?, r.get::<_, i64>(1)?.max(0) as u64, kept_file(r, 2)?)))?
        .collect()
}

/// Saves last touched before `before`: each agent and id, at most `max`.
pub fn saves_expired(conn: &Connection, before: u64, max: usize) -> rusqlite::Result<Vec<(String, [u8; 32])>> {
    conn.prepare_cached("SELECT agent, id FROM saves WHERE touched < ?1 ORDER BY touched LIMIT ?2")?
        .query_map(params![before.min(i64::MAX as u64) as i64, max as i64], |r| Ok((r.get(0)?, hash_of(r.get(1)?)?)))?
        .collect()
}

/// Make the kept file `id`, every chunk of which is held, a file of the ship: its row, its
/// chunks' rows made from the kept ones under the same directory (no byte is moved), a claim
/// for each agent saving it, and the count of bytes held. Its kept and saves rows go. Nothing on
/// disk changes.
pub fn kept_to_file(conn: &Connection, id: &[u8; 32], kept: &KeptFile, agents: &[String], now: u64) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT INTO files VALUES (?1, ?2, ?3, ?4, ?5)")?.execute(params![&id[..], &kept.dir[..], kept.length as i64, kept.media_type, now as i64])?;
    conn.prepare_cached("INSERT INTO file_chunks SELECT dir, n, gen, hash FROM kept_chunks WHERE dir = ?1 AND gen IS NOT NULL")?.execute([&kept.dir[..]])?;
    for agent in agents {
        claim_add(conn, agent, id)?;
    }
    conn.prepare_cached("DELETE FROM kept_chunks WHERE dir = ?1")?.execute([&kept.dir[..]])?;
    conn.prepare_cached("DELETE FROM kept WHERE id = ?1")?.execute([&id[..]])?;
    conn.prepare_cached("DELETE FROM saves WHERE id = ?1")?.execute([&id[..]])?;
    set_file_bytes(conn, file_bytes(conn)?.saturating_add(kept.length))
}

/// Open a ship file just built by `import`, before it is published, to finish it: it stays
/// in the journal mode it was built in, so that a commit is in the one file that is published.
pub fn open_staged(path: &Path, max_bytes: u64, file_key: &[u8; 32]) -> Result<Connection, Error> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    unlock(&conn, file_key)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    let page = pragma_number(&conn, "page_size")?;
    let pages = (max_bytes / page.max(1) as u64).clamp(1, u32::MAX as u64);
    conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |r| r.get::<_, i64>(0))?;
    let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "fullfsync", "ON")?;
    if mode != "delete" {
        return Err(Error::BadShipFile("could not finish the imported file".into()));
    }
    Ok(conn)
}

/// In a ship file just built by `import`: strike off every file not in `kept`, with its
/// claims and chunk rows, and count what is left. Returns how many files were struck off.
pub fn files_keep_only(conn: &Connection, kept: &HashSet<[u8; 32]>) -> Result<u64, Error> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let done = (|| -> Result<u64, Error> {
        let (mut dropped, mut held) = (0u64, 0u64);
        for (id, dir, length) in all_files(conn)? {
            if kept.contains(&id) {
                held += length;
                continue;
            }
            conn.execute("DELETE FROM files WHERE id = ?1", [&id[..]])?;
            conn.execute("DELETE FROM file_claims WHERE id = ?1", [&id[..]])?;
            conn.execute("DELETE FROM file_chunks WHERE dir = ?1", [&dir[..]])?;
            dropped += 1;
        }
        set_file_bytes(conn, held)?;
        Ok(dropped)
    })();
    match done {
        Ok(dropped) => {
            conn.execute_batch("COMMIT")?;
            Ok(dropped)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Write a consistent single-file copy, safe while the ship is live.
///
/// The copy is the file's contents as they would be with nothing encrypted, and it is made
/// in memory: it is never written anywhere as it stands. Whoever asked for it seals it
/// before it goes to disk.
pub fn snapshot(conn: &Connection) -> Result<Data<'_>, Error> {
    // A database of its own, in memory and with no key, filled from this one in a single
    // transaction and then read out whole. If an earlier copy could not be cleared away,
    // it is cleared away now, so that one failure does not stop every copy after it.
    let _ = conn.execute_batch("DETACH DATABASE plain");
    conn.execute_batch("ATTACH DATABASE ':memory:' AS plain KEY ''")?;
    let copied = conn
        .execute_batch("BEGIN; SELECT sqlcipher_export('plain'); COMMIT;")
        .and_then(|()| conn.serialize(DatabaseName::Attached("plain")));
    if copied.is_err() && !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    let detached = conn.execute_batch("DETACH DATABASE plain");
    let contents = copied?;
    detached?;
    Ok(contents)
}

/// Open the contents of a ship's file, as `snapshot` gives them, as a database in memory
/// that can be read and not changed. Nothing is read from it here: SQLite looks at none of
/// it until the first statement is run.
fn in_memory(contents: &[u8]) -> rusqlite::Result<Connection> {
    let mut conn = Connection::open_in_memory()?;
    // SQLite takes over a buffer that came from its own allocator.
    let owned = unsafe {
        let buffer = rusqlite::ffi::sqlite3_malloc64(contents.len().max(1) as u64) as *mut u8;
        let Some(buffer) = std::ptr::NonNull::new(buffer) else {
            return Err(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOMEM), None));
        };
        std::ptr::copy_nonoverlapping(contents.as_ptr(), buffer.as_ptr(), contents.len());
        OwnedData::from_raw_nonnull(buffer, contents.len())
    };
    conn.deserialize(DatabaseName::Main, owned, true)?;
    Ok(conn)
}

fn schema_objects(conn: &Connection, limit: usize) -> Result<BTreeSet<(String, String, Option<String>)>, Error> {
    let mut stmt = conn.prepare("SELECT type, name, sql FROM sqlite_master LIMIT ?1")?;
    let rows = stmt.query_map([limit.min(i64::MAX as usize) as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// True if the file's schema holds exactly `entries` rows, read straight from its pages.
///
/// The schema is a table whose top is the file's first page. This runtime's schema is small:
/// either that page holds every row, or it points at a few pages that between them do. A
/// file whose schema is laid out any other way is not one this runtime wrote. Nothing is
/// taken on trust here: every number read is checked against what was actually read.
fn schema_has(contents: &[u8], entries: usize) -> Result<bool, Error> {
    const TABLE_LEAF: u8 = 0x0d;
    const TABLE_INTERIOR: u8 = 0x05;
    /// The most pages a schema of this runtime's size is ever spread over.
    const MAX_LEAVES: usize = 8;
    let mut file = io::Cursor::new(contents);
    let mut header = [0u8; 112];
    if file.read_exact(&mut header).is_err() || !header.starts_with(b"SQLite format 3\0") {
        return Ok(false);
    }
    let cells = u16::from_be_bytes([header[103], header[104]]) as usize;
    match header[100] {
        TABLE_LEAF => Ok(cells == entries),
        TABLE_INTERIOR if cells < MAX_LEAVES => {
            let page_size = match u16::from_be_bytes([header[16], header[17]]) {
                1 => 65536u64,
                size if size >= 512 && size.is_power_of_two() => u64::from(size),
                _ => return Ok(false),
            };
            let mut top = vec![0u8; page_size as usize];
            if file.seek(SeekFrom::Start(0)).is_err() || file.read_exact(&mut top).is_err() {
                return Ok(false);
            }
            // Each cell starts with the number of the page below it, and the header holds
            // the number of the last.
            let mut below = Vec::with_capacity(cells + 1);
            for cell in 0..cells {
                let at = u16::from_be_bytes([top[112 + 2 * cell], top[113 + 2 * cell]]) as usize;
                let Some(number) = top.get(at..at + 4) else { return Ok(false) };
                below.push(u32::from_be_bytes(number.try_into().expect("four bytes")));
            }
            below.push(u32::from_be_bytes(header[108..112].try_into().expect("four bytes")));
            let mut found = 0usize;
            for page in below {
                let mut start = [0u8; 8];
                let at = u64::from(page).checked_sub(1).filter(|before| *before >= 1).map(|before| before * page_size);
                let Some(at) = at else { return Ok(false) };
                if file.seek(SeekFrom::Start(at)).is_err() || file.read_exact(&mut start).is_err() || start[0] != TABLE_LEAF {
                    return Ok(false);
                }
                found += u16::from_be_bytes([start[3], start[4]]) as usize;
            }
            Ok(found == entries)
        }
        _ => Ok(false),
    }
}

fn text(row: &Row, index: usize) -> Result<String, Error> {
    match row.get_ref(index)? {
        ValueRef::Text(bytes) => String::from_utf8(bytes.to_vec()).map_err(|_| bad_row("text is not UTF-8")),
        _ => Err(bad_row("expected text")),
    }
}

fn blob(row: &Row, index: usize, max: usize) -> Result<Vec<u8>, Error> {
    match row.get_ref(index)? {
        ValueRef::Blob(bytes) if bytes.len() <= max => Ok(bytes.to_vec()),
        ValueRef::Blob(_) => Err(bad_row("value is larger than this runtime allows")),
        _ => Err(bad_row("expected bytes")),
    }
}

fn integer(row: &Row, index: usize) -> Result<i64, Error> {
    match row.get_ref(index)? {
        ValueRef::Integer(n) if (0..=MAX_SEQ).contains(&n) => Ok(n),
        _ => Err(bad_row("expected a non-negative integer in range")),
    }
}

/// Whether this is how a ship's name is written here: lower-case letters and dashes.
pub fn ship_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A stored receipt that another ship sent, if it is one this runtime could have kept: about
/// a numbered command, with a reason no longer than a receipt may carry, a reply (marked
/// `replied`) only with `Verdict::Ran` and no larger than any bound a command may have kept
/// (`MOST_RECEIPT_REPLY_BYTES`, not the current setting, which may have been lowered since), and
/// a fault only with `Verdict::Refused`, one that keeps the rules on a fault (`fault_ok`), beside
/// the fixed `REFUSED_WORDS` as its reason, which is how this runtime hands one on. A receipt is
/// held to `MAX_RECEIPT_BYTES`, with room beyond it for a reply (`REPLY_FIELD_BYTES` and the
/// reply) or a fault (`FAULT_FIELD_BYTES`), which never come together. A receipt carrying a
/// fault must also be byte for byte what this runtime writes (its encoding again is the same
/// bytes), so that nothing this runtime does not know rides along with one. Its verdict is
/// otherwise the other ship's word and is kept as it came, so it may be one this runtime has no
/// name for.
fn taken_receipt(bytes: &[u8]) -> Option<Receipt> {
    let receipt = Receipt::decode(bytes).ok()?;
    let reply = receipt.reply.len();
    // A reply, even an empty one, is marked, and only with RAN.
    let replied = if receipt.replied { receipt.verdict == Verdict::Ran as i32 && reply <= MOST_RECEIPT_REPLY_BYTES } else { reply == 0 };
    // A fault only with REFUSED (so never with a reply), keeping the rules, and with the words
    // this runtime puts beside one.
    let faulted = receipt.fault.as_ref().is_none_or(|fault| receipt.verdict == Verdict::Refused as i32 && fault_ok(fault) && receipt.reason == REFUSED_WORDS);
    let allowance = if reply > 0 { reply + REPLY_FIELD_BYTES } else if receipt.fault.is_some() { FAULT_FIELD_BYTES } else { 0 };
    let fits = bytes.len() <= MAX_RECEIPT_BYTES + allowance;
    let written = receipt.fault.is_none() || receipt.encode_to_vec() == bytes;
    (fits && replied && faulted && written && receipt.about >= 1 && receipt.reason.len() <= MAX_REASON_BYTES).then_some(receipt)
}

/// A stored receipt that this ship is to send, if it is one this runtime could have written:
/// as above, with a verdict it knows, and REFUSED exactly when there is a fault (a refusal this
/// runtime writes always carries the agent's fault). It names nothing, so with a fault it still
/// fits `MAX_RECEIPT_BYTES` (306 bytes at the most): it is given no allowance for the fault.
fn own_receipt(bytes: &[u8]) -> Option<Receipt> {
    let known = |receipt: &Receipt| Verdict::try_from(receipt.verdict).is_ok_and(|verdict| verdict != Verdict::Unspecified);
    let refusal = |receipt: &Receipt| (receipt.verdict == Verdict::Refused as i32) == receipt.fault.is_some();
    let bare = |receipt: &Receipt| receipt.fault.is_none() || bytes.len() <= MAX_RECEIPT_BYTES;
    taken_receipt(bytes).filter(known).filter(refusal).filter(bare)
}

/// A queued answer, if it is one this runtime could have written: an outcome it knows, a
/// reply only with `Outcome::Reply` and no larger than any configuration allows
/// (`MOST_ANSWER_BYTES`; the setting may have been lowered since it was queued), a reason no
/// longer than a receipt's, and names it accepts.
fn queued_answer(bytes: &[u8]) -> Option<ship_proto::Answered> {
    let answered = ship_proto::Answered::decode(bytes).ok()?;
    let outcome = ship_proto::Outcome::try_from(answered.outcome).ok().filter(|outcome| *outcome != ship_proto::Outcome::Unspecified)?;
    let replied = answered.reply.is_empty() || (outcome == ship_proto::Outcome::Reply && answered.reply.len() <= MOST_ANSWER_BYTES);
    let named = ship_name_ok(&answered.ship) && crate::check_target(&answered.agent, &answered.interface).is_ok();
    (replied && named && answered.reason.len() <= MAX_REASON_BYTES && answered.about >= 1).then_some(answered)
}

fn bad_row(why: &str) -> Error {
    Error::BadShipFile(format!("import: {why}"))
}

/// How large a file `import` may grow to while it is built: twice the ship's limit. Rows put in
/// one at a time, in key order, can pack SQLite's pages less tightly than the file they came
/// from, so the fresh file may need more room than the old one while it is built; `compact`
/// then packs it as tightly as SQLite packs anything, and only then is it held to the limit.
pub fn building_bytes(max_ship_bytes: u64) -> u64 {
    max_ship_bytes.saturating_mul(2)
}

/// Pack a file just built by `import` as tightly as it goes (`VACUUM`), then check it against
/// the ship's limit. The file is not yet anyone's: nothing is journalled while it is packed,
/// so a failure part way leaves it unusable, and the caller throws it away (it is a scratch
/// file). SQLite builds the packed copy in memory first (`temp_store` is memory for every ship
/// file, so nothing unencrypted reaches a disk), which takes about the packed size, at most
/// `max_ship_bytes` for a file that will be kept. A file still larger than `max_ship_bytes`
/// once packed fails with `Error::ShipTooLarge`, naming both sizes.
///
/// `deadline` is looked at before packing starts, and from inside the packing statement every
/// `PACKING_STEPS` of SQLite's steps, which stops it there (as an import that took too long).
/// One step can copy a whole row, overflow pages and all, so with very large rows a great deal
/// can be copied between two looks. Two parts of packing cannot be stopped: SQLite's copy of the packed database back over the
/// file, which runs no steps, and the file's sync after it.
pub fn compact(path: &Path, name: &str, max_ship_bytes: u64, file_key: &[u8; 32], deadline: Instant) -> Result<(), Error> {
    compact_until(path, name, max_ship_bytes, file_key, move || Instant::now() > deadline)
}

/// SQLite's steps between two looks at whether packing is to stop.
const PACKING_STEPS: i32 = 1000;

/// `compact`, asking `time_up` whether to stop: once before packing starts, and then every
/// `PACKING_STEPS` steps of the packing statement.
fn compact_until(path: &Path, name: &str, max_ship_bytes: u64, file_key: &[u8; 32], mut time_up: impl FnMut() -> bool + Send + 'static) -> Result<(), Error> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    unlock(&conn, file_key)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    let mode: String = conn.query_row("PRAGMA journal_mode = OFF", [], |r| r.get(0))?;
    if mode != "off" {
        return Err(bad_row("could not prepare the imported file to be packed"));
    }
    if time_up() {
        return Err(bad_row("took too long"));
    }
    conn.progress_handler(PACKING_STEPS, Some(time_up));
    let packed = conn.execute_batch("VACUUM");
    conn.progress_handler(PACKING_STEPS, None::<fn() -> bool>);
    match packed {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) => return Err(bad_row("took too long")),
        other => other?,
    }
    let size = pragma_number(&conn, "page_count")?.max(0) as u64 * pragma_number(&conn, "page_size")?.max(0) as u64;
    if size > max_ship_bytes {
        return Err(Error::ShipTooLarge { ship: name.to_string(), bytes: size, limit: max_ship_bytes });
    }
    let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(bad_row("could not finish the imported file"));
    }
    drop(conn);
    // What was packed is on disk before the ship is put in place.
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}

/// Copy a ship file from an untrusted source into a freshly created file at `dest`.
///
/// The source must have exactly this runtime's schema, so it cannot carry triggers or views, and
/// every row is re-validated on the way across. Returns the hash of the ship's kernel module.
pub fn import(
    contents: Vec<u8>,
    dest: &Path,
    name: &str,
    cfg: &Config,
    deadline: Instant,
    key: &VerifyingKey,
    check_agent: fn(&str) -> Result<(), Error>,
    check_hash: fn(&str) -> Result<(), Error>,
    incarnation: &[u8; 16],
    file_key: &[u8; 32],
    recovery: &[u8; 32],
    files_given: bool,
) -> Result<(String, u64), Error> {
    // A copy made at this version, or at 13, the version before apps' pages: the schema is
    // matched exactly against one or the other.
    // A copy of a file at 13, or at 14 with the tables for apps' pages: the schema is matched
    // exactly against one or the other, and the copy comes in at the version it was made at.
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(SCHEMA)?;
    let plain = schema_objects(&reference, usize::MAX)?;
    reference.execute_batch(PAGE_TABLES)?;
    let with_pages = schema_objects(&reference, usize::MAX)?;
    // SQLite parses a file's whole schema before any query can limit it, so count the schema
    // entries straight from the file first.
    let (expected, pages) = if schema_has(&contents, plain.len())? {
        (plain, false)
    } else if schema_has(&contents, with_pages.len())? {
        (with_pages, true)
    } else {
        return Err(bad_row("schema does not match this runtime's"));
    };

    // Limits go on before the first statement, because that is when SQLite reads and parses the
    // source's schema. They make it refuse oversized values and SQL instead of loading them.
    // The source is read where it is, in memory, and cannot be written to.
    let from = in_memory(&contents).map_err(|_| bad_row("not a ship file"))?;
    // SQLite has its own copy now.
    drop(contents);
    // The largest value any row may hold: a kv value, an emitted message, a command, a
    // checkpoint, a question's payload, a queued answer with its reply, or a receipt with its
    // reply (each of the last two with what goes round it). Audit rows are no larger than a
    // command or a receipt's bounded facts.
    let largest = cfg
        .limits
        .max_value_bytes
        .max(cfg.limits.max_effect_bytes)
        .max(cfg.max_event_bytes)
        .max(cfg.max_checkpoint_bytes)
        .max(MOST_ASK_BYTES)
        .max(MOST_ANSWER_QUEUED_BYTES)
        .max(MOST_RECEIPT_BYTES);
    let _ = from.set_limit(Limit::SQLITE_LIMIT_LENGTH, i32::try_from(largest.saturating_add(64 << 10)).unwrap_or(i32::MAX));
    let _ = from.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 64 << 10);
    from.pragma_update(None, "trusted_schema", "OFF").map_err(|_| bad_row("not a ship file"))?;

    // One more than expected is enough to tell that the source has extra objects.
    let found = schema_objects(&from, expected.len() + 1).map_err(|_| bad_row("not a ship file"))?;
    if found != expected {
        return Err(bad_row("schema does not match this runtime's"));
    }
    // A damaged file can point several parts of a table at the same pages, which would make a
    // plain read revisit them over and over. The check visits each page once and reports that.
    let verdict: String =
        from.query_row("PRAGMA quick_check(1)", [], |r| r.get(0)).map_err(|_| bad_row("file is damaged"))?;
    if verdict != "ok" {
        return Err(bad_row("file is damaged"));
    }
    let in_time = || if Instant::now() > deadline { Err(bad_row("took too long")) } else { Ok(()) };
    in_time()?;
    // The version the copy says it is must be the one its tables are.
    if check_meta(&from, name)? != pages {
        return Err(bad_row("schema does not match this runtime's"));
    }
    let kernel_hash = kernel(&from)?;
    check_hash(&kernel_hash)?;

    // The copy is given a mark of its own, whatever mark the source had: it may be an old
    // copy of the ship, brought back, and other ships tell by the mark that it may have
    // forgotten what it once knew of them.
    // The ship keeps the recovery key of the code that opened this copy, whatever the copy
    // itself says its key is. So the code that brought a ship back is the code that opens
    // the copies made of it from here on.
    // A moon keeps its parent's word for its key. Whether that word is good is for the
    // ships it meets to say: a bad one only stops the moon being believed.
    let proof = moon_proof(&from).map_err(|_| bad_row("not a ship file"))?;
    // Built with room to spare over the limit (see `building_bytes`); held to it by `compact`.
    let building = building_bytes(cfg.max_ship_bytes);
    create(dest, name, &kernel_hash, building, incarnation, file_key, Some(recovery), proof.as_ref())?;
    let to = open(dest, Durability::Full, building, file_key)?;
    // Leave WAL mode so that a commit means the data is in the main file, which is the only
    // file that gets published. The switch itself fails if earlier writes cannot be folded in.
    let mode: String = to.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(bad_row("could not finalize the imported file"));
    }
    to.execute_batch("BEGIN IMMEDIATE")?;

    let mut stmt = from.prepare("SELECT agent, key, value FROM kv")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let agent = text(row, 0)?;
        check_agent(&agent)?;
        in_time()?;
        let key = blob(row, 1, cfg.limits.max_key_bytes)?;
        // A plain insert, so a key that appears twice in the source is an error, not an overwrite.
        to.prepare_cached("INSERT INTO kv VALUES (?1, ?2, ?3)")?
            .execute(params![agent, key, blob(row, 2, cfg.limits.max_value_bytes)?])?;
    }

    let mut pending = 0u64;
    let mut stmt = from.prepare("SELECT seq, agent, payload FROM outbox ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (seq, agent) = (integer(row, 0)?, text(row, 1)?);
        check_agent(&agent)?;
        let payload = blob(row, 2, cfg.limits.max_effect_bytes)?;
        pending += payload.len() as u64 + MESSAGE_OVERHEAD;
        if seq == 0 || pending > cfg.max_outbox_bytes {
            return Err(bad_row("outbox is larger than this runtime allows"));
        }
        to.execute("INSERT INTO outbox VALUES (?1, ?2, ?3)", params![seq, agent, payload])?;
    }

    // Logs. First, what the source says about each one: where it ends, how much of its start
    // has been dropped, and its checkpoint if it has one. Then its entries, each of which must
    // be signed by this ship's key and follow on from the one before, and must between them
    // reach exactly where the source says the log ends. Each log's summary is rebuilt from what
    // is actually there. A file with its newest entries removed would otherwise be accepted,
    // and the ship would go on to reuse their numbers.
    struct Claim {
        head: u64,
        head_hash: Vec<u8>,
        base: u64,
        history: bool,
        /// The checkpoint's entry number and that entry's hash.
        checkpoint: Option<(u64, [u8; 32])>,
        rebuilt: bool,
    }
    let mut claims: HashMap<(String, String), Claim> = HashMap::new();
    let mut stmt = from.prepare("SELECT agent, name, head, head_hash, base, history FROM logs")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (agent, log) = (text(row, 0)?, text(row, 1)?);
        let (head, head_hash) = (integer(row, 2)? as u64, blob(row, 3, 32)?);
        let (base, history) = (integer(row, 4)? as u64, integer(row, 5)?);
        check_agent(&agent)?;
        // A damaged file can list one log twice, so each must be seen once and only once.
        let fresh = Claim { head, head_hash, base, history: history == 1, checkpoint: None, rebuilt: false };
        // Counted before anything is kept, so a file listing millions of logs is turned away
        // after reading a bounded number of them.
        if claims.len() >= cfg.max_logs {
            return Err(bad_row("more logs than this runtime allows"));
        }
        if !interface_ok(&log) || head == 0 || base > head || history > 1 || claims.insert((agent, log), fresh).is_some() {
            return Err(bad_row("a log is described wrongly or twice"));
        }
    }

    let mut stmt = from.prepare("SELECT agent, name, seq, body, signature FROM checkpoints")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (agent, log, seq) = (text(row, 0)?, text(row, 1)?, integer(row, 2)? as u64);
        let (body, signature) = (blob(row, 3, cfg.max_checkpoint_bytes + (4 << 10))?, blob(row, 4, 64)?);
        let genuine = Signature::from_slice(&signature)
            .is_ok_and(|signature| key.verify(&signed_bytes(CHECKPOINT_DOMAIN, &body), &signature).is_ok());
        let stated = CheckpointBody::decode(&*body).map_err(|_| bad_row("a checkpoint cannot be decoded"))?;
        let Some(claim) = claims.get_mut(&(agent.clone(), log.clone())) else {
            return Err(bad_row("there is a checkpoint for a log the file does not list"));
        };
        // Entries are only ever dropped up to a checkpoint, never past the newest one. So the
        // checkpoint stands for an entry that is still held, or for the last one dropped.
        let fits = stated.ship == name
            && stated.agent == agent
            && stated.log == log
            && stated.seq == seq
            && stated.state.len() <= cfg.max_checkpoint_bytes
            && seq >= 1
            && seq >= claim.base
            && seq <= claim.head;
        let hash = <[u8; 32]>::try_from(stated.hash).ok();
        let (true, true, Some(hash), None) = (genuine, fits, hash, &claim.checkpoint) else {
            return Err(bad_row("a checkpoint is not signed by this ship's key or does not fit its log"));
        };
        claim.checkpoint = Some((seq, hash));
        to.execute("INSERT INTO checkpoints VALUES (?1, ?2, ?3, ?4, ?5)", params![agent, log, seq as i64, body, signature])?;
    }
    // Entries can only have been dropped from a log that has a checkpoint to stand in for them.
    if claims.values().any(|claim| claim.base > 0 && claim.checkpoint.is_none()) {
        return Err(bad_row("a log has lost its early entries but has no checkpoint"));
    }

    // A log can hold no entries at all, when a full ship let go of everything its checkpoint
    // covers. The checkpoint is then the only signed evidence of where the log ends, so it
    // must stand for exactly that entry and name the hash the log gives for it.
    for ((agent, log), claim) in claims.iter_mut().filter(|(_, claim)| claim.base == claim.head) {
        in_time()?;
        let ends_here = claim.checkpoint.is_some_and(|(seq, hash)| seq == claim.head && hash[..] == claim.head_hash[..]);
        if !ends_here {
            return Err(bad_row("a log with no entries left has no checkpoint for its end"));
        }
        to.execute(
            "INSERT INTO logs VALUES (?1, ?2, ?3, ?4, 0, ?5, 0, 0, ?6, 0)",
            params![agent, log, claim.head as i64, claim.head_hash, claim.base as i64, claim.history],
        )?;
        claim.rebuilt = true;
    }

    struct Open<'a> {
        chain: ChainCheck<'a>,
        head: u64,
        hash: [u8; 32],
        bytes: u64,
        tail: u64,
        /// Whether the entry the checkpoint stands for has been seen and has the stated hash.
        anchored: bool,
    }
    let mut open: Option<Open> = None;
    let close = |finished: Option<Open>, claims: &mut HashMap<(String, String), Claim>| -> Result<(), Error> {
        let Some(log) = finished else { return Ok(()) };
        let claim = claims.get_mut(&(log.chain.agent.clone(), log.chain.log.clone())).expect("checked when opened");
        if log.head != claim.head || log.hash[..] != claim.head_hash[..] || (claim.checkpoint.is_some() && !log.anchored) {
            return Err(bad_row("a log's entries do not reach where the log says it ends"));
        }
        claim.rebuilt = true;
        to.execute(
            "INSERT INTO logs VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, 0)",
            params![
                log.chain.agent,
                log.chain.log,
                log.head as i64,
                &log.hash[..],
                log.bytes as i64,
                claim.base as i64,
                log.tail as i64,
                claim.history
            ],
        )?;
        Ok(())
    };
    let mut stmt = from.prepare("SELECT agent, name, seq, body, signature FROM log_entries ORDER BY agent, name, seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (agent, log, seq) = (text(row, 0)?, text(row, 1)?, integer(row, 2)? as u64);
        let (body, signature) = (blob(row, 3, cfg.max_event_bytes + (4 << 10))?, blob(row, 4, 64)?);
        if open.as_ref().is_none_or(|open| open.chain.agent != agent || open.chain.log != log) {
            close(open.take(), &mut claims)?;
            let Some(claim) = claims.get(&(agent.clone(), log.clone())) else {
                return Err(bad_row("there are log entries for a log the file does not list"));
            };
            // The entries that are left start straight after the ones that were dropped.
            if seq != claim.base + 1 || claim.rebuilt {
                return Err(bad_row("a log does not start where it says it does"));
            }
            let (chain, anchored) = match (claim.base, &claim.checkpoint) {
                (0, _) => (ChainCheck::new(key, name, &agent, &log, None), false),
                // Everything the checkpoint covers is gone. The first entry left must link back
                // to the very entry the checkpoint names, which ties the two together.
                (base, Some((at, hash))) if *at == base => {
                    (ChainCheck::new(key, name, &agent, &log, Some((base, *hash))), true)
                }
                (base, _) => (ChainCheck::resuming(key, name, &agent, &log, base), false),
            };
            open = Some(Open { chain, head: 0, hash: [0; 32], bytes: 0, tail: 0, anchored });
        }
        let open = open.as_mut().expect("opened above");
        let (accepted, accepted_hash, payload_len) = open.chain.accept(&body, &signature).map_err(|why| bad_row(&why))?;
        let cost = entry_cost(body.len());
        if accepted != seq || payload_len > cfg.max_event_bytes || open.bytes + cost > cfg.max_log_bytes {
            return Err(bad_row("logs are numbered wrongly or larger than this runtime allows"));
        }
        let claim = &claims[&(agent.clone(), log.clone())];
        let after_checkpoint = match &claim.checkpoint {
            Some((at, hash)) if *at == accepted => {
                // The checkpoint names this entry, so it must be the entry the checkpoint saw.
                if hash[..] != accepted_hash[..] {
                    return Err(bad_row("a checkpoint does not match the entry it stands for"));
                }
                open.anchored = true;
                false
            }
            Some((at, _)) => accepted > *at,
            None => true,
        };
        (open.head, open.hash, open.bytes) = (accepted, accepted_hash, open.bytes + cost);
        if after_checkpoint {
            open.tail += cost;
        }
        to.execute("INSERT INTO log_entries VALUES (?1, ?2, ?3, ?4, ?5)", params![agent, log, seq as i64, body, signature])?;
    }
    close(open.take(), &mut claims)?;
    if claims.values().any(|claim| !claim.rebuilt) {
        return Err(bad_row("the file lists a log that has no entries"));
    }
    // Where each log ends, and whether it is a history.
    let heads: HashMap<(String, String), (u64, bool)> =
        claims.into_iter().map(|(log, claim)| (log, (claim.head, claim.history))).collect();

    // What this ship holds of logs on other ships, for the agents that follow them. Only
    // payloads are kept, and they were checked against the other ship's key as they came,
    // which cannot be done again here: this is the ship's own account of what it was sent,
    // as its agents' stored values are. What is checked is that the account hangs together:
    // each copy belongs to an agent that follows that log, holds exactly the entries between
    // what the agent has taken and what was fetched, and is no larger than it could have
    // grown. A file that lied about a hash would only stop its own ship from following on.
    struct Held {
        head: u64,
        checkpoint: Option<u64>,
        first: Option<u64>,
        last: u64,
        bytes: u64,
        newest_cost: u64,
        followed: bool,
    }
    type Copy = (String, String, String, String);
    let mut held: HashMap<Copy, Held> = HashMap::new();
    let mut stmt = from.prepare("SELECT peer, agent, name, follower, head, head_hash, announced, stopped, seen FROM remote_logs")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (peer, agent, log, follower) = (text(row, 0)?, text(row, 1)?, text(row, 2)?, text(row, 3)?);
        let (head, head_hash, announced, stopped) = (integer(row, 4)? as u64, blob(row, 5, 32)?, integer(row, 6)?, text(row, 7)?);
        check_agent(&agent)?;
        check_agent(&follower)?;
        let seen = blob(row, 8, 16)?;
        let linked = (if head == 0 { head_hash.is_empty() } else { head_hash.len() == 32 }) && (seen.is_empty() || seen.len() == 16);
        if !ship_name_ok(&peer) || peer == name || !interface_ok(&log) || !linked || stopped.len() > MAX_REASON_BYTES {
            return Err(bad_row("a log followed on another ship is recorded wrongly"));
        }
        // No entry numbered beyond this is ever kept or believed in, so that whatever
        // another ship sends, the numbers in this ship's file stay ones it can be read
        // back with.
        if head > MAX_LOG_SEQ || announced as u64 > MAX_LOG_SEQ {
            return Err(bad_row("a log followed on another ship is numbered beyond what this runtime allows"));
        }
        // It starts afresh with the other ship: an import may be a return to an earlier
        // state, and asking again is how the two find out where they stand. (The number that
        // tells one asking from the next starts again too.)
        to.execute(
            "INSERT INTO remote_logs VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8, 0, ?9)",
            params![peer, agent, log, follower, head as i64, head_hash, announced, stopped, seen],
        )?;
        let fresh = Held { head, checkpoint: None, first: None, last: 0, bytes: 0, newest_cost: 0, followed: false };
        held.insert((peer, agent, log, follower), fresh);
    }
    let mut stmt = from.prepare("SELECT peer, agent, name, follower, seq, state FROM remote_checkpoints")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let copy: Copy = (text(row, 0)?, text(row, 1)?, text(row, 2)?, text(row, 3)?);
        let (seq, state) = (integer(row, 4)? as u64, blob(row, 5, cfg.max_checkpoint_bytes)?);
        let Some(copy_held) = held.get_mut(&copy).filter(|held| seq >= 1 && seq <= held.head) else {
            return Err(bad_row("a checkpoint held from another ship belongs to no log followed there"));
        };
        (copy_held.checkpoint, copy_held.bytes) = (Some(seq), state.len() as u64 + MESSAGE_OVERHEAD);
        to.execute("INSERT INTO remote_checkpoints VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![copy.0, copy.1, copy.2, copy.3, seq as i64, state])?;
    }
    let mut stmt = from.prepare("SELECT peer, agent, name, follower, seq, payload FROM remote_entries ORDER BY peer, agent, name, follower, seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let copy: Copy = (text(row, 0)?, text(row, 1)?, text(row, 2)?, text(row, 3)?);
        let (seq, payload) = (integer(row, 4)? as u64, blob(row, 5, cfg.max_event_bytes)?);
        // Each follows the one before, with no gaps. Where they start and end is checked
        // below, once it is known how far the agent has got.
        let Some(copy_held) = held.get_mut(&copy).filter(|held| seq >= 1 && (held.first.is_none() || seq == held.last + 1)) else {
            return Err(bad_row("entries held from another ship are numbered wrongly, or belong to no log followed there"));
        };
        let cost = payload.len() as u64 + MESSAGE_OVERHEAD;
        copy_held.first.get_or_insert(seq);
        (copy_held.last, copy_held.bytes, copy_held.newest_cost) = (seq, copy_held.bytes + cost, cost);
        to.execute("INSERT INTO remote_entries VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![copy.0, copy.1, copy.2, copy.3, seq as i64, payload])?;
    }

    let mut behind = Vec::new();
    let mut following: HashMap<String, usize> = HashMap::new();
    let mut follows: HashMap<(String, String, String, String), bool> = HashMap::new();
    let mut stmt = from.prepare("SELECT follower, ship, agent, name, cursor FROM follows")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (follower, ship, agent, log, cursor) = (text(row, 0)?, text(row, 1)?, text(row, 2)?, text(row, 3)?, integer(row, 4)? as u64);
        check_agent(&follower)?;
        check_agent(&agent)?;
        let head = if ship.is_empty() {
            heads.get(&(agent.clone(), log.clone())).map_or(0, |(head, _)| *head)
        } else {
            // A log on another ship. What is held of it is exactly what lies between the
            // agent's position and the newest entry fetched: a checkpoint first, if one is
            // waiting, and then entries up to that newest one. An entry is only taken while
            // less than the limit is held, so all but the newest come to less than it.
            let Some(copy) = held.get_mut(&(ship.clone(), agent.clone(), log.clone(), follower.clone())).filter(|copy| !copy.followed) else {
                return Err(bad_row("an agent follows a log on another ship that the file holds nothing of"));
            };
            copy.followed = true;
            let from_here = match copy.checkpoint {
                Some(at) if at > cursor => at,
                Some(_) => return Err(bad_row("a checkpoint held from another ship is one the agent has already passed")),
                None => cursor,
            };
            let whole = match copy.first {
                Some(first) => first == from_here + 1 && copy.last == copy.head && copy.bytes - copy.newest_cost < cfg.max_follow_bytes,
                None => copy.head == from_here,
            };
            if !whole {
                return Err(bad_row("what is held of a log on another ship is not what lies between its follower and its end"));
            }
            to.execute(
                "UPDATE remote_logs SET bytes = ?5 WHERE peer = ?1 AND agent = ?2 AND name = ?3 AND follower = ?4",
                params![ship, agent, log, follower, copy.bytes as i64],
            )?;
            copy.head
        };
        let count = following.entry(follower.clone()).or_default();
        *count += 1;
        if !interface_ok(&log) || cursor > head || *count > MAX_FOLLOWS {
            return Err(bad_row("a follower is ahead of the log it follows, or follows too many"));
        }
        to.execute("INSERT INTO follows VALUES (?1, ?2, ?3, ?4, ?5, 0, 0)", params![follower, ship, agent, log, cursor as i64])?;
        if cursor < head {
            behind.push((follower.clone(), ship.clone(), agent.clone(), log.clone()));
        }
        follows.insert((follower, ship, agent, log), false);
    }
    if held.values().any(|copy| !copy.followed) {
        return Err(bad_row("the file holds part of a log on another ship that no agent follows"));
    }

    // Who may follow this ship's logs, and who does. A ship that follows a log and has not
    // been shut out must be one the log is shared with. Every one of them is told afresh
    // where the log stands: this ship may have come back from an earlier state.
    let mut shared: HashSet<(String, String, String)> = HashSet::new();
    let mut shared_count: HashMap<(String, String), usize> = HashMap::new();
    let mut stmt = from.prepare("SELECT agent, name, peer FROM log_shares")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (agent, log, peer) = (text(row, 0)?, text(row, 1)?, text(row, 2)?);
        check_agent(&agent)?;
        let count = shared_count.entry((agent.clone(), log.clone())).or_default();
        *count += 1;
        if !interface_ok(&log) || !(peer == "*" || (ship_name_ok(&peer) && peer != name)) || *count > cfg.max_log_shares {
            return Err(bad_row("a log is shared with something that is not a ship, or with too many"));
        }
        to.execute("INSERT INTO log_shares VALUES (?1, ?2, ?3)", params![agent, log, peer])?;
        shared.insert((agent, log, peer));
    }
    let mut follower_count: HashMap<(String, String), usize> = HashMap::new();
    let mut stmt = from.prepare("SELECT agent, name, peer, kicked FROM log_peers")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (agent, log, peer, kicked) = (text(row, 0)?, text(row, 1)?, text(row, 2)?, integer(row, 3)?);
        check_agent(&agent)?;
        let count = follower_count.entry((agent.clone(), log.clone())).or_default();
        *count += 1;
        let let_in = shared.contains(&(agent.clone(), log.clone(), peer.clone())) || shared.contains(&(agent.clone(), log.clone(), "*".to_string()));
        if !interface_ok(&log) || !ship_name_ok(&peer) || peer == name || kicked > 1 || (kicked == 0 && !let_in) || *count > cfg.max_log_followers {
            return Err(bad_row("a ship is recorded as following a log it may not, or too many are"));
        }
        // The marks that tell one asking from another start again with the import: nothing
        // asked of the ship before it can still be on its way to this copy of it.
        to.execute("INSERT INTO log_peers VALUES (?1, ?2, ?3, 1, ?4, 0)", params![agent, log, peer, kicked])?;
    }

    // What this ship has sent to and taken from other ships: for each, the number of the last
    // message sent, the number of the last taken, the messages still waiting to go, and the
    // commands sent that have had no receipt. The numbers are what make a command arrive
    // exactly once, so they go with the ship. What is recorded as waiting is counted afresh
    // from the messages that are actually there.
    let mut taken_from: HashMap<String, u64> = HashMap::new();
    let mut sent_to: HashMap<String, u64> = HashMap::new();
    let mut stmt = from.prepare("SELECT peer, sent, received FROM peers")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (peer, sent, received) = (text(row, 0)?, integer(row, 1)?, integer(row, 2)?);
        if sent_to.len() >= cfg.max_peers || !ship_name_ok(&peer) || peer == name || sent_to.insert(peer.clone(), sent as u64).is_some() {
            return Err(bad_row("another ship is recorded wrongly, or there are too many"));
        }
        // The numbers of messages have a ceiling. A ship that was let in close to it could
        // run into it while running, where there is no good way out: a command already
        // taken could not have its receipt numbered. So a file is only let in with numbers
        // no more than half way there, which leaves more room than any ship will ever use.
        if sent > MAX_SEQ / 2 || received > MAX_SEQ / 2 {
            return Err(bad_row("another ship's message numbers are beyond what this runtime allows"));
        }
        taken_from.insert(peer.clone(), received as u64);
        // Every ship this one has exchanged commands with is told afresh where this ship
        // stands, and asked where it stands. An import may be a return to an earlier state,
        // and that is how the two find out, and put right what can be.
        to.execute("INSERT INTO peers VALUES (?1, ?2, ?3, 0, 1, 0)", params![peer, sent, received])?;
    }
    /// What is waiting to go to one other ship.
    #[derive(Default)]
    struct Waiting {
        last: u64,
        bytes: u64,
        command_bytes: u64,
        receipts: usize,
    }
    let mut waiting: HashMap<String, Waiting> = HashMap::new();
    // The commands from other ships that receipts waiting to go are about, as (ship, number
    // that ship gave the command).
    let mut answered: HashSet<(String, u64)> = HashSet::new();
    let mut stmt = from.prepare("SELECT peer, seq, source, agent, interface, payload, receipt, reply FROM peer_out ORDER BY peer, seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (peer, seq, receipt, reply) = (text(row, 0)?, integer(row, 1)? as u64, integer(row, 6)?, integer(row, 7)?);
        let (source, agent, interface) = (text(row, 2)?, text(row, 3)?, text(row, 4)?);
        let payload = blob(row, 5, cfg.max_event_bytes.max(MOST_RECEIPT_BYTES))?;
        // A reply is asked for with a command, up to the bound kept with it (at most the most
        // any configuration allows; the setting may have been lowered since); never with a
        // receipt.
        if reply < 0 || reply as u64 > MOST_RECEIPT_REPLY_BYTES as u64 || (receipt != 0 && reply != 0) {
            return Err(bad_row("what is waiting to go to another ship asks for a reply it cannot"));
        }
        let Some(received) = taken_from.get(&peer).copied() else {
            return Err(bad_row("something is waiting to go to a ship this one has no record of"));
        };
        // Each is numbered after the one before it. They need not start at 1: the earlier ones
        // have been delivered. The newest must be the last one sent, which is checked below.
        let line = waiting.entry(peer.clone()).or_default();
        let cost = payload.len() as u64 + MESSAGE_OVERHEAD;
        if seq == 0 || (line.last != 0 && seq != line.last + 1) {
            return Err(bad_row("what is waiting to go to another ship is numbered wrongly"));
        }
        (line.last, line.bytes) = (seq, line.bytes + cost);
        match receipt {
            0 => {
                check_agent(&source)?;
                check_agent(&agent)?;
                line.command_bytes += cost;
                if !interface_ok(&interface) || payload.len() > cfg.max_event_bytes || line.command_bytes > cfg.max_peer_out_bytes {
                    return Err(bad_row("commands waiting to go to another ship are named wrongly or too large"));
                }
            }
            // A receipt is for a command that ship sent here, and there is one for each. It
            // names no agent: the other ship knows which command it numbered so.
            1 => {
                let sound = own_receipt(&payload).filter(|receipt| {
                    let bare = receipt.ship.is_empty() && receipt.agent.is_empty() && receipt.interface.is_empty();
                    bare && receipt.about <= received && answered.insert((peer.clone(), receipt.about))
                });
                line.receipts += 1;
                if sound.is_none() || !(source.is_empty() && agent.is_empty() && interface.is_empty()) || line.receipts > cfg.max_unanswered {
                    return Err(bad_row("a receipt waiting to go to another ship is not one this ship would have made"));
                }
            }
            _ => return Err(bad_row("what is waiting to go to another ship is neither a command nor a receipt")),
        }
        to.execute(
            "INSERT INTO peer_out VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![peer, seq as i64, source, agent, interface, payload, receipt, reply],
        )?;
    }
    for (peer, line) in &waiting {
        // The newest waiting message is the last one sent, or some would have gone missing.
        if line.last != sent_to[peer] {
            return Err(bad_row("what is waiting to go to another ship does not reach the last one sent"));
        }
        to.execute("UPDATE peers SET out_bytes = ?2 WHERE peer = ?1", params![peer, line.bytes as i64])?;
    }
    // The commands sent that have had no receipt: each one a command this ship sent, and only
    // so many to any one ship.
    let mut unanswered: HashMap<String, usize> = HashMap::new();
    let mut stmt = from.prepare("SELECT peer, seq, source, agent, interface, tell, reply FROM peer_wait ORDER BY peer, seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (peer, seq, tell, reply) = (text(row, 0)?, integer(row, 1)? as u64, integer(row, 5)?, integer(row, 6)?);
        let (source, agent, interface) = (text(row, 2)?, text(row, 3)?, text(row, 4)?);
        check_agent(&source)?;
        check_agent(&agent)?;
        let sent = sent_to.get(&peer).copied().unwrap_or(0);
        let count = unanswered.entry(peer.clone()).or_default();
        *count += 1;
        if seq == 0 || seq > sent || !interface_ok(&interface) || !(0..=1).contains(&tell) || reply < 0 || reply as u64 > MOST_RECEIPT_REPLY_BYTES as u64 || *count > cfg.max_unanswered {
            return Err(bad_row("a command recorded as awaiting its receipt is not one this ship sent, or there are too many"));
        }
        to.execute("INSERT INTO peer_wait VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", params![peer, seq as i64, source, agent, interface, tell, reply])?;
    }
    // Where a command awaiting its receipt is still waiting to go, the two records are of one
    // command and must say the same of it. Otherwise its receipt would be handed to the wrong
    // agent, or with the wrong account of where the command went.
    in_time()?;
    let at_odds: bool = to.query_row(
        "SELECT EXISTS (SELECT 1 FROM peer_wait w JOIN peer_out o ON o.peer = w.peer AND o.seq = w.seq
         WHERE o.receipt != 0 OR o.source != w.source OR o.agent != w.agent OR o.interface != w.interface OR o.reply != w.reply)",
        [],
        |r| r.get(0),
    )?;
    if at_odds {
        return Err(bad_row("a command recorded as awaiting its receipt does not match the command waiting to go"));
    }

    // The queue, in its order and with its numbers, so that what runs after an import is what
    // would have run without one. That matters: a queued command that is refused is dropped
    // for good, and whether it is refused can depend on a checkpoint request ahead of it.
    //
    // A command is carried over as it is. The runtime's own two kinds of event carry nothing
    // but names, so each is checked against the logs and followers just rebuilt, and written
    // afresh: a checkpoint request must be for a log this ship has, addressed to its own
    // publisher, and a notification must be for a follower of that log. At most one of each
    // per log or follower, as the runtime itself keeps it. Anything else is not a ship file.
    let mut pending = 0u64;
    let mut asked: HashSet<(String, String)> = HashSet::new();
    // For each other ship: the number of the last queued command from it and how many there
    // are, and the commands sent to it whose receipts are queued.
    let mut queued_from: HashMap<String, (u64, usize)> = HashMap::new();
    let mut told_of: HashSet<(String, u64)> = HashSet::new();
    // Answers queued and not yet handed over, as (agent, number of the question).
    let mut answers: HashSet<(String, u64)> = HashSet::new();
    let mut stmt = from.prepare("SELECT seq, kind, source, agent, interface, payload, ship, ship_seq, reply FROM inbox ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (seq, kind, ship_seq, reply) = (integer(row, 0)?, integer(row, 1)?, integer(row, 7)? as u64, integer(row, 8)?);
        let (source, agent, interface, ship) = (text(row, 2)?, text(row, 3)?, text(row, 4)?, text(row, 6)?);
        check_agent(&source)?;
        check_agent(&agent)?;
        // Only a command or a receipt can have come from another ship, and only from one this
        // ship has a record of. A command from another ship carries the number that ship gave
        // it: one it has been taken under, higher than that of any command from that ship
        // queued ahead of it, since they are taken and queued in order, and one no receipt
        // has gone out for yet. With the receipts waiting to go, they are no more than this
        // ship would have let itself owe. Nothing else carries such a number.
        let from_elsewhere = !ship.is_empty();
        let numbered = if from_elsewhere && kind == Kind::Command as i64 {
            let (last, count) = queued_from.entry(ship.clone()).or_default();
            let in_order = ship_seq > *last;
            (*last, *count) = (ship_seq, *count + 1);
            let owed = *count + waiting.get(&ship).map_or(0, |line| line.receipts);
            in_order
                && taken_from.get(&ship).is_some_and(|received| ship_seq <= *received)
                && !answered.contains(&(ship.clone(), ship_seq))
                && owed <= cfg.max_unanswered
        } else if kind == Kind::Answer as i64 {
            // An answer carries the number of the question it answers, and comes from the
            // ship the question was put to.
            ship_seq >= 1 && ship_name_ok(&ship) && ship != name && reply == 0
        } else if reply != 0 {
            false
        } else {
            // (That a receipt's ship is one this ship has a record of is checked with the
            // receipt itself, below, and that a notification is about a log some agent
            // follows, on this ship or another, with the notification.)
            ship_seq == 0 && (!from_elsewhere || kind == Kind::Receipt as i64 || kind == Kind::Notify as i64)
        };
        if seq == 0 || !interface_ok(&interface) || !numbered {
            return Err(bad_row("a queued event is numbered or named wrongly"));
        }
        let payload = if kind == Kind::Command as i64 {
            let payload = blob(row, 5, cfg.max_event_bytes)?;
            pending += payload.len() as u64 + MESSAGE_OVERHEAD;
            if pending > cfg.max_inbox_bytes {
                return Err(bad_row("queued commands are larger than this runtime allows"));
            }
            payload
        } else if kind == Kind::Answer as i64 {
            let payload = blob(row, 5, MOST_ANSWER_QUEUED_BYTES)?;
            pending += payload.len() as u64 + MESSAGE_OVERHEAD;
            // Handed to the agent that asked, about the question its number names, and at most
            // one for a question.
            let sound = queued_answer(&payload).filter(|answered| {
                answered.about == ship_seq && answered.ship == ship && answered.agent == source && answered.interface == interface && answers.insert((agent.clone(), ship_seq))
            });
            if sound.is_none() || pending > cfg.max_inbox_bytes || answers.len() > cfg.max_asks_waiting {
                return Err(bad_row("a queued answer is not one this ship would have made"));
            }
            payload
        } else if kind == Kind::Receipt as i64 {
            let payload = blob(row, 5, MOST_RECEIPT_BYTES)?;
            pending += payload.len() as u64 + MESSAGE_OVERHEAD;
            // A receipt is handed to the agent that sent the command, and says where it went.
            // It is about a command this ship sent to that ship, there is one for a command,
            // and once it is queued the command is no longer recorded as awaiting it.
            let sound = taken_receipt(&payload).filter(|receipt| {
                let told = receipt.ship == ship && receipt.agent == source && receipt.interface == interface;
                told && sent_to.get(&ship).is_some_and(|sent| receipt.about <= *sent) && told_of.insert((ship.clone(), receipt.about))
            });
            // And if the command is still waiting to go, it is a command, sent by the agent
            // this receipt is for, to where the receipt says.
            let awaited = match &sound {
                Some(receipt) => to.query_row(
                    "SELECT EXISTS (SELECT 1 FROM peer_wait WHERE peer = ?1 AND seq = ?2)
                         OR EXISTS (SELECT 1 FROM peer_out WHERE peer = ?1 AND seq = ?2
                                    AND (receipt != 0 OR source != ?3 OR agent != ?4 OR interface != ?5))",
                    params![ship, receipt.about as i64, agent, source, interface],
                    |r| r.get::<_, bool>(0),
                )?,
                None => false,
            };
            if sound.is_none() || awaited || pending > cfg.max_inbox_bytes {
                return Err(bad_row("a queued receipt is not one this ship would have made"));
            }
            payload
        } else if kind == Kind::Checkpoint as i64 {
            let log = (agent.clone(), interface.clone());
            let known = heads.get(&log).is_some_and(|(_, history)| !history);
            if source != agent || !known || !asked.insert(log) {
                return Err(bad_row("a queued checkpoint request is not one this ship would have made"));
            }
            to.execute("UPDATE logs SET asked = 1 WHERE agent = ?1 AND name = ?2", params![agent, interface])?;
            interface.clone().into_bytes()
        } else if kind == Kind::Notify as i64 {
            // `source` is the publisher and `agent` the follower being told.
            match follows.get_mut(&(agent.clone(), ship.clone(), source.clone(), interface.clone())) {
                Some(told @ false) => *told = true,
                _ => return Err(bad_row("a queued notification is not one this ship would have made")),
            }
            to.execute(
                "UPDATE follows SET notified = 1 WHERE follower = ?1 AND ship = ?2 AND agent = ?3 AND name = ?4",
                params![agent, ship, source, interface],
            )?;
            Vec::new()
        } else {
            return Err(bad_row("a queued event is of a kind this runtime does not know"));
        };
        to.execute(
            "INSERT INTO inbox VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![seq, kind, source, agent, interface, payload, ship, ship_seq as i64, reply],
        )?;
    }

    // Questions that were waiting. This copy of the ship is a new one, which may be a return to
    // an earlier state, so none is asked again: each is answered here and now, as having had no
    // answer, after everything already queued. The numbering carries on from where the copy
    // left it: no number in the copy's own history is given again (numbers the original gave
    // out after the copy was made can be).
    let mut highest = answers.iter().map(|(_, seq)| *seq).max().unwrap_or(0);
    let mut waiting_asks = answers.len();
    let mut stmt = from.prepare("SELECT seq, agent, ship, target, interface, payload, within, deadline FROM asks ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (seq, agent, ship, target, interface) = (integer(row, 0)? as u64, text(row, 1)?, text(row, 2)?, text(row, 3)?, text(row, 4)?);
        let payload = blob(row, 5, MOST_ASK_BYTES)?;
        let (_within, _deadline) = (integer(row, 6)?, integer(row, 7)?);
        check_agent(&agent)?;
        waiting_asks += 1;
        let sound = seq >= 1
            && ship_name_ok(&ship)
            && ship != name
            && crate::check_target(&target, &interface).is_ok()
            && !answers.contains(&(agent.clone(), seq))
            && waiting_asks <= cfg.max_asks_waiting;
        drop(payload);
        if !sound {
            return Err(bad_row("a question waiting for its answer is not one this ship would have put"));
        }
        highest = highest.max(seq);
        let answered = ship_proto::Answered {
            about: seq,
            ship: ship.clone(),
            agent: target.clone(),
            interface: interface.clone(),
            outcome: ship_proto::Outcome::NoAnswer as i32,
            reply: Vec::new(),
            reason: NOT_ASKED_AGAIN.to_string(),
        }
        .encode_to_vec();
        // Counted as the running ship counts it: the room its question held, which is no less
        // than the answer that takes its place. So a ship's own export fits under the settings
        // it ran with.
        pending += ask_reserve(&ship, &target, &interface);
        if pending > cfg.max_inbox_bytes {
            return Err(bad_row("queued commands are larger than this runtime allows"));
        }
        inbox_push_answer(&to, &ship, &target, &agent, &interface, seq, &answered)?;
    }
    let numbered = meta_number(&from, "ask_gen").map_err(|_| bad_row("the count of questions is not a number"))?;
    if numbered < highest || numbered > (MAX_SEQ / 2) as u64 {
        return Err(bad_row("the count of questions is behind the questions, or beyond what this runtime allows"));
    }
    meta_set(&to, "ask_gen", numbered)?;
    // A follower that is behind and has no notification waiting had been given up on after
    // repeated failures. An import starts it off afresh, behind everything already queued.
    for (follower, ship, agent, log) in &behind {
        in_time()?;
        notify(&to, follower, Followed { ship, agent, name: log })?;
    }

    // The newest `audit_rows` rows, put in oldest first: rows put in at the far end of a table
    // keyed by number fill each page, where rows put in newest first, each at the near end,
    // leave each page about half full. The oldest row kept is found first, then the rows from it
    // on are read in order.
    // With none kept, none is read at all.
    let oldest: Option<i64> = match cfg.audit_rows {
        0 => None,
        kept => Some(
            from.query_row("SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?1", [i64::try_from(kept - 1).unwrap_or(i64::MAX)], |r| r.get(0))
                .optional()?
                .unwrap_or(i64::MIN),
        ),
    };
    let mut stmt = from.prepare("SELECT seq, at_ms, agent, event, ok FROM audit WHERE seq >= ?1 ORDER BY seq")?;
    let mut rows = stmt.query([oldest.unwrap_or(i64::MAX)])?;
    while let Some(row) = oldest.map(|_| rows.next()).transpose()?.flatten() {
        in_time()?;
        let (seq, at_ms, agent) = (integer(row, 0)?, integer(row, 1)?, text(row, 2)?);
        check_agent(&agent)?;
        // An audit row is an event, or a line the runtime wrote about a receipt, or a receipt.
        let event = blob(row, 3, cfg.max_event_bytes.max(MAX_RECEIPT_BYTES))?;
        to.execute("INSERT INTO audit VALUES (?1, ?2, ?3, ?4, ?5)", params![seq, at_ms, agent, event, integer(row, 4)? != 0])?;
    }

    // Signed-in devices and sign-in codes go with the ship, so a ship that moves keeps its
    // owner's phone and browser. Only hashes are stored, and each must be the right size. The
    // count of wrong sign-in codes does not travel: the copy starts with a clean slate.
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut stmt = from.prepare("SELECT seq, token_hash, label, created_ms FROM devices ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (seq, hash, label, created) = (integer(row, 0)?, blob(row, 1, 32)?, text(row, 2)?, integer(row, 3)?);
        if seq == 0 || hash.len() != 32 || label.len() > MAX_LABEL_BYTES || seen.len() >= cfg.max_devices || !seen.insert(hash.clone()) {
            return Err(bad_row("a signed-in device is recorded wrongly, or there are too many"));
        }
        to.execute("INSERT INTO devices VALUES (?1, ?2, ?3, ?4)", params![seq, hash, label, created])?;
    }
    let (mut codes, mut access_codes, mut once_codes) = (HashSet::new(), 0, 0);
    let mut stmt = from.prepare("SELECT code_hash, expires_ms, reusable FROM signin_codes")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        in_time()?;
        let (hash, expires, reusable) = (blob(row, 0, 32)?, integer(row, 1)?, integer(row, 2)?);
        // Counted by kind: at most one access code, and no more one-time codes than may wait.
        if reusable == 0 {
            once_codes += 1;
        }
        access_codes += reusable;
        let too_many = once_codes > cfg.max_signin_codes || access_codes > 1;
        if hash.len() != 32 || reusable > 1 || too_many || !codes.insert(hash.clone()) {
            return Err(bad_row("a sign-in code is recorded wrongly, or there are too many"));
        }
        to.execute("INSERT INTO signin_codes VALUES (?1, ?2, ?3)", params![hash, expires, reusable])?;
    }

    // Apps' pages, from a copy whose file had them (version 14; one at 13 has none, and comes in
    // at 13). The agents
    // listed with a page, and the page sessions, go with the ship as its devices do, so that a
    // ship that moves keeps its owner's open pages: each session's token only as a hash of the
    // right size, once, for an agent whose name is valid, made from a device that came across
    // above, and no more than a ship may hold. The one-time codes that open a page do not
    // travel: each is good for two minutes, made by the ship's own page for one browser, and
    // the copy starts with none.
    if pages {
        add_page_tables(&to)?;
        let mut listed = 0usize;
        let mut stmt = from.prepare("SELECT agent FROM page_agents")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            in_time()?;
            let agent = text(row, 0)?;
            check_agent(&agent)?;
            listed += 1;
            if listed > crate::page::MOST_PAGE_AGENTS {
                return Err(bad_row("more apps with pages than this runtime allows"));
            }
            to.execute("INSERT INTO page_agents VALUES (?1)", [agent])?;
        }
        let mut tokens: HashSet<Vec<u8>> = HashSet::new();
        let mut stmt = from.prepare("SELECT token_hash, agent, device, created_ms FROM page_sessions ORDER BY rowid")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            in_time()?;
            let (hash, agent, device, created) = (blob(row, 0, 32)?, text(row, 1)?, integer(row, 2)?, integer(row, 3)?);
            check_agent(&agent)?;
            let known: bool = to.query_row("SELECT EXISTS (SELECT 1 FROM devices WHERE seq = ?1)", [device], |r| r.get(0))?;
            // A session only of an agent the copy lists as having a page.
            let listed: bool = to.query_row("SELECT EXISTS (SELECT 1 FROM page_agents WHERE agent = ?1)", [&agent], |r| r.get(0))?;
            if hash.len() != 32 || !known || !listed || tokens.len() >= crate::page::MOST_SESSIONS || !tokens.insert(hash.clone()) {
                return Err(bad_row("a page session is recorded wrongly, or there are too many"));
            }
            to.execute("INSERT INTO page_sessions VALUES (?1, ?2, ?3, ?4)", params![hash, agent, device, created])?;
        }
    }

    // Files. Only the rows come in here: the bytes come from the stream beside the copy, and
    // a file whose bytes do not all arrive and match is struck off afterwards. With no stream
    // given, no file can arrive, so none comes in and no limit on files can refuse the ship:
    // its files are counted, as dropped, and nothing else is read of them. With a stream, each
    // file is given a new directory, so nothing the source says of its own directories is ever
    // made into a path. Open uploads, their chunk rows, and what was waiting to be removed are
    // not brought in. Everything else is checked against everything else: every chunk of
    // every file is there once, in place, and the file's id is the id of its length and those
    // chunks' hashes; every claim is an agent's on a file that is there; every file is
    // claimed; and together they fit this runtime's limits.
    let mut files_dropped = 0u64;
    let mut total = 0u64;
    if !files_given {
        in_time()?;
        files_dropped = from.query_row("SELECT COUNT(*) FROM files", [], |r| r.get::<_, i64>(0))?.max(0) as u64;
    } else {
        // Kept small, since there is one per file: about 80 bytes here, and about 40 more for
        // each of the two maps that find it by id and by its directory in the source.
        struct Incoming {
            id: [u8; 32],
            new_dir: [u8; 16],
            length: u64,
            seen: u64,
            claimed: bool,
            done: bool,
        }
        let mut incoming: Vec<Incoming> = Vec::new();
        let mut by_id: HashMap<[u8; 32], u32> = HashMap::new();
        let mut by_dir: HashMap<[u8; 16], u32> = HashMap::new();
        let mut stmt = from.prepare("SELECT id, dir, length, media_type, added FROM files")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            in_time()?;
            let (id, dir, length) = (blob(row, 0, 32)?, blob(row, 1, 16)?, integer(row, 2)? as u64);
            let (media_type, added) = (text(row, 3)?, integer(row, 4)?);
            let (Ok(id), Ok(dir)) = (<[u8; 32]>::try_from(id), <[u8; 16]>::try_from(dir)) else {
                return Err(bad_row("a file is recorded wrongly"));
            };
            // Counted before anything is kept, so a file listing millions is turned away after
            // reading a bounded number of them.
            if incoming.len() >= cfg.max_files {
                return Err(bad_row("more files than this runtime allows"));
            }
            total = total.saturating_add(length);
            // A runtime that keeps no files takes in none, not even an empty one.
            if cfg.max_file_bytes == 0 || total > cfg.max_file_bytes || crate::files::media_type(&media_type).as_deref() != Some(media_type.as_str()) {
                return Err(bad_row("files are larger than this runtime allows, or a media type is not one"));
            }
            let at = incoming.len() as u32;
            if by_dir.insert(dir, at).is_some() || by_id.insert(id, at).is_some() {
                return Err(bad_row("a file is recorded twice"));
            }
            let new_dir = crate::random_bytes::<16>()?;
            incoming.push(Incoming { id, new_dir, length, seen: 0, claimed: false, done: false });
            to.execute("INSERT INTO files VALUES (?1, ?2, ?3, ?4, ?5)", params![&id[..], &new_dir[..], length as i64, media_type, added])?;
        }
        // A chunk row is a file's, or an open upload's and passed over, or it is not a ship
        // file. The rows come one directory at a time, so one root is worked out at a time.
        let mut stmt = from.prepare("SELECT dir, n, hash FROM file_chunks ORDER BY dir, n")?;
        let mut rows = stmt.query([])?;
        let mut current: Option<(u32, crate::files::RootBuilder)> = None;
        let finish = |run: Option<(u32, crate::files::RootBuilder)>, incoming: &mut Vec<Incoming>| -> Result<(), Error> {
            let Some((at, root)) = run else { return Ok(()) };
            let file = &mut incoming[at as usize];
            if file.seen != crate::files::chunk_count(file.length) || crate::files::file_id(file.length, &root.finish()) != file.id {
                return Err(bad_row("a file's chunks are not all there, or are not the chunks of that file"));
            }
            file.done = true;
            Ok(())
        };
        // Every chunk of a file imported here is the first copy written in its new directory.
        let gen = [0u8; 16];
        while let Some(row) = rows.next()? {
            in_time()?;
            let (dir, n, hash) = (blob(row, 0, 16)?, integer(row, 1)? as u64, blob(row, 2, 32)?);
            let (Ok(dir), Ok(hash)) = (<[u8; 16]>::try_from(dir), <[u8; 32]>::try_from(hash)) else {
                return Err(bad_row("a file's chunk is recorded wrongly"));
            };
            let Some(at) = by_dir.get(&dir).copied() else {
                let uploading: bool = from.query_row("SELECT EXISTS (SELECT 1 FROM uploads WHERE dir = ?1)", [&dir[..]], |r| r.get(0))?;
                if !uploading {
                    return Err(bad_row("a chunk belongs to no file and no upload"));
                }
                continue;
            };
            if current.as_ref().map(|(file, _)| *file) != Some(at) {
                finish(current.take(), &mut incoming)?;
                current = Some((at, crate::files::RootBuilder::new()));
            }
            let file = &mut incoming[at as usize];
            if file.done || n != file.seen || n >= crate::files::chunk_count(file.length) {
                return Err(bad_row("a file's chunks are numbered wrongly"));
            }
            file.seen += 1;
            current.as_mut().expect("started above").1.push(&hash);
            to.execute("INSERT INTO file_chunks VALUES (?1, ?2, ?3, ?4)", params![&file.new_dir[..], n as i64, &gen[..], &hash[..]])?;
        }
        finish(current.take(), &mut incoming)?;
        // A file with no chunk rows at all must be an empty file, under the empty file's id.
        let empty = crate::files::file_id(0, &crate::files::RootBuilder::new().finish());
        for file in incoming.iter_mut().filter(|file| !file.done) {
            if file.length != 0 || file.id != empty {
                return Err(bad_row("a file's chunks are not all there, or are not the chunks of that file"));
            }
            file.done = true;
        }
        let mut stmt = from.prepare("SELECT agent, id, open FROM file_claims")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            in_time()?;
            let (agent, id, open) = (text(row, 0)?, blob(row, 1, 32)?, integer(row, 2)?);
            check_agent(&agent)?;
            // A claim is marked open or it is not: nothing else a row could hold is taken.
            if open > 1 {
                return Err(bad_row("a claim's open mark is neither 0 nor 1"));
            }
            let Some(at) = <[u8; 32]>::try_from(id).ok().and_then(|id| by_id.get(&id).copied()) else {
                return Err(bad_row("an agent claims a file the ship does not hold"));
            };
            let file = &mut incoming[at as usize];
            file.claimed = true;
            // A plain insert, so a claim that appears twice is an error, not one claim.
            to.execute("INSERT INTO file_claims VALUES (?1, ?2, ?3)", params![agent, &file.id[..], open])?;
        }
        if incoming.iter().any(|file| !file.claimed) {
            return Err(bad_row("the ship holds a file no agent claims"));
        }
    }
    meta_set(&to, "file_bytes", total)?;

    // Every record of another ship was written above with the mark 1. Marks handed out
    // from now on start after it.
    meta_set(&to, "resync_gen", 1)?;

    // Carry the counters across so sequence numbers are never reused after an import. `integer`
    // bounds them, so a source cannot hand over a counter that is already exhausted.
    let mut counters = [("outbox", None), ("inbox", None), ("audit", None), ("devices", None)];
    let mut stmt = from.prepare("SELECT name, seq FROM sqlite_sequence")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let (table, seq) = (text(row, 0)?, integer(row, 1)?);
        match counters.iter_mut().find(|(known, _)| *known == table) {
            Some((_, slot @ None)) => *slot = Some(seq),
            _ => return Err(bad_row("unexpected sequence counter")),
        }
    }
    for (table, counter) in counters {
        let highest: i64 = to.query_row(&format!("SELECT COALESCE(MAX(seq), 0) FROM {table}"), [], |r| r.get(0))?;
        to.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table])?;
        let next = counter.unwrap_or(0).max(highest);
        to.execute("INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)", params![table, next])?;
    }

    to.execute_batch("COMMIT")?;
    Ok((kernel_hash, files_dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command sent without asking for its reply, and its receipt, go on the wire as the
    /// same bytes as before replies existed, field for field; and so does a `SendRequest`
    /// without `reply`. The bytes are written out here by hand from the fields that existed
    /// then (base commit 6a66f56): a field left at its default is not encoded at all.
    #[test]
    fn a_command_without_a_reply_wanted_is_the_same_bytes_as_before() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        peer_send(&conn, "nec", "tally", "counter", "counter", b"inc hits", true, 0).unwrap();
        receipt_push(&conn, "nec", 3, Verdict::Ran, "", None, None).unwrap();
        let batch = peer_batch(&conn, "nec", 1 << 20).unwrap();
        let mut command = vec![0x08, 0x01, 0x12, 0x05];
        command.extend_from_slice(b"tally");
        command.extend_from_slice(&[0x1a, 0x07]);
        command.extend_from_slice(b"counter");
        command.extend_from_slice(&[0x22, 0x07]);
        command.extend_from_slice(b"counter");
        command.extend_from_slice(&[0x2a, 0x08]);
        command.extend_from_slice(b"inc hits");
        assert_eq!(batch[0].encode_to_vec(), command);
        // Seq 2, then field 6 (the receipt): about 3, verdict 1.
        assert_eq!(batch[1].encode_to_vec(), [0x08, 0x02, 0x32, 0x04, 0x08, 0x03, 0x10, 0x01]);
        let request = ship_proto::SendRequest { agent: "counter".into(), interface: "counter".into(), payload: b"x".to_vec(), ship: "nec".into(), reply: false };
        let mut sent = vec![0x0a, 0x07];
        sent.extend_from_slice(b"counter");
        sent.extend_from_slice(&[0x12, 0x07]);
        sent.extend_from_slice(b"counter");
        sent.extend_from_slice(&[0x1a, 0x01, b'x', 0x22, 0x03]);
        sent.extend_from_slice(b"nec");
        assert_eq!(request.encode_to_vec(), sent);
        // Asked for, the largest reply taken back is one more field (16,384 here), and nothing
        // else changes.
        peer_send(&conn, "nec", "tally", "counter", "counter", b"inc hits", true, 16384).unwrap();
        let wanted = peer_batch(&conn, "nec", 1 << 20).unwrap().pop().unwrap().encode_to_vec();
        assert_eq!(wanted[2..], [&command[2..], &[0x38, 0x80, 0x80, 0x01][..]].concat()[..]);
    }

    /// The sizes a fault brings to a receipt, encoded with prost: the largest fault, the receipt
    /// a refusing ship writes with it (bare, with the fixed words and the largest number a
    /// command can have), and the copy the sending ship hands its agent (with the largest names
    /// as well). The bare one is inside `MAX_RECEIPT_BYTES`, so none of the room ships keep for
    /// each other's receipts moves; the copy is over it, and inside it with `FAULT_FIELD_BYTES`,
    /// which is what import allows a receipt carrying a fault. Without a fault, the largest copy
    /// is inside `MAX_RECEIPT_BYTES` as before.
    #[test]
    fn a_receipt_with_the_largest_fault_fits_where_receipts_are_held() {
        let largest = Fault { code: "!".repeat(MAX_FAULT_CODE_BYTES), message: "\u{e9}".repeat(MAX_FAULT_MESSAGE_BYTES / 2) };
        assert_eq!(largest.message.len(), MAX_FAULT_MESSAGE_BYTES);
        assert!(fault_ok(&largest));
        assert_eq!(largest.encoded_len(), 269);
        let alone = Receipt { fault: Some(largest.clone()), ..Receipt::default() };
        assert_eq!(alone.encoded_len(), FAULT_FIELD_BYTES);
        assert_eq!(FAULT_FIELD_BYTES, 272);

        let about = MAX_SEQ as u64;
        let bare = Receipt { about, verdict: Verdict::Refused as i32, reason: REFUSED_WORDS.into(), fault: Some(largest.clone()), ..Receipt::default() };
        let bare = bare.encode_to_vec();
        assert_eq!(bare.len(), 306);
        assert!(bare.len() <= MAX_RECEIPT_BYTES);
        assert!(own_receipt(&bare).is_some());
        assert!(taken_receipt(&bare).is_some());

        let names = |receipt: Receipt| Receipt { ship: "a".repeat(64), agent: "b".repeat(64), interface: "c".repeat(128), ..receipt };
        let told = names(Receipt::decode(&*bare).unwrap()).encode_to_vec();
        assert_eq!(told.len(), 569);
        assert!(told.len() > MAX_RECEIPT_BYTES && told.len() <= MAX_RECEIPT_BYTES + FAULT_FIELD_BYTES);
        assert!(taken_receipt(&told).is_some());

        // Without a fault the copy is held to `MAX_RECEIPT_BYTES` as it always was: the largest
        // there can be (an unknown verdict, as long as one can be, and the longest reason) fits.
        let unknown = names(Receipt { about, verdict: -1, reason: "x".repeat(MAX_REASON_BYTES), ..Receipt::default() }).encode_to_vec();
        assert_eq!(unknown.len(), 487);
        assert!(taken_receipt(&unknown).is_some());
        // And a fault let go leaves fixed words of its own, well inside it.
        let let_go = names(Receipt { about, verdict: -1, reason: FAULT_NOT_TAKEN.into(), ..Receipt::default() }).encode_to_vec();
        assert!(let_go.len() <= MAX_RECEIPT_BYTES, "{}", let_go.len());

        // The bound itself, alone: otherwise identical copies carrying a fault and no reply, as
        // this runtime encodes them, of 784 bytes (`MAX_RECEIPT_BYTES` and `FAULT_FIELD_BYTES`)
        // and of 785, one taken and one not. Getting there takes names longer than any import
        // takes (64, 64 and 128 bytes, checked with the rows, not here): with names in their
        // bounds the largest copy this runtime writes or takes is the 569 bytes above.
        let sized = |len: usize| -> Vec<u8> {
            for agent in 0..400 {
                let receipt = Receipt { agent: "b".repeat(agent), ..Receipt::decode(&*told).unwrap() };
                let bytes = receipt.encode_to_vec();
                if bytes.len() == len {
                    return bytes;
                }
            }
            panic!("no copy of {len} bytes");
        };
        let (at, over) = (sized(MAX_RECEIPT_BYTES + FAULT_FIELD_BYTES), sized(MAX_RECEIPT_BYTES + FAULT_FIELD_BYTES + 1));
        assert_eq!((at.len(), over.len()), (784, 785));
        assert!(taken_receipt(&at).is_some());
        assert!(taken_receipt(&over).is_none());
        // A copy carrying a fault is byte for byte what this runtime writes: the same copy with a
        // field this runtime does not know added (well inside every bound) is not taken; one
        // without a fault keeps the rule it had.
        let mut unknown_field = told.clone();
        unknown_field.extend_from_slice(&[0x7a, 0x03, b'p', b'a', b'd']); // field 15, three bytes
        assert!(Receipt::decode(&*unknown_field).is_ok() && unknown_field.len() < at.len());
        assert!(taken_receipt(&unknown_field).is_none());
        let mut faultless_padded = names(Receipt { about, verdict: Verdict::Failed as i32, reason: "the agent failed".into(), ..Receipt::default() }).encode_to_vec();
        faultless_padded.extend_from_slice(&[0x7a, 0x03, b'p', b'a', b'd']);
        assert!(taken_receipt(&faultless_padded).is_some());
        // A receipt this ship is to send names nothing and is given no allowance for its fault:
        // the 306 bytes above are taken; the named copy, canonical and in the allowance, is not
        // (a copy is never one this ship sends).
        assert!(own_receipt(&told).is_none());
        let with = |change: &dyn Fn(&mut Receipt)| {
            let mut receipt = Receipt::decode(&*told).unwrap();
            change(&mut receipt);
            taken_receipt(&receipt.encode_to_vec()).is_some()
        };
        assert!(with(&|_| ()));
        assert!(!with(&|r| r.verdict = Verdict::Failed as i32));
        assert!(!with(&|r| r.verdict = Verdict::Ran as i32));
        assert!(!with(&|r| r.reason = "something else".into()));
        assert!(!with(&|r| r.fault.as_mut().unwrap().code.push('!')));
        assert!(!with(&|r| r.fault.as_mut().unwrap().code = "a b".into()));
        assert!(!with(&|r| r.fault.as_mut().unwrap().code = String::new()));
        assert!(!with(&|r| r.fault.as_mut().unwrap().message.push('x')));
        assert!(!with(&|r| r.fault.as_mut().unwrap().message = "a\u{7}b".into()));
        // A refusal this runtime writes always carries a fault, and a fault only a refusal.
        let faultless = Receipt { about: 1, verdict: Verdict::Refused as i32, reason: REFUSED_WORDS.into(), ..Receipt::default() }.encode_to_vec();
        assert!(own_receipt(&faultless).is_none());
        assert!(taken_receipt(&faultless).is_some());
    }

    /// The wire numbers themselves, from literal bytes: `VERDICT_REFUSED` is 7 and `Receipt.fault`
    /// is field 9 (a length-delimited field, tag byte 0x4a), and a `Fault` is code 1 and message 2.
    #[test]
    fn a_refusal_receipt_is_these_bytes_on_the_wire() {
        let receipt = Receipt { about: 1, verdict: Verdict::Refused as i32, reason: "r".into(), fault: Some(Fault { code: "c".into(), message: "m".into() }), ..Receipt::default() };
        let wire: &[u8] = &[0x08, 0x01, 0x10, 0x07, 0x1a, 0x01, b'r', 0x4a, 0x06, 0x0a, 0x01, b'c', 0x12, 0x01, b'm'];
        assert_eq!(receipt.encode_to_vec(), wire);
        assert_eq!(Receipt::decode(wire).unwrap(), receipt);
        assert_eq!(Verdict::Refused as i32, 7);
    }

    /// A receipt's reply is held to a command's size, so a receipt with its reply never needs
    /// more room than the largest command with its receipt.
    #[test]
    fn a_receipts_reply_is_never_larger_than_a_command() {
        let cfg = Config { max_event_bytes: 200, ..Config::default() };
        assert_eq!(reply_most(&cfg), 200);
        let cfg = Config { max_ship_bytes: 64 << 10, max_receipt_reply_bytes: 1 << 20, max_event_bytes: 1 << 20, ..Config::default() };
        assert_eq!(reply_most(&cfg) as u64 + (MAX_RECEIPT_BYTES + REPLY_FIELD_BYTES) as u64 + MESSAGE_OVERHEAD, 16 << 10);
        assert_eq!(reply_most(&Config::default()), 16 << 10);
    }

    /// A ship's file at `path`, encrypted under `key`, with `rows` rows of 1,000 bytes in its
    /// kv table, put in in a scattered order so that it has room to pack.
    fn scattered(path: &Path, key: &[u8; 32], rows: u64) {
        create(path, "zod", "kernel", 1 << 40, &[1; 16], key, None, None).unwrap();
        let conn = open(path, Durability::Normal, 1 << 40, key).unwrap();
        conn.execute_batch("BEGIN").unwrap();
        for n in 0..rows {
            let scattered = n.wrapping_mul(2654435761) % 1_000_000_007;
            conn.execute("INSERT INTO kv VALUES ('counter', ?1, ?2)", params![format!("k{scattered:010}").into_bytes(), vec![7u8; 1000]]).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    fn scratch(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("urbit-wasm-{}-store-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn audit_rows_are_brought_in_oldest_first_and_fill_their_pages() {
        let dir = scratch("audit-order");
        // The plain contents of a ship's file with 3,000 audit rows of about 500 bytes, of which
        // the newest 2,000 are kept.
        let source = Connection::open_in_memory().unwrap();
        source.execute_batch(SCHEMA).unwrap();
        source.execute("INSERT INTO meta VALUES ('schema', ?1), ('name', 'zod'), ('kernel', ?2), ('incarnation', ?3)", params![SCHEMA_VERSION, "a".repeat(64), &[1u8; 16][..]]).unwrap();
        for n in 1..=3000i64 {
            source.execute("INSERT INTO audit VALUES (?1, ?2, 'counter', ?3, 1)", params![n, n, vec![b'e'; 500]]).unwrap();
        }
        let contents = source.serialize(DatabaseName::Main).unwrap().to_vec();
        let cfg = Config { audit_rows: 2000, ..Config::default() };
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let dest = dir.join("built");
        let ok = |_: &str| Ok(());
        import(contents, &dest, "zod", &cfg, Instant::now() + std::time::Duration::from_secs(60), &key, ok, ok, &[2; 16], &[3; 32], &[5; 32], false).unwrap();
        let built = open(&dest, Durability::Normal, 1 << 40, &[3; 32]).unwrap();
        let kept: (i64, i64, i64) = built.query_row("SELECT count(*), min(seq), max(seq) FROM audit", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!(kept, (2000, 1001, 3000));
        // As built, before any packing: 2,000 rows of about 520 bytes take about 260 pages of
        // 4,016 bytes when each page is filled; put in newest first, each page was left about
        // half full, and they took about twice that.
        let pages = built.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0)).unwrap();
        assert!(pages < 400, "the file as built has {pages} pages");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A "time is up" answer that says no until it has been asked `times` times, and yes from
    /// then on, and a count of how often it was asked.
    fn up_after(times: usize) -> (impl FnMut() -> bool + Send + 'static, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = asked.clone();
        (move || counting.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 > times, asked)
    }

    #[test]
    fn packing_an_imported_file_stops_when_the_import_runs_out_of_time() {
        let dir = scratch("compact-deadline");
        let key = [3u8; 32];
        let stopped = |why: &Result<(), Error>| matches!(why, Err(Error::BadShipFile(why)) if why.ends_with("took too long"));
        // Packed in full, counting how often it is asked whether time is up.
        let whole = dir.join("whole");
        scattered(&whole, &key, 4_000);
        let (never, asked) = up_after(usize::MAX);
        compact_until(&whole, "zod", 1 << 40, &key, never).unwrap();
        let looks = asked.load(std::sync::atomic::Ordering::SeqCst);
        assert!(looks >= 4, "asked only {looks} times in all (once before packing, then every {PACKING_STEPS} steps): the progress handler is not asking, or the file is too small for this test");
        // Told that time is up at the third look, from inside the packing: it stops there, and
        // is asked no more.
        let part = dir.join("part");
        scattered(&part, &key, 4_000);
        let (soon, asked) = up_after(2);
        assert!(stopped(&compact_until(&part, "zod", 1 << 40, &key, soon)));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 3);
        // Told at once: it does not start.
        let none = dir.join("none");
        scattered(&none, &key, 100);
        let (now, asked) = up_after(0);
        assert!(stopped(&compact_until(&none, "zod", 1 << 40, &key, now)));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The deadline given to `compact` is what it asks about.
        assert!(stopped(&compact(&whole, "zod", 1 << 40, &key, Instant::now() - std::time::Duration::from_millis(1))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_audit_row_is_read_when_none_are_kept() {
        let dir = scratch("audit-none");
        let source = Connection::open_in_memory().unwrap();
        source.execute_batch(SCHEMA).unwrap();
        source.execute("INSERT INTO meta VALUES ('schema', ?1), ('name', 'zod'), ('kernel', ?2), ('incarnation', ?3)", params![SCHEMA_VERSION, "a".repeat(64), &[1u8; 16][..]]).unwrap();
        // A row at the largest seq, with an agent that is not a name: read, it would refuse the
        // import.
        source.execute("INSERT INTO audit VALUES (?1, 1, 'Not A Name', x'00', 1)", [i64::MAX]).unwrap();
        // And the count of audit rows brought back down, as a hostile copy can have it.
        source.execute("UPDATE sqlite_sequence SET seq = 1 WHERE name = 'audit'", []).unwrap();
        let contents = source.serialize(DatabaseName::Main).unwrap().to_vec();
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]).verifying_key();
        let check_agent = |agent: &str| if agent == "Not A Name" { Err(Error::InvalidName(agent.into())) } else { Ok(()) };
        let ok = |_: &str| Ok(());
        let built = |audit_rows: u64, dest: &str| import(contents.clone(), &dir.join(dest), "zod", &Config { audit_rows, ..Config::default() }, Instant::now() + std::time::Duration::from_secs(60), &key, check_agent, ok, &[2; 16], &[3; 32], &[5; 32], false);
        // Where rows are kept, the row is read, and its seq refused as out of range.
        let kept = built(10, "kept");
        assert!(matches!(&kept, Err(Error::BadShipFile(why)) if why.contains("integer in range")), "{kept:?}");
        built(0, "none").unwrap();
        let none = open(&dir.join("none"), Durability::Normal, 1 << 40, &[3; 32]).unwrap();
        assert_eq!(none.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_packed_file_over_the_limit_is_refused_naming_both_sizes() {
        let dir = scratch("compact-limit");
        let key = [3u8; 32];
        let path = dir.join("ship");
        scattered(&path, &key, 2_000);
        match compact(&path, "zod", 1 << 20, &key, Instant::now() + std::time::Duration::from_secs(600)) {
            Err(Error::ShipTooLarge { ship, bytes, limit }) => assert!(ship == "zod" && bytes > 1 << 20 && limit == 1 << 20, "{bytes} {limit}"),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_mark_makes_every_copy_ask_afresh_whether_or_not_it_was_already_asking() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let (old, new) = ([1u8; 16], [2u8; 16]);
        let copy = |log: &str, joined: bool, stopped: &str, seen: &[u8]| {
            conn.execute("INSERT INTO remote_logs VALUES ('bus', 'agent', ?1, 'tally', 0, x'', 0, 0, ?2, ?3, 7, ?4)", params![log, joined, stopped, seen]).unwrap();
        };
        copy("joined", true, "", &old);
        copy("asking", false, "", &[]);
        copy("stopped", true, "no", &old);
        copy("current", true, "", &new);
        let state = |log: &str| conn.query_row("SELECT joined, gen FROM remote_logs WHERE name = ?1", [log], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?))).unwrap();
        assert_eq!(replica_reborn(&conn, "bus", &new).unwrap(), (4, true));
        // The copy that had joined the ship as it was asks again, under a new number. So
        // does the one that was already asking: its answer may come from the ship as it was.
        assert!(state("joined") == (false, 1) && state("asking") == (false, 1));
        // One that has stopped, and one that has heard from the ship as it is, are left be.
        assert!(state("stopped") == (true, 7) && state("current") == (true, 7));
        // Another ship's logs are not touched, and a ship nobody follows has no copies.
        assert_eq!(replica_reborn(&conn, "nec", &new).unwrap(), (0, false));
    }

    #[test]
    fn news_goes_round_every_log_a_ship_follows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        // ~nec follows 300 logs here, all with something to be told. ~bus follows one.
        for n in 0..300 {
            conn.execute("INSERT INTO log_peers VALUES ('agent', ?1, 'nec', 1, 0, 0)", [format!("log-{n:03}")]).unwrap();
        }
        conn.execute("INSERT INTO log_peers VALUES ('agent', 'log-000', 'bus', 1, 0, 0)", []).unwrap();
        let names = |news: &[NewsItem]| news.iter().map(|item| item.name.clone()).collect::<Vec<_>>();
        let expect = |range: std::ops::Range<usize>| range.map(|n| format!("log-{n:03}")).collect::<Vec<_>>();

        // The first piece of news is the first 256, in order.
        let first = news_for(&conn, "nec", None).unwrap();
        assert_eq!(names(&first), expect(0..256));
        // Nothing is settled: those logs are busy, and stay marked. The next piece of news
        // starts after the last one told, takes the rest, and goes round to the beginning.
        let last = first.last().unwrap();
        let second = news_for(&conn, "nec", Some((&last.agent, &last.name))).unwrap();
        assert_eq!(names(&second), [expect(256..300), expect(0..212)].concat());
        // Starting after the very last log is starting from the beginning.
        assert_eq!(names(&news_for(&conn, "nec", Some(("agent", "log-299"))).unwrap()), expect(0..256));
        // Another ship's news is its own.
        assert_eq!(names(&news_for(&conn, "bus", Some(("agent", "log-100"))).unwrap()), expect(0..1));
        // And only what has yet to be told.
        conn.execute("UPDATE log_peers SET due = 0 WHERE peer = 'nec' AND name < 'log-298'", []).unwrap();
        assert_eq!(names(&news_for(&conn, "nec", Some(("agent", "log-298"))).unwrap()), [expect(299..300), expect(298..299)].concat());
    }
}
