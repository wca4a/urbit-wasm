//! A runtime that holds many ships. Each ship is one SQLite file, a kernel module that decides
//! what may run, and the WASM agents installed on it. A ship handles one event at a time, and
//! each event is one transaction.

pub mod api;
mod ask;
pub mod files;
mod host;
mod kept;
pub mod net;
mod remote;
pub mod relay;
pub mod lookup;
pub mod whereabouts;
pub mod azimuth;
pub mod pretend;
pub mod chain;
pub mod replica;
pub mod moon;
pub mod page;
pub mod seal;
pub mod server;
mod ship;
mod store;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use ship_proto::admin_request::Op;
use ship_proto::{AdminRequest, CheckpointBody, Install, Message, Source};
use wasmtime::{Engine, InstancePre, Linker, Module};

pub use ship_proto::{Device, EntryBody, Manifest, Provide, SignedCheckpoint, SignedEntry, Use};
pub use seal::StorageKey;
pub use urbit_id;
use urbit_id::{Keyfile, NetworkKeys, Wallet};
pub use store::RemoteFollow;
/// The bounds on a fault a command refuses with: see the host function `refuse`.
pub use store::{MAX_FAULT_CODE_BYTES, MAX_FAULT_MESSAGE_BYTES};
pub use files::{FileError, FileInfo, FilesKept, PreparedChunk, UploadState};
pub use ask::AskError;

use host::Ctx;
use ship::Ship;

/// How often the watchdog advances the clock that event deadlines are measured against.
pub(crate) const EPOCH_TICK_MILLIS: u64 = 10;

/// The watchdog behind every time limit on WASM (events, reads, questions): every
/// `EPOCH_TICK_MILLIS` it sleeps, it moves the engine's epoch on by one, until `stop`. The
/// epoch is not the measure of time, only a prompt to look at it: a call's running code, when
/// it next looks after a tick, compares the real clock with its own deadline
/// (`ship::invoke_here`), carrying on until a later tick if there is time left. Several ticks
/// can pass before running code looks. So a late or stalled watchdog can only make a call stop
/// late, never early.
///
/// A call is never stopped for time before its deadline. After its deadline it is stopped at
/// the first point where the running code looks (a loop turn, a function entry, a bulk memory
/// step) and finds both that the watchdog has ticked since the call was last allowed on and
/// that the deadline has passed. The watchdog ticks about every 10 ms; the system can run it,
/// and the call's own thread, late; and after a look that came just before the deadline the
/// call can run on until a later tick; so no number is promised for the overrun. A host call
/// under way is not cut short. Whatever a call returns after its deadline is not kept.
fn watch_the_clock(engine: &Engine, stop: &AtomicBool, #[cfg(test)] watching: &Watching) {
    let tick = Duration::from_millis(EPOCH_TICK_MILLIS);
    while !stop.load(Ordering::SeqCst) {
        #[cfg(test)]
        std::thread::sleep(Duration::from_millis(watching.lag.load(Ordering::Relaxed)));
        std::thread::sleep(tick);
        #[cfg(test)]
        if watching.paused.load(Ordering::SeqCst) {
            continue;
        }
        engine.increment_epoch();
    }
}

#[cfg(test)]
thread_local! {
    /// For tests: what the ship this thread wakes is woken for (`Inner::ship_wakes`).
    pub(crate) static WAKE_CAUSE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("an ordinary call") };
}

/// For tests: run `f` with `cause` as what a ship woken by it is woken for. The cause before
/// is put back however `f` ends, a panic included.
#[cfg(test)]
fn woken_for<R>(cause: &'static str, f: impl FnOnce() -> R) -> R {
    struct Restore(&'static str);
    impl Drop for Restore {
        fn drop(&mut self) {
            WAKE_CAUSE.with(|held| held.set(self.0));
        }
    }
    let _restore = Restore(WAKE_CAUSE.with(|held| held.replace(cause)));
    f()
}

/// For tests: points in the code where a test can be told that the code has got there, and can
/// hold it there until the test lets it go (dropping the sender lets it go too). Each is armed
/// for one pass. `pass` blocks the thread; `pass_async` waits as a future, so that a task held
/// there can be dropped meanwhile.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Gates {
    held: Mutex<HashMap<&'static str, (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    held_async: Mutex<HashMap<&'static str, (std::sync::mpsc::Sender<()>, tokio::sync::oneshot::Receiver<()>)>>,
}

#[cfg(test)]
impl Gates {
    /// Arm `name`: the next pass says so on the first channel, and waits for the second.
    pub(crate) fn arm(&self, name: &'static str) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered, told) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        lock(&self.held).insert(name, (entered, held));
        (told, release)
    }

    pub(crate) fn arm_async(&self, name: &'static str) -> (std::sync::mpsc::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
        let (entered, told) = std::sync::mpsc::channel();
        let (release, held) = tokio::sync::oneshot::channel();
        lock(&self.held_async).insert(name, (entered, held));
        (told, release)
    }

    pub(crate) fn pass(&self, name: &'static str) {
        let armed = lock(&self.held).remove(name);
        if let Some((entered, held)) = armed {
            let _ = entered.send(());
            let _ = held.recv();
        }
    }

    pub(crate) async fn pass_async(&self, name: &'static str) {
        let armed = lock(&self.held_async).remove(name);
        if let Some((entered, held)) = armed {
            let _ = entered.send(());
            let _ = held.await;
        }
    }

}

/// For tests: what happened when, kept only while a test has switched recording on
/// (`Inner::recording`): (what, of what, when, when in milliseconds since 1970).
#[cfg(test)]
pub(crate) type Note = (&'static str, String, Instant, u64);

/// For tests: how the watchdog is made late (milliseconds more each sleep, as a system that
/// wakes sleepers late does), or held still.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Watching {
    pub(crate) lag: AtomicU64,
    pub(crate) paused: AtomicBool,
}

/// Native stack each WASM instance may use.
pub(crate) const WASM_STACK_BYTES: usize = 512 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// Sync to disk on every commit.
    Full,
    /// Sync at checkpoints: a power cut can lose the last few events, never corrupt the file.
    Normal,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub max_effect_bytes: usize,
    pub max_effects_per_event: u32,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Compute budget for one event, shared by guest instructions and host calls.
    pub fuel_per_event: u64,
    /// Compute budget for each decision the kernel makes, separate from the agent's.
    pub kernel_fuel: u64,
    /// Wall-clock deadline for one event (see `watch_the_clock` for how it is kept: never
    /// before it, no number promised past it). Fuel cannot see how large a bulk memory operation
    /// is.
    pub max_event_millis: u64,
    pub max_memory_bytes: usize,
    /// How large a ship's file may grow. A write that would pass it is rejected, like any other
    /// event that breaks a limit.
    pub max_ship_bytes: u64,
    pub max_module_bytes: usize,
    /// Largest exported copy `import_ship` will read. The default is the default
    /// `max_ship_bytes` and a measured margin (see `import_bytes_for`). A lower limit is a fair
    /// choice, since it bounds the memory an untrusted file can take.
    pub max_import_bytes: u64,
    /// How long `import_ship` may spend bringing a ship's file in. Looked at between steps (each
    /// row copied, and before and during the packing of the new file, which is interrupted when
    /// the time is up), so one step that blocks can take it past; the stream of files beside the
    /// copy is not under it.
    pub max_import_millis: u64,
    pub max_table_elements: usize,
    pub max_event_bytes: usize,
    pub max_reply_bytes: usize,
    /// Undelivered outgoing messages a ship may hold, counting each as its payload plus a fixed
    /// overhead; events that would exceed it are rejected.
    pub max_outbox_bytes: u64,
    /// Commands between agents that may be waiting to run, counted the same way.
    pub max_inbox_bytes: u64,
    /// Commands that may be waiting to go to any one other ship, counted the same way. A
    /// send that would pass it is rejected. Each other ship has its own allowance, so one
    /// that cannot be reached does not stop commands to the rest.
    pub max_peer_out_bytes: u64,
    /// How many other ships a ship may exchange commands with.
    pub max_peers: usize,
    /// How many commands a ship may have sent to any one other ship without yet having a
    /// receipt for them. A send that would pass it is rejected. The same number bounds the
    /// other direction: a ship takes no more commands from another while it owes it this
    /// many receipts, counting commands still queued, so a ship that will not take its
    /// receipts cannot make this one hold them without end.
    pub max_unanswered: usize,
    /// Entries one log may hold, counted the same way. When an append has no room, the entries
    /// that log's checkpoint already covers are dropped to make some. Each log has its own
    /// limit, so one log can never use up another's room. A log's checkpoint is not counted:
    /// there is at most one, of at most `max_checkpoint_bytes`. What bounds all of a ship's
    /// logs together is `max_logs` and, in the end, `max_ship_bytes`.
    pub max_log_bytes: u64,
    /// How many logs a ship may have.
    pub max_logs: usize,
    /// How much of a log on another ship is held for an agent that follows it and has yet to
    /// take it, counted the same way. No more is fetched while this much is held, so an
    /// agent that falls behind is not sent the whole log to keep. An entry is fetched
    /// whenever less than this is held, so what is held can pass it by one entry.
    pub max_follow_bytes: u64,
    /// How many ships one log may be shared with by name. Sharing with every ship counts
    /// as one.
    pub max_log_shares: usize,
    /// How many other ships may follow one log at a time. Each is remembered, so as to be
    /// told when the log grows.
    pub max_log_followers: usize,
    /// A log's publisher is asked for a checkpoint once the entries added since the last one
    /// outweigh both this and that checkpoint itself.
    pub checkpoint_min_bytes: u64,
    /// The largest state a checkpoint may carry.
    pub max_checkpoint_bytes: usize,
    /// Queued commands run straight after the event that caused them, up to this many. The rest
    /// wait for `run_pending`, so agents that keep sending to each other cannot hold a ship.
    pub max_queued_per_deliver: usize,
    /// Ships kept open for events at once. Beyond this the least recently used idle ship is put
    /// to sleep first. Creating, importing, and exporting ships open their own files outside
    /// this limit.
    pub max_awake: usize,
    pub audit_rows: u64,
    /// How many devices may be signed in to a ship at once, and how many one-time sign-in codes
    /// may be waiting to be used.
    pub max_devices: usize,
    pub max_signin_codes: usize,
    /// After this many wrong sign-in codes in a row, nothing can sign in to the ship for
    /// `signin_lock_millis`. Devices that are already signed in are not affected.
    pub signin_max_failures: u32,
    pub signin_lock_millis: u64,
    /// The most a ship's files may take together, counting what open uploads have reserved:
    /// the operator's setting. 0 turns the file store off.
    pub max_file_bytes: u64,
    /// How many files a ship may hold.
    pub max_files: usize,
    /// How many uploads may be open on a ship at once.
    pub max_uploads: usize,
    /// An upload nothing has been sent to for this long is given up, and its reservation
    /// returned, when the next upload on the ship starts.
    pub upload_keep_millis: u64,
    /// The most the pieces of files fetched from other ships that a ship keeps for its owner may
    /// take, counting what was thrown away from them and is still on disk: the operator's
    /// setting. When it is full the least recently opened are thrown away to make room. 0
    /// keeps nothing, and opening another ship's file is then as it was before files were kept.
    /// A file being saved counts against `max_file_bytes` instead.
    pub max_cache_bytes: u64,
    /// A kept file not opened for this long is thrown away, when the next upload, keeping or
    /// save on the ship starts.
    pub cache_keep_millis: u64,
    /// How many files fetched from other ships a ship may keep at once, in the cache and being
    /// saved together.
    pub max_kept: usize,
    /// How long one call to save a copy goes on fetching missing pieces before it answers, so
    /// that the device can call again. One fetch already begun is let finish.
    pub save_slice_millis: u64,
    /// Compute budget for asking an agent whether another ship may have one of its files
    /// (`KIND_FILE_ASK`), apart from the event budget: the question is asked while the ship
    /// is held, on behalf of a ship that may be a stranger.
    pub file_ask_fuel: u64,
    /// Wall-clock deadline for that question, the kernel's decision included, kept as any is
    /// (`watch_the_clock`).
    pub file_ask_millis: u64,
    /// Compute budget for answering one question from another ship (an ask), apart from the
    /// event budget: the agent's read handler answers it while the ship is held.
    pub ask_fuel: u64,
    /// Wall-clock deadline for answering one question from another ship, counted from one
    /// reading of the clock when the question arrived, so waiting for the ship and the kernel's
    /// decision are included; kept as any is (`watch_the_clock`). The asker's own time, if
    /// shorter, is the deadline instead.
    pub ask_millis: u64,
    /// The largest question (its payload) a ship asks or answers.
    pub max_ask_bytes: usize,
    /// The largest answer (the read handler's reply) a ship gives or takes.
    pub max_answer_bytes: usize,
    /// The longest time a question may be given to be answered, by `Runtime::ask` or by an
    /// agent's `ask_to`.
    pub max_ask_millis: u64,
    /// Questions one ship's agents may have waiting at once, counting those whose answers are
    /// queued and not yet handed over. An `ask_to` past it is refused, and its event with it.
    pub max_asks_waiting: usize,
    /// The largest handler's reply a receipt carries, for a command sent with its reply wanted.
    /// A larger one means the command does not stand: it is undone, and the receipt says LIMIT.
    pub max_receipt_reply_bytes: usize,
    /// The largest description of its interfaces an agent's module may carry (its `ship.api.v1`
    /// section, see `api`). An install whose module carries a larger one is refused. Held to
    /// `api::MOST_API_BYTES` when the runtime opens.
    pub max_api_bytes: usize,
    /// The largest page an agent's module may carry (its `ship.page.v1` section, see `page`). An
    /// install whose module carries a larger one is refused. Held to `max_module_bytes` when the
    /// runtime opens.
    pub max_page_bytes: usize,
    pub durability: Durability,
    pub limits: Limits,
    /// The key everything this runtime keeps on disk for its ships is encrypted under: each
    /// ship's file, and the file that holds its signing key. Whoever runs the runtime holds
    /// it, and should keep it somewhere other than the disk the ships are on.
    ///
    /// Left out, the runtime makes one the first time it opens a data directory and keeps it
    /// there, in `storage.key`. That is enough to try things out, and it means a ship's file
    /// copied off on its own cannot be read. It does nothing for a disk that is stolen whole,
    /// since the key is on it.
    pub storage_key: Option<StorageKey>,
}

impl Config {
    /// An import limit for ships whose files are at most `max_ship_bytes`: that limit, a measured
    /// margin, and the seal.
    ///
    /// A copy is the ship's signing key and the plain contents of its file, sealed:
    /// `seal::EXPORT_OVERHEAD` (95) bytes more than those contents. The contents are what
    /// `store::snapshot` makes, a plain database of the file's rows, written afresh by SQLite
    /// with every table filled in key order, no free pages, and no room set aside on any page
    /// for encryption (the ship's file sets aside 80 bytes of each 4,096). So the contents are
    /// a whole number of 4,096-byte pages, and in every ship tried (five, each filled to a
    /// 4 MiB limit in a different way) came to between 0.77 and 0.99 of that limit. That is
    /// measured, not proved: how SQLite packs the same rows on its pages is not a fixed
    /// function of the file's size, so a copy larger than this is not shown to be impossible.
    /// This allows a sixteenth more than the file's limit, and the 95 bytes of the seal: 1,088
    /// MiB for the default 1 GiB.
    pub fn import_bytes_for(max_ship_bytes: u64) -> u64 {
        max_ship_bytes.saturating_add(max_ship_bytes / 16).saturating_add(seal::EXPORT_OVERHEAD as u64)
    }
}

/// A size as an operator writes one: a whole number of bytes, or of KiB, MiB or GiB with `K`,
/// `M` or `G` after it (`10G`). Nothing else: no spaces, no fractions, no other letters, and
/// nothing that does not fit in 64 bits.
pub fn parse_size(written: &str) -> Option<u64> {
    let (digits, shift) = match written.as_bytes().last()? {
        b'K' => (&written[..written.len() - 1], 10),
        b'M' => (&written[..written.len() - 1], 20),
        b'G' => (&written[..written.len() - 1], 30),
        _ => (written, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}

impl Default for Config {
    fn default() -> Self {
        Config {
            fuel_per_event: 100_000_000,
            kernel_fuel: 50_000_000,
            max_event_millis: 5_000,
            max_memory_bytes: 64 << 20,
            max_ship_bytes: 1 << 30,
            max_module_bytes: 16 << 20,
            max_import_bytes: Config::import_bytes_for(1 << 30),
            // Measured on a Mac laptop, release build, the packing of the new file included: a
            // sealed copy of 300 MiB of kv rows came in at 28 to 75 MiB a second (14 to 36
            // seconds a GiB), but small log entries, each checked against the ship's key, at 7
            // MiB a second (about 145 seconds a GiB). So a full default ship of small entries
            // would not fit in a minute; five leave room.
            max_import_millis: 300_000,
            max_table_elements: 100_000,
            max_event_bytes: 1 << 20,
            max_reply_bytes: 1 << 20,
            max_outbox_bytes: 64 << 20,
            max_inbox_bytes: 64 << 20,
            max_peer_out_bytes: 16 << 20,
            max_peers: 4096,
            max_unanswered: 4096,
            max_log_bytes: 64 << 20,
            max_logs: 16_384,
            max_follow_bytes: 4 << 20,
            max_log_shares: 4096,
            max_log_followers: 4096,
            checkpoint_min_bytes: 64 << 10,
            max_checkpoint_bytes: 1 << 20,
            max_queued_per_deliver: 64,
            max_awake: 64,
            audit_rows: 10_000,
            max_devices: 64,
            max_signin_codes: 32,
            signin_max_failures: 5,
            signin_lock_millis: 60_000,
            max_file_bytes: 10 << 30,
            max_files: 100_000,
            max_uploads: 16,
            upload_keep_millis: 24 * 60 * 60 * 1000,
            max_cache_bytes: 3 << 30,
            cache_keep_millis: 30 * 24 * 60 * 60 * 1000,
            max_kept: 1024,
            save_slice_millis: 10_000,
            file_ask_fuel: 10_000_000,
            file_ask_millis: 500,
            // The same as the event budget: a question is answered by the agent's read handler,
            // which an owner's own read gives that much.
            ask_fuel: 100_000_000,
            ask_millis: 2_000,
            max_ask_bytes: 64 << 10,
            max_answer_bytes: 256 << 10,
            max_ask_millis: 60_000,
            max_asks_waiting: 256,
            max_receipt_reply_bytes: 16 << 10,
            max_api_bytes: 256 << 10,
            max_page_bytes: ship_proto::page::DEFAULT_MAX_PAGE_BYTES,
            durability: Durability::Full,
            limits: Limits {
                max_key_bytes: 1024,
                max_value_bytes: 1 << 20,
                max_effect_bytes: 1 << 20,
                max_effects_per_event: 1024,
            },
            storage_key: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub reply: Vec<u8>,
    /// Messages this event queued in the ship's outbox.
    pub effects: u32,
    /// Commands this event sent to other agents on the ship.
    pub queued: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Effect {
    pub seq: i64,
    pub agent: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub agent: String,
    pub event: Vec<u8>,
    /// False when the event was rejected and rolled back.
    pub ok: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    OutOfFuel,
    Timeout,
    /// The kernel refused the call, or a read handler tried to change something.
    Denied(String),
    Limit(String),
    Trap(String),
    /// A command's handler turned the command down on purpose, saying why. Nothing it did was
    /// kept, as for any rejection; unlike the rest, its words are for the caller. Only a
    /// command's own handler can refuse (see the host function `refuse`).
    Refused(ship_proto::Fault),
}

#[derive(Debug)]
pub enum Error {
    InvalidName(String),
    UnknownShip(String),
    ShipExists(String),
    UnknownAgent(String),
    UnknownModule(String),
    BadModule(String),
    BadShipFile(String),
    /// The storage key the runtime was given, or the one kept in its data directory, is not
    /// a key.
    BadStorageKey(String),
    /// The ship has not been given a recovery key, so there is nothing to seal a copy of it to.
    NoRecoveryKey(String),
    /// A master ticket or a keyfile that is not one, or is not this ship's.
    BadKeys(String),
    /// The kernel would not install the agent.
    InstallRefused(String),
    /// Another runtime already has this data directory open.
    DataDirInUse,
    /// The entries asked for have been dropped: the log now starts after this entry number. The
    /// reader should fetch the log's checkpoint and carry on from there.
    LogTrimmed(u64),
    /// The sign-in code was not one this ship accepts: wrong, already used, or out of date.
    SignInRefused,
    /// Too many wrong sign-in codes. Nothing can sign in for this many more milliseconds.
    SignInLocked(u64),
    /// The token is not one of this ship's signed-in devices.
    NotSignedIn,
    /// The ship already has as many devices or waiting sign-in codes as it may.
    TooMany(&'static str),
    /// Another ship's count of the commands between it and this one cannot be squared with
    /// this ship's own. One of the two has gone back to an earlier state, such as a restored
    /// backup. Nothing more is sent to it until that is sorted out, since carrying on could
    /// lose commands or deliver them twice.
    OutOfStep(String),
    /// The event was refused. It changed no state and queued no messages. The audit log records
    /// it on a best-effort basis.
    Rejected(Rejection),
    /// A ship brought in by import would not fit this runtime: packed as tightly as SQLite packs
    /// anything, its file needs at least `bytes`, more than `limit`, the runtime's
    /// `max_ship_bytes`. A runtime with a larger limit can bring it in.
    ShipTooLarge { ship: String, bytes: u64, limit: u64 },
    /// A ship's file could not be built, while it was brought in by import, within `room`, the
    /// room allowed for building it (twice `max_ship_bytes`): either it is far too large for this
    /// runtime or the disk is full. SQLite reports both alike. This covers SQLite reporting the
    /// file full while rows are copied in; running out of disk at another moment (making the
    /// scratch file, or the copy back after packing) comes through as the operating system's or
    /// SQLite's own error. A larger limit helps only when the ship was too large; a full disk
    /// needs room on the disk.
    NotBuilt { ship: String, room: u64 },
    /// Something about a file the ship keeps, or an upload.
    File(FileError),
    Store(rusqlite::Error),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidName(name) => write!(f, "invalid name: {name:?}"),
            Error::UnknownShip(name) => write!(f, "no such ship: {name}"),
            Error::ShipExists(name) => write!(f, "ship already exists: {name}"),
            Error::UnknownAgent(name) => write!(f, "no such agent: {name}"),
            Error::UnknownModule(hash) => write!(f, "no such module: {hash}"),
            Error::BadModule(why) => write!(f, "bad module: {why}"),
            Error::BadShipFile(why) => write!(f, "bad ship file: {why}"),
            Error::BadStorageKey(why) => write!(f, "bad storage key: {why}"),
            Error::NoRecoveryKey(name) => write!(f, "{name} has no recovery key to seal a copy to"),
            Error::BadKeys(why) => write!(f, "bad keys: {why}"),
            Error::InstallRefused(why) => write!(f, "install refused: {why}"),
            Error::DataDirInUse => write!(f, "another runtime is using this data directory"),
            Error::LogTrimmed(base) => write!(f, "the log no longer holds entries up to {base}; fetch its checkpoint"),
            Error::SignInRefused => write!(f, "that sign-in code is not accepted"),
            Error::SignInLocked(millis) => write!(f, "too many wrong sign-in codes; try again in {} seconds", millis.div_ceil(1000)),
            Error::NotSignedIn => write!(f, "not signed in"),
            Error::TooMany(what) => write!(f, "this ship already has as many {what} as it may"),
            Error::OutOfStep(peer) => write!(f, "this ship and {peer} disagree about the commands between them"),
            Error::Rejected(Rejection::OutOfFuel) => write!(f, "event rejected: compute budget exhausted"),
            Error::Rejected(Rejection::Timeout) => write!(f, "event rejected: ran too long"),
            Error::Rejected(Rejection::Denied(why)) => write!(f, "event rejected: not permitted: {why}"),
            Error::Rejected(Rejection::Limit(why)) => write!(f, "event rejected: limit exceeded: {why}"),
            Error::Rejected(Rejection::Trap(why)) => write!(f, "event rejected: {why}"),
            Error::Rejected(Rejection::Refused(fault)) => write!(f, "event rejected: refused: {}: {}", fault.code, fault.message),
            Error::NotBuilt { ship, room } => write!(
                f,
                "{ship} could not be brought in: its file did not fit in the {room} bytes allowed for building it (twice max_ship_bytes), so either it is far too large for this runtime or the disk is full"
            ),
            Error::ShipTooLarge { ship, bytes, limit } => {
                write!(f, "{ship} does not fit: its file needs at least {bytes} bytes, and this runtime lets a ship's file take at most {limit} (max_ship_bytes)")
            }
            Error::File(why) => write!(f, "file: {why}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Store(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct AgentModule {
    pub pre: InstancePre<Ctx>,
    /// What the module's verified bytes held of a description when it was compiled: its
    /// `ship.api.v1` section, none, or why the section is unusable (see `api::section`). Kept so
    /// that installing a module already compiled needs no fresh read of its blob.
    pub api: Result<Option<Vec<u8>>, String>,
    /// What the module's verified bytes held of a page when it was compiled: a page that follows
    /// the rules, none, or why its `ship.page.v1` section cannot be used (see `page::found`).
    /// Only that is kept, not the page.
    pub page: Result<bool, String>,
}

struct Slot {
    ship: Option<Ship>,
    last_used: Instant,
    /// The ship was woken for a question, which runs none of the ship's upkeep: the first look
    /// through its files directory (and the batch of removals with it) is owed to the next
    /// ordinary call.
    look_owed: bool,
}

type SlotRef = Arc<Mutex<Slot>>;

pub(crate) struct Inner {
    pub engine: Engine,
    pub cfg: Config,
    /// The operator's key. Never written anywhere by the runtime, except to `storage.key`
    /// when the operator supplied none.
    storage: StorageKey,
    linker: Linker<Ctx>,
    ships_dir: PathBuf,
    blobs_dir: PathBuf,
    keys_dir: PathBuf,
    tmp_dir: PathBuf,
    /// Where ships' files are: `files/<ship>/<dir>/<n>`.
    files_dir: PathBuf,
    /// The ships whose `files/<ship>/` has been looked through for leftovers since the
    /// runtime started. Nothing else is locked while this is held.
    swept: Mutex<HashSet<String>>,
    /// Names a ship is being made or brought in under. One at a time per name, so that an
    /// import's files and a ship of that name never meet half made. Nothing else is locked
    /// while this is held.
    naming: Mutex<HashSet<String>>,
    naming_done: Condvar,
    /// Ships being exported. One export of a ship at a time, so that the stream of its files
    /// and the copy it is bound to are always from the same export. Not the ship's slot,
    /// which is let go while the files are read. Nothing else is locked while this is held.
    exporting: Mutex<HashSet<String>>,
    exporting_done: Condvar,
    /// Compiled modules, and which are being compiled now (see `Modules`). Nothing is compiled,
    /// and no blob read or written, while this is held.
    modules: Mutex<Modules>,
    /// Told whenever a module stops being compiled, for a caller waiting for that compile.
    module_loaded: Condvar,
    /// Modules' descriptions of their interfaces, built when first asked for (see `api::Cache`).
    /// Nothing is read or built while this is held.
    described: Mutex<api::Cache>,
    /// Apps' pages read from their modules (see `page::Cache`).
    pages: Mutex<page::Cache>,
    slots: Mutex<HashMap<String, SlotRef>>,
    /// Ships that are open or being opened. Its size never exceeds `max_awake`.
    ///
    /// Lock order: a slot lock may be held while taking this lock. While holding this lock,
    /// slot locks are only ever tried, never waited on.
    awake: Mutex<HashMap<String, SlotRef>>,
    /// Held while a ship's file and key are put in place together, and while a key is read, so
    /// that nothing ever sees one without the matching other. Only `identities` is locked
    /// under it.
    lifecycle: Mutex<()>,
    /// The mark of each ship that has been woken since the runtime started. A ship's mark
    /// does not change while the runtime runs, so once read it can be answered from here
    /// without waking the ship. Nothing else is locked while this is held.
    incarnations: Mutex<HashMap<String, [u8; 16]>>,
    /// The signing keys of the ships this runtime holds, kept in memory once the network has
    /// started. The network asks on every connection and every request, from places that must
    /// not wait on a disk. A ship's key does not change while the runtime runs: nothing here
    /// replaces one, and the files of a running runtime must not be swapped underneath it.
    identities: std::sync::RwLock<Option<HashMap<String, Held>>>,
    awake_changed: Condvar,
    /// For each ship, how many events have added to its logs since the runtime started. A
    /// reader waiting for new entries sleeps on `logs_changed` until this moves. Nothing else
    /// is locked while this is held.
    log_growth: Mutex<HashMap<String, u64>>,
    logs_changed: Condvar,
    /// Called with a ship's name when an event on it has left something for the network to
    /// do: commands for other ships, news of its logs, or room for more of theirs. The
    /// network sets it, to learn there is something to look at. It must not block.
    outbound_hook: std::sync::RwLock<Option<OutboundHook>>,
    /// Whether a network is running for this runtime. There is one at most: it alone carries
    /// what the ships here have waiting for other ships.
    networked: AtomicBool,
    /// What agents here last answered when another ship asked for one of their files, for a
    /// while. In memory only. Taken under a ship's slot; nothing else is locked under it.
    pub(crate) file_answers: Mutex<files::Answers>,
    /// Set by the network while it runs: ask another ship for a part of a file, and wait for
    /// the answer. The only way anything outside the network reaches another ship.
    file_hook: std::sync::RwLock<Option<FileHook>>,
    /// Per ship, until when it asks no agent about a file (see `files::resting`). In memory
    /// only; one entry per ship of this runtime at most. Taken under a ship's slot.
    pub(crate) ask_rest: Mutex<HashMap<String, Instant>>,
    /// Until when each ship rests from questions from other ships, from all and from each
    /// (see `ask::AskRests`). In memory only. Taken under a ship's slot.
    pub(crate) ask_rests: Mutex<ask::AskRests>,
    /// Set by the network while it runs: put a question to another ship and wait for the
    /// answer, for `Runtime::ask`.
    ask_hook: std::sync::RwLock<Option<AskHook>>,
    /// For tests: each question answered here, when it ended and how long it held the ship.
    #[cfg(test)]
    pub(crate) answered: Mutex<Vec<(Instant, Duration, String)>>,
    /// Whether a module is being compiled off a question's path now (`Runtime::compile_cold`).
    pub(crate) compiling: AtomicBool,
    /// For tests: how many compiles have begun; a pause the next compile takes once begun
    /// (it says so, then waits to be let go); and how many compiles to make panic.
    #[cfg(test)]
    pub(crate) compiles: AtomicU64,
    #[cfg(test)]
    pub(crate) compile_gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    #[cfg(test)]
    pub(crate) compile_panics: AtomicU64,
    /// For tests: how long waking a ship for a question takes besides opening it.
    #[cfg(test)]
    pub(crate) question_wake_delay: Mutex<Option<Duration>>,
    /// For tests: how many writes of what came of a question to make fail.
    #[cfg(test)]
    pub(crate) answer_write_failures: AtomicU64,
    /// For tests: how many tries a question's tasks have sent on the wire; and how many times
    /// one has read its question and gone on to put it (done with its ship until what came of it
    /// is written).
    #[cfg(test)]
    pub(crate) question_tries: AtomicU64,
    #[cfg(test)]
    pub(crate) question_puts: AtomicU64,
    /// For tests: how long the next event that commits keeps its ship after committing; and
    /// where to say that the next event has begun (with its ship in hand).
    #[cfg(test)]
    pub(crate) hold_after_commit: Mutex<Option<Duration>>,
    #[cfg(test)]
    pub(crate) event_started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    /// For tests, records kept as things happen: each ship woken from sleep (when, by the clock
    /// and in milliseconds since 1970, which ship, and what woke it: see `WAKE_CAUSE`); each
    /// answer to a question written (when, likewise, which ship, its number); each call stopped
    /// for time (its agent, the deadline it was given, when it was stopped); how many questions
    /// have begun waking their ship; and where to say that a call of a given agent has had its
    /// deadline set.
    #[cfg(test)]
    pub(crate) ship_wakes: Mutex<Vec<(Instant, u64, String, &'static str)>>,
    /// For tests: whether the histories above and `notes` are kept (off unless a test turns it
    /// on); the gates; the notes; how many questions have been written to a stream (counted
    /// just before the write); how many kernel decisions have been begun for questions; and
    /// ships whose inspection at network start is made to fail, how many more times.
    #[cfg(test)]
    pub(crate) recording: AtomicBool,
    #[cfg(test)]
    pub(crate) gates: Gates,
    #[cfg(test)]
    pub(crate) notes: Mutex<Vec<Note>>,
    /// For tests: how many times a question's write was entered (counted just before it is
    /// begun, not when the connection takes its bytes), so an unchanged count means none began.
    #[cfg(test)]
    pub(crate) ask_writes: AtomicU64,
    #[cfg(test)]
    pub(crate) decisions_begun: AtomicU64,
    #[cfg(test)]
    pub(crate) inspection_faults: Mutex<HashMap<String, u32>>,
    /// For tests: names in the ships' directory whose entries the listing reports as errors,
    /// every time.
    #[cfg(test)]
    pub(crate) listing_faults: Mutex<HashSet<String>>,
    #[cfg(test)]
    pub(crate) answers_written: Mutex<Vec<(Instant, u64, String, u64)>>,
    #[cfg(test)]
    pub(crate) time_stops: Mutex<Vec<(String, Instant, Instant)>>,
    #[cfg(test)]
    pub(crate) question_wakes: AtomicU64,
    #[cfg(test)]
    pub(crate) deadline_set_for: Mutex<Option<(String, std::sync::mpsc::Sender<()>)>>,
    /// For tests: the compute each question answered took, as (the kernel's first decision,
    /// all of it).
    #[cfg(test)]
    pub(crate) question_fuel: Mutex<Vec<(u64, u64)>>,
    /// For tests: what each kernel decision, and each nested read's handler, took while
    /// answering questions, in the order they ran.
    #[cfg(test)]
    pub(crate) question_parts: Mutex<Vec<u64>>,
    /// For tests: each call to `refuse`, as (agent, the call's kind, its depth, whether it was
    /// taken as a refusal).
    #[cfg(test)]
    pub(crate) refusals: Mutex<Vec<(String, i32, u32, bool)>>,
    /// For tests: each receipt an agent's receipt handler was handed, as (ship, the bytes in the
    /// guest's memory at the pointer and length the handler was called with), kept only once that
    /// call succeeded.
    #[cfg(test)]
    pub(crate) receipts_handed: Mutex<Vec<(String, Vec<u8>)>>,
    /// For tests: run commands from other ships as a runtime from before replies does, sending
    /// no reply whatever the command asked.
    #[cfg(test)]
    pub(crate) replies_unknown: AtomicBool,
    /// For tests: the watchdog made late, or held still.
    #[cfg(test)]
    pub(crate) watching: Arc<Watching>,
    /// One record per kept file's directory this runtime has kept into: whether it was looked
    /// through, its strays, its copies on their way, and whether it is retired (`kept::KeptDirs`).
    /// In memory only. Taken under a ship's slot or alone; nothing else is locked while it is held.
    pub(crate) kept_dirs: Mutex<kept::KeptDirs>,
    /// Pieces being kept after their answer was sent, at most `kept::MOST_KEEPING_AFTER`.
    pub(crate) keeping_after: std::sync::atomic::AtomicUsize,
    /// For tests: how long serving a file waits once it is allowed, before reading; how many
    /// reads (a chunk, or a batch of hashes) it has gone to make; and each question asked of
    /// an agent, when it ended and how long it took.
    #[cfg(test)]
    pub(crate) serve_delay: Mutex<Option<Duration>>,
    #[cfg(test)]
    pub(crate) served_reads: AtomicU64,
    #[cfg(test)]
    pub(crate) asked: Mutex<Vec<(Instant, Duration)>>,
    /// For tests: a batch size for reading a file's hashes in place of `LEAF_BATCH` (0 for
    /// none), and a wait after each batch.
    #[cfg(test)]
    pub(crate) hash_batch: AtomicU64,
    /// For tests: how many decisions serving has gone on to make, under the slot.
    #[cfg(test)]
    pub(crate) served_decisions: AtomicU64,
    #[cfg(test)]
    pub(crate) batch_delay: Mutex<Option<Duration>>,
    /// For tests: the kind number a file question is put to the kernel under, in place of
    /// `KIND_FILE_ASK`, to stand for a kernel that does not know the kind. 0 for none.
    #[cfg(test)]
    pub(crate) file_ask_kind: std::sync::atomic::AtomicI32,
    /// For tests: a gate the next call on a ship stops at, with the ship's slot held, once it
    /// has said so on the first channel, until the second says to go on.
    #[cfg(test)]
    pub(crate) event_gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

/// How often a question waiting for its ship looks again whether it can have it, whether its
/// time has run out, and whether its asker has given up.
const QUESTION_LOOK: Duration = Duration::from_millis(5);

/// What came of another ship's word on how much of a delivery it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Acked {
    /// It was given before the two last compared notes, and nothing is concluded from it.
    Stale,
    /// It holds less than this ship has let go of.
    Short,
    /// What it holds is done with.
    Taken,
}

/// What a look through every ship's file finds: the ships with something to be done, each
/// (ship, other ship) where the first follows logs on the second, each where the first
/// has commands the second has yet to answer, and the ships with questions waiting.
pub(crate) type WorkFound = (Vec<String>, Vec<(String, String)>, Vec<(String, String)>, Vec<String>);

/// What one look through the ships' files came to (`Runtime::ships_with_work`).
pub(crate) struct Scan {
    /// What the ships looked at have to be done.
    pub found: WorkFound,
    /// The ships looked at.
    pub inspected: Vec<String>,
    /// The ships that could not be looked at, to be looked at again.
    pub failed: Vec<String>,
    /// Some entry of the ships' directory could not be read: it is to be listed again.
    pub list_again: bool,
}

/// What came of waking a ship.
enum Woken {
    Failed(Error),
    /// For a question: its kernel is not compiled (this is its hash).
    Cold(String),
    /// For a question: the cache of compiled modules was held by another caller just then.
    Busy,
}

/// The compiled modules of a runtime, and which are being compiled now. One module is compiled
/// by one caller at a time, whoever asks (an ordinary call, `add_module`, or a compile off a
/// question's path): the others wait for it (ordinary callers) or go without (questions, and
/// the compile off their path). A blob read and verified that fails to compile is remembered
/// with why, and not compiled again by an ordinary call or a question for the runtime's life
/// (an explicit `add_module` of those bytes tries again); the cache is never emptied.
#[derive(Default)]
struct Modules {
    compiled: HashMap<String, Arc<AgentModule>>,
    loading: HashSet<String>,
    failed: HashMap<String, String>,
}

/// One caller's mark that it is compiling a module. However the caller ends (a result, an
/// error, or a panic), the mark goes and everyone waiting is told.
struct Loading<'a> {
    inner: &'a Inner,
    hash: String,
}

impl Loading<'_> {
    fn done(self, module: Arc<AgentModule>) {
        lock(&self.inner.modules).compiled.entry(self.hash.clone()).or_insert(module);
    }

    fn failed(self, why: &str) {
        lock(&self.inner.modules).failed.insert(self.hash.clone(), why.to_string());
    }
}

impl Drop for Loading<'_> {
    fn drop(&mut self) {
        lock(&self.inner.modules).loading.remove(&self.hash);
        self.inner.module_loaded.notify_all();
    }
}

/// Called with a ship's name when it has something for the network: see `Ready`.
type OutboundHook = Arc<dyn Fn(&str, Ready) + Send + Sync>;

/// What a ship has for the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ready {
    /// Something waiting to go to other ships.
    Outbound,
    /// That, and maybe events queued that nothing is about to run.
    Work,
    /// New questions to put to other ships.
    Asks,
    /// The question with this number, on this copy of the ship, was dropped (and the drop has
    /// committed).
    Dropped([u8; 16], u64),
}

/// Put a question to another ship, and wait for its answer. The network sets it.
pub(crate) type AskHook = Arc<dyn Fn(ask::Question) -> Result<Vec<u8>, AskError> + Send + Sync>;

/// Ask, from the first ship (one here), the second for something about a file, and wait for its
/// reply. The network sets it.
pub(crate) type FileHook = Arc<dyn Fn(&str, &str, ship_proto::PeerRequest) -> Result<ship_proto::PeerReply, net::FileAskError> + Send + Sync>;

pub struct Runtime {
    inner: Arc<Inner>,
    watchdog: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    /// Holds an exclusive lock on the data directory for as long as the runtime lives.
    _dir_lock: fs::File,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(watchdog) = self.watchdog.take() {
            let _ = watchdog.join();
        }
    }
}

/// Two runtimes on one directory would each trust their own in-memory accounting, so refuse.
fn lock_data_dir(data_dir: &Path) -> Result<fs::File, Error> {
    let file = fs::OpenOptions::new().create(true).truncate(false).write(true).open(data_dir.join("runtime.lock"))?;
    // flock belongs to this open file. Unlike fcntl locks, it is not released when some other
    // descriptor for the same file is closed, which untrusted input could otherwise arrange.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        return Err(if err.kind() == io::ErrorKind::WouldBlock { Error::DataDirInUse } else { err.into() });
    }
    Ok(file)
}

/// The longest part of `path` that exists, through every link, and the parts after it as
/// written.
fn existing_part(path: &Path) -> io::Result<(PathBuf, Vec<std::ffi::OsString>)> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(real) => {
                rest.reverse();
                return Ok((real, rest));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match (existing.parent(), existing.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name.to_os_string());
                    existing = parent;
                }
                // `..` at the end has no file name: kept as a part, and refused by the caller.
                (Some(parent), None) => {
                    rest.push("..".into());
                    existing = parent;
                }
                _ => return Err(e),
            },
            Err(e) => return Err(e),
        }
    }
}

/// Remove what a runtime that ended without cleaning up left in `tmp/`: the regular files and
/// symbolic links directly inside it. Called only with the data directory's lock held, so that
/// nothing in it belongs to a runtime still running, and only once the storage key has been
/// checked. `tmp/` is the runtime's own: nothing an operator names may be kept in it (`serve`
/// refuses such paths, and `export_ship` refuses it as a destination).
///
/// If `tmp` is not itself a directory (a symbolic link to one, for instance, which could point
/// at `ships/`), nothing is removed. That is checked by name and the entries are then removed by
/// name, so someone who can swap directories inside the data directory while a runtime opens
/// could still steer it; whoever can do that can already change any ship's files there.
///
/// A link is removed as a link, never followed, so nothing outside the directory is touched.
/// A scratch name may be a second name of a ship's file, since a ship is put in place by a hard
/// link: removing the name leaves the ship's own. Directories, and anything else that is not a
/// file or a link, are left as they are; nothing here makes them. A removal that fails, or a
/// listing that cannot be read, is passed over: the runtime opens all the same, and what is left
/// stays until a later start removes it. A leftover costs only room: every scratch file is made
/// with `create_new` (by `store::create` and by `store_blob`) or replaced by a rename, so none is
/// ever written through. The one way a leftover can get in a
/// new call's way is a scratch name used again (`Scratch` names hold the process id, which the
/// system can give again): the call then fails rather than build on what was left
/// (`store::create` saying the ship exists, which it may not).
fn clear_scratch(tmp_dir: &Path) {
    if !fs::symlink_metadata(tmp_dir).is_ok_and(|facts| facts.file_type().is_dir()) {
        return;
    }
    let Ok(entries) = fs::read_dir(tmp_dir) else { return };
    for entry in entries.flatten() {
        // The type of the entry itself: a link is not followed to learn it.
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_file() || kind.is_symlink() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Make a newly created or renamed entry in `dir` survive a power cut. Syncing a file's
/// contents does not by itself make its name durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// How much of an oversized event is kept in the audit log.
const OVERSIZED_AUDIT_BYTES: usize = 256;

/// Open an untrusted path for reading. Never follows a symlink, never blocks on a pipe, and
/// accepts only a regular file, so the caller cannot be pointed at a device or an endless stream.
fn open_regular(path: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(file)
}

/// Rewrite a module so that every bulk memory or table operation is preceded by an empty loop.
///
/// The engine checks fuel and the deadline at function entries and loop headers only. A bulk
/// operation can move the whole memory in one instruction, and code that runs many of them
/// without a loop or a call in between (straight-line, or while returning from deep recursion)
/// would otherwise run unchecked. An empty loop is a loop header, so it forces a check, and it
/// leaves the operand stack untouched.
fn add_bulk_checks(wasm: &[u8]) -> Result<Vec<u8>, wasmparser::BinaryReaderError> {
    use wasm_encoder::{CodeSection, RawSection};
    use wasmparser::{Operator, Payload};
    const EMPTY_LOOP: [u8; 3] = [0x03, 0x40, 0x0b];

    let mut out = wasm_encoder::Module::new();
    let mut code: Option<CodeSection> = None;
    for payload in wasmparser::Parser::new(0).parse_all(wasm) {
        match payload? {
            Payload::CodeSectionStart { .. } => code = Some(CodeSection::new()),
            Payload::CodeSectionEntry(body) => {
                let range = body.range();
                let (mut ops, mut rewritten, mut copied) = (body.get_operators_reader()?, Vec::new(), range.start);
                while !ops.eof() {
                    let (op, offset) = ops.read_with_offset()?;
                    if matches!(
                        op,
                        Operator::MemoryFill { .. }
                            | Operator::MemoryCopy { .. }
                            | Operator::MemoryInit { .. }
                            | Operator::TableFill { .. }
                            | Operator::TableCopy { .. }
                            | Operator::TableInit { .. }
                    ) {
                        rewritten.extend_from_slice(&wasm[copied..offset]);
                        rewritten.extend_from_slice(&EMPTY_LOOP);
                        copied = offset;
                    }
                }
                rewritten.extend_from_slice(&wasm[copied..range.end]);
                code.get_or_insert_with(CodeSection::new).raw(&rewritten);
            }
            other => {
                if let Some(code) = code.take() {
                    out.section(&code);
                }
                if let Some((id, range)) = other.as_section() {
                    out.section(&RawSection { id, data: &wasm[range] });
                }
            }
        }
    }
    Ok(out.finish())
}

/// What is held in memory for a ship, for the network: its key, and for a moon its
/// parent's word for that key.
struct Held {
    key: Arc<SigningKey>,
    proof: Option<moon::Proof>,
}

fn canonical_ship(name: &str) -> Result<String, Error> {
    let bare = name.strip_prefix('~').unwrap_or(name);
    let ok = !bare.is_empty()
        && bare.len() <= 64
        && bare.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        && !bare.starts_with('-')
        && !bare.ends_with('-');
    if ok { Ok(bare.to_string()) } else { Err(Error::InvalidName(name.to_string())) }
}

fn check_agent_name(name: &str) -> Result<(), Error> {
    // The rule is `ship_proto::is_agent_name`, shared with the client generator.
    if ship_proto::is_agent_name(name) { Ok(()) } else { Err(Error::InvalidName(name.to_string())) }
}

fn require_exports(module: &AgentModule, names: &[&str]) -> Result<(), Error> {
    for name in names {
        if module.pre.module().get_export(name).and_then(|export| export.func().cloned()).is_none() {
            return Err(Error::BadModule(format!("missing exported function `{name}`")));
        }
    }
    Ok(())
}

fn check_hash(hash: &str) -> Result<(), Error> {
    let ok = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok { Ok(()) } else { Err(Error::BadModule(format!("{hash:?} is not a module hash"))) }
}

/// The runtime's own rules for what may be called, whatever a ship's kernel says. The name
/// `kernel` is where the kernel keeps its keys, so nothing else may ever run under it.
pub(crate) fn check_target(agent: &str, interface: &str) -> Result<(), Error> {
    check_agent_name(agent)?;
    if agent == "kernel" || !store::interface_ok(interface) {
        return Err(Error::InvalidName(format!("{agent} {interface}")));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The labels that go in front of a message before it is signed, one per kind of message, so
/// that a signature made for one kind can never be passed off as another.
pub(crate) const ENTRY_DOMAIN: &[u8] = b"ship.v1.entry\n";
pub(crate) const CHECKPOINT_DOMAIN: &[u8] = b"ship.v1.checkpoint\n";

/// The bytes a signature covers: the label for the kind of message, then the message.
pub(crate) fn signed_bytes(domain: &[u8], body: &[u8]) -> Vec<u8> {
    [domain, body].concat()
}

/// Checks a run of log entries one at a time: each must be signed by the ship's key, belong to
/// the expected log, and follow directly on from the one before.
pub(crate) struct ChainCheck<'a> {
    key: &'a VerifyingKey,
    ship: &'a str,
    pub agent: String,
    pub log: String,
    last: Last,
}

/// How far a chain check has got.
enum Last {
    /// Nothing accepted yet, so the next must be entry 1.
    Start,
    /// The entry already accepted, as (number, hash).
    Entry(u64, [u8; 32]),
    /// The entries up to this number have been dropped, so the next one's link back to them
    /// cannot be checked. Its signature and number still are.
    Dropped(u64),
}

impl<'a> ChainCheck<'a> {
    /// `after` is the last entry the caller already trusts, or `None` to start from entry 1.
    pub fn new(key: &'a VerifyingKey, ship: &'a str, agent: &str, log: &str, after: Option<(u64, [u8; 32])>) -> Self {
        let last = after.map_or(Last::Start, |(seq, hash)| Last::Entry(seq, hash));
        ChainCheck { key, ship, agent: agent.to_string(), log: log.to_string(), last }
    }

    /// For a log whose entries up to `base` have been dropped: the next must be `base + 1`.
    pub fn resuming(key: &'a VerifyingKey, ship: &'a str, agent: &str, log: &str, base: u64) -> Self {
        ChainCheck { key, ship, agent: agent.to_string(), log: log.to_string(), last: Last::Dropped(base) }
    }

    /// The last entry accepted, if any has been.
    fn position(&self) -> Option<Position> {
        match self.last {
            Last::Entry(seq, hash) => Some((seq, hash)),
            Last::Start | Last::Dropped(_) => None,
        }
    }

    /// Accept the next entry, returning its number, its hash, and the size of its payload.
    pub fn accept(&mut self, body: &[u8], signature: &[u8]) -> Result<(u64, [u8; 32], usize), String> {
        let signature = Signature::from_slice(signature).map_err(|_| "an entry's signature is malformed")?;
        // Checked over the bytes as stored, never over a re-encoding of them.
        self.key.verify(&signed_bytes(ENTRY_DOMAIN, body), &signature).map_err(|_| "an entry is not signed by this ship's key")?;
        let entry = EntryBody::decode(body).map_err(|_| "an entry cannot be decoded")?;
        if entry.ship != self.ship || entry.agent != self.agent || entry.log != self.log {
            return Err("an entry belongs to a different log".into());
        }
        let follows_on = match &self.last {
            Last::Entry(seq, hash) => seq.checked_add(1) == Some(entry.seq) && entry.prev == hash,
            Last::Start => entry.seq == 1 && entry.prev.is_empty(),
            Last::Dropped(base) => base.checked_add(1) == Some(entry.seq) && entry.prev.len() == 32,
        };
        if !follows_on {
            return Err(format!("entry {} does not follow on from the one before it", entry.seq));
        }
        let hash = sha256(body);
        self.last = Last::Entry(entry.seq, hash);
        Ok((entry.seq, hash, entry.payload.len()))
    }
}

/// Where a reader has got to in a log: the number and hash of the last entry it accepted.
pub type Position = (u64, [u8; 32]);

/// Check entries read from a ship's log, as a client or another ship would. Each must be signed
/// by `public_key`, belong to that log, and carry on directly from `after`: the last entry the
/// reader already accepted, or `None` if it has none and these must start at entry 1. Returns
/// the reader's new position.
///
/// This proves the entries are genuine and that none is missing between them. It cannot show
/// that these are all the entries there are; for that the reader needs the log's current end
/// from somewhere it trusts.
pub fn verify_log(
    public_key: &[u8; 32],
    ship: &str,
    agent: &str,
    log: &str,
    after: Option<Position>,
    entries: &[SignedEntry],
) -> Result<Option<Position>, String> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| "not a valid public key")?;
    let ship = canonical_ship(ship).map_err(|e| e.to_string())?;
    let mut chain = ChainCheck::new(&key, &ship, agent, log, after);
    entries.iter().try_for_each(|entry| chain.accept(&entry.body, &entry.signature).map(drop))?;
    Ok(chain.position())
}

/// Check a checkpoint read from a ship's log, as a client or another ship would. It must be
/// signed by `public_key` and belong to that log. Returns the position it stands for and the
/// state as of that position. The reader replaces what it holds with the state, and carries on
/// by asking for the entries after that position and checking them with `verify_log`.
///
/// Like `verify_log`, this shows the checkpoint is genuine, not that it is the newest one.
pub fn verify_checkpoint(
    public_key: &[u8; 32],
    ship: &str,
    agent: &str,
    log: &str,
    checkpoint: &SignedCheckpoint,
) -> Result<(Position, Vec<u8>), String> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| "not a valid public key")?;
    let ship = canonical_ship(ship).map_err(|e| e.to_string())?;
    let signature = Signature::from_slice(&checkpoint.signature).map_err(|_| "the checkpoint's signature is malformed")?;
    // Checked over the bytes as stored, never over a re-encoding of them.
    key.verify(&signed_bytes(CHECKPOINT_DOMAIN, &checkpoint.body), &signature)
        .map_err(|_| "the checkpoint is not signed by this ship's key")?;
    let body = CheckpointBody::decode(&*checkpoint.body).map_err(|_| "the checkpoint cannot be decoded")?;
    if body.ship != ship || body.agent != agent || body.log != log {
        return Err("the checkpoint belongs to a different log".into());
    }
    let hash = <[u8; 32]>::try_from(body.hash).map_err(|_| "the checkpoint names no entry")?;
    if body.seq == 0 {
        return Err("the checkpoint names no entry".into());
    }
    Ok(((body.seq, hash), body.state))
}

/// Labels for the two kinds of secret a ship hashes, so that a device's token can never be
/// offered as a sign-in code or the other way round.
const SIGNIN_DOMAIN: &[u8] = b"ship.v1.signin\n";
const DEVICE_DOMAIN: &[u8] = b"ship.v1.device\n";

/// What the ship stores in place of a secret. The secrets are long and random, so a plain
/// hash is enough: there is nothing to guess that a slow hash would slow down.
fn secret_hash(domain: &[u8], secret: &str) -> [u8; 32] {
    sha256(&[domain, secret.as_bytes()].concat())
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An access code as its owner sees it: 100 random bits as twenty letters and digits in four
/// groups, from an alphabet with no pairs that look alike (no i, l, o, or u).
fn access_code(random: &[u8; 13]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let bits = random.iter().fold(0u128, |all, byte| (all << 8) | *byte as u128);
    let letters: Vec<u8> = (0..20).map(|i| ALPHABET[((bits >> (99 - 5 * (i + 1) + 1)) & 31) as usize]).collect();
    letters.chunks(5).map(|group| String::from_utf8_lossy(group).into_owned()).collect::<Vec<_>>().join("-")
}

/// A sign-in code as typed, without the dashes, spaces, and capitals people add.
fn normal_code(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(char::to_lowercase).collect()
}

/// A device's label, made safe to store and show: no control characters, not too long, not empty.
fn clean_label(label: &str) -> String {
    let mut clean: String = label.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string();
    while clean.len() > store::MAX_LABEL_BYTES {
        clean.pop();
    }
    if clean.is_empty() { "device".to_string() } else { clean }
}

/// Read a ship's signing key from its key file: a regular file, holding the key encrypted
/// under the storage key and bound to the ship's name.
fn load_key(path: &Path, storage: &StorageKey, ship: &str) -> Result<SigningKey, Error> {
    let bad = || Error::BadShipFile(format!("{}: not this ship's key under this runtime's storage key", path.display()));
    let mut file = Vec::new();
    open_regular(path).map_err(|_| bad())?.take(seal::SIGNING_KEY_FILE_BYTES as u64 + 1).read_to_end(&mut file)?;
    seal::open_signing_key(storage, ship, &file).map(|seed| SigningKey::from_bytes(&seed)).ok_or_else(bad)
}

/// Put a ship's signing key at `path`, encrypted, replacing whatever is there.
fn write_key(path: &Path, storage: &StorageKey, ship: &str, key: &SigningKey) -> io::Result<()> {
    write_private(path, &seal::wrap_signing_key(storage, ship, &key.to_bytes(), random_bytes::<12>()?))
}

/// Put a file that only its owner may read at `path`, replacing whatever is there. It is
/// written to a new file and then renamed into place, so what it holds is never in a file with
/// looser permissions, is never half written under its real name, and an existing symlink at
/// `path` is replaced rather than followed.
fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let scratch = Scratch::new(dir);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&scratch.0)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(&scratch.0, path)?;
    sync_dir(dir)
}

/// What a master ticket gives for the ship of this name.
fn wallet_of(ticket: &str, name: &str) -> Result<Wallet, Error> {
    if urbit_id::ob::ticket_bytes(ticket).is_none() {
        return Err(Error::BadKeys("not a master ticket".into()));
    }
    Wallet::from_ticket(ticket, name).ok_or_else(|| Error::BadKeys(format!("{name} is not the name of a galaxy, star or planet")))
}

/// The storage key kept in a data directory for a runtime that was given none. Sixty-four
/// hexadecimal digits, so it can be moved to wherever the operator keeps secrets and handed
/// back through `Config::storage_key`.
///
/// One is made only for a directory that is new. A directory that has been used was used
/// under some key, and a new one would open none of its ships.
fn kept_storage_key(path: &Path, used: bool) -> Result<StorageKey, Error> {
    let bad = || Error::BadStorageKey(format!("{} does not hold a storage key", path.display()));
    match open_regular(path) {
        Ok(file) => {
            StorageKey::from_hex(&short_text(file).ok_or_else(bad)?).ok_or_else(bad)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && !used => {
            let key = random_bytes::<32>()?;
            write_private(path, format!("{}\n", hex(&key)).as_bytes())?;
            Ok(StorageKey::new(key))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Err(Error::BadStorageKey(format!("{} is missing, and this data directory was made with a storage key", path.display())))
        }
        Err(_) => Err(bad()),
    }
}

/// All of a small text file, or nothing if there is more of it than a key takes.
fn short_text(file: fs::File) -> Option<String> {
    const MOST: usize = 256;
    let mut written = String::new();
    file.take(MOST as u64 + 1).read_to_string(&mut written).ok()?;
    (written.len() <= MOST).then_some(written)
}

/// Whether anything is in a directory.
fn holds_files(dir: &Path) -> io::Result<bool> {
    Ok(fs::read_dir(dir)?.next().is_some())
}

/// Make sure a storage key is the one a data directory was made with, by what the directory
/// keeps to tell it by. A new directory is given that now.
///
/// Without this a runtime started with the wrong key would start, find that it could open
/// none of its ships, and make new ones under a second key beside them.
fn check_storage_key(path: &Path, storage: &StorageKey, used: bool) -> Result<(), Error> {
    let expected = hex(&seal::storage_check(storage));
    let wrong = || Error::BadStorageKey("not the storage key this data directory was made with".into());
    match open_regular(path) {
        Ok(file) => {
            if short_text(file).ok_or_else(wrong)?.trim_end() == expected { Ok(()) } else { Err(wrong()) }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && !used => Ok(write_private(path, format!("{expected}\n").as_bytes())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Err(Error::BadStorageKey(format!("{} is missing, so there is nothing to tell this data directory's storage key by", path.display())))
        }
        Err(_) => Err(wrong()),
    }
}

/// Whether a ship's file is there. An error looking is an error, never "not there".
fn ship_present(path: &Path) -> Result<bool, Error> {
    if files::seams::hit("ship-lookup") {
        return Err(Error::Io(io::Error::other("failure injected at ship-lookup")));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A directory removed, with everything in it, unless it is let go first.
struct Cleared(Option<PathBuf>);

impl Drop for Cleared {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// A name held in one of the sets of names something is being done to, until dropped. See
/// `Inner::naming` and `Inner::exporting`.
struct Naming<'a> {
    held: &'a Mutex<HashSet<String>>,
    done: &'a Condvar,
    name: String,
}

impl<'a> Naming<'a> {
    /// Hold `name` in `held`, waiting for whoever holds it now.
    fn take(held: &'a Mutex<HashSet<String>>, done: &'a Condvar, name: &str) -> Naming<'a> {
        let mut busy = lock(held);
        while busy.contains(name) {
            busy = done.wait(busy).unwrap_or_else(PoisonError::into_inner);
        }
        busy.insert(name.to_string());
        Naming { held, done, name: name.to_string() }
    }
}

impl Drop for Naming<'_> {
    fn drop(&mut self) {
        lock(self.held).remove(&self.name);
        self.done.notify_all();
    }
}

/// A scratch file that no other call can share, removed (with any SQLite side files) on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(dir: &Path) -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Scratch(dir.join(format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut path = self.0.clone().into_os_string();
            path.push(suffix);
            let _ = fs::remove_file(path);
        }
    }
}

impl Runtime {
    pub fn open(data_dir: impl AsRef<Path>, mut cfg: Config) -> Result<Runtime, Error> {
        let data_dir = data_dir.as_ref();
        let (ships_dir, blobs_dir, tmp_dir) = (data_dir.join("ships"), data_dir.join("blobs"), data_dir.join("tmp"));
        let (keys_dir, files_dir) = (data_dir.join("keys"), data_dir.join("files"));
        // The data directory and any of its ancestors that are not there yet are made below;
        // each name made is then synced into the directory it is in.
        let mut made = Vec::new();
        let mut missing = data_dir;
        while !missing.exists() {
            made.push(missing.to_path_buf());
            let Some(parent) = missing.parent() else { break };
            missing = parent;
        }
        for dir in [&ships_dir, &blobs_dir, &keys_dir, &tmp_dir, &files_dir] {
            fs::create_dir_all(dir)?;
        }
        // The data directory's own name is synced into its parent on every start, whether or
        // not this start made it: one that is there may have been made by a start whose sync
        // failed. Ancestors above that are synced only when this start made them; a deeper
        // ancestor whose making was cut off before its sync is the operator's to make durable.
        let parent_of = |dir: &Path| dir.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
        for dir in made.iter().rev().filter(|dir| dir.as_path() != data_dir) {
            sync_dir(&parent_of(dir))?;
        }
        let parent = parent_of(data_dir);
        sync_dir(&parent)?;
        files::seams::synced(&parent);
        // The names of the directories within it, `files/` among them, are durable before
        // anything is put in them: synced every time, since one that is there may have been
        // made by an earlier start whose sync failed.
        if files::seams::hit("open-sync") {
            return Err(Error::Io(io::Error::other("failure injected at open-sync")));
        }
        sync_dir(data_dir)?;
        files::seams::synced(&data_dir.join("files"));
        cfg.max_awake = cfg.max_awake.max(1);
        // Held to what any ship's file, an export of it and the wire can carry; import checks
        // what was kept under earlier settings against these same ceilings.
        cfg.max_receipt_reply_bytes = cfg.max_receipt_reply_bytes.min(store::MOST_RECEIPT_REPLY_BYTES);
        cfg.max_ask_bytes = cfg.max_ask_bytes.min(store::MOST_ASK_BYTES);
        cfg.max_answer_bytes = cfg.max_answer_bytes.min(store::MOST_ANSWER_BYTES);
        cfg.max_api_bytes = cfg.max_api_bytes.min(api::MOST_API_BYTES);
        cfg.max_page_bytes = cfg.max_page_bytes.min(cfg.max_module_bytes);
        let dir_lock = lock_data_dir(data_dir)?;
        // Taken out of the configuration, which is kept and can be read back and printed.
        let check = data_dir.join("storage.check");
        // A directory has been used once it holds a ship, or a ship's key, or the means to
        // tell its storage key by.
        let used = check.symlink_metadata().is_ok() || holds_files(&ships_dir)? || holds_files(&keys_dir)?;
        let storage = match cfg.storage_key.take() {
            Some(key) => key,
            None => kept_storage_key(&data_dir.join("storage.key"), used)?,
        };
        check_storage_key(&check, &storage, used)?;
        // Only now: with the lock held, no other runtime has this directory, so whatever is in
        // `tmp/` was left by one that is gone; and with the storage key checked, a start that is
        // refused (the wrong key, another runtime's directory) has removed nothing.
        clear_scratch(&tmp_dir);

        let mut wasm_cfg = wasmtime::Config::new();
        wasm_cfg.consume_fuel(true);
        wasm_cfg.epoch_interruption(true);
        wasm_cfg.max_wasm_stack(WASM_STACK_BYTES);
        let engine = Engine::new(&wasm_cfg).map_err(|e| Error::BadModule(format!("{e:#}")))?;
        let linker = host::linker(&engine).map_err(|e| Error::BadModule(format!("{e:#}")))?;

        let stop = Arc::new(AtomicBool::new(false));
        #[cfg(test)]
        let watching = Arc::new(Watching::default());
        let watchdog = {
            let (engine, stop) = (engine.clone(), stop.clone());
            #[cfg(test)]
            let watched = watching.clone();
            std::thread::spawn(move || {
                watch_the_clock(
                    &engine,
                    &stop,
                    #[cfg(test)]
                    &watched,
                )
            })
        };

        Ok(Runtime {
            watchdog: Some(watchdog),
            stop,
            _dir_lock: dir_lock,
            inner: Arc::new(Inner {
                engine,
                cfg,
                storage,
                linker,
                ships_dir,
                blobs_dir,
                keys_dir,
                tmp_dir,
                files_dir,
                swept: Mutex::new(HashSet::new()),
                naming: Mutex::new(HashSet::new()),
                naming_done: Condvar::new(),
                exporting: Mutex::new(HashSet::new()),
                exporting_done: Condvar::new(),
                modules: Mutex::new(Modules::default()),
                described: Mutex::new(api::Cache::default()),
                pages: Mutex::new(page::Cache::default()),
                module_loaded: Condvar::new(),
                slots: Mutex::new(HashMap::new()),
                awake: Mutex::new(HashMap::new()),
                lifecycle: Mutex::new(()),
                incarnations: Mutex::new(HashMap::new()),
                identities: std::sync::RwLock::new(None),
                awake_changed: Condvar::new(),
                log_growth: Mutex::new(HashMap::new()),
                logs_changed: Condvar::new(),
                outbound_hook: std::sync::RwLock::new(None),
                networked: AtomicBool::new(false),
                file_answers: Mutex::new(files::Answers::default()),
                file_hook: std::sync::RwLock::new(None),
                ask_rest: Mutex::new(HashMap::new()),
                ask_rests: Mutex::new(ask::AskRests::default()),
                ask_hook: std::sync::RwLock::new(None),
                #[cfg(test)]
                answered: Mutex::new(Vec::new()),
                #[cfg(test)]
                replies_unknown: AtomicBool::new(false),
                compiling: AtomicBool::new(false),
                #[cfg(test)]
                compiles: AtomicU64::new(0),
                #[cfg(test)]
                compile_gate: Mutex::new(None),
                #[cfg(test)]
                compile_panics: AtomicU64::new(0),
                #[cfg(test)]
                question_wake_delay: Mutex::new(None),
                #[cfg(test)]
                answer_write_failures: AtomicU64::new(0),
                #[cfg(test)]
                question_tries: AtomicU64::new(0),
                #[cfg(test)]
                question_puts: AtomicU64::new(0),
                #[cfg(test)]
                hold_after_commit: Mutex::new(None),
                #[cfg(test)]
                event_started: Mutex::new(None),
                #[cfg(test)]
                ship_wakes: Mutex::new(Vec::new()),
                #[cfg(test)]
                recording: AtomicBool::new(false),
                #[cfg(test)]
                gates: Gates::default(),
                #[cfg(test)]
                notes: Mutex::new(Vec::new()),
                #[cfg(test)]
                ask_writes: AtomicU64::new(0),
                #[cfg(test)]
                decisions_begun: AtomicU64::new(0),
                #[cfg(test)]
                inspection_faults: Mutex::new(HashMap::new()),
                #[cfg(test)]
                listing_faults: Mutex::new(HashSet::new()),
                #[cfg(test)]
                answers_written: Mutex::new(Vec::new()),
                #[cfg(test)]
                time_stops: Mutex::new(Vec::new()),
                #[cfg(test)]
                question_wakes: AtomicU64::new(0),
                #[cfg(test)]
                deadline_set_for: Mutex::new(None),
                #[cfg(test)]
                watching,
                #[cfg(test)]
                question_fuel: Mutex::new(Vec::new()),
                #[cfg(test)]
                question_parts: Mutex::new(Vec::new()),
                #[cfg(test)]
                refusals: Mutex::new(Vec::new()),
                #[cfg(test)]
                receipts_handed: Mutex::new(Vec::new()),
                kept_dirs: Mutex::new(kept::KeptDirs::default()),
                keeping_after: std::sync::atomic::AtomicUsize::new(0),
                #[cfg(test)]
                serve_delay: Mutex::new(None),
                #[cfg(test)]
                served_reads: AtomicU64::new(0),
                #[cfg(test)]
                asked: Mutex::new(Vec::new()),
                #[cfg(test)]
                hash_batch: AtomicU64::new(0),
                #[cfg(test)]
                served_decisions: AtomicU64::new(0),
                #[cfg(test)]
                batch_delay: Mutex::new(None),
                #[cfg(test)]
                file_ask_kind: std::sync::atomic::AtomicI32::new(0),
                #[cfg(test)]
                event_gate: Mutex::new(None),
            }),
        })
    }

    /// Store a module by content hash and compile it. Ships that install it share the compiled code.
    ///
    /// Compiled and stored with the cache let go, under the module's own loading mark, so that
    /// another call's module, and every question, is not held up meanwhile; a call for the same
    /// module waits for this one instead of compiling it again.
    pub fn add_module(&self, wasm: &[u8]) -> Result<String, Error> {
        if wasm.len() > self.inner.cfg.max_module_bytes {
            return Err(Error::BadModule("module is larger than this runtime allows".into()));
        }
        let hash = sha256_hex(wasm);
        let inner = &self.inner;
        let Some(loading) = inner.claim(&hash, true)? else { return Ok(hash) };
        let compiled = inner.compile(wasm)?;
        inner.store_blob(&hash, wasm)?;
        loading.done(Arc::new(compiled));
        Ok(hash)
    }

    /// Create a ship whose policy is the kernel module with the given hash, with a key made
    /// up for it. This is for trying things out: the ship is nobody's planet. A real one is
    /// made from its master ticket or its keyfile.
    pub fn create_ship(&self, name: &str, kernel_hash: &str) -> Result<(), Error> {
        self.create_ship_keyed(name, kernel_hash, &random_bytes::<32>()?, None, None)
    }

    /// Create the ship of a planet, star or galaxy from its master ticket, as Urbit's wallet
    /// derives it: the ship runs with the networking keys the ticket gives for `revision`
    /// (nought until the keys have been replaced), and copies of it are sealed so that the
    /// ticket opens them.
    ///
    /// The ticket is used here and not kept. Working the keys out of it takes half a
    /// gigabyte of memory and a good part of a second, by design: that is what makes a
    /// ticket short enough to write down hard to guess.
    pub fn create_ship_from_ticket(&self, name: &str, kernel_hash: &str, ticket: &str, revision: u32) -> Result<(), Error> {
        let name = canonical_ship(name)?;
        if self.inner.ship_path(&name).exists() {
            return Err(Error::ShipExists(name));
        }
        let wallet = wallet_of(ticket, &name)?;
        let recovery = seal::recovery_public(&wallet.backup_code());
        self.create_ship_keyed(&name, kernel_hash, &wallet.network_keys(revision).auth, Some(recovery), None)
    }

    /// Create a ship from its keyfile, which names the ship and holds its networking keys
    /// and nothing else. This is how a ship is started by someone who is not given its
    /// master ticket. Returns the ship's name.
    ///
    /// Copies of a ship made this way cannot be sealed until it is given a recovery key
    /// (`set_recovery_key`), since that comes from the ticket and is not in a keyfile.
    ///
    /// A moon is started the same way, from the keyfile its parent made for it
    /// (`moon_keyfile`), which carries the parent's word for the moon's key.
    pub fn create_ship_from_keyfile(&self, kernel_hash: &str, keyfile: &str) -> Result<String, Error> {
        let keyfile = Keyfile::parse(keyfile).ok_or_else(|| Error::BadKeys("not a keyfile".into()))?;
        let name = canonical_ship(&urbit_id::ob::any_name(keyfile.ship))?;
        let seed = keyfile.keys.auth;
        let proof = match (keyfile.ship >= urbit_id::ob::FIRST_MOON, keyfile.signed) {
            (true, Some(signed)) => Some(moon::Proof { revision: keyfile.revision, signed }),
            (true, None) => return Err(Error::BadKeys(format!("{name} is a moon, and its keyfile does not carry its parent's word for its key"))),
            (false, Some(_)) => return Err(Error::BadKeys(format!("{name} is not a moon, and its keyfile is signed as one"))),
            (false, None) => None,
        };
        self.create_ship_keyed(&name, kernel_hash, &seed, None, proof)?;
        Ok(name)
    }

    /// Make a moon of one of this runtime's ships: new keys for it, and the parent's word
    /// that they are the moon's, together as a keyfile. The moon is started from that
    /// keyfile, on this runtime or any other (`create_ship_from_keyfile`), and needs
    /// nothing more from its parent.
    ///
    /// `revision` counts the keys this moon has been given, from one. To replace a moon's
    /// keys, make it a keyfile with a higher revision: ships that have seen the later one
    /// refuse the earlier. The parent keeps no list of its moons, so the count is the
    /// caller's to keep.
    pub fn moon_keyfile(&self, parent: &str, moon: &str, revision: u32) -> Result<String, Error> {
        let parent = canonical_ship(parent)?;
        let moon = canonical_ship(moon)?;
        let number = urbit_id::ob::moon_number(&moon).ok_or_else(|| Error::BadKeys(format!("{moon} is not the name of a moon")))?;
        let owner = urbit_id::ob::ship_name(urbit_id::ob::moon_parent(number));
        if owner.trim_start_matches('~') != parent {
            return Err(Error::BadKeys(format!("{moon} is a moon of {owner}, not of {parent}")));
        }
        if revision == 0 {
            return Err(Error::BadKeys("a moon's keys are counted from one".into()));
        }
        if !self.inner.ship_path(&parent).exists() {
            return Err(Error::UnknownShip(parent));
        }
        let signer = self.inner.load_key(&parent)?;
        let keys = NetworkKeys { auth: random_bytes::<32>()?, crypt: random_bytes::<32>()? };
        let proof = moon::vouch(&signer, number, revision, &keys.auth_public());
        Ok(Keyfile { ship: number, revision, keys, signed: Some(proof.signed) }.write())
    }

    /// The keyfile for a ship's networking keys, for starting it somewhere that is not given
    /// its master ticket.
    pub fn keyfile(name: &str, revision: u32, keys: &NetworkKeys) -> Result<String, Error> {
        let name = canonical_ship(name)?;
        let ship = urbit_id::ob::ship_number(&name).ok_or_else(|| Error::BadKeys(format!("{name} is not the name of a galaxy, star or planet")))?;
        Ok(Keyfile { ship: ship.into(), revision, keys: keys.clone(), signed: None }.write())
    }

    /// Create a ship that proves who it is with the key pair `seed` gives, the key Urbit ID
    /// calls its authentication key. Urbit ID also lists an encryption key for each ship.
    /// It is not used here and not kept: traffic between ships is encrypted under keys made
    /// afresh for each connection.
    fn create_ship_keyed(&self, name: &str, kernel_hash: &str, seed: &[u8; 32], recovery: Option<[u8; 32]>, proof: Option<moon::Proof>) -> Result<(), Error> {
        let name = canonical_ship(name)?;
        self.inner.kernel(kernel_hash)?;
        let _naming = self.inner.naming(&name);
        if self.inner.ship_path(&name).exists() {
            return Err(Error::ShipExists(name));
        }
        // The key lives beside the ship file, not in it.
        // Built under a private name and then published, so a failure part way through cannot
        // leave a broken file sitting on the ship's name for ever.
        let fresh = Scratch::new(&self.inner.tmp_dir);
        let (file_key, incarnation) = (self.inner.file_key(&name), random_bytes::<16>()?);
        let kept = proof.map(|proof| proof.to_bytes());
        store::create(&fresh.0, &name, kernel_hash, self.inner.cfg.max_ship_bytes, &incarnation, &file_key, recovery.as_ref(), kept.as_ref())?;
        self.inner.publish(&name, &fresh.0, &SigningKey::from_bytes(seed), proof)?
    }

    /// Install an agent, or replace it. The manifest says which interfaces it offers and which
    /// it may use; passing it here is the owner's approval. The ship's kernel has the final say.
    ///
    /// A module that describes its interfaces (`api`) is checked first: the description must
    /// follow the rules, and every interface it describes must be one the manifest provides.
    /// Otherwise the install is refused with `Error::BadModule`, and nothing changes.
    ///
    /// A module that carries a page (`page`) is checked too, and refused the same way when the
    /// page breaks a rule. When the kernel takes the install, the ship notes in the same
    /// transaction whether the agent now has a page; an agent given a module without one loses
    /// its page's sessions and codes there and then. The ship's first module with a page makes
    /// the tables for pages in that transaction (the file becomes version 14, about 24 KiB more);
    /// a ship with no room for them refuses the install as it refuses any growth
    /// (`Rejection::Limit`), and nothing changes.
    pub fn install(&self, ship: &str, agent: &str, module_hash: &str, manifest: &Manifest) -> Result<(), Error> {
        check_agent_name(agent)?;
        let module = self.inner.module(module_hash)?;
        require_exports(&module, &["handle"])?;
        api::check_install(&module.api, manifest)?;
        page::check_install(&module.page)?;
        let has_page = module.page == Ok(true);
        let install = Install { agent: agent.into(), module: module_hash.into(), manifest: Some(manifest.clone()) };
        let request = AdminRequest { op: Some(Op::Install(install)) };
        self.inner.with_ship(ship, |ship| {
            // For a module with a page: whether the module being replaced is KNOWN to carry a page
            // (from what the runtime holds of that verified module, or by reading it): then a
            // page-to-page replacement keeps the agent's sessions, and when that cannot be
            // established they are cleared. And, when the apps with pages are at their limit,
            // which listings are CONFIRMED stale (dropped to make room). What the ship cannot
            // confirm, it does not act on. Nothing of this is asked for a module without a page.
            let (kept, stale) = if has_page {
                let kept = match ship.module_of(&self.inner, agent) {
                    Ok(Some(hash)) => self.inner.module(&hash).is_ok_and(|module| module.page == Ok(true)),
                    Ok(None) | Err(_) => false,
                };
                (kept, self.stale_page_listings(ship, agent)?)
            } else {
                (false, Vec::new())
            };
            let reply = ship.admin_then(&self.inner, &request, true, |conn| store::page_agent_set(conn, agent, has_page, kept, &stale, page::MOST_PAGE_AGENTS))?;
            if reply.ok { Ok(()) } else { Err(Error::InstallRefused(reply.error)) }
        })
    }

    /// When `agent` is not listed as having a page and the ship already lists as many as it may,
    /// the listings CONFIRMED stale: agents for which the kernel gives the bundled kernel's own
    /// answer that no agent of that name is installed (`page::kernel_has_no_agent`; listings an
    /// import brought in for agents not installed among them), and agents whose module was read
    /// and carries no page. Empty otherwise. Any other denial (a ship's own kernel may deny for
    /// reasons of its own), and any failure (the kernel's question fails, or the module cannot be
    /// read), is an answer that cannot be had: the listing stays.
    fn stale_page_listings(&self, ship: &mut Ship, agent: &str) -> Result<Vec<String>, Error> {
        let listed = {
            let conn = lock(&ship.conn);
            if store::page_listed(&conn, agent)? {
                return Ok(Vec::new());
            }
            store::page_agents(&conn, page::MOST_PAGE_AGENTS)?
        };
        if listed.len() < page::MOST_PAGE_AGENTS {
            return Ok(Vec::new());
        }
        let mut stale = Vec::new();
        for other in listed {
            let confirmed = match ship.module_or_denial(&self.inner, &other) {
                Ok(Err(reason)) => reason == page::kernel_has_no_agent(&other),
                Ok(Ok(hash)) => self.inner.module(&hash).is_ok_and(|module| module.page == Ok(false)),
                Err(_) => false,
            };
            if confirmed {
                stale.push(other);
            }
        }
        Ok(stale)
    }

    /// Whether this runtime holds a ship of this name (its file is there). Nothing is opened.
    pub(crate) fn holds(&self, ship: &str) -> bool {
        canonical_ship(ship).is_ok_and(|name| self.inner.ship_path(&name).exists())
    }

    /// Deliver a command from the ship's owner, then run events that are waiting on the ship:
    /// the commands it caused agents to send each other, and anything left from earlier calls.
    /// Events for the same ship run one at a time; different ships run in parallel.
    ///
    /// `Error::Rejected` means this command changed nothing. It does not mean nothing ran:
    /// waiting events are run after a rejected command too, because one of them may be the
    /// checkpoint that makes room for what was just refused.
    ///
    /// A command over the size limit is rejected without running anything, and only its first
    /// bytes are kept in the audit log.
    pub fn deliver(&self, ship: &str, agent: &str, event: &[u8]) -> Result<Outcome, Error> {
        self.deliver_on(ship, agent, "", event)
    }

    /// The same as `deliver`, with the owner's command run under `interface` (`deliver` runs it
    /// under none): the agent sees it in `Invocation.interface`. A typed agent finds the
    /// interface a call is for there. Everything else is as for `deliver`.
    pub fn deliver_on(&self, ship: &str, agent: &str, interface: &str, event: &[u8]) -> Result<Outcome, Error> {
        check_agent_name(agent)?;
        let cfg = &self.inner.cfg;
        self.inner.with_ship(ship, |ship| {
            if event.len() > cfg.max_event_bytes {
                let why = format!("event is {} bytes, limit is {}", event.len(), cfg.max_event_bytes);
                // Never more than a normal event may hold, or this ship's own export would be
                // refused on import.
                let kept = &event[..OVERSIZED_AUDIT_BYTES.min(cfg.max_event_bytes)];
                store::audit_failure(&lock(&ship.conn), agent, kept, cfg.audit_rows);
                return Err(Error::Rejected(Rejection::Limit(why)));
            }
            let source = Source { owner: true, agent: String::new(), ship: String::new() };
            let outcome = ship.command(&self.inner, &source, agent, interface, event);
            // The owner's command has committed or been rejected: either way it is settled, so
            // a problem while running what is queued must not change what is reported for it.
            // A rejected command queues nothing itself, but the runtime may have queued a
            // checkpoint request on its account, which is what lets a full log recover.
            // Whatever is left runs on a later call.
            if matches!(outcome, Ok(_) | Err(Error::Rejected(_))) {
                // With no network to put them, questions waiting are answered as unreachable,
                // so that their answers run with the rest.
                if !self.inner.networked.load(Ordering::SeqCst) {
                    let _ = ship.asks_unreachable(&self.inner);
                }
                for _ in 0..cfg.max_queued_per_deliver {
                    if !matches!(ship.run_queued(&self.inner), Ok(true)) {
                        break;
                    }
                }
            }
            outcome
        })
    }

    /// How many queued events are waiting to run on a ship.
    pub fn pending(&self, ship: &str) -> Result<usize, Error> {
        self.inner.with_ship(ship, |ship| store::inbox_len(&lock(&ship.conn)))
    }

    /// The number of the newest event queued on a ship, or 0 if none is.
    pub(crate) fn inbox_newest(&self, ship: &str) -> Result<i64, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::inbox_newest(&lock(&ship.conn))?))
    }

    /// Run up to `max` queued events, but none numbered after `through`. Returns how many
    /// ran, and whether any numbered up to `through` are still queued.
    pub(crate) fn run_pending_through(&self, ship: &str, max: usize, through: i64) -> Result<(usize, bool), Error> {
        self.inner.with_ship(ship, |ship| {
            let mut ran = 0;
            loop {
                let due = store::inbox_oldest(&lock(&ship.conn))?.is_some_and(|oldest| oldest <= through);
                if !due || ran >= max {
                    return Ok((ran, due));
                }
                if !ship.run_queued(&self.inner)? {
                    return Ok((ran, false));
                }
                ran += 1;
            }
        })
    }

    /// Run up to `max` queued commands. Returns how many ran. With no network running,
    /// questions waiting are first answered as unreachable, as `deliver` does.
    pub fn run_pending(&self, ship: &str, max: usize) -> Result<usize, Error> {
        self.inner.with_ship(ship, |ship| {
            if !self.inner.networked.load(Ordering::SeqCst) {
                ship.asks_unreachable(&self.inner)?;
            }
            let mut ran = 0;
            while ran < max && ship.run_queued(&self.inner)? {
                ran += 1;
            }
            Ok(ran)
        })
    }

    /// From `from`, one of this runtime's ships, put a question to `agent`'s `interface` on the
    /// ship `to`, and wait for the answer: what that agent's read handler says, or why there is
    /// none. `from_agent` names the agent on `from` that asks; `None` is the ship's owner. It
    /// needs the network, and only reads: the other ship stores no application data of it (see
    /// the README for SQLite's own housekeeping of the file), and the agent there is told which
    /// ship (and agent) asks, and decides what to say.
    ///
    /// `within` is how long to wait, at most `max_ask_millis`; `request_timeout` does not
    /// apply. Within it, a connection that fails or goes silent is made again, and a ship that
    /// says it is too busy asked again, since asking twice is harmless; any answer from the
    /// other ship ends it.
    #[allow(clippy::too_many_arguments)]
    pub fn ask(&self, from: &str, from_agent: Option<&str>, to: &str, agent: &str, interface: &str, payload: &[u8], within: Duration) -> Result<Vec<u8>, AskError> {
        // The one deadline, taken first, so that nothing done here (looking for the asking
        // ship's file, copying the payload) adds to the time.
        let deadline = Instant::now().checked_add(within).ok_or(AskError::BadWithin)?;
        #[cfg(test)]
        self.inner.note_at("ask deadline", from, deadline);
        let cfg = &self.inner.cfg;
        let (Ok(from), Ok(to)) = (canonical_ship(from), canonical_ship(to)) else { return Err(AskError::BadName) };
        let from_agent = from_agent.unwrap_or("");
        let named = (from_agent.is_empty() || check_agent_name(from_agent).is_ok()) && check_target(agent, interface).is_ok();
        if from == to || !named || !self.inner.ship_path(&from).exists() {
            return Err(AskError::BadName);
        }
        if within.is_zero() || within > Duration::from_millis(cfg.max_ask_millis) {
            return Err(AskError::BadWithin);
        }
        if payload.len() > cfg.max_ask_bytes {
            return Err(AskError::TooLarge);
        }
        let hook = self.inner.ask_hook.read().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(hook) = hook else { return Err(AskError::NoNetwork) };
        let question = ask::Question { from, from_agent: from_agent.to_string(), to, agent: agent.to_string(), interface: interface.to_string(), payload: payload.to_vec(), deadline };
        #[cfg(test)]
        self.inner.gates.pass("ask hook");
        hook(question)
    }

    /// Have `hook` used to put questions to other ships, or with `None` stop that.
    pub(crate) fn set_ask_hook(&self, hook: Option<AskHook>) {
        *self.inner.ask_hook.write().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Answer a question `peer` puts to an agent on `ship` (see `Ship::answer_ask`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn answer_ask(
        &self,
        ship: &str,
        peer: &str,
        from_agent: &str,
        agent: &str,
        interface: &str,
        payload: &[u8],
        deadline: Instant,
        max_reply: usize,
        given_up: &AtomicBool,
    ) -> Result<ask::Asked, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship_question(ship, &peer, deadline, given_up, |ship| ship.answer_ask(&self.inner, &peer, from_agent, agent, interface, payload, deadline, max_reply))
    }

    /// Compile a module a question met not compiled (`ship::ColdModule`), off the question's
    /// path: at most one such compile at a time in the runtime (another asked for meanwhile is
    /// not done, and is asked for again by the next question that meets it), and only if no
    /// one has compiled it, is compiling it, or has found it fails to compile (see `Modules`).
    /// The cache of compiled modules is never emptied, so each module is compiled at most once
    /// in a runtime's life by whichever caller comes first (an explicit `add_module` of a module
    /// remembered as failing aside).
    pub(crate) fn compile_cold(&self, hash: &str) {
        let inner = &self.inner;
        if check_hash(hash).is_err() {
            return;
        }
        // The right to compile off a question's path, given back however this ends.
        struct Compiling<'a>(&'a AtomicBool);
        impl Drop for Compiling<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        if inner.compiling.swap(true, Ordering::SeqCst) {
            return;
        }
        let _compiling = Compiling(&inner.compiling);
        // Looked at again now that the right is had: compiled, being compiled, or failed
        // meanwhile, it is not compiled here.
        if let Ok(Some(loading)) = inner.claim(hash, false) {
            let _ = inner.load(hash, loading);
        }
    }

    /// The questions a ship's agents have waiting (which copy of the ship it is, and each
    /// question's number and when its time runs out, in milliseconds since 1970), handed to
    /// `then` with the ship still held, so that what `then` does is done before anything else
    /// can change the ship's questions.
    pub(crate) fn asks_listed_with<R>(&self, ship: &str, until: Option<Instant>, then: impl FnOnce([u8; 16], Vec<(u64, u64)>) -> R) -> Result<Option<R>, Error> {
        // Tried for until `until` (and given up, `None`), for the network's look, which must not
        // sit on a working place for a ship held by something else; or waited for, without it.
        let never = AtomicBool::new(false);
        let look = || match until {
            Some(until) => self.inner.with_ship_waiting(ship, Some((Some(until), &never)), |ship| Ok(then(ship.incarnation, store::asks_list(&lock(&ship.conn))?))),
            None => self.inner.with_ship(ship, |ship| Ok(Some(then(ship.incarnation, store::asks_list(&lock(&ship.conn))?)))),
        };
        #[cfg(test)]
        return woken_for("the network's look at its questions", look);
        #[cfg(not(test))]
        look()
    }

    /// One question waiting, if it is, on this copy of the ship; for the question's own task,
    /// which waits for the ship only until `until` or until `stop` is set (`None` then).
    pub(crate) fn ask_row(&self, ship: &str, incarnation: &[u8; 16], seq: u64, until: Instant, stop: &AtomicBool) -> Result<Option<Option<store::AskRow>>, Error> {
        let read = || {
            self.inner.with_ship_waiting(ship, Some((Some(until), stop)), |ship| {
                if ship.incarnation != *incarnation {
                    return Ok(None);
                }
                Ok(store::ask_get(&lock(&ship.conn), seq)?)
            })
        };
        #[cfg(test)]
        {
            let read = woken_for("a question's task reading it", read);
            self.inner.note("question read returned", &format!("{}/{}", ship.trim_start_matches('~'), seq));
            self.inner.gates.pass("question read");
            return read;
        }
        #[cfg(not(test))]
        read()
    }

    /// For tests: write down what came of a question (see `Ship::ask_answered`), as the
    /// question's task does.
    #[cfg(test)]
    pub(crate) fn ask_answered(&self, ship: &str, incarnation: &[u8; 16], seq: u64, outcome: ship_proto::Outcome, reply: &[u8], reason: &str) -> Result<ship::Settled, Error> {
        self.inner.with_ship(ship, |ship| ship.ask_answered(&self.inner, incarnation, seq, outcome, reply, reason))
    }

    /// The same, for the question's own task: waiting for the ship only until `stop` is set
    /// (`None` then, with nothing written).
    pub(crate) fn ask_answered_unless(&self, ship: &str, incarnation: &[u8; 16], seq: u64, answered: (ship_proto::Outcome, &[u8], &str), stop: &AtomicBool) -> Result<Option<ship::Settled>, Error> {
        let (outcome, reply, reason) = answered;
        // No time limit: only `stop` ends the wait, since what came of it must be written.
        let write = || self.inner.with_ship_waiting(ship, Some((None, stop)), |ship| ship.ask_answered(&self.inner, incarnation, seq, outcome, reply, reason));
        #[cfg(test)]
        {
            let of = format!("{}/{}", ship.trim_start_matches('~'), seq);
            self.inner.note("settlement waiting for its ship", &of);
            let written = woken_for("writing what came of a question", write);
            if matches!(written, Ok(None)) {
                self.inner.note("settlement given up", &of);
            }
            return written;
        }
        #[cfg(not(test))]
        write()
    }

    /// Read from an agent on the owner's behalf. A read cannot change anything.
    pub fn read(&self, ship: &str, agent: &str, interface: &str, request: &[u8]) -> Result<Vec<u8>, Error> {
        check_agent_name(agent)?;
        if request.len() > self.inner.cfg.max_event_bytes {
            return Err(Error::Rejected(Rejection::Limit("read request is too large".into())));
        }
        self.inner.with_ship(ship, |ship| ship.read(&self.inner, agent, interface, request))
    }

    /// Take the oldest committed outgoing messages, up to `max_bytes` in total (always at least
    /// one if any is pending). A network driver would call this.
    pub fn drain_outbox(&self, ship: &str, max_bytes: usize) -> Result<Vec<Effect>, Error> {
        self.inner.with_ship(ship, |ship| {
            let effects = store::outbox_drain(&lock(&ship.conn), 1024, max_bytes)?;
            let drained: u64 = effects.iter().map(|e| e.payload.len() as u64 + store::MESSAGE_OVERHEAD).sum();
            ship.outbox_bytes = ship.outbox_bytes.saturating_sub(drained);
            Ok(effects)
        })
    }

    /// Entries of a ship's log after number `after`, oldest first. `max_bytes` limits the total
    /// size of the entries' bodies, not counting their 64-byte signatures, and at least one
    /// entry is always returned if any exist. It does not run the agent. Check what comes back
    /// with `verify_log`.
    ///
    /// Old entries of a log are dropped once a checkpoint can stand in for them. If the entry
    /// straight after `after` is gone, this returns `Error::LogTrimmed`, never a run of entries
    /// with a gap before it; the reader then takes `log_checkpoint` and carries on from there.
    ///
    /// This is the owner's view and checks no permissions. Anything that serves logs to other
    /// people has to decide who may read which log before calling it.
    pub fn log_entries(&self, ship: &str, agent: &str, log: &str, after: u64, max_bytes: usize) -> Result<Vec<SignedEntry>, Error> {
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| {
            let conn = lock(&ship.conn);
            let base = store::log_base(&conn, agent, log)?;
            if after < base {
                return Err(Error::LogTrimmed(base));
            }
            let stored = store::log_range(&conn, agent, log, after, 1024, max_bytes)?;
            Ok(stored.into_iter().map(|entry| SignedEntry { body: entry.body, signature: entry.signature }).collect())
        })
    }

    /// A log's newest checkpoint, if it has one: the state behind the log as of one of its
    /// entries, signed by the ship. Check it with `verify_checkpoint`. Like `log_entries`, this
    /// is the owner's view and checks no permissions.
    pub fn log_checkpoint(&self, ship: &str, agent: &str, log: &str) -> Result<Option<SignedCheckpoint>, Error> {
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| {
            let stored = store::checkpoint(&lock(&ship.conn), agent, log)?;
            Ok(stored.map(|stored| SignedCheckpoint { body: stored.body, signature: stored.signature }))
        })
    }

    /// How far a follower has got in a log: the number of the last entry it has taken, or
    /// `None` if it does not follow that log.
    pub fn log_position(&self, ship: &str, follower: &str, agent: &str, log: &str) -> Result<Option<u64>, Error> {
        check_agent_name(follower)?;
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| Ok(store::cursor(&lock(&ship.conn), follower, store::Followed::here(agent, log))?))
    }

    /// The public half of a ship's signing key, for checking its log entries.
    pub fn public_key(&self, ship: &str) -> Result<[u8; 32], Error> {
        let name = canonical_ship(ship)?;
        let _together = lock(&self.inner.lifecycle);
        if !self.inner.ship_path(&name).exists() {
            return Err(Error::UnknownShip(name));
        }
        Ok(self.inner.load_key(&name)?.verifying_key().to_bytes())
    }

    /// A ship's signing key, for proving to other ships that this runtime speaks for it. It
    /// never leaves the runtime.
    pub(crate) fn signing_key(&self, ship: &str) -> Result<Arc<SigningKey>, Error> {
        let name = canonical_ship(ship)?;
        // Memory only. This is called from inside connections being made, where waiting on a
        // disk or on another thread's lock would hold up the whole network.
        let identities = self.inner.identities.read().unwrap_or_else(PoisonError::into_inner);
        identities.as_ref().and_then(|held| held.get(&name).map(|held| held.key.clone())).ok_or(Error::UnknownShip(name))
    }

    /// The ships this runtime holds keys for in memory, by name: every ship it holds, once
    /// the network has started.
    pub(crate) fn held_ships(&self) -> Vec<String> {
        let identities = self.inner.identities.read().unwrap_or_else(PoisonError::into_inner);
        identities.as_ref().map_or(Vec::new(), |held| held.keys().cloned().collect())
    }

    /// For a moon this runtime holds: its parent's word for its key, to show other ships.
    /// From memory, like the key.
    pub(crate) fn moon_proof(&self, ship: &str) -> Option<moon::Proof> {
        let name = canonical_ship(ship).ok()?;
        let identities = self.inner.identities.read().unwrap_or_else(PoisonError::into_inner);
        identities.as_ref()?.get(&name)?.proof
    }

    /// Read every ship's signing key into memory, if that has not been done. The network calls
    /// this once as it starts, and fails to start if the keys cannot be read. From then on new
    /// ships are added as they are made. A ship whose key file cannot be read is left out: it
    /// cannot speak on the network until the runtime is restarted with the file repaired.
    pub(crate) fn load_identities(&self) -> Result<(), Error> {
        // Nothing can be published while this runs.
        let _together = lock(&self.inner.lifecycle);
        let mut identities = self.inner.identities.write().unwrap_or_else(PoisonError::into_inner);
        if identities.is_some() {
            return Ok(());
        }
        let mut held = HashMap::new();
        for entry in fs::read_dir(&self.inner.ships_dir)? {
            let file = entry?.file_name();
            let Some(ship) = file.to_str().and_then(|file| file.strip_suffix(".ship")).and_then(|ship| canonical_ship(ship).ok()) else {
                continue;
            };
            if let Ok(key) = self.inner.load_key(&ship) {
                // Only a moon has a proof, and only a moon's file is opened to look for one.
                let proof = urbit_id::ob::moon_number(&ship).and_then(|_| self.inner.stored_proof(&self.inner.ship_path(&ship), &ship));
                held.insert(ship, Held { key: Arc::new(key), proof });
            }
        }
        *identities = Some(held);
        Ok(())
    }

    /// Where a ship's log currently ends: the number and hash of its newest entry, or `None` if
    /// it has no entries. A reader compares this with where its own copy ends to tell whether
    /// it has everything.
    pub fn log_head(&self, ship: &str, agent: &str, log: &str) -> Result<Option<Position>, Error> {
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| {
            let (head, hash) = store::log_head(&lock(&ship.conn), agent, log)?;
            Ok(<[u8; 32]>::try_from(hash).ok().filter(|_| head > 0).map(|hash| (head, hash)))
        })
    }

    /// Where a log ends, waiting up to `timeout` for it to grow past entry `after`. Returns as
    /// soon as it has, or with whatever its end is when the time is up. A client uses this to
    /// hear of new entries without asking over and over. It does not keep the ship awake.
    pub fn wait_log(&self, ship: &str, agent: &str, log: &str, after: u64, timeout: Duration) -> Result<Option<Position>, Error> {
        let name = canonical_ship(ship)?;
        let deadline = Instant::now() + timeout;
        loop {
            // Read before looking at the log, so growth between the look and the sleep is seen.
            let seen = lock(&self.inner.log_growth).get(&name).copied().unwrap_or(0);
            let head = self.log_head(ship, agent, log)?;
            if head.is_some_and(|(seq, _)| seq > after) || Instant::now() >= deadline {
                return Ok(head);
            }
            let mut growth = lock(&self.inner.log_growth);
            while growth.get(&name).copied().unwrap_or(0) == seen {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                growth = self.inner.logs_changed.wait_timeout(growth, left).unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }

    /// Make a one-time sign-in code for a ship, good for a single use within `valid_for`. Being
    /// able to call this is what approves the device that ends up using the code: it is for
    /// whoever controls the machine the ship runs on, such as a hosting service after the owner
    /// has logged in to it, or the owner at the command line. The code is returned this once;
    /// the ship keeps only a hash of it.
    pub fn new_signin_code(&self, ship: &str, valid_for: Duration) -> Result<String, Error> {
        let code = hex(&random_bytes::<16>()?);
        let (hash, max) = (secret_hash(SIGNIN_DOMAIN, &code), self.inner.cfg.max_signin_codes);
        self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                let now = store::now_ms();
                store::codes_purge(conn, now)?;
                if store::code_count(conn)? >= max {
                    return Err(Error::TooMany("sign-in codes waiting"));
                }
                Ok(store::code_add(conn, &hash, now.saturating_add(valid_for.as_millis() as u64))?)
            })
        })?;
        Ok(code)
    }

    /// Give a ship a new reusable access code, replacing any it had, and return it this once.
    /// The owner keeps it somewhere safe and types it into the ship's sign-in page from any
    /// new device. Changing it stops the old one from signing anything new in; devices that
    /// are already signed in stay signed in.
    pub fn set_access_code(&self, ship: &str) -> Result<String, Error> {
        let code = access_code(&random_bytes::<13>()?);
        let hash = secret_hash(SIGNIN_DOMAIN, &normal_code(&code));
        self.inner.with_ship(ship, |ship| ship.transact(|conn| Ok(store::access_code_set(conn, Some(&hash))?)))?;
        Ok(code)
    }

    /// Leave a ship with no reusable access code. One-time codes still work.
    pub fn clear_access_code(&self, ship: &str) -> Result<(), Error> {
        self.inner.with_ship(ship, |ship| ship.transact(|conn| Ok(store::access_code_set(conn, None)?)))
    }

    /// Sign a device in: trade a sign-in code for a token of the device's own. The token is
    /// returned this once and the ship keeps only a hash of it. `label` is what the device is
    /// called in the owner's list.
    ///
    /// A wrong code is `Error::SignInRefused`. After several in a row the ship refuses every
    /// sign-in for a while with `Error::SignInLocked`, good codes included, so that codes
    /// cannot be guessed at speed.
    pub fn sign_in(&self, ship: &str, code: &str, label: &str) -> Result<(String, Device), Error> {
        self.sign_in_with(ship, code, label, true)
    }

    /// Sign a device in with a one-time code only. The ship's reusable access code is refused
    /// here, as a wrong code would be. This is for sign-in links, where the code is part of an
    /// address and may be kept in histories and logs. A one-time code found there later has
    /// been used or has run out; an access code would still work. Until it is used a one-time
    /// code is as sensitive as any other, and a link is only as private as the way it is sent.
    pub fn sign_in_once(&self, ship: &str, code: &str, label: &str) -> Result<(String, Device), Error> {
        self.sign_in_with(ship, code, label, false)
    }

    fn sign_in_with(&self, ship: &str, code: &str, label: &str, access_code_ok: bool) -> Result<(String, Device), Error> {
        let cfg = &self.inner.cfg;
        let (code_hash, label) = (secret_hash(SIGNIN_DOMAIN, &normal_code(code)), clean_label(label));
        let token = hex(&random_bytes::<32>()?);
        let token_hash = secret_hash(DEVICE_DOMAIN, &token);
        let outcome = self.inner.with_ship(ship, |ship| {
            // What a wrong code changes has to be kept, so it is this transaction's result,
            // not an error that would undo it.
            ship.transact(|conn| -> Result<Result<Device, Error>, Error> {
                let now = store::now_ms();
                let locked_until = store::signin_locked_until(conn)?;
                if now < locked_until {
                    return Ok(Err(Error::SignInLocked(locked_until - now)));
                }
                store::codes_purge(conn, now)?;
                let good = match store::code_find(conn, &code_hash, now)? {
                    Some(reusable) => access_code_ok || !reusable,
                    None => false,
                };
                if !good {
                    store::signin_failed(conn, now, cfg.signin_max_failures, cfg.signin_lock_millis)?;
                    return Ok(Err(Error::SignInRefused));
                }
                store::signin_succeeded(conn)?;
                // Only someone holding a good code is told the ship is full of devices, and the
                // code is not used up by finding that out.
                if store::device_count(conn)? >= cfg.max_devices {
                    return Ok(Err(Error::TooMany("devices signed in")));
                }
                store::code_use(conn, &code_hash)?;
                let id = store::device_add(conn, &token_hash, &label, now)?;
                Ok(Ok(Device { id, label: label.clone(), created_ms: now }))
            })
        })?;
        outcome.map(|device| (token, device))
    }

    /// Which device a token belongs to, or `Error::NotSignedIn`. Whoever holds a device's
    /// token acts as the ship's owner.
    pub fn authenticate(&self, ship: &str, token: &str) -> Result<Device, Error> {
        let hash = secret_hash(DEVICE_DOMAIN, token);
        self.inner
            .with_ship(ship, |ship| Ok(store::device_by_token(&lock(&ship.conn), &hash)?))?
            .ok_or(Error::NotSignedIn)
    }

    /// The devices signed in to a ship, oldest first.
    pub fn devices(&self, ship: &str) -> Result<Vec<Device>, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::devices(&lock(&ship.conn))?))
    }

    /// Sign one device out, so its token stops working. Returns whether there was such a device.
    pub fn revoke_device(&self, ship: &str, id: u64) -> Result<bool, Error> {
        self.inner.with_ship(ship, |ship| ship.transact(|conn| Ok(store::device_revoke(conn, id)?)))
    }

    /// How many messages are waiting to go from a ship to other ships: commands its agents
    /// have sent, and receipts for commands other ships sent it.
    pub fn outbound_pending(&self, ship: &str) -> Result<usize, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::peer_out_len(&lock(&ship.conn))?))
    }

    /// How many commands a ship has sent to other ships and has had no receipt for yet.
    pub fn unanswered(&self, ship: &str) -> Result<usize, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::peer_wait_len(&lock(&ship.conn))?))
    }

    /// Take this runtime for a network, if it has none. A runtime has one network at most.
    pub(crate) fn claim_network(&self) -> bool {
        !self.inner.networked.swap(true, Ordering::SeqCst)
    }

    /// The network that claimed this runtime has stopped.
    pub(crate) fn release_network(&self) {
        self.inner.networked.store(false, Ordering::SeqCst);
    }

    /// Have `hook` called with a ship's name whenever an event on it queues commands for
    /// other ships, or with `None` stop that.
    pub(crate) fn set_outbound_hook(&self, hook: Option<OutboundHook>) {
        *self.inner.outbound_hook.write().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Have `hook` used to ask other ships for parts of files, or with `None` stop that.
    pub(crate) fn set_file_hook(&self, hook: Option<FileHook>) {
        *self.inner.file_hook.write().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Ask, from `from` (a ship here), the ship `to` for something about a file, through the
    /// network. `None` when no network is running.
    pub(crate) fn ask_for_file(&self, from: &str, to: &str, request: ship_proto::PeerRequest) -> Option<Result<ship_proto::PeerReply, net::FileAskError>> {
        let hook = self.inner.file_hook.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        Some(hook(from, to, request))
    }

    /// The mark a ship was given when it was made or brought into this runtime. It changes
    /// when a ship is imported, and other ships use it to tell that it may be an older copy
    /// of itself than the one they last dealt with.
    pub fn incarnation(&self, ship: &str) -> Result<[u8; 16], Error> {
        let name = canonical_ship(ship)?;
        if let Some(mark) = lock(&self.inner.incarnations).get(&name) {
            return Ok(*mark);
        }
        self.inner.with_ship(&name, |ship| Ok(ship.incarnation))
    }

    /// Where a ship stands with `peer`: what it has sent it, what it holds of what that
    /// ship sent, and which of that ship's commands it has yet to answer.
    pub(crate) fn standing(&self, ship: &str, peer: &str, most_owed: usize) -> Result<store::Stand, Error> {
        self.inner.with_ship(ship, |ship| ship.standing(peer, most_owed))
    }

    /// Bring a ship's account of `peer` into line with where `peer` says it stands. Returns
    /// where the ship stands afterwards, whether everything could be settled, and whether
    /// anything was queued to run.
    ///
    /// `current` says whether that account is still one to act on: see `Ship::resync`.
    /// `None` if it is not, in which case nothing was done.
    pub(crate) fn resync(
        &self,
        ship: &str,
        peer: &str,
        theirs: &store::Stand,
        most_owed: usize,
        current: impl FnOnce() -> bool,
    ) -> Result<Option<(store::Stand, bool, bool)>, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| ship.resync(&self.inner, &peer, theirs, most_owed, |_| Ok(current())))
    }

    /// The same, for the answer to an account this ship gave of itself when its record of
    /// `peer` was of the round `epoch`. If the two have compared notes since, the answer is
    /// to an account that no longer holds, and is not acted on.
    pub(crate) fn resync_answered(
        &self,
        ship: &str,
        peer: &str,
        theirs: &store::Stand,
        most_owed: usize,
        epoch: i64,
    ) -> Result<Option<(store::Stand, bool, bool)>, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| {
            let at = peer.clone();
            ship.resync(&self.inner, &peer, theirs, most_owed, move |conn| Ok(store::peer_epoch(conn, &at)? == epoch))
        })
    }

    /// Whether `peer` has yet to hear where a ship stands since its account of it moved.
    pub(crate) fn resync_due(&self, ship: &str, peer: &str) -> Result<bool, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::resync_due(&lock(&ship.conn), peer)?))
    }

    /// `peer` has heard where a ship stood when its record of `peer` carried `mark`.
    /// Returns whether it still has more to hear.
    pub(crate) fn resync_heard(&self, ship: &str, peer: &str, mark: i64) -> Result<bool, Error> {
        self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                store::resync_heard(conn, peer, mark)?;
                Ok(store::resync_due(conn, peer)?)
            })
        })
    }

    /// `peer` shows the mark `now`. If that is not the mark it showed when a ship here last
    /// heard from it about a log, the ship asks afresh. Returns how many logs the ship
    /// follows there, and whether any now has to be asked for again.
    pub(crate) fn publisher_seen(&self, ship: &str, peer: &str, now: &[u8; 16]) -> Result<(usize, bool), Error> {
        let cfg = &self.inner.cfg;
        self.inner.with_ship(ship, |ship| ship.transact_for_peer(cfg, |conn| Ok(store::replica_reborn(conn, peer, now)?)))
    }

    /// The ships that have messages waiting to go to other ships, or events queued, and for
    /// every ship the other ships on which its agents follow logs, and those that have yet
    /// to answer its commands. Looks in every ship's file (or, with `only`, those ships'; and
    /// never in those in `done`), so it is for when the network starts, not for every moment.
    /// Also returns the ships looked at, and those that could not be, to be looked at again. An
    /// entry of the directory that cannot be read is passed over, and the directory is to be
    /// listed again (`list_again`); the names listed before and after it are looked at. A
    /// directory that cannot be listed at all is an error.
    pub(crate) fn ships_with_work(&self, only: Option<&[String]>, done: &HashSet<String>) -> Result<Scan, Error> {
        let (mut found, mut following, mut awaiting, mut asking, mut failed, mut inspected) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut list_again = false;
        let ships: Vec<String> = match only {
            Some(ships) => ships.to_vec(),
            None => {
                let mut ships = Vec::new();
                for entry in fs::read_dir(&self.inner.ships_dir)? {
                    #[cfg(test)]
                    let entry = entry.and_then(|entry| match lock(&self.inner.listing_faults).contains(entry.file_name().to_str().unwrap_or("")) {
                        true => Err(std::io::Error::other("a listing fault, for a test")),
                        false => Ok(entry),
                    });
                    let Ok(entry) = entry else {
                        list_again = true;
                        continue;
                    };
                    let file = entry.file_name();
                    if let Some(ship) = file.to_str().and_then(|file| file.strip_suffix(".ship")).and_then(|ship| canonical_ship(ship).ok()) {
                        ships.push(ship);
                    }
                }
                ships
            }
        };
        let ships = ships.into_iter().filter(|ship| !done.contains(ship));
        #[cfg(test)]
        self.inner.note("ships listed", "");
        for ship in ships {
            // Asked of the ship itself if it is awake, so a write in progress is not read around.
            let (mut follows, mut waits, mut asks) = (Vec::new(), Vec::new(), false);
            let has_work = |ship: &mut ship::Ship| {
                let conn = lock(&ship.conn);
                follows = store::follow_peers(&conn)?;
                waits = store::wait_peers(&conn)?;
                asks = store::asks_any(&conn)?;
                Ok(!store::peers_waiting(&conn, self.inner.cfg.max_follow_bytes)?.is_empty() || store::inbox_len(&conn)? > 0)
            };
            #[cfg(test)]
            {
                let mut faults = lock(&self.inner.inspection_faults);
                if let Some(left) = faults.get_mut(&ship).filter(|left| **left > 0) {
                    *left -= 1;
                    failed.push(ship);
                    continue;
                }
            }
            // A ship that cannot be looked at now is not taken to have nothing: it is said, to
            // be looked at again.
            let busy = match self.inner.with_ship(&ship, has_work) {
                Ok(busy) => busy,
                Err(_) => {
                    failed.push(ship);
                    continue;
                }
            };
            #[cfg(test)]
            self.inner.note("ship inspected", &ship);
            following.extend(follows.into_iter().map(|peer| (ship.clone(), peer)));
            awaiting.extend(waits.into_iter().map(|peer| (ship.clone(), peer)));
            if asks {
                asking.push(ship.clone());
            }
            if busy {
                found.push(ship.clone());
            }
            inspected.push(ship);
        }
        Ok(Scan { found: (found, following, awaiting, asking), inspected, failed, list_again })
    }

    /// The other ships that a ship has something to take up with, and what: messages
    /// waiting to go to them, news of its logs for them, or entries of their logs to ask for.
    pub(crate) fn outbound_peers(&self, ship: &str) -> Result<Vec<(String, store::PeerWork)>, Error> {
        let max = self.inner.cfg.max_follow_bytes;
        self.inner.with_ship(ship, |ship| Ok(store::peers_waiting(&lock(&ship.conn), max)?.into_iter().collect()))
    }

    /// What `peer` has yet to be told about the logs of this ship that it follows, starting
    /// after the log (agent, name) it was last told about.
    pub(crate) fn outbound_news(&self, ship: &str, peer: &str, after: Option<(String, String)>) -> Result<Vec<store::NewsItem>, Error> {
        let after = after.as_ref().map(|(agent, name)| (agent.as_str(), name.as_str()));
        self.inner.with_ship(ship, |ship| Ok(store::news_for(&lock(&ship.conn), peer, after)?))
    }

    /// `peer` has taken in what it was told. `unknown` says which logs it does not follow.
    pub(crate) fn news_heard(&self, ship: &str, peer: &str, told: &[store::NewsItem], unknown: &[bool]) -> Result<(), Error> {
        // Like anything written on another ship's behalf, this must not use up the room kept
        // for taking a command. It only strikes rows off and clears marks, but a mark is
        // also a place in an index, and moving a row there can take a new page.
        let cfg = &self.inner.cfg;
        self.inner.with_ship(ship, |ship| ship.transact_for_peer(cfg, |conn| Ok(store::news_heard(conn, peer, told, unknown)?)))
    }

    /// Take in what `peer` says about logs of its own that agents on a ship here follow.
    /// Returns which of them no agent follows.
    pub(crate) fn hear_news(&self, ship: &str, peer: &str, news: &[ship_proto::LogNews]) -> Result<Vec<bool>, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| ship.hear_news(&self.inner.cfg, &peer, news))
    }

    /// What a ship has to ask `peer` for: entries of logs there that its agents follow. The
    /// second value says there is something to ask for but no room in the ship's file to
    /// keep it, in which case nothing is listed.
    pub(crate) fn follow_work(&self, ship: &str, peer: &str) -> Result<(Vec<store::FetchJob>, bool), Error> {
        let cfg = &self.inner.cfg;
        self.inner.with_ship(ship, |ship| {
            let conn = lock(&ship.conn);
            let jobs = store::replica_work(&conn, peer, cfg.max_follow_bytes)?;
            if !jobs.is_empty() && store::spare_bytes(&conn)? < ship::room_to_take_one(cfg) {
                return Ok((Vec::new(), true));
            }
            Ok((jobs, false))
        })
    }

    /// Answer `peer`, which asks a ship here for entries of one of its logs.
    pub(crate) fn serve_log(&self, ship: &str, peer: &str, fetch: &ship_proto::Fetch, most: usize) -> Result<ship_proto::Fetched, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| ship.serve_log(&self.inner, &peer, fetch, most))
    }

    /// Take in what `peer`, whose key is `key`, answered when asked for entries of a log.
    pub(crate) fn take_entries(
        &self,
        ship: &str,
        peer: &str,
        key: &[u8; 32],
        job: &store::FetchJob,
        fetched: &ship_proto::Fetched,
    ) -> Result<(ship::Taken, bool), Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| ship.take_entries(&self.inner, &peer, key, job, fetched))
    }

    /// The logs on other ships that a ship's agents follow, and how far each has got.
    pub fn remote_follows(&self, ship: &str) -> Result<Vec<RemoteFollow>, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::remote_follows(&lock(&ship.conn))?))
    }

    /// The ships one of a ship's logs is shared with, as its publisher has said: names, and
    /// "*" if every ship is let in.
    pub fn log_shares(&self, ship: &str, agent: &str, log: &str) -> Result<Vec<String>, Error> {
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| Ok(store::shares(&lock(&ship.conn), agent, log)?))
    }

    /// The other ships that follow one of a ship's logs.
    pub fn log_followers(&self, ship: &str, agent: &str, log: &str) -> Result<Vec<String>, Error> {
        check_target(agent, log)?;
        self.inner.with_ship(ship, |ship| Ok(store::log_followers(&lock(&ship.conn), agent, log)?))
    }

    /// The oldest commands waiting to go from a ship to `peer`, and which round of
    /// comparing notes with `peer` the ship's record is of.
    pub(crate) fn outbound_batch(&self, ship: &str, peer: &str, max_bytes: usize) -> Result<(Vec<ship_proto::PeerMessage>, i64), Error> {
        self.inner.with_ship(ship, |ship| {
            let conn = lock(&ship.conn);
            Ok((store::peer_batch(&conn, peer, max_bytes)?, store::peer_epoch(&conn, peer)?))
        })
    }

    /// `peer` says it holds every command from this ship up to `last`, in answer to a
    /// delivery that began with the command numbered `first`. That is its word as of the
    /// round `epoch`, when the delivery was made. What it comes to is decided in one step:
    ///
    /// - If the two have compared notes since, the ship that said it may have gone back to
    ///   an earlier state in between, and what it said then is no guide to what it holds
    ///   now. Nothing is concluded from it, either way. The delivery is made again.
    /// - If it holds less than this ship has let go of, the two are out of step.
    /// - If it holds more than this ship remembers sending, likewise: `Error::OutOfStep`.
    /// - Otherwise those commands are done with.
    pub(crate) fn outbound_acked(&self, ship: &str, peer: &str, first: u64, last: u64, epoch: i64) -> Result<Acked, Error> {
        self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                if store::peer_epoch(conn, peer)? != epoch {
                    return Ok(Acked::Stale);
                }
                if last.saturating_add(1) < first {
                    return Ok(Acked::Short);
                }
                store::peer_acked(conn, peer, last)?.map(|()| Acked::Taken).ok_or_else(|| Error::OutOfStep(peer.to_string()))
            })
        })
    }

    /// Take messages that `peer` has sent to a ship here, and return the number of the last
    /// one this ship now holds. Each is taken once, in order: a command into the ship's
    /// queue, a receipt to the agent whose command it answers. One that has been taken before
    /// is passed over. If there is no room for some, the number returned says how far it
    /// got, and the rest are for the sender to send again.
    ///
    /// `current` is asked, once the ship is in hand, whether the delivery is still one to
    /// take: whether it came on what is still the newest connection from that ship. A
    /// delivery from a ship that has since come back as an earlier copy of itself, and
    /// compared notes, would otherwise use up a number that the ship as it now is has
    /// given to a different command.
    pub(crate) fn accept_commands(&self, ship: &str, peer: &str, messages: &[ship_proto::PeerMessage], current: impl FnOnce() -> bool) -> Result<u64, Error> {
        let peer = canonical_ship(peer)?;
        self.inner.with_ship(ship, |ship| {
            if !current() {
                return Err(Error::TooMany("connections from that ship: a newer one has taken the place of this one"));
            }
            ship.accept(&self.inner, &peer, messages)
        })
    }

    /// Whether a ship still has commands that `peer` has yet to answer. If it has, the two
    /// are marked to compare notes: `peer` may have gone back to a state in which it never
    /// had them, and then only comparing notes will show that no answer is coming.
    pub(crate) fn probe_waits(&self, ship: &str, peer: &str) -> Result<bool, Error> {
        self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                let waiting = store::peer_unanswered(conn, peer)? > 0;
                if waiting {
                    store::resync_mark(conn, peer)?;
                }
                Ok(waiting)
            })
        })
    }

    /// The newest audit entries, newest first.
    pub fn audit(&self, ship: &str, limit: usize) -> Result<Vec<AuditEntry>, Error> {
        self.inner.with_ship(ship, |ship| store::audit_tail(&lock(&ship.conn), limit))
    }

    /// Give a ship the public half of its owner's recovery key pair. Copies of the ship made
    /// by `export_ship` are sealed to it from then on, and only the recovery code opens them.
    ///
    /// The owner's own device can make the code, keep it, and send only this public half
    /// (`seal::recovery_public`), so the code is never seen by the machine the ship runs on.
    /// Giving a ship a new key does nothing to copies already made: the old code still
    /// opens those.
    pub fn set_recovery_key(&self, ship: &str, public: [u8; 32]) -> Result<(), Error> {
        if !seal::recovery_key_usable(&public) {
            return Err(Error::InvalidName("not a recovery key a copy can be sealed to".into()));
        }
        self.inner.with_ship(ship, |ship| Ok(store::recovery_set(&lock(&ship.conn), &public)?))
    }

    /// The public half of the recovery key a master ticket gives for a ship, to hand to
    /// `set_recovery_key`. For a ship that was started from a keyfile: whoever holds the
    /// ticket works this out and hands it over, and the ticket itself stays with them.
    pub fn recovery_key_of_ticket(ship: &str, ticket: &str) -> Result<[u8; 32], Error> {
        Ok(seal::recovery_public(&wallet_of(ticket, &canonical_ship(ship)?)?.backup_code()))
    }

    /// Whether a ship has been given a recovery key, and so can be exported.
    pub fn has_recovery_key(&self, ship: &str) -> Result<bool, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::recovery_public(&lock(&ship.conn))?.is_some()))
    }

    /// Write `<dest>/<ship>.ship`, a sealed copy of the ship, plus the module blobs it needs
    /// under `<dest>/blobs`.
    ///
    /// The copy holds everything in the ship's file and its private signing key, because a
    /// ship is its file plus its key. It is sealed to the ship's recovery key, so it can be
    /// made with nobody present and left anywhere: only the owner's recovery code opens it.
    /// A ship that has no recovery key cannot be exported. The copy is put together in
    /// memory, about twice the size of the ship's file while it is made, and nothing
    /// unsealed is written to disk. The module blobs are code, not the ship's data, and are
    /// written as they are.
    ///
    /// Running both the original and an imported copy would give two writers of the same
    /// logs, which nothing here yet prevents.
    ///
    /// A destination in the runtime's `tmp/` (emptied at every start) is refused: looked at
    /// before anything is made, and again just after the destination directory is made. The
    /// second look narrows the gap in which something could swap a part of the destination for
    /// a link into `tmp/`; it does not close it.
    ///
    /// Which agent modules a ship needs is known only to its kernel, so the export contains the
    /// modules the kernel lists. A kernel that leaves one out produces a ship that imports
    /// cleanly and then fails when that agent is first called.
    pub fn export_ship(&self, ship: &str, dest: impl AsRef<Path>) -> Result<(), Error> {
        let name = canonical_ship(ship)?;
        let dest = dest.as_ref();
        // Not into the runtime's scratch directory, or anywhere under it: what is there is
        // removed when the runtime next starts. Decided before anything is made, from the part of
        // the path that exists; a part still to be made may not hold `..`, which would make that
        // decision depend on what is made.
        let (existing, rest) = existing_part(dest)?;
        if rest.iter().any(|part| part == "..") {
            return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "an export's destination may not go up (..) through directories that are not there yet")));
        }
        if existing.starts_with(fs::canonicalize(&self.inner.tmp_dir)?) {
            return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "a ship cannot be exported into its runtime's tmp directory, which is emptied at every start")));
        }
        fs::create_dir_all(dest)?;
        let made = fs::canonicalize(dest)?;
        // Looked at again now that the destination is there: if something swapped a part of it
        // for a link into `tmp/` between the first look and the making, this sees it. It narrows
        // that gap and does not close it: the destination can still be swapped after this.
        if made.starts_with(fs::canonicalize(&self.inner.tmp_dir)?) {
            return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "a ship cannot be exported into its runtime's tmp directory, which is emptied at every start")));
        }
        // The copy is called what the ship's own file is called. Written where the runtime
        // keeps its ships, by whatever path that directory was reached, it would replace
        // the ship with a copy of itself that the runtime cannot open.
        if made == fs::canonicalize(&self.inner.ships_dir)? {
            return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "a ship cannot be exported into the directory its runtime keeps ships in")));
        }
        fs::create_dir_all(dest.join("blobs"))?;
        // One export of a ship at a time, so that the stream and the copy written last are
        // from the same export, however two exports into one place interleave.
        let _exporting = self.inner.exporting(&name);
        let (sealed, recovery, hashes, files) = self.inner.with_ship(&name, |ship| {
            let mut hashes = ship.modules(&self.inner)?;
            let conn = lock(&ship.conn);
            let Some(recovery) = store::recovery_public(&conn)? else { return Err(Error::NoRecoveryKey(name.clone())) };
            hashes.push(store::kernel(&conn)?);
            // The ship's files as of the same moment as the copy.
            let files = store::all_files(&conn)?;
            // A ship is its file plus its key, so the key travels with it, inside the seal.
            let sealed = {
                let contents = store::snapshot(&conn)?;
                seal::seal_export(&recovery, &name, &ship.key.to_bytes(), &contents, random_bytes::<32>()?)
            };
            Ok((sealed, recovery, hashes, files))
        })?;
        for hash in hashes {
            // Read, verify, then rename into place: copying a file onto itself (an export into
            // this runtime's own directory) would truncate it.
            let bytes = self.inner.read_blob(&hash)?;
            let scratch = Scratch::new(&dest.join("blobs"));
            fs::write(&scratch.0, &bytes)?;
            fs::rename(&scratch.0, dest.join("blobs").join(format!("{hash}.wasm")))?;
        }
        // The ship's files go beside the copy, as a stream sealed to the same recovery key and
        // bound to this copy, read from disk outside the ship's slot. A ship with no files has
        // none, and one left from an earlier copy goes: it could only be dropped on import.
        let stream = dest.join(format!("{name}.files"));
        if files.is_empty() {
            match fs::remove_file(&stream) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        } else {
            let scratch = Scratch::new(dest);
            let out = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&scratch.0)?;
            self.write_files_stream(&name, &recovery, &sha256(&sealed), &files, out)?;
            fs::rename(&scratch.0, &stream)?;
        }
        files::seams::between_stream_and_copy(dest);
        // The copy goes in last, and all at once. If anything before this failed, a copy
        // that was already there is still there, whole, with the modules it needs: modules
        // are only ever added. A stream that was replaced before a failure no longer matches
        // the copy, and an import of the two keeps the ship and drops its files.
        Ok(write_private(&dest.join(format!("{name}.ship")), &sealed)?)
    }

    /// Bring in a ship exported by `export_ship`, from this or another runtime, with the
    /// recovery code its copy was sealed to.
    ///
    /// The source is treated as untrusted even once it has opened: its rows are copied into a
    /// freshly created file, and every module it names is verified against its hash. The ship
    /// brings its own kernel, which decides policy for that ship only; the runtime's limits and
    /// the separation between ships do not depend on it.
    ///
    /// The copy is opened and read in memory, up to about twice `max_import_bytes` for a
    /// moment, and what it holds is written to disk only into the new ship's own encrypted
    /// file. The code is used here and not kept. The ship goes on with the recovery key of
    /// that code.
    /// Bring in a ship exported by `export_ship`, with the ship's master ticket. The ticket
    /// opens the copy if the copy was sealed to it, which it was if the ship was made from
    /// the ticket or was given `recovery_key_of_ticket`.
    pub fn import_ship_with_ticket(&self, src: impl AsRef<Path>, ship: &str, ticket: &str) -> Result<(), Error> {
        let name = canonical_ship(ship)?;
        if self.inner.ship_path(&name).exists() {
            return Err(Error::ShipExists(name));
        }
        self.import_ship(src, &name, &wallet_of(ticket, &name)?.backup_code())
    }

    pub fn import_ship(&self, src: impl AsRef<Path>, ship: &str, code: &str) -> Result<(), Error> {
        self.import_ship_counted(src, ship, code).map(drop)
    }

    /// Bring in a ship as `import_ship` does, and say what became of its files.
    ///
    /// The ship's file comes in first, as for a ship without files. Then, if the stream of
    /// its files is beside the copy (`<src>/<ship>.files`), each file in it is checked chunk
    /// by chunk against the hashes in the ship's file and stored under this runtime's key. A
    /// file is kept only if every chunk arrived and matched. Every other file the ship's file
    /// names (no stream, or a stream cut short, damaged, made for another copy, or without
    /// that file) is struck off, with its claims. So a copy without its stream is still a
    /// copy, of the ship without its files. Open uploads are never brought in.
    ///
    /// The ship's appearance under `ships/` is still the moment it is in. Its files are
    /// written to `files/<ship>/` before that; a `files/<ship>/` with no ship is what an
    /// import that did not finish left, and the next import of that name clears it first.
    pub fn import_ship_counted(&self, src: impl AsRef<Path>, ship: &str, code: &str) -> Result<FilesKept, Error> {
        let name = canonical_ship(ship)?;
        let src = src.as_ref();
        let _naming = self.inner.naming(&name);
        let dest_file = self.inner.ship_path(&name);
        // Strictly: this decides that `files/<ship>` belongs to no ship and may be cleared, so
        // an error looking for the ship's file is not taken for its absence.
        if ship_present(&dest_file)? {
            return Err(Error::ShipExists(name));
        }
        // Timed from here, so the limit covers copying and checking the file as well as reading it.
        let deadline = Instant::now() + Duration::from_millis(self.inner.cfg.max_import_millis);

        let source = match open_regular(&src.join(format!("{name}.ship"))) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::UnknownShip(name)),
            Err(e) => return Err(e.into()),
        };
        // The stream of files beside the copy, if there is one. Whether it is there decides
        // what the ship's files come to: with none given, none can arrive, and none is kept.
        let stream = match open_regular(&src.join(format!("{name}.files"))) {
            Ok(file) => Some(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let fresh = Scratch::new(&self.inner.tmp_dir);
        // Counted by bytes read, not by reported size, which a special file can misstate.
        let limit = self.inner.cfg.max_import_bytes;
        let mut sealed = Vec::new();
        if source.take(limit.saturating_add(1)).read_to_end(&mut sealed)? as u64 > limit {
            return Err(Error::BadShipFile(format!("{name}: larger than this runtime will import")));
        }
        // What the stream of files beside the copy is bound to.
        let binding = sha256(&sealed);
        let Some((seed, contents)) = seal::open_export(code, &name, sealed) else {
            return Err(Error::BadShipFile(format!("{name}: not a copy of this ship that this recovery code opens")));
        };
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key();
        let file_key = self.inner.file_key(&name);
        let imported = store::import(
            contents,
            &fresh.0,
            &name,
            &self.inner.cfg,
            deadline,
            &public,
            check_agent_name,
            check_hash,
            &random_bytes::<16>()?,
            &file_key,
            &seal::recovery_public(code),
            stream.is_some(),
        );
        let (kernel_hash, unimported) = match imported {
            // Full while it was built, though built with room to spare: either the copy holds more
            // than the room allowed for building it, or the disk itself is full. SQLite says the
            // same for both, so that is what is said: no size is claimed for a finished file.
            Err(Error::Store(e)) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
                return Err(Error::NotBuilt { ship: name, room: store::building_bytes(self.inner.cfg.max_ship_bytes) });
            }
            other => other?,
        };
        // Packed as tightly as it goes, and only then held to `max_ship_bytes`, within the same
        // deadline. Packed every time, not only when it is over. In each of the five fills the
        // tests try, the packed file had no more pages than the original; that is what was
        // measured, for those five, and nothing is claimed about room for later writes.
        store::compact(&fresh.0, &name, self.inner.cfg.max_ship_bytes, &file_key, deadline)?;
        let fetch = |hash: &str| -> Result<(), Error> {
            // Check the bytes on disk, not the compiled cache, which could hide a damaged blob.
            if self.inner.read_blob(hash).is_err() {
                let bytes = self.inner.read_verified(&src.join("blobs").join(format!("{hash}.wasm")), hash)?;
                self.inner.compile(&bytes)?;
                self.inner.store_blob(hash, &bytes)?;
            }
            Ok(())
        };
        fetch(&kernel_hash)?;
        // Only the ship's kernel knows which agent modules it needs, so ask it, reading the new
        // file without changing it.
        let hashes = {
            let conn = store::open_read_only(&fresh.0, &file_key)?;
            let kernel = self.inner.kernel(&kernel_hash)?;
            let mut staged = Ship {
                name: name.as_str().into(),
                conn: Arc::new(Mutex::new(conn)),
                kernel,
                key: Arc::new(key.clone()),
                incarnation: [0; 16],
                outbox_bytes: 0,
                inbox_bytes: 0,
                journal_owed: false,
            };
            staged.modules(&self.inner)?
        };
        for hash in hashes {
            check_hash(&hash)?;
            fetch(&hash)?;
        }
        if Instant::now() > deadline {
            return Err(Error::BadShipFile(format!("{name}: import took too long")));
        }
        // No ship of this name exists, and none can be made or brought in while this runs, so
        // whatever is in its files directory is left from an import that did not finish.
        let files_root = self.inner.ship_files(&name);
        match fs::remove_dir_all(&files_root) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let mut cleared = Cleared(Some(files_root));
        // The files take as long as their bytes take to read, not `max_import_millis`: what is
        // read is bounded by the lengths in the ship's file, held to `max_file_bytes` above.
        let files = match stream {
            None => FilesKept { kept: 0, dropped: unimported },
            Some(stream) => {
                let staged = store::open_staged(&fresh.0, self.inner.cfg.max_ship_bytes, &file_key)?;
                let kept = self.read_files_stream(&name, code, &binding, stream, &staged)?;
                let dropped = store::files_keep_only(&staged, &kept)?;
                FilesKept { kept: kept.len() as u64, dropped }
            }
        };
        let proof = self.inner.stored_proof(&fresh.0, &name);
        let published = self.inner.publish(&name, &fresh.0, &key, proof)?;
        // The ship is in place from the hard link on, and its files are its own: nothing from
        // here deletes them, whatever goes wrong.
        cleared.0 = None;
        published?;
        // The ship may have arrived with messages waiting to go to other ships, and with
        // events queued.
        self.inner.work_ready(&name);
        Ok(files)
    }

    /// Put to sleep every ship that has been idle for at least `idle`. Returns how many slept.
    pub fn sleep_idle(&self, idle: Duration) -> usize {
        let candidates: Vec<(String, SlotRef)> =
            lock(&self.inner.awake).iter().map(|(name, slot)| (name.clone(), slot.clone())).collect();
        let mut slept = 0;
        for (name, slot) in candidates {
            if let Ok(mut guard) = slot.try_lock() {
                if guard.ship.is_some() && guard.last_used.elapsed() >= idle {
                    // Close the file before giving up the place, so the cap also bounds open files.
                    drop(guard.ship.take());
                    lock(&self.inner.awake).remove(&name);
                    slept += 1;
                }
            };
        }
        self.inner.awake_changed.notify_all();
        slept
    }

    /// Start a thread that puts to sleep, every so often, the ships that have been idle for at
    /// least `idle`, as `sleep_idle` does. It holds the runtime only weakly, and only while it
    /// looks, so it keeps nothing open: once the last other holder lets the runtime go, the
    /// thread ends at its next look. It looks every tenth of `idle`, but never more often than
    /// every 10 milliseconds nor less often than every 30 seconds, so a ship left idle sleeps
    /// between `idle` and `idle` and one look's wait after its last use (plus the time a look
    /// takes). A ship mid-event is never put to sleep, and a ship asleep wakes for the next call
    /// as any ship does.
    pub fn sleep_when_idle(runtime: &Arc<Runtime>, idle: Duration) -> JoinHandle<()> {
        let held = Arc::downgrade(runtime);
        let every = (idle / 10).clamp(Duration::from_millis(10), Duration::from_secs(30));
        std::thread::spawn(move || loop {
            std::thread::sleep(every);
            let Some(runtime) = held.upgrade() else { return };
            runtime.sleep_idle(idle);
        })
    }

    /// Ships that are open or being opened.
    pub fn awake(&self) -> usize {
        lock(&self.inner.awake).len()
    }

    pub fn compiled_modules(&self) -> usize {
        lock(&self.inner.modules).compiled.len()
    }
}

impl Inner {
    /// An event on this ship has queued commands for other ships.
    pub(crate) fn outbound_ready(&self, ship: &str) {
        if let Some(hook) = self.outbound_hook.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
            hook(ship, Ready::Outbound);
        }
    }

    /// A ship has appeared that may have messages for other ships and events queued.
    pub(crate) fn work_ready(&self, ship: &str) {
        if let Some(hook) = self.outbound_hook.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
            hook(ship, Ready::Work);
        }
    }

    /// An event on this ship has put questions to other ships.
    pub(crate) fn asks_ready(&self, ship: &str) {
        if let Some(hook) = self.outbound_hook.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
            hook(ship, Ready::Asks);
        }
    }

    /// An event on this ship that has committed dropped these questions.
    pub(crate) fn asks_dropped(&self, ship: &str, incarnation: [u8; 16], dropped: &[u64]) {
        if let Some(hook) = self.outbound_hook.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
            for seq in dropped {
                hook(ship, Ready::Dropped(incarnation, *seq));
            }
        }
    }

    /// An event on this ship has added to its logs.
    pub(crate) fn logs_grew(&self, ship: &str) {
        *lock(&self.log_growth).entry(ship.to_string()).or_default() += 1;
        self.logs_changed.notify_all();
    }

    /// Hold `name` while a ship is made or brought in under it, waiting for any other doing so.
    fn naming(&self, name: &str) -> Naming<'_> {
        Naming::take(&self.naming, &self.naming_done, name)
    }

    /// Hold `name` while that ship is exported, waiting for any other export of it.
    fn exporting(&self, name: &str) -> Naming<'_> {
        Naming::take(&self.exporting, &self.exporting_done, name)
    }

    /// Until a ship's files directory has been looked through in the life of this runtime:
    /// what in it no row names, for the caller to remove once it has let go of the ship. The
    /// caller marks the ship as looked through only if every removal works.
    fn first_look(&self, name: &str, ship: &Ship) -> Option<Vec<PathBuf>> {
        if lock(&self.swept).contains(name) {
            return None;
        }
        self.files_rubbish(name, &lock(&ship.conn)).ok()
    }

    fn ship_path(&self, name: &str) -> PathBuf {
        self.ships_dir.join(format!("{name}.ship"))
    }

    /// Make a finished ship file and its key appear together under the ship's name.
    ///
    /// Creating and importing both end here, one at a time, so two of them racing for the same
    /// name cannot leave one's file with the other's key. The key goes in first: a key with no
    /// ship is harmless and is replaced next time, while a ship with no key could not be woken.
    /// The hard link never replaces an existing ship.
    /// A moon's proof, as its file has it.
    fn stored_proof(&self, file: &Path, name: &str) -> Option<moon::Proof> {
        let conn = store::open_read_only(file, &self.file_key(name)).ok()?;
        moon::Proof::from_bytes(&store::moon_proof(&conn).ok()??)
    }

    ///
    /// The hard link is the moment the ship exists. An error before it means nothing was
    /// published (`Err`); one after it (`Ok(Err(_))`) means the ship is in place, and that
    /// making it durable failed: whatever belongs to the ship must then be left alone.
    fn publish(&self, name: &str, staged: &Path, key: &SigningKey, proof: Option<moon::Proof>) -> Result<Result<(), Error>, Error> {
        let _together = lock(&self.lifecycle);
        let dest_file = self.ship_path(name);
        if dest_file.exists() {
            return Err(Error::ShipExists(name.to_string()));
        }
        write_key(&self.key_path(name), &self.storage, name, key)?;
        match fs::hard_link(staged, &dest_file) {
            Ok(()) => {
                // The network learns of a new ship here, the one place a ship comes to be. The
                // ship is in place from this moment, so this comes before anything that can
                // still fail: a ship that exists is never unknown to the network.
                if let Some(held) = self.identities.write().unwrap_or_else(PoisonError::into_inner).as_mut() {
                    held.insert(name.to_string(), Held { key: Arc::new(key.clone()), proof });
                }
                if files::seams::hit("after-link") {
                    return Ok(Err(Error::Io(io::Error::other("failure injected after the hard link"))));
                }
                Ok(sync_dir(&self.ships_dir).map_err(Error::from))
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(Error::ShipExists(name.to_string())),
            Err(e) => Err(e.into()),
        }
    }

    fn key_path(&self, name: &str) -> PathBuf {
        self.keys_dir.join(format!("{name}.key"))
    }

    /// The key a ship's file is encrypted under.
    fn file_key(&self, name: &str) -> [u8; 32] {
        seal::ship_file_key(&self.storage, name)
    }

    fn load_key(&self, name: &str) -> Result<SigningKey, Error> {
        load_key(&self.key_path(name), &self.storage, name)
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        self.blobs_dir.join(format!("{hash}.wasm"))
    }

    /// Read a module file, refusing one that is too large or does not match its hash.
    fn read_verified(&self, path: &Path, hash: &str) -> Result<Vec<u8>, Error> {
        let file = match open_regular(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::UnknownModule(hash.to_string())),
            Err(e) => return Err(e.into()),
        };
        let limit = self.cfg.max_module_bytes as u64;
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(Error::BadModule(format!("{hash}: larger than this runtime allows")));
        }
        if sha256_hex(&bytes) != hash {
            return Err(Error::BadModule(format!("{hash}: contents do not match the hash")));
        }
        Ok(bytes)
    }

    fn read_blob(&self, hash: &str) -> Result<Vec<u8>, Error> {
        // Checked here, at the one place a hash turns into a path, because hashes can come from
        // a ship's own kernel.
        check_hash(hash)?;
        self.read_verified(&self.blob_path(hash), hash)
    }

    /// Write a verified blob, replacing whatever is at its path. A rename means readers see
    /// either the old file or the whole new one.
    fn store_blob(&self, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        check_hash(hash)?;
        let path = self.blob_path(hash);
        // read_blob refuses anything but an intact regular file, so a damaged entry is replaced
        // without ever being read in full.
        if self.read_blob(hash).is_ok_and(|existing| existing == bytes) {
            return Ok(());
        }
        let scratch = Scratch::new(&self.tmp_dir);
        // A new name, never one that is there: a leftover of the same name is not written
        // through, whatever it is (see `clear_scratch`).
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&scratch.0)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&scratch.0, path)?;
        Ok(sync_dir(&self.blobs_dir)?)
    }

    fn compile(&self, wasm: &[u8]) -> Result<AgentModule, Error> {
        #[cfg(test)]
        {
            self.compiles.fetch_add(1, Ordering::SeqCst);
            if let Some((entered, go_on)) = lock(&self.compile_gate).take() {
                let _ = entered.send(());
                let _ = go_on.recv();
            }
            if self.compile_panics.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
                panic!("a compile made to panic, for a test");
            }
        }
        let bad = |e: anyhow::Error| Error::BadModule(format!("{e:#}"));
        // Validate the module as given before rewriting it, so a rewrite can never rescue bad input.
        Module::validate(&self.engine, wasm).map_err(bad)?;
        let checked = add_bulk_checks(wasm).map_err(|e| Error::BadModule(e.to_string()))?;
        let module = Module::new(&self.engine, &checked).map_err(bad)?;
        if module.get_export("memory").and_then(|export| export.memory().cloned()).is_none() {
            return Err(Error::BadModule("missing exported memory".into()));
        }
        let api = api::section(wasm, self.cfg.max_api_bytes).map(|found| found.map(<[u8]>::to_vec));
        let page = page::found(wasm, self.cfg.max_page_bytes);
        let compiled = AgentModule { pre: self.linker.instantiate_pre(&module).map_err(bad)?, api, page };
        require_exports(&compiled, &["alloc"])?;
        Ok(compiled)
    }

    /// The compiled kernel module for `hash`.
    fn kernel(&self, hash: &str) -> Result<Arc<AgentModule>, Error> {
        let module = self.module(hash)?;
        require_exports(&module, &["route", "admin"])?;
        Ok(module)
    }

    /// The compiled module for `hash` if it is compiled already, for a question's path, which
    /// compiles nothing and waits for nothing: `ship::ColdModule` if it is not compiled (or is
    /// being compiled), `ship::Contended` if the cache is held by another caller just then
    /// (only ever briefly: nothing is compiled under it), or an error for a module that failed
    /// to compile before.
    pub(crate) fn module_compiled(&self, hash: &str) -> anyhow::Result<Arc<AgentModule>> {
        check_hash(hash)?;
        let modules = match self.modules.try_lock() {
            Ok(modules) => modules,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Err(ship::Contended.into()),
        };
        if let Some(module) = modules.compiled.get(hash) {
            return Ok(module.clone());
        }
        if modules.failed.contains_key(hash) {
            return Err(anyhow::anyhow!("the kernel named an unusable module"));
        }
        Err(ship::ColdModule(hash.to_string()).into())
    }

    /// The compiled module for `hash`, loading and verifying its blob on first use. If another
    /// caller is compiling it now, this waits for that compile (it would have compiled it
    /// anyway) instead of compiling it a second time; a module that failed to compile from its
    /// stored blob before fails again at once, with the same words.
    pub(crate) fn module(&self, hash: &str) -> Result<Arc<AgentModule>, Error> {
        check_hash(hash)?;
        loop {
            let mut modules = lock(&self.modules);
            if let Some(module) = modules.compiled.get(hash) {
                return Ok(module.clone());
            }
            if let Some(why) = modules.failed.get(hash) {
                return Err(Error::BadModule(why.clone()));
            }
            if modules.loading.contains(hash) {
                drop(self.module_loaded.wait(modules).unwrap_or_else(PoisonError::into_inner));
                continue;
            }
            modules.loading.insert(hash.to_string());
            drop(modules);
            return self.load(hash, Loading { inner: self, hash: hash.to_string() });
        }
    }

    /// For tests: keep a note that `what` happened to `of` now, if a test is recording.
    #[cfg(test)]
    pub(crate) fn note(&self, what: &'static str, of: &str) {
        if self.recording.load(Ordering::SeqCst) {
            lock(&self.notes).push((what, of.to_string(), Instant::now(), store::now_ms()));
        }
    }

    /// For tests: the same, with a number of the caller's in place of the wall clock's.
    #[cfg(test)]
    pub(crate) fn note_value(&self, what: &'static str, of: &str, value: u64) {
        if self.recording.load(Ordering::SeqCst) {
            lock(&self.notes).push((what, of.to_string(), Instant::now(), value));
        }
    }

    /// For tests: the same, with the moment given (one taken where it happened).
    #[cfg(test)]
    pub(crate) fn note_at(&self, what: &'static str, of: &str, at: Instant) {
        if self.recording.load(Ordering::SeqCst) {
            lock(&self.notes).push((what, of.to_string(), at, store::now_ms()));
        }
    }

    /// For tests: the notes of `what` about `of`, oldest first, from the `from`th note on.
    #[cfg(test)]
    pub(crate) fn notes_of(&self, what: &str, of: &str, from: usize) -> Vec<(Instant, u64)> {
        lock(&self.notes).iter().skip(from).filter(|(kind, about, _, _)| *kind == what && about == of).map(|(_, _, at, ms)| (*at, *ms)).collect()
    }

    /// For tests: how many notes there are so far (to read only fresh ones after).
    #[cfg(test)]
    pub(crate) fn notes_len(&self) -> usize {
        lock(&self.notes).len()
    }

    /// For tests: forget every compiled module, as a runtime just started has none.
    #[cfg(test)]
    pub(crate) fn forget_modules(&self) {
        lock(&self.modules).compiled.clear();
    }

    /// The mark that `hash` is being compiled, for one caller: `None` if it is compiled
    /// already, or (with `wait` false) is being compiled or has failed. With `wait`, a caller
    /// waits for another's compile of it to end and looks again.
    fn claim(&self, hash: &str, wait: bool) -> Result<Option<Loading<'_>>, Error> {
        let mut modules = lock(&self.modules);
        loop {
            if modules.compiled.contains_key(hash) || (!wait && (modules.loading.contains(hash) || modules.failed.contains_key(hash))) {
                return Ok(None);
            }
            if !modules.loading.contains(hash) {
                modules.loading.insert(hash.to_string());
                return Ok(Some(Loading { inner: self, hash: hash.to_string() }));
            }
            modules = self.module_loaded.wait(modules).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Read `hash`'s blob and compile it, with no lock held, under the caller's mark. A blob
    /// that is read and verified and then fails to compile is remembered as failing (a failure
    /// for want of memory too), so no ordinary call or question compiles it again in this
    /// runtime's life, only an explicit `add_module` of those bytes; one that cannot be read is
    /// not remembered (that costs
    /// a failed read, not a compile, and the blob may yet be stored). So what is remembered is
    /// bounded by the blobs stored.
    fn load(&self, hash: &str, loading: Loading<'_>) -> Result<Arc<AgentModule>, Error> {
        let bytes = self.read_blob(hash)?;
        match self.compile(&bytes) {
            Ok(module) => {
                let module = Arc::new(module);
                loading.done(module.clone());
                Ok(module)
            }
            Err(e) => {
                // The reason as it was given, so that a later call is told it in the same
                // words, not wrapped a second time.
                let why = match &e {
                    Error::BadModule(why) => why.clone(),
                    other => other.to_string(),
                };
                loading.failed(&why);
                Err(e)
            }
        }
    }

    fn slot(&self, name: &str) -> Result<SlotRef, Error> {
        let mut slots = lock(&self.slots);
        if let Some(slot) = slots.get(name) {
            return Ok(slot.clone());
        }
        if !self.ship_path(name).exists() {
            return Err(Error::UnknownShip(name.to_string()));
        }
        let slot = Arc::new(Mutex::new(Slot { ship: None, last_used: Instant::now(), look_owed: false }));
        slots.insert(name.to_string(), slot.clone());
        Ok(slot)
    }

    fn wake(&self, name: &str) -> Result<Ship, Error> {
        self.wake_with(name, false).map_err(|woken| match woken {
            Woken::Failed(e) => e,
            Woken::Cold(hash) => Error::UnknownModule(hash),
            Woken::Busy => Error::UnknownModule("the cache of compiled modules was busy".into()),
        })
    }

    /// Open a ship's file and load what it runs with. With `compiled_only`, for a question, a
    /// kernel not already compiled is not compiled: `Woken::Cold` with its hash, and the file is
    /// closed again.
    fn wake_with(&self, name: &str, compiled_only: bool) -> Result<Ship, Woken> {
        // For a question, the file is not switched to WAL (that writes its header): a question
        // stores no application data on the ship. The next ordinary use switches it.
        let (conn, journal_owed) = if compiled_only {
            store::open_for_question(&self.ship_path(name), self.cfg.durability, self.cfg.max_ship_bytes, &self.file_key(name)).map_err(Woken::Failed)?
        } else {
            store::open_switching(&self.ship_path(name), self.cfg.durability, self.cfg.max_ship_bytes, &self.file_key(name)).map_err(Woken::Failed)?
        };
        // A file with the tables for apps' pages or without: either opens as it is, and nothing
        // is written to it here.
        store::check_meta(&conn, name).map_err(Woken::Failed)?;
        let hash = store::kernel(&conn).map_err(Woken::Failed)?;
        let kernel = if compiled_only {
            match self.module_compiled(&hash) {
                Ok(module) => {
                    require_exports(&module, &["route", "admin"]).map_err(Woken::Failed)?;
                    module
                }
                Err(e) if e.downcast_ref::<ship::Contended>().is_some() => return Err(Woken::Busy),
                Err(e) if e.downcast_ref::<ship::ColdModule>().is_some() => return Err(Woken::Cold(hash)),
                Err(e) => return Err(Woken::Failed(Error::BadModule(format!("{e:#}")))),
            }
        } else {
            self.kernel(&hash).map_err(Woken::Failed)?
        };
        let mut ship = self.woken(name, conn, kernel).map_err(Woken::Failed)?;
        ship.journal_owed = journal_owed;
        Ok(ship)
    }

    fn woken(&self, name: &str, conn: rusqlite::Connection, kernel: Arc<AgentModule>) -> Result<Ship, Error> {
        let key = {
            let _together = lock(&self.lifecycle);
            Arc::new(self.load_key(name)?)
        };
        let (outbox_bytes, inbox_bytes) = (store::outbox_bytes(&conn)?, store::inbox_bytes(&conn)?);
        let incarnation = store::incarnation(&conn)?;
        lock(&self.incarnations).insert(name.to_string(), incarnation);
        Ok(Ship { name: name.into(), conn: Arc::new(Mutex::new(conn)), kernel, key, incarnation, outbox_bytes, inbox_bytes, journal_owed: false })
    }

    fn with_ship<R>(&self, name: &str, f: impl FnOnce(&mut Ship) -> Result<R, Error>) -> Result<R, Error> {
        Ok(self.with_ship_waiting(name, None, f)?.expect("waited for without limit"))
    }

    /// `with_ship`, but with `wait` (a time or none, and a flag) waiting for the ship only until
    /// that time, if there is one, or until the flag is set: its slot is tried every
    /// `QUESTION_LOOK` rather than waited on, and a place among the awake ships likewise
    /// (`reserve_until`). With no time, only the flag ends the wait. `None` if it gave up, with
    /// nothing done. For a question's own task (`net::pursue`), which must not sit holding a
    /// working place, waiting for its ship, once its question is dropped (or, to read the
    /// question, once its time has passed).
    fn with_ship_waiting<R>(&self, name: &str, wait: Option<(Option<Instant>, &AtomicBool)>, f: impl FnOnce(&mut Ship) -> Result<R, Error>) -> Result<Option<R>, Error> {
        let name = canonical_ship(name)?;
        let slot = self.slot(&name)?;
        let mut rubbish = None;
        let result = {
            let mut guard = match wait {
                None => lock(&slot),
                Some((until, stop)) => loop {
                    if stop.load(Ordering::SeqCst) || until.is_some_and(|until| Instant::now() >= until) {
                        return Ok(None);
                    }
                    match slot.try_lock() {
                        Ok(guard) => break guard,
                        Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                        Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(QUESTION_LOOK),
                    }
                },
            };
            if guard.ship.is_none() {
                match wait {
                    None => self.reserve(&name, &slot),
                    Some((until, stop)) => {
                        if !self.reserve_until(&name, &slot, until, stop) {
                            return Ok(None);
                        }
                    }
                }
                match self.wake(&name) {
                    Ok(ship) => {
                        #[cfg(test)]
                        if self.recording.load(Ordering::SeqCst) {
                            lock(&self.ship_wakes).push((Instant::now(), store::now_ms(), name.clone(), WAKE_CAUSE.with(std::cell::Cell::get)));
                        }
                        // A wake for a wait that can be called off (a question's task reading
                        // its question, or writing what came of it) runs none of the upkeep owed
                        // at first wake: that would take the ship again afterwards, with nothing
                        // to call it off. It stays owed, for the next ordinary call.
                        if wait.is_none() {
                            rubbish = self.first_look(&name, &ship);
                            guard.look_owed = false;
                        } else {
                            guard.look_owed = !lock(&self.swept).contains(&name);
                        }
                        guard.ship = Some(ship);
                    }
                    Err(e) => {
                        lock(&self.awake).remove(&name);
                        self.awake_changed.notify_one();
                        return Err(e);
                    }
                }
            } else if guard.look_owed && wait.is_none() {
                // Woken for a question, or for a question's task, which ran none of this.
                rubbish = self.first_look(&name, guard.ship.as_ref().expect("awake"));
                guard.look_owed = false;
            }
            let ship = guard.ship.as_mut().expect("woken above");
            // Woken for a question, which left the file's journal as it was: switched now, by
            // the first ordinary use, as any ordinary open would.
            // Owed only until SQLite says the file is in WAL: where it cannot be, the ship goes
            // on in the old mode, and the switch is tried at each use.
            if ship.journal_owed && store::to_wal(&lock(&ship.conn))? {
                ship.journal_owed = false;
            }
            #[cfg(test)]
            if let Some((entered, go_on)) = lock(&self.event_gate).take() {
                let _ = entered.send(());
                let _ = go_on.recv();
            }
            // If `f` unwinds with a transaction open, the connection is closed before anything
            // else can use it, which rolls the transaction back: nothing may read, or act on,
            // rows that were never committed.
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(ship))) {
                Ok(result) => result,
                Err(unwound) => {
                    drop(guard.ship.take());
                    lock(&self.awake).remove(&name);
                    drop(guard);
                    self.awake_changed.notify_one();
                    std::panic::resume_unwind(unwound);
                }
            };
            let ship = guard.ship.as_mut().expect("woken above");
            // Every operation is meant to end with no transaction open. If one is still open,
            // the cleanup itself failed, so close the file and reopen it on the next call
            // rather than carry on with a connection in an unknown state.
            if !lock(&ship.conn).is_autocommit() {
                drop(guard.ship.take());
                lock(&self.awake).remove(&name);
            }
            // Stamped after the work, so a long event does not make its ship look long idle.
            guard.last_used = Instant::now();
            result
        };
        // This ship is idle again, so a thread waiting for a place can now evict it.
        self.awake_changed.notify_one();
        #[cfg(test)]
        if wait.is_some() {
            self.gates.pass("task let its ship go");
        }
        if let Some(rubbish) = rubbish {
            // Every attempt is made; the ship is looked through only once all have worked.
            let failed = rubbish.iter().filter(|path| files::remove_entry(path).is_err()).count();
            if failed == 0 {
                lock(&self.swept).insert(name.clone());
            }
            // And one batch of what its rows say is to be removed.
            self.empty_trash(&name);
        }
        result.map(Some)
    }

    /// Have a ship in hand for a question from `peer`, and run `f` on it, with the question
    /// waiting for nothing once its time has passed or its asker has given up (what `f` runs is
    /// stopped for time as any call is, `watch_the_clock`). Until the ship is had (its
    /// slot taken, and a place among the awake ships if it is asleep) the question looks every
    /// `QUESTION_LOOK` (5 ms) whether `deadline` has passed (`Asked::Failed`, "it took too
    /// long") or `given_up` is set (`Asked::GivenUp`), and gives up then; and whether the ship is
    /// resting from questions (`Asked::Busy`), refused then without the ship being taken. With
    /// the slot taken:
    /// given up, past its time, or the ship resting from questions from all ships or from
    /// `peer` (`Asked::Busy`), and nothing more is done. Otherwise the ship is woken if it is
    /// asleep, running none of its upkeep (owed to the next ordinary call), and with no module
    /// compiled (`Asked::Cold`, or `Asked::Busy` if the cache of compiled modules is held just
    /// then); then, given up or past its time by now (waking can be slow), nothing is run;
    /// else `f` runs.
    ///
    /// However this ends (an answer, an error, or a panic), as `with_ship` does: a place among
    /// the awake ships taken for a ship that was not woken is given back, a connection left in
    /// a transaction is closed, and the ship is let go. And for a question admitted past the
    /// look at the rests under the slot, the time from that look (the reading of the clock it
    /// was decided on) to letting the slot go is the `t` the ship rests for a few times after
    /// (`ask::rest_after`), on every way out from then on; a question refused before that (given
    /// up, past its time, or resting) is charged nothing.
    pub(crate) fn with_ship_question(
        &self,
        name: &str,
        peer: &str,
        deadline: Instant,
        given_up: &AtomicBool,
        f: impl FnOnce(&mut Ship) -> Result<ask::Asked, Error>,
    ) -> Result<ask::Asked, Error> {
        let name = canonical_ship(name)?;
        let slot = self.slot(&name)?;
        #[cfg(test)]
        let mut waited = false;
        let mut guard = loop {
            if given_up.load(Ordering::SeqCst) {
                return Ok(ask::Asked::GivenUp);
            }
            if Instant::now() >= deadline {
                return Ok(ask::Asked::Failed(ask::TOOK_TOO_LONG));
            }
            // A ship resting from questions refuses this one without being taken at all. (It
            // is looked at again once taken, as a rest can begin while this waits.)
            if ask::resting(&self.ask_rests, &name, peer, Instant::now()) {
                return Ok(ask::Asked::Busy);
            }
            match slot.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    #[cfg(test)]
                    if !waited {
                        waited = true;
                        self.note("question waiting for its slot", peer);
                    }
                    std::thread::sleep(QUESTION_LOOK)
                }
            }
        };
        // When the question was admitted past the look at the rests under the slot, if it was:
        // where its `t` starts.
        let mut admitted = None;
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.question_held(&name, peer, deadline, given_up, &slot, &mut guard, &mut admitted, f)));
        // Whatever came of it.
        let unwound = ran.is_err();
        let open_transaction = guard.ship.as_ref().is_some_and(|ship| !lock(&ship.conn).is_autocommit());
        if unwound || open_transaction {
            drop(guard.ship.take());
        }
        if guard.ship.is_none() {
            lock(&self.awake).remove(&name);
        }
        guard.last_used = Instant::now();
        let ended = Instant::now();
        if let Some(admitted) = admitted {
            ask::rest_after(&self.ask_rests, &name, peer, ended.duration_since(admitted), ended);
            #[cfg(test)]
            lock(&self.answered).push((ended, ended.duration_since(admitted), peer.to_string()));
        }
        drop(guard);
        self.awake_changed.notify_one();
        match ran {
            Ok(result) => result,
            Err(unwound) => std::panic::resume_unwind(unwound),
        }
    }

    /// The part of `with_ship_question` done with the slot taken.
    #[allow(clippy::too_many_arguments)]
    fn question_held(
        &self,
        name: &str,
        peer: &str,
        deadline: Instant,
        given_up: &AtomicBool,
        slot: &SlotRef,
        guard: &mut MutexGuard<'_, Slot>,
        admitted: &mut Option<Instant>,
        f: impl FnOnce(&mut Ship) -> Result<ask::Asked, Error>,
    ) -> Result<ask::Asked, Error> {
        let stopped = || {
            if given_up.load(Ordering::SeqCst) {
                Some(ask::Asked::GivenUp)
            } else if Instant::now() >= deadline {
                Some(ask::Asked::Failed(ask::TOOK_TOO_LONG))
            } else {
                None
            }
        };
        if let Some(stopped) = stopped() {
            return Ok(stopped);
        }
        // The look at the rests that admits it, and the start of its `t`: one reading of the
        // clock for both, so no part of a rest it was admitted after is in its `t`.
        let now = Instant::now();
        if ask::resting(&self.ask_rests, name, peer, now) {
            return Ok(ask::Asked::Busy);
        }
        *admitted = Some(now);
        if guard.ship.is_none() {
            if !self.reserve_until(name, slot, Some(deadline), given_up) {
                return Ok(stopped().unwrap_or(ask::Asked::Failed(ask::TOOK_TOO_LONG)));
            }
            #[cfg(test)]
            {
                self.question_wakes.fetch_add(1, Ordering::SeqCst);
                self.gates.pass("question wake");
                if let Some(wait) = *lock(&self.question_wake_delay) {
                    std::thread::sleep(wait);
                }
            }
            match self.wake_with(name, true) {
                Ok(ship) => {
                    #[cfg(test)]
                    if self.recording.load(Ordering::SeqCst) {
                        lock(&self.ship_wakes).push((Instant::now(), store::now_ms(), name.to_string(), "a question from another ship"));
                    }
                    guard.ship = Some(ship);
                    guard.look_owed = !lock(&self.swept).contains(name);
                }
                Err(Woken::Cold(hash)) => return Ok(ask::Asked::Cold(hash)),
                Err(Woken::Busy) => return Ok(ask::Asked::Busy),
                Err(Woken::Failed(e)) => return Err(e),
            }
        }
        // Waking can take a while; what it took is not a reason to start the handler late.
        if let Some(stopped) = stopped() {
            return Ok(stopped);
        }
        f(guard.ship.as_mut().expect("woken above"))
    }

    /// `reserve`, giving up (false) once `deadline` (if any) passes or `given_up` is set.
    fn reserve_until(&self, name: &str, slot: &SlotRef, deadline: Option<Instant>, given_up: &AtomicBool) -> bool {
        #[cfg(test)]
        let mut waited = false;
        loop {
            if given_up.load(Ordering::SeqCst) || deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return false;
            }
            if self.try_reserve(name, slot) {
                return true;
            }
            #[cfg(test)]
            if !waited {
                waited = true;
                self.note("waiting for an awake place", name);
            }
            let awake = lock(&self.awake);
            let _ = self.awake_changed.wait_timeout(awake, QUESTION_LOOK);
        }
    }

    /// One try at `reserve`: true if a place was had.
    fn try_reserve(&self, name: &str, slot: &SlotRef) -> bool {
        let mut awake = lock(&self.awake);
        if awake.len() < self.cfg.max_awake {
            awake.insert(name.to_string(), slot.clone());
            #[cfg(test)]
            self.note("reserved for a wake", name);
            return true;
        }
        let idle = awake
            .iter()
            .filter_map(|(other, other_slot)| {
                let guard = other_slot.try_lock().ok()?;
                guard.ship.as_ref()?;
                Some((guard.last_used, other.clone(), other_slot.clone()))
            })
            .min_by_key(|(last_used, _, _)| *last_used);
        let Some((_, victim_name, victim)) = idle else { return false };
        let Ok(mut guard) = victim.try_lock() else { return false };
        let Some(ship) = guard.ship.take() else { return false };
        awake.remove(&victim_name);
        awake.insert(name.to_string(), slot.clone());
        #[cfg(test)]
        self.note("reserved for a wake", name);
        drop(awake);
        drop(ship);
        true
    }

    /// Claim a place among the awake ships before opening `name`, closing the least recently
    /// used idle ship if the runtime is full. Waits if every awake ship is mid-event.
    fn reserve(&self, name: &str, slot: &SlotRef) {
        while !self.try_reserve(name, slot) {
            let awake = lock(&self.awake);
            let _ = self.awake_changed.wait_timeout(awake, Duration::from_millis(2));
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_import_limit_covers_the_copy_of_a_full_default_ship() {
        let cfg = Config::default();
        // A copy is the contents of the file and the seal around them, and the contents have
        // never been seen larger than the file's limit (see `Config::import_bytes_for`).
        assert!(cfg.max_import_bytes >= cfg.max_ship_bytes + seal::EXPORT_OVERHEAD as u64);
        assert_eq!(cfg.max_import_bytes, Config::import_bytes_for(cfg.max_ship_bytes));
        assert_eq!(Config::import_bytes_for(1 << 30), (1 << 30) + (64 << 20) + 95);
        assert_eq!(Config::import_bytes_for(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_ship_part_way_through_a_call_is_not_put_to_sleep() {
        let dir = std::env::temp_dir().join(format!("urbit-wasm-{}-lib-mid-event", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rt = Arc::new(Runtime::open(&dir, Config { durability: Durability::Normal, ..Config::default() }).unwrap());
        let kernel = rt.add_module(&crate::net::router_tests::wasm("kernel")).unwrap();
        let counter = rt.add_module(&crate::net::router_tests::wasm("counter")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        rt.install("~zod", "counter", &counter, &Manifest::default()).unwrap();
        // A sleeper that would put any idle ship to sleep at once runs throughout.
        let _sleeper = Runtime::sleep_when_idle(&rt, Duration::ZERO);
        let (entered, at_gate) = std::sync::mpsc::channel();
        let (go_on, released) = std::sync::mpsc::channel();
        *lock(&rt.inner.event_gate) = Some((entered, released));
        let busy = {
            let rt = rt.clone();
            std::thread::spawn(move || rt.deliver("~zod", "counter", b"inc hits"))
        };
        // The call holds the ship's slot at the gate: however long it stays there, and however
        // often the sleeper looks, the ship is not put to sleep, nor by a look forced now.
        at_gate.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rt.sleep_idle(Duration::ZERO), 0);
        assert_eq!(rt.awake(), 1);
        go_on.send(()).unwrap();
        assert_eq!(String::from_utf8(busy.join().unwrap().unwrap().reply).unwrap(), "1");
        // Once the call is over it is idle, and a look puts it to sleep (the sleeper's or this).
        // The sleeper may be part way through putting it to sleep (holding its slot, closing its
        // file) when this looks, which then passes it over and sees it still counted awake: so
        // this looks again until it is asleep, for a few seconds at most.
        let looking = Instant::now();
        while rt.awake() != 0 {
            assert!(looking.elapsed() < Duration::from_secs(5), "the idle ship was not put to sleep");
            rt.sleep_idle(Duration::ZERO);
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(rt);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_size_is_whole_bytes_or_whole_kib_mib_or_gib() {
        let cases = [("0", Some(0)), ("1", Some(1)), ("1024", Some(1024)), ("0K", Some(0)), ("1K", Some(1024)), ("3M", Some(3 << 20)), ("10G", Some(10 << 30)), ("18446744073709551615", Some(u64::MAX))];
        for (written, size) in cases {
            assert_eq!(parse_size(written), size, "{written}");
        }
        for written in ["", "K", "1k", "1m", "1g", "1T", "1KB", "1 K", " 1", "1 ", "-1", "+1", "1.5G", "0x10", "18446744073709551616", "17179869184G", "１"] {
            assert_eq!(parse_size(written), None, "{written}");
        }
    }
}
