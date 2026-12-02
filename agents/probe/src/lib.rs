//! A typed agent for the tests of app pages in a real browser (`runtime/tests/browser.rs`). Its
//! page (`page/`) asks the agent what to try, notes `start <name>`, tries that one way out of the
//! page, and notes `after <name>: <what the page saw>`; with no name it notes `open`. The test
//! says what to try next with `Next` and reads the notes with `State`. Owner only: a call from
//! anyone but the owner (or the owner's page, which calls as the owner) is refused.

use ship_sdk::api::{fault, Fault};
use ship_sdk::pbjson_types::Empty;
use ship_sdk::prost::Message;
use ship_sdk::{invocation, kv};

ship_sdk::include_api!();

// The page in `page/`, packed by the build script, travels in the module.
ship_sdk::include_page!();

use api::probe::_interfaces::probe_api;
use api::probe::{NextRequest, NoteRequest, Seen};

/// The most a note may hold, in bytes.
const MOST_NOTE_BYTES: usize = 512;
/// How many notes are kept: the last ones.
const KEPT_NOTES: usize = 64;
/// The most the name of what to try next may hold, in bytes.
const MOST_NAME_BYTES: usize = 64;

/// The type that implements the interface. Everything is in one key.
struct Probe;

/// The most the probe itself can store under `seen`: 64 notes, each one tag byte, at most two
/// length bytes and at most 512 bytes; and the name, one tag byte, one length byte and at most 64
/// bytes. 33,026 bytes.
const MOST_STORED_BYTES: usize = KEPT_NOTES * (MOST_NOTE_BYTES + 3) + MOST_NAME_BYTES + 2;

// The host's own read of a stored value, the same import the SDK declares. The probe calls it
// itself rather than through `kv::get`: `kv::get` asks again with a buffer as large as the value,
// and the host charges fuel for every byte it copies, so a value far larger than the probe could
// have written would use up the event before its length could be looked at. Asked once with a
// buffer of `MOST_STORED_BYTES`, the host answers with the length of a value that does not fit,
// without loading it.
#[link(wasm_import_module = "host")]
extern "C" {
    fn kv_get(key: *const u8, key_len: u32, buf: *mut u8, buf_cap: u32) -> i64;
}

/// What is kept, held to the bounds every time it is loaded: a module replaced under the same name
/// keeps its stored values, and what an earlier module stored under `seen` may be out of bounds.
/// The host is asked once, with a buffer of `MOST_STORED_BYTES`: nothing stored gives nothing; a
/// value longer than that is not the probe's and is never loaded, and nothing is kept, as for bytes
/// that do not decode. What fits is decoded and held to the bounds: a note over 512 bytes is
/// dropped, only the last 64 notes are kept, and a name over 64 bytes becomes empty.
fn load() -> Seen {
    let key = b"seen";
    let mut buf = vec![0u8; MOST_STORED_BYTES];
    // SAFETY: the key and the buffer are valid for the lengths given, and the host writes into the
    // buffer only a value that fits it.
    let said = unsafe { kv_get(key.as_ptr(), key.len() as u32, buf.as_mut_ptr(), buf.len() as u32) };
    let Ok(length) = usize::try_from(said) else { return Seen::default() };
    if length > buf.len() {
        return Seen::default();
    }
    bounded(Seen::decode(&buf[..length]).unwrap_or_default())
}

fn bounded(mut seen: Seen) -> Seen {
    seen.notes.retain(|note| note.len() <= MOST_NOTE_BYTES);
    let over = seen.notes.len().saturating_sub(KEPT_NOTES);
    seen.notes.drain(..over);
    if seen.name.len() > MOST_NAME_BYTES {
        seen.name.clear();
    }
    seen
}

fn keep(seen: &Seen) {
    kv::put(b"seen", &seen.encode_to_vec());
}

/// Refused unless the call is the owner's.
fn owner_only() -> Result<(), Fault> {
    if invocation().source.is_some_and(|source| source.owner) {
        Ok(())
    } else {
        Err(fault("owner-only", "only the ship's owner may use the probe"))
    }
}

impl probe_api::Handlers for Probe {
    fn note(request: NoteRequest) -> Result<Empty, Fault> {
        owner_only()?;
        if request.text.len() > MOST_NOTE_BYTES {
            return Err(fault("too-long", &format!("a note holds at most {MOST_NOTE_BYTES} bytes")));
        }
        let mut seen = load();
        seen.notes.push(request.text);
        let over = seen.notes.len().saturating_sub(KEPT_NOTES);
        seen.notes.drain(..over);
        keep(&seen);
        Ok(Empty {})
    }

    fn next(request: NextRequest) -> Result<Empty, Fault> {
        owner_only()?;
        if request.name.len() > MOST_NAME_BYTES {
            return Err(fault("too-long", &format!("a name holds at most {MOST_NAME_BYTES} bytes")));
        }
        let mut seen = load();
        seen.name = request.name;
        keep(&seen);
        Ok(Empty {})
    }

    fn state(_: Empty) -> Result<Seen, Fault> {
        owner_only()?;
        Ok(load())
    }
}

ship_sdk::typed_agent!(api = api, serve = [probe_api::Interface => Probe]);
