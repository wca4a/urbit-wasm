//! An app's web page: its files, which travel in the agent's module (the custom section
//! `ship.page.v1`, see `ship_proto::page`) and are checked when the agent is installed; the
//! one-time codes the ship's own page opens an app's page with; and the sessions an app's page
//! holds at its own address, each good for that one agent.
//!
//! Nothing here is on the event path. The HTTP server (`server.rs`) decides who may reach what;
//! this keeps the files, the codes and the sessions.

use std::collections::HashMap;
use std::sync::Arc;

use ship_proto::describe::{custom_section, SectionError};
use ship_proto::page::{self as rules, MEDIA_TYPES};

use crate::{check_agent_name, hex, lock, random_bytes, secret_hash, store, Error, Runtime};

/// The custom section a module carries its page in.
pub const SECTION: &str = rules::SECTION;

/// The file served for the root of an app's address, and for any address of it that is not a
/// file and whose last part holds no dot.
pub const INDEX: &str = rules::INDEX;

/// The first part of the addresses at an app's address that are the ship's, not the page's.
pub const RESERVED: &str = rules::RESERVED;

/// How many pages are kept read, one for each module, the least recently used let go first.
pub const CACHE_ENTRIES: usize = 8;

/// The most the pages kept read may take together: past it the least recently used are let go,
/// and a page charged more than this alone is served and not kept.
pub const CACHE_BYTES: usize = 32 << 20;

/// How long a code the ship's own page makes is good for.
pub const CODE_MILLIS: u64 = 120_000;

/// How long a pass is good for: the one-time secret a good code is traded for, which the ship's
/// check page holds while the browser is checked, and which then opens the page. Ten minutes, since
/// the owner may be reading the check page's warning before pressing "Open anyway".
pub const PASS_MILLIS: u64 = 600_000;

/// The most page codes a ship keeps waiting. Making one more drops the oldest first, so the
/// ship's own page always opens.
pub const MOST_CODES: usize = 512;

/// The most page sessions a ship holds. Opening one more ends the oldest first.
pub const MOST_SESSIONS: usize = 1024;

/// The most apps the ship's own page lists.
pub const MOST_LISTED: usize = 64;

/// The most agents a ship lists as having a page: more than any kernel here allows agents.
pub const MOST_PAGE_AGENTS: usize = 1024;

/// What each file of a page kept read is charged beyond its path and its bytes: its record and
/// its share of the table that finds it, about.
pub const FILE_RECORD_BYTES: usize = 96;

/// What stands between an app's agent and its ship in the label of the app's own address:
/// `book-0-zod`. It holds a digit, and a ship's name never does.
pub const LABEL_SEPARATOR: &str = "-0-";

/// The longest label a host name may have: an app whose label would be longer has no page.
pub const MOST_LABEL_BYTES: usize = 63;

/// The bundled kernel's own answer, word for word, when it is asked to route to an agent that is
/// not installed (`kernel/src/lib.rs`). Only this answer confirms that a listed agent is gone; a
/// ship whose own kernel words it differently never has such a listing dropped.
pub(crate) fn kernel_has_no_agent(agent: &str) -> String {
    format!("no agent named {agent}")
}

/// The longest whole host name (label and suffix, with no port and no final dot): an app whose
/// name would be longer has no page.
pub const MOST_HOST_BYTES: usize = 253;

/// What an app's label may not begin with, whatever makes it so (an agent named `xn--book`, or
/// `xn-` and the `-0-` after it): in a host name it marks an internationalised label, and some
/// clients refuse such a label that is not one.
pub const RESERVED_LABEL_PREFIX: &str = "xn--";

/// The label of `agent`'s own address on `ship`: `<agent>-0-<ship>`, when it reads back as exactly
/// that agent and that ship and is at most `MOST_LABEL_BYTES`; otherwise the app has no address.
pub fn app_label(agent: &str, ship: &str) -> Option<String> {
    let label = format!("{agent}{LABEL_SEPARATOR}{ship}");
    (parse_app_label(&label) == Some((agent, ship))).then_some(label)
}

/// The agent and the ship an app's label names, when it names one. The rule, which keeps an
/// app's address and a ship's apart by construction:
///
/// - the label is split at its LAST `-0-`: the ship's name after it (which, holding no digit,
///   cannot itself hold `-0-`), the agent's before it (any valid name, `--` and `-0-` included);
/// - a label that holds a digit is never read as a ship's name (no ship's name holds one), and a
///   label that holds none is never read as an app's (every app's holds the `0` of `-0-`);
/// - the agent's name is valid and not `kernel`, the ship's is a ship's name exactly, the label
///   is at most `MOST_LABEL_BYTES`, and the completed label does not begin `xn--`
///   (`RESERVED_LABEL_PREFIX`).
///
/// The whole host name, label and suffix, must also be at most `MOST_HOST_BYTES`
/// (`app_host_fits`), which needs the suffix and is checked with it.
pub fn parse_app_label(label: &str) -> Option<(&str, &str)> {
    let (agent, ship) = label.rsplit_once(LABEL_SEPARATOR)?;
    let fine = label.len() <= MOST_LABEL_BYTES
        && ship_proto::is_agent_name(agent)
        && agent != "kernel"
        && !label.starts_with(RESERVED_LABEL_PREFIX)
        && crate::canonical_ship(ship).is_ok_and(|named| named == ship);
    fine.then_some((agent, ship))
}

/// Whether a label and the server's suffix make a host name of at most `MOST_HOST_BYTES`.
pub fn app_host_fits(label: &str, suffix: &str) -> bool {
    label.len().saturating_add(suffix.len()) <= MOST_HOST_BYTES
}

/// `app_label`, when the whole host name under `suffix` fits too.
pub fn app_label_under(agent: &str, ship: &str, suffix: &str) -> Option<String> {
    app_label(agent, ship).filter(|label| app_host_fits(label, suffix))
}

/// How the ship's own page shows an app it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    /// Its page can be read now, and it has an address: a code can be made for it.
    Open,
    /// Its page cannot be read just now.
    Unreadable,
    /// Its address's label would begin `xn--`, so it has none (`RESERVED_LABEL_PREFIX`).
    NoAddress,
}

/// Labels for the three kinds of secret a page uses, apart from each other and from a device's
/// token and a sign-in code, so that none can be offered as another. A pass is kept as a code is,
/// in `page_codes`, under its own label: a code offered as a pass, or a pass as a code, is not
/// found.
const CODE_DOMAIN: &[u8] = b"ship.v1.page-code\n";
const PASS_DOMAIN: &[u8] = b"ship.v1.page-pass\n";
const SESSION_DOMAIN: &[u8] = b"ship.v1.page-session\n";

/// A page's files, as they passed the checks: by path, each with its media type (where it is in
/// `ship_proto::page::MEDIA_TYPES`) and its bytes.
#[derive(Debug)]
pub struct Files {
    files: HashMap<String, (usize, Vec<u8>)>,
    bytes: usize,
}

impl Files {
    /// The file at `path`, exactly: the `Content-Type` it is sent with (from the fixed list,
    /// never the section's own text) and its bytes.
    pub fn get(&self, path: &str) -> Option<(&'static str, &[u8])> {
        self.files.get(path).map(|(kind, body)| (MEDIA_TYPES[*kind].1, &body[..]))
    }

    /// How many files it has.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether it has none (a page never does: it has its `index.html`).
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The bytes it is charged in the cache: each file's path and bytes, and
    /// `FILE_RECORD_BYTES` for each file's record.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Its files as kept, from a section `check` passed. Each path and body is trimmed to its
    /// length before it is charged: a decoder may leave a field's buffer larger than what it
    /// holds (a field given twice keeps the first one's room), and only what is held is kept.
    fn of(page: rules::Page) -> Files {
        let mut bytes = 0;
        let mut files: HashMap<String, (usize, Vec<u8>)> = page
            .files
            .into_iter()
            .map(|file| {
                let kind = rules::media_type_index(&file.media_type).expect("checked");
                let (mut path, mut body) = (file.path, file.body);
                path.shrink_to_fit();
                body.shrink_to_fit();
                bytes += path.len() + body.len() + FILE_RECORD_BYTES;
                (path, (kind, body))
            })
            .collect();
        files.shrink_to_fit();
        Files { files, bytes }
    }
}

/// The words for a section that cannot be read, in the runtime's voice.
fn section_words(error: SectionError) -> String {
    match error {
        SectionError::Unreadable(e) => format!("the module cannot be read: {e}"),
        SectionError::MoreThanOne => format!("the module has more than one {SECTION} section"),
        SectionError::TooLarge { bytes, limit } => rules::Broken::TooLarge { bytes, limit }.to_string(),
    }
}

/// What a module's verified bytes hold of a page, learnt when they are compiled: a page that
/// follows the rules (`Ok(true)`), none (`Ok(false)`), or why the section cannot be used. The
/// section is found (at most one, at most `limit` bytes, before anything of it is read) and
/// checked whole (`ship_proto::page::check`); nothing of it is kept.
pub(crate) fn found(module: &[u8], limit: usize) -> Result<bool, String> {
    match custom_section(module, SECTION, limit) {
        Ok(None) => Ok(false),
        Ok(Some(bytes)) => rules::check(bytes, limit).map(|_| true).map_err(|broken| broken.to_string()),
        Err(error) => Err(section_words(error)),
    }
}

/// The check made when an agent is installed: a module with no page passes, and one whose page
/// breaks a rule is refused with `Error::BadModule` naming it, before the kernel is asked.
pub(crate) fn check_install(found: &Result<bool, String>) -> Result<(), Error> {
    match found {
        Ok(_) => Ok(()),
        Err(why) => Err(Error::BadModule(format!("{SECTION}: {why}"))),
    }
}

/// A module's page read from its bytes: `None` for a module with none, or one that does not
/// follow the rules under this runtime's `max_page_bytes`.
fn read(module: &[u8], limit: usize) -> Option<Files> {
    let bytes = custom_section(module, SECTION, limit).ok()??;
    rules::check(bytes, limit).ok().map(Files::of)
}

/// Pages read, by the content hash of the module they came from, and the modules found to have
/// none. Bounded by count (`CACHE_ENTRIES`) and by what the pages are charged (`CACHE_BYTES`; a page
/// charged more than that alone is served and not kept): past either the least recently used is
/// let go. A module's content
/// fixes its page, so an entry never goes stale. A failure to read the bytes is not kept.
pub(crate) struct Cache {
    entries: HashMap<String, (Option<Arc<Files>>, u64)>,
    clock: u64,
    /// The most the pages kept may be charged together (`CACHE_BYTES`; a test gives a smaller one).
    pub(crate) budget: usize,
    /// Pages read from modules' bytes and finished, for the tests.
    pub(crate) builds: u64,
}

impl Default for Cache {
    fn default() -> Self {
        Cache { entries: HashMap::new(), clock: 0, budget: CACHE_BYTES, builds: 0 }
    }
}

impl Cache {
    fn get(&mut self, hash: &str) -> Option<Option<Arc<Files>>> {
        self.clock += 1;
        let clock = self.clock;
        self.entries.get_mut(hash).map(|(found, used)| {
            *used = clock;
            found.clone()
        })
    }

    fn put(&mut self, hash: &str, found: Option<Arc<Files>>) {
        // A page charged more than the whole budget is served and never kept.
        if found.as_ref().is_some_and(|files| files.bytes > self.budget) {
            return;
        }
        self.clock += 1;
        self.entries.insert(hash.to_string(), (found, self.clock));
        let bytes = |entries: &HashMap<String, (Option<Arc<Files>>, u64)>| entries.values().map(|(found, _)| found.as_ref().map_or(0, |files| files.bytes)).sum::<usize>();
        while self.entries.len() > CACHE_ENTRIES || bytes(&self.entries) > self.budget {
            let oldest = self.entries.iter().filter(|(kept, _)| kept.as_str() != hash).min_by_key(|(_, (_, used))| *used).map(|(kept, _)| kept.clone());
            match oldest {
                Some(oldest) => self.entries.remove(&oldest),
                None => break,
            };
        }
    }

    /// How many are kept, and the bytes their pages take.
    pub(crate) fn held(&self) -> (usize, usize) {
        (self.entries.len(), self.entries.values().map(|(found, _)| found.as_ref().map_or(0, |files| files.bytes)).sum())
    }
}

impl crate::Inner {
    /// The page of the module with this hash, read once and then kept (see `Cache`). `None` for
    /// a module with no page, or with one that does not follow the rules. An error, and nothing
    /// kept, when the module's bytes cannot be read.
    pub(crate) fn page_files(&self, hash: &str) -> Result<Option<Arc<Files>>, Error> {
        if let Some(found) = lock(&self.pages).get(hash) {
            return Ok(found);
        }
        // Read with the cache let go, as descriptions are: two callers may read the same page at
        // once, and the second to finish replaces the first's, which is the same.
        let module = self.read_blob(hash)?;
        let built = read(&module, self.cfg.max_page_bytes).map(Arc::new);
        drop(module);
        let mut cache = lock(&self.pages);
        cache.builds += 1;
        cache.put(hash, built.clone());
        Ok(built)
    }
}

/// Whether text is a page code as the ship makes one: 32 small hexadecimal digits.
fn code_shape(code: &str) -> bool {
    code.len() == 32 && code.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Runtime {
    /// The page an agent's module carries (kept: see `Cache`): `None` for an agent that is not
    /// installed, or whose module has no page, or one that does not follow the rules. The agent's
    /// module is the one the kernel names when it routes an owner's command to it, as for its
    /// description.
    pub fn page(&self, ship: &str, agent: &str) -> Result<Option<Arc<Files>>, Error> {
        check_agent_name(agent)?;
        let hash = self.inner.with_ship(ship, |ship| ship.module_of(&self.inner, agent))?;
        match hash {
            Some(hash) => self.inner.page_files(&hash),
            None => Ok(None),
        }
    }

    /// The agents of a ship that have a page now and an address, by name (`page_listing` with no
    /// suffix, keeping those that can be opened).
    pub fn page_agents(&self, ship: &str) -> Result<Vec<String>, Error> {
        Ok(self.page_listing(ship)?.into_iter().filter(|(_, listed)| *listed == Listed::Open).map(|(agent, _)| agent).collect())
    }

    /// `page_listing_under` with no suffix: the label's own length is all that is held.
    pub fn page_listing(&self, ship: &str) -> Result<Vec<(String, Listed)>, Error> {
        self.page_listing_under(ship, "")
    }

    /// The agents of a ship the ship's own page lists under the server's `suffix`, by name, at most
    /// `MOST_LISTED`, each with how it is shown (`Listed`): those installed with a page now
    /// (each looked at again with `page`, so that an agent whose module no longer has one, or
    /// that is not installed, is left out), whose address's label reads back as exactly that agent
    /// on this ship and fits, label and whole host name (`app_label_under`). An agent whose label
    /// would begin `xn--` has no address and is listed to say so. The limit applies after those left
    /// out.
    pub fn page_listing_under(&self, ship: &str, suffix: &str) -> Result<Vec<(String, Listed)>, Error> {
        let named = crate::canonical_ship(ship)?;
        let listed = self.inner.with_ship(ship, |ship| Ok(store::page_agents(&lock(&ship.conn), MOST_PAGE_AGENTS)?))?;
        let mut shown = Vec::new();
        for agent in listed {
            if shown.len() == MOST_LISTED {
                break;
            }
            if check_agent_name(&agent).is_err() {
                continue;
            }
            let reserved = format!("{agent}{LABEL_SEPARATOR}{named}").starts_with(RESERVED_LABEL_PREFIX);
            if !reserved && app_label_under(&agent, &named, suffix).is_none() {
                continue;
            }
            match self.page(ship, &agent) {
                Ok(None) => {}
                _ if reserved => shown.push((agent, Listed::NoAddress)),
                Ok(Some(_)) => shown.push((agent, Listed::Open)),
                Err(_) => shown.push((agent, Listed::Unreadable)),
            }
        }
        Ok(shown)
    }

    /// One code for each of `agents`, each opening that agent's page once, for `device`, within
    /// `CODE_MILLIS`, in one transaction: `None` in place of a code for an agent the ship does not
    /// list as having a page (checked in that transaction), whose module has no page now, or whose
    /// address's label does not read back as exactly it on this ship (`app_label`), and for
    /// every agent when `device` is not signed in (checked in that transaction). Returned this
    /// once; the ship keeps only their hashes.
    pub fn page_codes(&self, ship: &str, device: u64, agents: &[String]) -> Result<Vec<Option<String>>, Error> {
        self.page_codes_under(ship, device, agents, "", std::time::Duration::from_millis(CODE_MILLIS))
    }

    /// `page_codes`, each good for `valid` or `CODE_MILLIS`, whichever is shorter: for the tests,
    /// which give a shorter life. No code lives longer than `CODE_MILLIS`.
    #[doc(hidden)]
    pub fn page_codes_for(&self, ship: &str, device: u64, agents: &[String], valid: std::time::Duration) -> Result<Vec<Option<String>>, Error> {
        self.page_codes_under(ship, device, agents, "", valid)
    }

    /// `page_codes_for` under the server's `suffix`: no code for an agent whose whole host name
    /// would be longer than `MOST_HOST_BYTES`.
    pub fn page_codes_under(&self, ship: &str, device: u64, agents: &[String], suffix: &str, valid: std::time::Duration) -> Result<Vec<Option<String>>, Error> {
        let valid = valid.min(std::time::Duration::from_millis(CODE_MILLIS));
        if agents.is_empty() {
            return Ok(Vec::new());
        }
        for agent in agents {
            check_agent_name(agent)?;
        }
        // The listing is checked against the agent's module now, at every use: a listing brought
        // in by an import for an agent that is not installed, or whose module has no page, gets no
        // code; nor does an agent with no address on this ship (`app_label_under`).
        let named = crate::canonical_ship(ship)?;
        let paged: Vec<bool> = agents.iter().map(|agent| app_label_under(agent, &named, suffix).is_some() && matches!(self.page(ship, agent), Ok(Some(_)))).collect();
        let codes: Vec<String> = agents.iter().map(|_| random_bytes::<16>().map(|bytes| hex(&bytes))).collect::<Result<_, _>>()?;
        self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                let now = store::now_ms();
                if !store::device_known(conn, device)? {
                    return Ok(vec![None; agents.len()]);
                }
                let mut issued = Vec::with_capacity(agents.len());
                for ((agent, code), paged) in agents.iter().zip(&codes).zip(&paged) {
                    if !paged || !store::page_listed(conn, agent)? {
                        issued.push(None);
                        continue;
                    }
                    store::page_code_add(conn, &secret_hash(CODE_DOMAIN, code), agent, device, now, now.saturating_add(valid.as_millis() as u64), MOST_CODES)?;
                    issued.push(Some(code.clone()));
                }
                Ok(issued)
            })
        })
    }

    /// Trade a code for a pass to `agent`'s page: a fresh pass (128 random bits, 32 hexadecimal
    /// digits), returned this once (the ship keeps only its hash, in `page_codes`, under its own
    /// label), good for `PASS_MILLIS`, for the same agent and device; or `None` when the code is not
    /// one this ship made for this agent, in time, for a device still signed in, while the ship
    /// lists the agent as having a page. Its use and the pass's making are one transaction: when it
    /// commits on the ship that made the code, the code is used up, whether a pass was made or not
    /// (at another app's address of that ship too); if it fails, the code is as it was, and the
    /// failure of the ship's storage is an error. A code of another ship is not found here, and
    /// stays good where it was made. No session is made here: that is `page_open`, with the pass.
    pub fn page_enter(&self, ship: &str, agent: &str, code: &str) -> Result<Option<String>, Error> {
        check_agent_name(agent)?;
        if !code_shape(code) {
            return Ok(None);
        }
        let pass = hex(&random_bytes::<16>()?);
        let (code_hash, pass_hash) = (secret_hash(CODE_DOMAIN, code), secret_hash(PASS_DOMAIN, &pass));
        let made = self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                let now = store::now_ms();
                match store::page_code_take(conn, &code_hash, now)? {
                    Some((for_agent, device)) if for_agent == agent && store::page_listed(conn, agent)? => {
                        store::page_code_add(conn, &pass_hash, agent, device, now, now.saturating_add(PASS_MILLIS), MOST_CODES)?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            })
        })?;
        Ok(made.then_some(pass))
    }

    /// Trade a pass from `page_enter` for a session of `agent`'s page: a fresh token, returned
    /// this once (the ship keeps only its hash), or `None` when the pass is not one this ship made
    /// for this agent, in time, for a device still signed in, while the ship lists the agent as
    /// having a page. Its use and the session's making are one transaction: when it commits, the
    /// pass is used up, whether a session was made or not (for another agent's pass too); if it
    /// fails, the pass is as it was. A pass of another ship is not found here, and stays good where
    /// it was made; a code offered as a pass is not found either.
    pub fn page_open(&self, ship: &str, agent: &str, pass: &str) -> Result<Option<String>, Error> {
        check_agent_name(agent)?;
        if !code_shape(pass) {
            return Ok(None);
        }
        let token = hex(&random_bytes::<32>()?);
        let (pass_hash, token_hash) = (secret_hash(PASS_DOMAIN, pass), secret_hash(SESSION_DOMAIN, &token));
        let made = self.inner.with_ship(ship, |ship| {
            ship.transact(|conn| {
                let now = store::now_ms();
                match store::page_code_take(conn, &pass_hash, now)? {
                    Some((for_agent, device)) if for_agent == agent && store::page_listed(conn, agent)? => {
                        store::page_session_add(conn, &token_hash, agent, device, now, MOST_SESSIONS)?;
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            })
        })?;
        Ok(made.then_some(token))
    }

    /// The device whose code made the page session that holds `token`, if it is a session of
    /// `agent`'s page and that device is still signed in.
    pub fn page_session(&self, ship: &str, agent: &str, token: &str) -> Result<Option<u64>, Error> {
        let hash = secret_hash(SESSION_DOMAIN, token);
        let found = self.inner.with_ship(ship, |ship| Ok(store::page_session_find(&lock(&ship.conn), &hash)?))?;
        Ok(found.filter(|(of, _)| of == agent).map(|(_, device)| device))
    }

    /// End the page session that holds `token`, if it is `agent`'s. Whether there was one.
    pub fn page_leave(&self, ship: &str, agent: &str, token: &str) -> Result<bool, Error> {
        let hash = secret_hash(SESSION_DOMAIN, token);
        self.inner.with_ship(ship, |ship| ship.transact(|conn| Ok(store::page_session_end(conn, &hash, agent)?)))
    }

    /// End every session of `agent`'s page, from every device, and drop its codes. How many
    /// sessions there were.
    pub fn page_end(&self, ship: &str, agent: &str) -> Result<usize, Error> {
        check_agent_name(agent)?;
        self.inner.with_ship(ship, |ship| ship.transact(|conn| Ok(store::page_end_agent(conn, agent)?)))
    }

    /// Every page session a ship holds, as (agent, device, made in milliseconds since 1970),
    /// oldest first.
    pub fn page_sessions(&self, ship: &str) -> Result<Vec<(String, u64, u64)>, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::page_sessions(&lock(&ship.conn))?))
    }

    /// How many page codes a ship has waiting.
    pub fn page_codes_waiting(&self, ship: &str) -> Result<usize, Error> {
        self.inner.with_ship(ship, |ship| Ok(store::page_code_count(&lock(&ship.conn))?))
    }

    /// How many modules' pages (or lack of one) are kept read now, and the bytes they take.
    pub fn pages_held(&self) -> (usize, usize) {
        lock(&self.inner.pages).held()
    }
}

#[cfg(test)]
#[path = "page_tests.rs"]
mod tests;
