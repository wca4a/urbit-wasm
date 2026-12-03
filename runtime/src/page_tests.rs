//! Apps' pages in the ship's file: a ship stays at schema 13, paying nothing for pages, until a
//! module with a page is first installed, which makes the tables in its own transaction (refused,
//! changing nothing, when there is no room for them); and what an import takes of pages, from a
//! copy made at either version. Inside the crate, to reach
//! a ship's file under its key while the ship sleeps, and to import a copy's contents directly.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use ship_proto::{Manifest, Provide};

use crate::{check_agent_name, check_hash, lock, store, Config, Durability, Error, Runtime};

fn wasm(name: &str) -> Vec<u8> {
    crate::net::router_tests::wasm(name)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("urbit-wasm-{}-page-unit-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fast() -> Config {
    Config { durability: Durability::Normal, ..Config::default() }
}

/// A session of `agent`'s page from `code`, as the server makes one: the code traded for a pass
/// (`page_enter`), and the pass for a session (`page_open`). `None` when either is refused.
fn session(rt: &Runtime, agent: &str, code: &str) -> Option<String> {
    let pass = rt.page_enter("~zod", agent, code).unwrap()?;
    rt.page_open("~zod", agent, &pass).unwrap()
}

fn book_manifest() -> Manifest {
    Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: true, asked: true }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses: vec![],
    }
}

/// A runtime with `~zod`, the guestbook as `book` (a page), a device signed in, a page session
/// open for it, and a code waiting; and the ship's public key, its device's number and the
/// session's token.
fn ship(dir: &TempDir) -> (Runtime, VerifyingKey, u64, String) {
    let rt = Runtime::open(&dir.0, fast()).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    rt.install("~zod", "book", &book, &book_manifest()).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, device) = rt.sign_in_once("~zod", &code, "a browser").unwrap();
    let codes = rt.page_codes("~zod", device.id, &["book".to_string(), "book".to_string()]).unwrap();
    let token = session(&rt, "book", codes[0].as_deref().unwrap()).unwrap();
    let key = VerifyingKey::from_bytes(&rt.public_key("~zod").unwrap()).unwrap();
    (rt, key, device.id, token)
}

/// Put every ship to sleep, so that its file can be opened apart.
fn asleep(rt: &Runtime) {
    rt.sleep_idle(Duration::ZERO);
    assert_eq!(rt.awake(), 0);
}

/// The ship's file, opened apart under its key (the ship must be asleep).
fn opened(rt: &Runtime, path: Option<&std::path::Path>) -> rusqlite::Connection {
    let own = rt.inner.ship_path("zod");
    store::open(path.unwrap_or(&own), Durability::Normal, rt.inner.cfg.max_ship_bytes, &rt.inner.file_key("zod")).unwrap()
}

/// Make a file what schema 13 made: no tables for pages, and the version 13.
fn to_13(conn: &rusqlite::Connection) {
    conn.execute_batch("DROP TABLE page_agents; DROP TABLE page_codes; DROP TABLE page_sessions; UPDATE meta SET value = 13 WHERE key = 'schema';").unwrap();
}

fn version(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| r.get(0)).unwrap()
}

fn tables(conn: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'page_%' ORDER BY name").unwrap();
    stmt.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
}

/// The version of the ship's file as it is on disk, read without changing anything.
fn on_disk(rt: &Runtime) -> i64 {
    version(&store::open_read_only(&rt.inner.ship_path("zod"), &rt.inner.file_key("zod")).unwrap())
}

fn counter_manifest() -> Manifest {
    Manifest { provides: vec![Provide { interface: "counter".into(), public: false, remote: false, asked: false }], uses: vec![] }
}

/// A runtime with `~zod` and the counter (no page) as `book`, under `cfg`.
fn plain(dir: &TempDir, cfg: Config) -> Runtime {
    let rt = Runtime::open(&dir.0, cfg).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    let counter = rt.add_module(&wasm("counter")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    rt.install("~zod", "book", &counter, &counter_manifest()).unwrap();
    rt
}

/// Fill the ship's file from outside, with the ship asleep, until not one more row of filler goes
/// in: brim-full under its limit. Returns how many rows went in.
fn fill(rt: &Runtime) -> usize {
    asleep(rt);
    let conn = opened(rt, None);
    let mut n = 0;
    for size in [4000, 400, 40, 1] {
        while conn.execute("INSERT INTO kv VALUES ('filler', ?1, zeroblob(?2))", rusqlite::params![format!("{n:08}"), size]).is_ok() {
            n += 1;
        }
    }
    n
}

fn is_full(result: Result<impl std::fmt::Debug, Error>) -> bool {
    matches!(result, Err(Error::Rejected(crate::Rejection::Limit(why))) if why == "the ship's storage is full")
}

#[test]
fn a_ship_with_no_page_stays_13_and_pays_nothing_for_pages() {
    let dir = TempDir::new("no-page");
    let rt = plain(&dir, fast());
    assert_eq!(on_disk(&rt), 13);
    assert!(tables(&opened_read(&rt)).is_empty());
    // Every question about pages answers none, and writes nothing.
    assert!(rt.page_agents("~zod").unwrap().is_empty());
    assert!(rt.page_sessions("~zod").unwrap().is_empty());
    assert_eq!(rt.page_codes_waiting("~zod").unwrap(), 0);
    assert!(rt.page_enter("~zod", "book", &"0".repeat(32)).unwrap().is_none(), "no pass from a made-up code");
    assert!(rt.page_open("~zod", "book", &"0".repeat(32)).unwrap().is_none(), "no session from a made-up pass");
    assert_eq!(rt.page_session("~zod", "book", "token").unwrap(), None);
    assert!(!rt.page_leave("~zod", "book", "token").unwrap());
    assert_eq!(rt.page_end("~zod", "book").unwrap(), 0);
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, device) = rt.sign_in_once("~zod", &code, "a browser").unwrap();
    assert!(rt.revoke_device("~zod", device.id).unwrap());
    // A module with no page, installed again or another: still 13.
    rt.install("~zod", "other", &rt.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
    assert_eq!(on_disk(&rt), 13);
    assert!(tables(&opened_read(&rt)).is_empty());
    // The first module with a page makes the tables, and the file is 14 from then on.
    rt.install("~zod", "guest", &rt.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
    assert_eq!(on_disk(&rt), 14);
    assert_eq!(tables(&opened_read(&rt)), ["page_agents", "page_codes", "page_sessions"]);
    assert_eq!(rt.page_agents("~zod").unwrap(), ["guest"]);
    // Its page taken away again: still 14, listing nothing.
    rt.install("~zod", "guest", &rt.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
    assert_eq!(on_disk(&rt), 14);
    assert!(rt.page_agents("~zod").unwrap().is_empty());
}

/// The ship's file, opened only to read, the ship asleep or not.
fn opened_read(rt: &Runtime) -> rusqlite::Connection {
    store::open_read_only(&rt.inner.ship_path("zod"), &rt.inner.file_key("zod")).unwrap()
}

#[test]
fn a_brim_full_ship_of_13_opens_and_behaves_as_before() {
    let dir = TempDir::new("brim");
    let cfg = Config { max_ship_bytes: 512 << 10, ..fast() };
    let rt = plain(&dir, cfg.clone());
    assert_eq!(rt.deliver("~zod", "book", b"inc hits").unwrap().reply, b"1");
    let rows = fill(&rt);
    assert!(rows > 10, "{rows}");
    drop(rt);
    // Opened again: it wakes, reads, and refuses growth as any full ship does; nothing written.
    let rt = Runtime::open(&dir.0, cfg).unwrap();
    assert_eq!(rt.read("~zod", "book", "counter", b"hits").unwrap(), b"1");
    assert!(is_full(rt.deliver("~zod", "book", &[b'x'; 30000])) || is_full(rt.deliver("~zod", "book", format!("inc {}", "y".repeat(3000)).as_bytes())));
    assert!(rt.page_agents("~zod").unwrap().is_empty());
    assert_eq!(on_disk(&rt), 13);
}

#[test]
fn a_page_installed_on_a_ship_with_no_room_for_the_tables_is_refused_and_changes_nothing() {
    let dir = TempDir::new("no-room");
    let cfg = Config { max_ship_bytes: 512 << 10, ..fast() };
    let rt = plain(&dir, cfg);
    let guestbook = rt.add_module(&wasm("guestbook")).unwrap();
    let counter = rt.add_module(&wasm("counter")).unwrap();
    fill(&rt);
    // Room again for what the kernel writes of the install, and not for the six pages of the
    // tables: two of the first, largest rows of filler taken out.
    opened(&rt, None).execute("DELETE FROM kv WHERE agent = 'filler' AND key IN ('00000000', '00000001')", []).unwrap();
    assert!(is_full(rt.install("~zod", "book", &guestbook, &book_manifest())), "the install was not refused as full");
    // Nothing changed: no tables, still 13, and the old module still runs as `book`.
    assert_eq!(on_disk(&rt), 13);
    assert!(tables(&opened_read(&rt)).is_empty());
    assert!(rt.page("~zod", "book").unwrap().is_none());
    let module = rt.inner.with_ship("zod", |ship| ship.module_of(&rt.inner, "book")).unwrap();
    assert_eq!(module.as_deref(), Some(counter.as_str()));
    // With room freed, it installs.
    asleep(&rt);
    opened(&rt, None).execute("DELETE FROM kv WHERE agent = 'filler'", []).unwrap();
    rt.install("~zod", "book", &guestbook, &book_manifest()).unwrap();
    assert_eq!(on_disk(&rt), 14);
    assert_eq!(rt.page_agents("~zod").unwrap(), ["book"]);
}

#[test]
fn an_export_comes_in_at_the_version_it_was_made_at() {
    const CODE: &str = "test-test-test-test-test-test-test-test";
    for (label, with_page) in [("export-13", false), ("export-14", true)] {
        let dir = TempDir::new(label);
        let rt = plain(&dir, fast());
        if with_page {
            rt.install("~zod", "guest", &rt.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
        }
        rt.set_recovery_key("~zod", crate::seal::recovery_public(CODE)).unwrap();
        let out = TempDir::new(&format!("{label}-out"));
        rt.export_ship("~zod", &out.0).unwrap();
        let elsewhere = TempDir::new(&format!("{label}-elsewhere"));
        let second = Runtime::open(&elsewhere.0, fast()).unwrap();
        if let Err(error) = second.import_ship(&out.0, "~zod", CODE) {
            panic!("{label}: the copy was not brought in: {error}");
        }
        assert_eq!(on_disk(&second), if with_page { 14 } else { 13 }, "{label}");
        assert_eq!(second.page_agents("~zod").unwrap().len(), usize::from(with_page), "{label}");
    }
}

/// Import `contents` as `~zod` into a fresh file in `dir`, under `rt`'s settings and key.
fn import(rt: &Runtime, dir: &TempDir, key: &VerifyingKey, contents: Vec<u8>) -> Result<rusqlite::Connection, Error> {
    let dest = dir.0.join(format!("zod-{}.sqlite", rand_word()));
    store::import(contents, &dest, "zod", &rt.inner.cfg, Instant::now() + Duration::from_secs(60), key, check_agent_name, check_hash, &[7; 16], &rt.inner.file_key("zod"), &[9; 32], false)?;
    Ok(opened(rt, Some(&dest)))
}

fn rand_word() -> String {
    crate::hex(&crate::random_bytes::<8>().unwrap())
}

/// The contents of a copy of the ship's file, changed by `change` first (the ship must be asleep).
fn contents(rt: &Runtime, dir: &TempDir, change: impl FnOnce(&rusqlite::Connection)) -> Vec<u8> {
    let copy = dir.0.join(format!("copy-{}.sqlite", rand_word()));
    std::fs::copy(rt.inner.ship_path("zod"), &copy).unwrap();
    let conn = opened(rt, Some(&copy));
    change(&conn);
    let data = store::snapshot(&conn).unwrap().to_vec();
    data
}

#[test]
fn an_import_carries_page_sessions_and_listed_apps_as_it_carries_devices_and_not_codes() {
    let dir = TempDir::new("import");
    let (rt, key, device, _) = ship(&dir);
    // A pass waiting too, beside the code `ship` left: both are discarded by the import.
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    assert!(rt.page_enter("~zod", "book", &code).unwrap().is_some());
    assert_eq!(rt.page_codes_waiting("~zod").unwrap(), 2);
    asleep(&rt);
    let scratch = TempDir::new("import-scratch");
    let conn = import(&rt, &scratch, &key, contents(&rt, &scratch, |_| {})).unwrap();
    assert_eq!(version(&conn), 14);
    let sessions: Vec<(String, i64)> = conn.prepare("SELECT agent, device FROM page_sessions").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(sessions, [("book".to_string(), device as i64)]);
    let listed: Vec<String> = conn.prepare("SELECT agent FROM page_agents").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(listed, ["book"]);
    let codes: i64 = conn.query_row("SELECT COUNT(*) FROM page_codes", [], |r| r.get(0)).unwrap();
    assert_eq!(codes, 0);
    // A copy made at schema 13: brought in at 13, with no tables for pages at all.
    let conn = import(&rt, &scratch, &key, contents(&rt, &scratch, to_13)).unwrap();
    assert_eq!((version(&conn), tables(&conn)), (13, Vec::<String>::new()));
    let devices: i64 = conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0)).unwrap();
    assert_eq!(devices, 1);
}

#[test]
fn an_import_refuses_page_rows_this_runtime_could_not_have_written() {
    let dir = TempDir::new("import-refused");
    let (rt, key, _, _) = ship(&dir);
    asleep(&rt);
    let scratch = TempDir::new("import-refused-scratch");
    let refused = |change: &dyn Fn(&rusqlite::Connection), words: &str| {
        match import(&rt, &scratch, &key, contents(&rt, &scratch, |conn| change(conn))) {
            Err(error) => assert!(error.to_string().contains(words), "{words}: {error}"),
            Ok(_) => panic!("{words}: taken"),
        }
    };
    refused(&|conn| drop(conn.execute("UPDATE page_sessions SET token_hash = x'00'", [])), "a page session is recorded wrongly");
    refused(&|conn| drop(conn.execute("UPDATE page_sessions SET device = 999", [])), "a page session is recorded wrongly");
    refused(&|conn| drop(conn.execute("UPDATE page_sessions SET agent = 'Not A Name'", [])), "invalid name");
    refused(&|conn| drop(conn.execute("INSERT INTO page_agents VALUES ('Bad Name')", [])), "invalid name");
    // A session of an agent the copy does not list as having a page, though its name is good.
    refused(&|conn| drop(conn.execute("UPDATE page_sessions SET agent = 'other'", [])), "a page session is recorded wrongly");
    refused(
        &|conn| {
            // 1,025 rows in all: book, and 1,024 more.
            for n in 0..1024 {
                conn.execute("INSERT INTO page_agents VALUES (?1)", [format!("app{n}")]).unwrap();
            }
        },
        "more apps with pages than this runtime allows",
    );
    refused(
        &|conn| {
            let device: i64 = conn.query_row("SELECT seq FROM devices", [], |r| r.get(0)).unwrap();
            for n in 0..crate::page::MOST_SESSIONS {
                conn.execute("INSERT INTO page_sessions VALUES (?1, 'book', ?2, 0)", rusqlite::params![crate::sha256(&n.to_le_bytes()).to_vec(), device]).unwrap();
            }
        },
        "a page session is recorded wrongly, or there are too many",
    );
    // The version a copy says it is must be the one its tables are.
    refused(&|conn| drop(conn.execute("UPDATE meta SET value = 13 WHERE key = 'schema'", [])), "schema does not match");
    refused(&|conn| drop(conn.execute_batch("DROP TABLE page_agents; DROP TABLE page_codes; DROP TABLE page_sessions;")), "schema does not match");
    // A table of pages left in a copy that says 13 among 13's tables is one too many.
    refused(&|conn| drop(conn.execute_batch("DROP TABLE page_agents; DROP TABLE page_codes; UPDATE meta SET value = 13 WHERE key = 'schema';")), "schema does not match");
}

/// Every agent name of up to `most` characters from `a`, `b`, `0`, `9` and `-` (starting with a
/// letter, as every agent's name does), so that `--`, `-0-`, a name ending in `-` and one ending
/// in a digit are all among them.
fn agent_names(most: usize) -> Vec<String> {
    let mut all = vec!["a".to_string(), "b".to_string()];
    let mut last = all.clone();
    for _ in 1..most {
        let next: Vec<String> = last.iter().flat_map(|name| ["a", "b", "0", "9", "-"].map(|c| format!("{name}{c}"))).collect();
        all.extend(next.iter().cloned());
        last = next;
    }
    all
}

const SHIPS: [&str; 6] = ["zod", "nec", "a", "sampel-palnet", "sampel--palnet", "dozzod-dozzod--sampel-palnet"];

#[test]
fn an_apps_label_is_split_at_its_last_separator_so_the_ship_never_holds_one() {
    // (a) The part after the last `-0-` is the ship, and a ship's name cannot itself hold `-0-`.
    assert_eq!(super::parse_app_label("a-0-b-0-zod"), Some(("a-0-b", "zod")));
    assert_eq!(super::parse_app_label("book-0-sampel-palnet"), Some(("book", "sampel-palnet")));
    assert_eq!(super::parse_app_label("book-0-zod-0-"), None);
    assert_eq!(super::parse_app_label("book-0-z0d"), None);
    assert_eq!(super::parse_app_label("book-0-0-zod"), Some(("book-0", "zod")));
    for ship in SHIPS {
        assert!(!ship.contains(super::LABEL_SEPARATOR) && crate::canonical_ship(&format!("{ship}-0-zod")).is_err(), "{ship}");
    }
}

#[test]
fn an_apps_agent_may_be_any_valid_name_but_kernel() {
    // (b) `--` and `-0-` included, and names ending in `-` or a digit.
    for (label, agent) in [("a--b-0-zod", "a--b"), ("a-0-b-0-zod", "a-0-b"), ("a--0-zod", "a-"), ("a-0--0-zod", "a-0-"), ("a9-0-zod", "a9"), ("a-0-0-zod", "a-0")] {
        assert_eq!(super::parse_app_label(label), Some((agent, "zod")), "{label}");
    }
    assert_eq!(super::parse_app_label("kernel-0-zod"), None);
    assert_eq!(super::app_label("kernel", "zod"), None);
    for label in ["-0-zod", "0a-0-zod", "Book-0-zod", "bo_ok-0-zod", "book-0-Zod", "book-0-~zod", "book-0--zod", "book-0-zod-"] {
        assert_eq!(super::parse_app_label(label), None, "{label}");
    }
}

#[test]
fn a_label_with_a_digit_is_never_a_ships_name_and_one_without_is_never_an_apps() {
    // (c) Both ways, over every name tried.
    for agent in agent_names(4) {
        for ship in SHIPS {
            if let Some(label) = super::app_label(&agent, ship) {
                assert!(label.bytes().any(|b| b.is_ascii_digit()), "{label}");
                assert!(crate::canonical_ship(&label).is_err(), "{label} is read as a ship's name");
            }
        }
    }
    for ship in SHIPS.iter().copied().chain(["book--zod", "bookzod", "book-o-zod", "zod-book"]) {
        assert_eq!(super::parse_app_label(ship), None, "{ship} is read as an app's");
        assert!(crate::canonical_ship(ship).is_ok(), "{ship}");
    }
}

#[test]
fn every_good_agent_and_ship_make_a_label_that_reads_back_as_exactly_them() {
    let agents = agent_names(5);
    assert_eq!(agents.len(), 2 * (1 + 5 + 25 + 125 + 625));
    let mut labels = std::collections::HashSet::new();
    for agent in &agents {
        assert!(ship_proto::is_agent_name(agent), "{agent}");
        for ship in SHIPS {
            let label = super::app_label(agent, ship).unwrap_or_else(|| panic!("{agent} on {ship} has no label"));
            assert_eq!(super::parse_app_label(&label), Some((agent.as_str(), ship)), "{label}");
            assert!(labels.insert(label.clone()), "{label} made twice");
        }
    }
    // At the limit and past it: a label of 63 bytes is one, of 64 none.
    let ship = "sampel-palnet";
    let fits = "a".repeat(super::MOST_LABEL_BYTES - ship.len() - super::LABEL_SEPARATOR.len());
    let label = super::app_label(&fits, ship).unwrap();
    assert_eq!((label.len(), super::parse_app_label(&label)), (63, Some((fits.as_str(), ship))));
    let over = format!("{fits}a");
    assert_eq!(super::app_label(&over, ship), None);
    assert_eq!(super::parse_app_label(&format!("{over}-0-{ship}")), None);
}

/// A page kept read, charged `bytes`, with no files (the cache looks only at the charge).
fn charged(bytes: usize) -> Option<std::sync::Arc<super::Files>> {
    Some(std::sync::Arc::new(super::Files { files: std::collections::HashMap::new(), bytes }))
}

#[test]
fn the_cache_lets_the_least_recently_used_go_past_its_bytes_and_never_keeps_a_page_over_them() {
    let mut cache = super::Cache { budget: 1000, ..super::Cache::default() };
    cache.put("a", charged(400));
    cache.put("b", charged(400));
    assert_eq!(cache.held(), (2, 800));
    cache.put("c", charged(400));
    // Over by `c`: `a`, the least recently used, goes.
    assert_eq!(cache.held(), (2, 800));
    assert!(cache.get("a").is_none());
    // `b` used again, so `c` is the oldest when `d` comes.
    assert!(cache.get("b").is_some());
    cache.put("d", charged(400));
    assert!(cache.get("c").is_none() && cache.get("b").is_some() && cache.get("d").is_some());
    // A page charged more than the whole budget is not kept, and nothing is let go for it.
    cache.put("e", charged(1001));
    assert!(cache.get("e").is_none());
    assert_eq!(cache.held(), (2, 800));
    // One charged the whole budget exactly is kept, alone.
    cache.put("f", charged(1000));
    assert_eq!(cache.held(), (1, 1000));
    // A module found to have no page is kept at no charge.
    cache.put("g", None);
    assert_eq!(cache.held(), (2, 1000));
    assert!(matches!(cache.get("g"), Some(None)));
}

#[test]
fn a_page_larger_than_the_caches_budget_is_served_and_not_kept() {
    let dir = TempDir::new("budget");
    let (rt, _, _, _) = ship(&dir);
    let whole = rt.page("~zod", "book").unwrap().unwrap().bytes();
    let mut cache = lock(&rt.inner.pages);
    *cache = super::Cache { budget: whole - 1, ..super::Cache::default() };
    drop(cache);
    let builds = lock(&rt.inner.pages).builds;
    for _ in 0..2 {
        assert_eq!(rt.page("~zod", "book").unwrap().unwrap().bytes(), whole);
    }
    // Read from the module each time, and nothing kept.
    assert_eq!(lock(&rt.inner.pages).builds, builds + 2);
    assert_eq!(rt.pages_held(), (0, 0));
    // With room for it, it is kept and read once.
    lock(&rt.inner.pages).budget = whole;
    rt.page("~zod", "book").unwrap();
    rt.page("~zod", "book").unwrap();
    assert_eq!(lock(&rt.inner.pages).builds, builds + 3);
    assert_eq!(rt.pages_held(), (1, whole));
}

#[test]
fn a_redemption_that_fails_part_way_keeps_its_code_and_two_at_once_make_one_session() {
    let dir = TempDir::new("redeem");
    let (rt, _, device, _) = ship(&dir);
    let fresh = |rt: &Runtime| rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let sessions = |rt: &Runtime| rt.page_sessions("~zod").unwrap().len();
    let code = fresh(&rt);
    let (before, waiting) = (sessions(&rt), rt.page_codes_waiting("~zod").unwrap());
    // The database itself refuses the pass's row (a trigger put in the file for this test), after
    // the code was taken in the same transaction: the whole of it is undone.
    asleep(&rt);
    opened(&rt, None).execute_batch("CREATE TRIGGER no_pass BEFORE INSERT ON page_codes BEGIN SELECT RAISE(ABORT, 'a pass write made to fail'); END;").unwrap();
    assert!(rt.page_enter("~zod", "book", &code).is_err(), "the pass's write failed");
    assert_eq!((sessions(&rt), rt.page_codes_waiting("~zod").unwrap()), (before, waiting));
    asleep(&rt);
    opened(&rt, None).execute_batch("DROP TRIGGER no_pass;").unwrap();
    // With the fault gone, the same code is still good, once, and makes a pass and no session.
    let pass = rt.page_enter("~zod", "book", &code).unwrap().expect("the code makes a pass after the fault");
    assert!(rt.page_enter("~zod", "book", &code).unwrap().is_none(), "the code is used up");
    assert_eq!((sessions(&rt), rt.page_codes_waiting("~zod").unwrap()), (before, waiting), "the code's row gone, the pass's in its place");
    // The database refuses the session's row, after the pass was taken: undone whole.
    asleep(&rt);
    opened(&rt, None).execute_batch("CREATE TRIGGER no_session BEFORE INSERT ON page_sessions BEGIN SELECT RAISE(ABORT, 'a session write made to fail'); END;").unwrap();
    assert!(rt.page_open("~zod", "book", &pass).is_err(), "the session's write failed");
    assert_eq!((sessions(&rt), rt.page_codes_waiting("~zod").unwrap()), (before, waiting));
    // With the fault gone, the same pass is still good, once.
    asleep(&rt);
    opened(&rt, None).execute_batch("DROP TRIGGER no_session;").unwrap();
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_some(), "the pass opens the page after the fault");
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "the pass is used up");
    assert_eq!(sessions(&rt), before + 1);
    // One code offered by many at once: exactly one pass; and that pass offered by many at once:
    // exactly one session.
    for _ in 0..5 {
        let code = fresh(&rt);
        let before = sessions(&rt);
        let passes: Vec<Option<String>> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8).map(|_| scope.spawn(|| rt.page_enter("~zod", "book", &code).unwrap())).collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        let passes: Vec<String> = passes.into_iter().flatten().collect();
        assert_eq!(passes.len(), 1);
        assert_eq!(sessions(&rt), before);
        let made: Vec<bool> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8).map(|_| scope.spawn(|| rt.page_open("~zod", "book", &passes[0]).unwrap().is_some())).collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        assert_eq!(made.iter().filter(|made| **made).count(), 1);
        assert_eq!(sessions(&rt), before + 1);
    }
}

#[test]
fn a_pass_is_kept_as_a_code_is_under_its_own_label_for_ten_minutes() {
    let dir = TempDir::new("pass");
    let (rt, _, device, _) = ship(&dir);
    asleep(&rt);
    opened(&rt, None).execute("DELETE FROM page_codes", []).unwrap();
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let start = store::now_ms();
    let pass = rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    let end = store::now_ms();
    // 128 random bits, as a code is; kept as one row of `page_codes`, its hash alone, for book and
    // the code's device, until ten minutes from its making.
    assert!(pass.len() == 32 && pass.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "a pass is 32 small hexadecimal digits");
    assert_ne!(pass, code);
    asleep(&rt);
    let rows: Vec<(Vec<u8>, String, i64, i64)> = opened(&rt, None)
        .prepare("SELECT code_hash, agent, device, expires_ms FROM page_codes")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 1);
    let (hash, agent, of, expires) = &rows[0];
    assert_eq!((agent.as_str(), *of as u64), ("book", device));
    assert_eq!(hash.as_slice(), crate::secret_hash(b"ship.v1.page-pass\n", &pass).as_slice());
    assert_ne!(hash.as_slice(), crate::secret_hash(b"ship.v1.page-code\n", &pass).as_slice());
    assert_eq!(super::PASS_MILLIS, 600_000);
    assert!(*expires as u64 >= start + super::PASS_MILLIS && *expires as u64 <= end + super::PASS_MILLIS, "{expires} {start} {end}");
    // A pass presented as a code makes no pass, and a code presented as a pass opens nothing; each
    // stays good for what it is.
    let another = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    assert!(rt.page_enter("~zod", "book", &pass).unwrap().is_none(), "a pass is no code");
    assert!(rt.page_open("~zod", "book", &another).unwrap().is_none(), "a code is no pass");
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_some(), "the pass still opens the page");
    assert!(session(&rt, "book", &another).is_some(), "the code still makes a pass that opens the page");
    // For its own agent only, and used up by trying another's.
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let pass = rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    assert!(rt.page_open("~zod", "other", &pass).unwrap().is_none(), "book's pass does not open other");
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "the pass is used up by trying");
    // Its device signed out between its making and its use: it opens nothing.
    let signin = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, second) = rt.sign_in_once("~zod", &signin, "second").unwrap();
    let code = rt.page_codes("~zod", second.id, &["book".to_string()]).unwrap().remove(0).unwrap();
    let pass = rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    assert!(rt.revoke_device("~zod", second.id).unwrap());
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "no session once the device is signed out");
    // Out of its ten minutes: the row's time put back, it opens nothing.
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let pass = rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    asleep(&rt);
    let hash = crate::secret_hash(b"ship.v1.page-pass\n", &pass);
    opened(&rt, None).execute("UPDATE page_codes SET expires_ms = 1 WHERE code_hash = ?1", [&hash[..]]).unwrap();
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "no session once its ten minutes are up");
    // Ending the app's sessions from the ship's page drops its waiting passes too.
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let pass = rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    rt.page_end("~zod", "book").unwrap();
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "no session from a pass made before the end");
}

#[test]
fn no_code_lives_longer_than_two_minutes_whatever_life_is_asked() {
    let dir = TempDir::new("clamp");
    let (rt, _, device, _) = ship(&dir);
    asleep(&rt);
    opened(&rt, None).execute("DELETE FROM page_codes", []).unwrap();
    let start = store::now_ms();
    rt.page_codes_for("~zod", device, &["book".to_string()], Duration::from_secs(3600)).unwrap();
    rt.page_codes("~zod", device, &["book".to_string()]).unwrap();
    let end = store::now_ms();
    asleep(&rt);
    let expiries: Vec<u64> = opened(&rt, None).prepare("SELECT expires_ms FROM page_codes").unwrap().query_map([], |r| r.get::<_, i64>(0)).unwrap().map(|e| e.unwrap() as u64).collect();
    assert_eq!(expiries.len(), 2);
    for expires in expiries {
        assert!(expires >= start + super::CODE_MILLIS && expires <= end + super::CODE_MILLIS, "{expires} {start} {end}");
    }
}

#[test]
fn a_listing_brought_in_for_an_agent_not_installed_lists_nothing_and_opens_nothing() {
    let dir = TempDir::new("ghost");
    let (rt, _, _, _) = ship(&dir);
    // The copy changed to list `ghost`, which the ship never had, and sealed again as an export.
    let (second, _elsewhere) = brought_in(&rt, "ghost", |conn| {
        conn.execute("INSERT INTO page_agents VALUES ('ghost')", []).unwrap();
    });
    // Brought in, and harmless: listed nowhere, no page, and no code made for it.
    let code = second.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, device) = second.sign_in_once("~zod", &code, "a browser").unwrap();
    assert_eq!(second.page_listing("~zod").unwrap(), [("book".to_string(), super::Listed::Open)]);
    assert_eq!(second.page_agents("~zod").unwrap(), ["book"]);
    assert!(second.page("~zod", "ghost").unwrap().is_none());
    let codes = second.page_codes("~zod", device.id, &["ghost".to_string(), "book".to_string()]).unwrap();
    assert!(codes[0].is_none() && codes[1].is_some());
    assert_eq!(second.page_codes_waiting("~zod").unwrap(), 1);
    assert!(second.page_enter("~zod", "ghost", codes[1].as_deref().unwrap()).unwrap().is_none(), "book's code does not open ghost");
}

#[test]
fn codes_are_made_and_taken_only_for_a_listed_agent_and_a_signed_in_device() {
    let dir = TempDir::new("issue");
    let (rt, _, device, _) = ship(&dir);
    let book = || vec!["book".to_string()];
    let waiting = rt.page_codes_waiting("~zod").unwrap();
    // A device that is not signed in gets no code, and none is kept.
    assert!(rt.page_codes("~zod", device + 1000, &book()).unwrap()[0].is_none(), "no code for a device not signed in");
    assert_eq!(rt.page_codes_waiting("~zod").unwrap(), waiting);
    // A code made while the agent is listed opens nothing once it is not, nor does a pass made
    // from another, and no more are made.
    let code = rt.page_codes("~zod", device, &book()).unwrap().remove(0).unwrap();
    let pass = rt.page_enter("~zod", "book", &rt.page_codes("~zod", device, &book()).unwrap().remove(0).unwrap()).unwrap().unwrap();
    asleep(&rt);
    opened(&rt, None).execute("DELETE FROM page_agents WHERE agent = 'book'", []).unwrap();
    assert!(rt.page_enter("~zod", "book", &code).unwrap().is_none(), "no pass once the agent is not listed");
    assert!(rt.page_open("~zod", "book", &pass).unwrap().is_none(), "no session once the agent is not listed");
    assert!(rt.page_codes("~zod", device, &book()).unwrap()[0].is_none(), "no code once the agent is not listed");
}

/// `rt`'s `~zod` exported, its copy changed by `change`, sealed again as an export, and brought
/// into a fresh runtime (returned, with the directory it lives in). `rt` is left asleep.
fn brought_in(rt: &Runtime, label: &str, change: impl FnOnce(&rusqlite::Connection)) -> (Runtime, TempDir) {
    const CODE: &str = "test-test-test-test-test-test-test-test";
    rt.set_recovery_key("~zod", crate::seal::recovery_public(CODE)).unwrap();
    let out = TempDir::new(&format!("{label}-out"));
    rt.export_ship("~zod", &out.0).unwrap();
    let (seed, _) = crate::seal::open_export(CODE, "zod", std::fs::read(out.0.join("zod.ship")).unwrap()).unwrap();
    asleep(rt);
    let scratch = TempDir::new(&format!("{label}-scratch"));
    let changed = contents(rt, &scratch, change);
    let sealed = crate::seal::seal_export(&crate::seal::recovery_public(CODE), "zod", &seed, &changed, [5; 32]);
    let copy = TempDir::new(&format!("{label}-copy"));
    std::fs::write(copy.0.join("zod.ship"), sealed).unwrap();
    std::fs::create_dir_all(copy.0.join("blobs")).unwrap();
    for entry in std::fs::read_dir(out.0.join("blobs")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.0.join("blobs").join(entry.file_name())).unwrap();
    }
    let elsewhere = TempDir::new(&format!("{label}-elsewhere"));
    let second = Runtime::open(&elsewhere.0, fast()).unwrap();
    if let Err(error) = second.import_ship(&copy.0, "~zod", CODE) {
        panic!("{label}: the changed copy was not brought in: {error}");
    }
    (second, elsewhere)
}

#[test]
fn a_session_brought_in_for_an_agent_not_installed_opens_nothing_once_it_is_installed() {
    let dir = TempDir::new("dormant");
    let (rt, _, device, _) = ship(&dir);
    // The copy lists `ghost`, not installed, and holds a session of its page for the device.
    let (second, _elsewhere) = brought_in(&rt, "dormant", |conn| {
        conn.execute("INSERT INTO page_agents VALUES ('ghost')", []).unwrap();
        conn.execute("INSERT INTO page_sessions VALUES (?1, 'ghost', ?2, 0)", rusqlite::params![crate::sha256(b"dormant").to_vec(), device as i64]).unwrap();
    });
    let ghosts = |rt: &Runtime| rt.page_sessions("~zod").unwrap().iter().filter(|(agent, _, _)| agent == "ghost").count();
    assert_eq!(ghosts(&second), 1);
    // Its first install with a page clears it, in the install's transaction; book's stays.
    second.install("~zod", "ghost", &second.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
    assert_eq!(ghosts(&second), 0);
    assert_eq!(second.page_sessions("~zod").unwrap().iter().filter(|(agent, _, _)| agent == "book").count(), 1);
    // A page-to-page replacement keeps the sessions it has.
    let code = second.page_codes("~zod", device, &["ghost".to_string()]).unwrap().remove(0).unwrap();
    assert!(session(&second, "ghost", &code).is_some(), "a session of the installed page");
    second.install("~zod", "ghost", &second.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
    assert_eq!(ghosts(&second), 1);
    // A page after a module without one clears them again.
    second.install("~zod", "ghost", &second.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
    second.install("~zod", "ghost", &second.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
    assert_eq!(ghosts(&second), 0);
}

#[test]
fn listings_brought_in_at_the_limit_make_room_for_a_real_page() {
    let dir = TempDir::new("crowded");
    let (rt, _, _, _) = ship(&dir);
    // A copy listing as many apps as a ship may (book, and the rest for agents not installed).
    // 1,024 rows in all: book, and 1,023 more.
    let (second, _elsewhere) = brought_in(&rt, "crowded", |conn| {
        for n in 1..1024 {
            conn.execute("INSERT INTO page_agents VALUES (?1)", [format!("absent{n:04}")]).unwrap();
        }
    });
    let listed = |rt: &Runtime| -> i64 {
        rt.inner.with_ship("zod", |ship| Ok(crate::lock(&ship.conn).query_row("SELECT COUNT(*) FROM page_agents", [], |r| r.get(0)).unwrap())).unwrap()
    };
    assert_eq!(listed(&second), 1024);
    assert_eq!(second.page_agents("~zod").unwrap(), ["book"]);
    // The first real page under a fresh name is installed: the stale listings make way for it.
    second.install("~zod", "fresh", &second.add_module(&wasm("guestbook")).unwrap(), &book_manifest()).unwrap();
    assert_eq!(second.page_agents("~zod").unwrap(), ["book", "fresh"]);
    assert_eq!(listed(&second), 2);
}

#[test]
fn an_agent_whose_label_would_begin_xn_has_no_address() {
    assert_eq!(super::parse_app_label("xn--a-0-z"), None);
    assert_eq!(super::app_label("xn--a", "z"), None);
    assert_eq!(super::app_label("xn--book", "zod"), None);
    // The completed label is what is looked at: `xn-` and the separator make `xn--0-z`.
    assert_eq!(super::app_label("xn-", "z"), None);
    assert_eq!(super::parse_app_label("xn--0-z"), None);
    assert_eq!(super::app_label_under("xn-", "zod", ".localhost"), None);
    // No agent and ship that make a label make one beginning `xn--`.
    for agent in ["x", "xn", "xn-", "xn--", "xn---", "xn-0", "xn-a", "xna", "xn--a", "x-n--a"].iter().map(|name| name.to_string()).chain(agent_names(3)) {
        for ship in SHIPS {
            if let Some(label) = super::app_label(&agent, ship) {
                assert!(!label.starts_with("xn--"), "{label}");
            }
        }
    }
    assert_eq!(super::app_label("xn", "zod").as_deref(), Some("xn-0-zod"));
    // Only at the start: elsewhere in a name it is plain text.
    assert_eq!(super::parse_app_label("axn--a-0-zod"), Some(("axn--a", "zod")));
    assert_eq!(super::parse_app_label("a-xn--a-0-zod"), Some(("a-xn--a", "zod")));
}

#[test]
fn an_app_has_an_address_only_when_its_whole_host_name_fits() {
    // A suffix of 245 bytes: `zod` fits under it (248), and `book-0-zod` does not (255).
    let suffix = format!(".{}.{}.{}.{}", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(61));
    assert_eq!(suffix.len(), 245);
    assert!(super::app_host_fits("zod", &suffix));
    assert!(!super::app_host_fits("book-0-zod", &suffix));
    assert_eq!(super::app_label_under("book", "zod", &suffix), None);
    // At the line: 253 is a name, 254 is none.
    let edge = format!(".{}", "e".repeat(super::MOST_HOST_BYTES - "book-0-zod".len() - 1));
    assert_eq!("book-0-zod".len() + edge.len(), 253);
    assert_eq!(super::app_label_under("book", "zod", &edge).as_deref(), Some("book-0-zod"));
    assert_eq!(super::app_label_under("bookx", "zod", &edge), None);
    // On a ship, the listing and the codes under that suffix leave the app out.
    let dir = TempDir::new("long-suffix");
    let (rt, _, device, _) = ship(&dir);
    assert!(rt.page_listing_under("~zod", &suffix).unwrap().is_empty());
    assert!(rt.page_codes_under("~zod", device, &["book".to_string()], &suffix, Duration::from_secs(60)).unwrap()[0].is_none(), "no code for a name too long");
    assert_eq!(rt.page_listing_under("~zod", &edge).unwrap(), [("book".to_string(), super::Listed::Open)]);
}

#[test]
fn what_the_cache_keeps_is_trimmed_to_what_it_holds() {
    // A real page whose index's body field is given twice: first 100,000 bytes, then 5. A decoder
    // may keep the first's room for the second; what is kept holds 5 bytes, in 5 bytes of room.
    let mut file = Vec::new();
    let field = |tag: u8, bytes: &[u8], out: &mut Vec<u8>| {
        out.push(tag);
        let mut n = bytes.len();
        while n >= 0x80 {
            out.push((n as u8 & 0x7f) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend_from_slice(bytes);
    };
    field(0x0a, b"index.html", &mut file);
    field(0x12, b"text/html", &mut file);
    field(0x1a, &vec![b'x'; 100_000], &mut file);
    field(0x1a, b"hello", &mut file);
    let mut section = Vec::new();
    field(0x0a, &file, &mut section);
    let decoded = ship_proto::page::check(&section, 1 << 20).unwrap();
    assert_eq!(decoded.files[0].body, b"hello");
    // The decoder did keep the first body's room: this is the case, not a made-up one.
    assert!(decoded.files[0].body.capacity() >= 100_000, "{}", decoded.files[0].body.capacity());
    let files = super::Files::of(decoded);
    let body = &files.files["index.html"].1;
    assert_eq!((&body[..], body.capacity()), (&b"hello"[..], 5));
    assert_eq!(files.bytes(), "index.html".len() + 5 + super::FILE_RECORD_BYTES);
    // Kept under a budget far smaller than the first body's room, charged what it holds.
    let mut cache = super::Cache { budget: 1000, ..super::Cache::default() };
    cache.put("trimmed", Some(std::sync::Arc::new(files)));
    assert_eq!(cache.held(), (1, "index.html".len() + 5 + super::FILE_RECORD_BYTES));
}

/// A module with a page of its own, not the guestbook's: the counter with a small page section.
fn small_page_module(words: &str) -> Vec<u8> {
    let varint = |mut n: usize, out: &mut Vec<u8>| {
        while n >= 0x80 {
            out.push((n as u8 & 0x7f) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    };
    let field = |tag: u8, bytes: &[u8], out: &mut Vec<u8>| {
        out.push(tag);
        varint(bytes.len(), out);
        out.extend_from_slice(bytes);
    };
    let mut file = Vec::new();
    field(0x0a, b"index.html", &mut file);
    field(0x12, b"text/html", &mut file);
    field(0x1a, words.as_bytes(), &mut file);
    let mut page = Vec::new();
    field(0x0a, &file, &mut page);
    let mut body = Vec::new();
    varint(super::SECTION.len(), &mut body);
    body.extend_from_slice(super::SECTION.as_bytes());
    body.extend_from_slice(&page);
    let mut module = wasm("counter");
    module.push(0);
    varint(body.len(), &mut module);
    module.extend_from_slice(&body);
    module
}

#[test]
fn a_listing_whose_module_cannot_be_read_stays_when_another_app_is_installed() {
    let dir = TempDir::new("bystander");
    let (rt, _, device, _) = ship(&dir);
    // A copy at the limit: book (installed, with its session), and 1,023 agents not installed.
    let (second, elsewhere) = brought_in(&rt, "bystander", |conn| {
        for n in 1..1024 {
            conn.execute("INSERT INTO page_agents VALUES (?1)", [format!("absent{n:04}")]).unwrap();
        }
    });
    let code = second.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let book_hash = second.inner.with_ship("zod", |ship| ship.module_of(&second.inner, "book")).unwrap().unwrap();
    // Started again, so nothing of book's module is held, and book's bytes taken away for now.
    drop(second);
    let second = Runtime::open(&elsewhere.0, fast()).unwrap();
    let blob = second.inner.blob_path(&book_hash);
    let kept = elsewhere.0.join("book.wasm.away");
    std::fs::rename(&blob, &kept).unwrap();
    // Another app, with a page of its own (a module other than book's), is installed: the
    // listings confirmed stale make room, and book's, which cannot be confirmed, stays.
    let fresh = second.add_module(&small_page_module("<p>fresh</p>")).unwrap();
    assert_ne!(fresh, book_hash);
    second.install("~zod", "fresh", &fresh, &counter_manifest()).unwrap();
    let rows: Vec<String> = second.inner.with_ship("zod", |ship| Ok(store::page_agents(&lock(&ship.conn), 2000)?)).unwrap();
    assert_eq!(rows, ["book", "fresh"]);
    assert_eq!(second.page_sessions("~zod").unwrap().iter().filter(|(agent, _, _)| agent == "book").count(), 1);
    assert_eq!(second.page_codes_waiting("~zod").unwrap(), 1);
    // Its bytes back, book is listed and its code still opens it.
    std::fs::rename(&kept, &blob).unwrap();
    assert_eq!(second.page_agents("~zod").unwrap(), ["book", "fresh"]);
    assert!(session(&second, "book", &code).is_some(), "book's code opens it");
}

#[test]
fn credentials_are_cleared_when_the_replaced_modules_page_cannot_be_established() {
    let dir = TempDir::new("unknown-before");
    let (rt, _, device, _) = ship(&dir);
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let book_hash = rt.inner.with_ship("zod", |ship| ship.module_of(&rt.inner, "book")).unwrap().unwrap();
    assert_eq!(rt.page_sessions("~zod").unwrap().len(), 1);
    // Started again, so nothing of book's module is held, and its bytes taken away.
    drop(rt);
    let rt = Runtime::open(&dir.0, fast()).unwrap();
    let blob = rt.inner.blob_path(&book_hash);
    std::fs::remove_file(&blob).unwrap();
    // book replaced by another module with a page: whether the old one carried a page cannot be
    // established, so book's sessions and codes are cleared.
    let other = rt.add_module(&small_page_module("<p>another</p>")).unwrap();
    assert_ne!(other, book_hash);
    rt.install("~zod", "book", &other, &counter_manifest()).unwrap();
    assert!(rt.page_sessions("~zod").unwrap().is_empty(), "book's sessions are cleared");
    assert_eq!(rt.page_codes_waiting("~zod").unwrap(), 0);
    assert!(rt.page_enter("~zod", "book", &code).unwrap().is_none(), "book's old code opens nothing");
    // A replacement whose old module is known to carry a page keeps them, from what the runtime
    // holds of that verified module: a live session and an unused code, the old module's file
    // moved aside without starting again, and a module of its own put in its place.
    let code = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let token = session(&rt, "book", &code).expect("a session of the new page");
    let unused = rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let aside = dir.0.join("other.wasm.away");
    std::fs::rename(rt.inner.blob_path(&other), &aside).unwrap();
    let third = rt.add_module(&small_page_module("<p>a third</p>")).unwrap();
    assert_ne!(third, other);
    rt.install("~zod", "book", &third, &counter_manifest()).unwrap();
    assert_eq!(rt.page_session("~zod", "book", &token).unwrap(), Some(device));
    assert!(session(&rt, "book", &unused).is_some(), "the unused code still opens the page");
    std::fs::rename(&aside, rt.inner.blob_path(&other)).unwrap();
}

/// A kernel written by hand for the tests (WAT), standing in for a ship's own kernel: it routes
/// nothing, answering every owner's command with a denial, the bundled kernel's own missing-agent
/// answer ("no agent named <agent>") except for the agents in `denied`, each denied with the
/// reason given beside it (or, with `all`, every agent with the reason "paused"); and it takes
/// every install (writing `installed` to its own keys, so that an install undone shows). It reads
/// the agent's name out of the route request as protobuf: field 2, each length one byte, as every
/// request in these tests is.
fn pausing_kernel(denied: &[(&str, &str)], all: bool) -> Vec<u8> {
    let mut checks = String::new();
    let mut data = String::from("  (data (i32.const 64) \"paused\")\n  (data (i32.const 96) \"no agent named \")\n  (data (i32.const 128) \"installed\")\n");
    for (n, (name, reason)) in denied.iter().enumerate() {
        let (at, said) = (256 + 160 * n, 256 + 160 * n + 80);
        data.push_str(&format!("  (data (i32.const {at}) \"{name}\")\n  (data (i32.const {said}) \"{reason}\")\n"));
        checks.push_str(&format!(
            "    (if (call $same (local.get $agent) (local.get $alen) (i32.const {at}) (i32.const {})) (then (return (call $deny (i32.const {said}) (i32.const {})))))\n",
            name.len(),
            reason.len()
        ));
    }
    if all {
        checks.push_str("    (return (call $deny (i32.const 64) (i32.const 6)))\n");
    }
    let source = format!(
        r#"(module
  (import "host" "kv_put" (func $kv_put (param i32 i32 i32 i32)))
  (memory (export "memory") 1)
{data}  (func (export "alloc") (param i32) (result i32) (i32.const 4096))
  (func (export "admin") (param i32 i32) (result i64)
    (call $kv_put (i32.const 128) (i32.const 9) (i32.const 128) (i32.const 9))
    (i32.store16 (i32.const 512) (i32.const 0x0108))
    (i64.or (i64.shl (i64.const 512) (i64.const 32)) (i64.const 2)))
  (func $same (param $a i32) (param $alen i32) (param $b i32) (param $blen i32) (result i32) (local $i i32)
    (if (i32.ne (local.get $alen) (local.get $blen)) (then (return (i32.const 0))))
    (block $out (loop $next
      (br_if $out (i32.ge_u (local.get $i) (local.get $alen)))
      (if (i32.ne (i32.load8_u (i32.add (local.get $a) (local.get $i))) (i32.load8_u (i32.add (local.get $b) (local.get $i)))) (then (return (i32.const 0))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))
    (i32.const 1))
  (func $deny (param $at i32) (param $len i32) (result i64)
    (i32.store8 (i32.const 8192) (i32.const 0x12))
    (i32.store8 (i32.const 8193) (local.get $len))
    (memory.copy (i32.const 8194) (local.get $at) (local.get $len))
    (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (i64.extend_i32_u (i32.add (i32.const 2) (local.get $len)))))
  (func (export "route") (param $p i32) (param $n i32) (result i64) (local $at i32) (local $end i32) (local $tag i32) (local $len i32) (local $agent i32) (local $alen i32)
    (local.set $at (local.get $p))
    (local.set $end (i32.add (local.get $p) (local.get $n)))
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $at) (local.get $end)))
      (local.set $tag (i32.load8_u (local.get $at)))
      (local.set $len (i32.load8_u (i32.add (local.get $at) (i32.const 1))))
      (if (i32.eq (local.get $tag) (i32.const 0x12)) (then (local.set $agent (i32.add (local.get $at) (i32.const 2))) (local.set $alen (local.get $len))))
      (if (i32.eqz (i32.and (local.get $tag) (i32.const 7)))
        (then (local.set $at (i32.add (local.get $at) (i32.const 2))))
        (else (local.set $at (i32.add (i32.add (local.get $at) (i32.const 2)) (local.get $len)))))
      (br $next)))
{checks}    (i32.store8 (i32.const 8192) (i32.const 0x12))
    (i32.store8 (i32.const 8193) (i32.add (i32.const 15) (local.get $alen)))
    (memory.copy (i32.const 8194) (i32.const 96) (i32.const 15))
    (memory.copy (i32.const 8209) (local.get $agent) (local.get $alen))
    (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (i64.extend_i32_u (i32.add (i32.const 17) (local.get $alen)))))
)"#
    );
    wat::parse_str(&source).unwrap_or_else(|e| panic!("{e}\n{source}"))
}

/// How many times the hand-written kernel's own key `installed` is in the ship's file (the ship
/// put to sleep to look).
fn kernel_wrote(rt: &Runtime) -> i64 {
    asleep(rt);
    opened(rt, None).query_row("SELECT COUNT(*) FROM kv WHERE agent = 'kernel' AND key = CAST('installed' AS BLOB)", [], |r| r.get(0)).unwrap()
}

/// Put the ship's kernel to `hash` (the ship asleep), and give back the one it had.
fn kernel_to(rt: &Runtime, hash: &str) -> String {
    asleep(rt);
    let conn = opened(rt, None);
    let before: String = conn.query_row("SELECT value FROM meta WHERE key = 'kernel'", [], |r| r.get(0)).unwrap();
    conn.execute("UPDATE meta SET value = ?1 WHERE key = 'kernel'", [hash]).unwrap();
    before
}

#[test]
fn the_runtimes_words_for_a_missing_agent_are_the_bundled_kernels() {
    let dir = TempDir::new("kernel-words");
    let (rt, _, _, _) = ship(&dir);
    let answer = rt.inner.with_ship("zod", |ship| ship.module_or_denial(&rt.inner, "nobody")).unwrap();
    assert_eq!(answer, Err(super::kernel_has_no_agent("nobody")));
    assert_eq!(answer, Err("no agent named nobody".to_string()));
}

#[test]
fn a_kernels_denial_for_another_reason_is_not_proof_an_agent_is_gone() {
    let dir = TempDir::new("paused");
    let (rt, _, device, token) = ship(&dir);
    // A copy at the limit: book (installed, with its session), plain (installed, a module with no
    // page, though listed), and 1,022 agents not installed: 1,024 rows.
    rt.install("~zod", "plain", &rt.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
    let (second, elsewhere) = brought_in(&rt, "paused", |conn| {
        conn.execute("INSERT INTO page_agents VALUES ('plain')", []).unwrap();
        for n in 1..1023 {
            conn.execute("INSERT INTO page_agents VALUES (?1)", [format!("absent{n:04}")]).unwrap();
        }
    });
    let rows = |rt: &Runtime| -> Vec<String> { rt.inner.with_ship("zod", |ship| Ok(store::page_agents(&lock(&ship.conn), 2000)?)).unwrap() };
    assert_eq!(rows(&second).len(), 1024);
    let code = second.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    // A kernel that denies the owner's lookup of book with another reason (the missing-agent
    // words, but for another agent's name), and of plain with "paused", while it takes installs:
    // book's listing, session and code stay; plain's listing, which only the missing-agent answer
    // for plain or a read module could confirm stale, stays too; the absent agents, confirmed,
    // make room for fresh.
    let paused = second.add_module(&pausing_kernel(&[("book", "no agent named plain"), ("plain", "paused")], false)).unwrap();
    let bundled = kernel_to(&second, &paused);
    let fresh = second.add_module(&small_page_module("<p>fresh</p>")).unwrap();
    second.install("~zod", "fresh", &fresh, &counter_manifest()).unwrap();
    assert_eq!(rows(&second), ["book", "fresh", "plain"]);
    assert_eq!(kernel_wrote(&second), 1, "the kernel took the install");
    assert_eq!(second.page_sessions("~zod").unwrap().iter().filter(|(agent, _, _)| agent == "book").count(), 1);
    assert_eq!(second.page_codes_waiting("~zod").unwrap(), 1);
    // The denial lifted (the bundled kernel back): book is on the ship's page, and its token and
    // code work. plain, a module confirmed to have no page, is dropped at the next install that
    // needs a place.
    kernel_to(&second, &bundled);
    assert!(second.page_listing("~zod").unwrap().contains(&("book".to_string(), super::Listed::Open)));
    assert_eq!(second.page_session("~zod", "book", &token).unwrap(), Some(device));
    assert!(session(&second, "book", &code).is_some(), "book's code opens it");
    drop(second);
    drop(elsewhere);
}

#[test]
fn an_installed_module_with_no_page_is_confirmed_stale_and_no_room_undoes_the_install() {
    let dir = TempDir::new("no-room-left");
    let (rt, _, _, _) = ship(&dir);
    // A copy at the limit: book, plain (installed with no page, though listed), and 1,022 absent.
    rt.install("~zod", "plain", &rt.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
    let change = |conn: &rusqlite::Connection| {
        conn.execute("INSERT INTO page_agents VALUES ('plain')", []).unwrap();
        for n in 1..1023 {
            conn.execute("INSERT INTO page_agents VALUES (?1)", [format!("absent{n:04}")]).unwrap();
        }
    };
    let (second, _elsewhere) = brought_in(&rt, "no-room-left", change);
    let rows = |rt: &Runtime| -> Vec<String> { rt.inner.with_ship("zod", |ship| Ok(store::page_agents(&lock(&ship.conn), 2000)?)).unwrap() };
    // Under the bundled kernel, plain (its module read: no page) and the absent agents are
    // confirmed stale; only book stays beside fresh.
    let fresh = second.add_module(&small_page_module("<p>fresh</p>")).unwrap();
    second.install("~zod", "fresh", &fresh, &counter_manifest()).unwrap();
    assert_eq!(rows(&second), ["book", "fresh"]);
    // The same copy under a kernel that denies every lookup with another reason: nothing is
    // confirmed, no place is made, and the install is refused as too many, undone whole (no
    // listing for fresh, and nothing the kernel wrote kept).
    let rt = {
        let dir = TempDir::new("no-room-left-again");
        let (rt, _, _, _) = ship(&dir);
        rt.install("~zod", "plain", &rt.add_module(&wasm("counter")).unwrap(), &counter_manifest()).unwrap();
        (rt, dir)
    };
    let (third, _again) = brought_in(&rt.0, "no-room-left-third", change);
    let denying = third.add_module(&pausing_kernel(&[], true)).unwrap();
    kernel_to(&third, &denying);
    let before = rows(&third);
    assert_eq!(before.len(), 1024);
    let fresh = third.add_module(&small_page_module("<p>fresh</p>")).unwrap();
    assert!(matches!(third.install("~zod", "fresh", &fresh, &counter_manifest()), Err(Error::TooMany("apps with pages"))));
    assert_eq!(rows(&third), before);
    assert_eq!(kernel_wrote(&third), 0, "the kernel's write was kept");
}

