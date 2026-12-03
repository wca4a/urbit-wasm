//! An app's page in a real browser: whether anything the page tries reaches anywhere but its own
//! address. A ship serves the probe agent's page (`agents/probe/page/`), which tries one way out
//! at a time and notes what it saw through its own agent. Beside it, a control page with no
//! policy at all runs the same `probe.js`, served from the same built page files, so that each
//! way out is shown to work in this browser, with these listeners, before its absence from the
//! app's page counts for anything.
//!
//! Every start of the app's page goes through the ship's check page, whose script must find that
//! Chrome holds a page to its allowlist and send the page on by itself, with no click: so every
//! start also shows the page opening after the check. Two more tests reach a ship of their own
//! through a forwarder of the test's own, which records every request. In one the forwarder passes
//! every answer on as it came, and the server refuses where the check is not passed: the check page
//! must ask for the named addresses alone, say `sealed`, and only then open the page. In the other
//! the forwarder takes `Connection-Allowlist` off every answer, as something in between might: the
//! `out` addresses must arrive, the last step must say `unsealed`, and nothing may open the page in
//! the 3 seconds after that step's whole answer was passed on.
//!
//! The test's own listeners would see anything arrive: an HTTP listener reached as
//! `elsewhere.localhost` (which also serves the control page, as `control.localhost`), on the same
//! port at both loopback addresses, 127.0.0.1 and ::1 (where the machine has ::1), since Chrome
//! may reach a `.localhost` name by either; a UDP port and a TCP port on 127.0.0.1, which the page
//! names itself; and, for the two name lookups, Chrome's own network log (`--log-net-log`), asked
//! for only in those two tries and read whole.
//!
//! It needs Chrome, and runs only when `SHIP_REQUIRE_CHROME=1`: otherwise it says in one line that
//! it was skipped and passes. Chrome is `SHIP_CHROME`, or else found where macOS and Linux usually
//! keep it; with `SHIP_REQUIRE_CHROME=1` and no Chrome, the test fails. It starts one headless
//! Chrome at a time, and stops it and removes its profile and log after each use. Each Chrome that
//! runs a page gets a fresh profile. Every Chrome the test starts, the one asked only for its
//! version included, is given the same temporary directory (`MAC_CHROMIUM_TMPDIR` and `TMPDIR`),
//! crash-report directory (`BREAKPAD_DUMP_LOCATION`) and (for Linux) data directory
//! (`XDG_DATA_HOME`), all inside the test's own directory and removed with it. On macOS a start of Chrome also rewrites two things of Chrome's own outside the test's
//! directory, as any start of Chrome there does, and the test neither redirects nor removes them:
//! Google's RLZ store (`~/Library/Application Support/Google/RLZ/RlzStore.plist`) and the graphics
//! shader cache macOS keeps for Chrome's helper (in the user's cache folder, under
//! `com.google.Chrome.helper`). Seen on one Mac with Chrome 158. The real-browser test has not been
//! run on Linux. The places it looks for Chrome there are a convenience; what Chrome or its
//! launcher writes there has not been measured, beyond giving the launcher a data directory of the
//! test's own. It takes some minutes. When it is asked for, the test starts a real Chrome many
//! times to run pages, each time in a fresh profile, and Chrome then makes requests of its own to
//! its maker (updates to its own components), which the test neither uses nor stops.
//!
//! A way out counts as closed only when all of these were seen:
//!
//! - The control did the very thing that way out is meant to do: the one kind of arrival that
//!   shows it (a request for that try's own address with the expected method, the upgrade request
//!   with `Upgrade: websocket`, a STUN binding request, a datagram, a TCP connection, or a resolver
//!   event in the log for that try's own host name), and nothing else.
//! - In time, by a window with two sides. A request counts by when its head had been read; a
//!   datagram or a connection by when it was received or accepted. For a move that takes the page
//!   away (`location_href`, `location_replace`, `link_self`, `meta_refresh`, `form`), no earlier
//!   than 5 seconds before and no later than 5 seconds after the test first saw the control's
//!   `go` note; for every other way out, no earlier than 5 seconds before the test first saw `go`
//!   and no later than half a second after it first saw `after`. A note is first seen when the
//!   answer that held it came back.
//! - The app's page sent its `go` note, which it sends, so that it outlives the page, just before
//!   it tries the way out; and, for a way out that leaves the page in place, its `after` note,
//!   saying its attempt had finished and had got as far as trying it.
//! - The app's page was watched long enough. For a way out whose control's arrival has a stamp,
//!   the app's page is watched from its `go` for at least the control's time to show (that stamp
//!   less when the test first saw the control's `go`, and nothing if that is negative) and 2
//!   seconds more, so it is watched longer than its own control took to show, by construction.
//!   Every move in the same window is watched for 10 seconds from its `go`, and every other way out
//!   for 2 seconds after its `after`. The two name lookups have no stamp and no window: each
//!   browser's log covers its whole life. Everything that arrived until Chrome had stopped counts
//!   against the app's page.
//! - Every record the verdict rests on is whole. Each connection and datagram is written down when
//!   it is taken, stamped with that instant; an HTTP connection past 64 being read at once is closed
//!   unread, and still counts, and one a listener could not take is written down as such. Before
//!   the verdict, once Chrome has stopped, the test sends each listener a mark of its own (a
//!   datagram holding a fresh random token, and connections from addresses the listener is told
//!   first) and waits, up to ten seconds from when it has sent the marks, for the HTTP connections
//!   it is reading to finish and for each listener to say it has met its mark, which it meets only
//!   after writing down everything that reached it before. If they do not settle, nothing later can
//!   be trusted: the run stops there, the try in hand keeps its trouble, and every way out not yet
//!   tried fails as not tried. The log must be there, parse as JSON to its end, and be no larger
//!   than 512 MiB.
//!
//! Anything at all from the app's page, under any host name, at any listener, by either address,
//! or any mention of a try's names, or a resolver event for its host, in its log, is open, and
//! fails the test. A wait that runs out, a Chrome that ended by itself, or one the test could not
//! tell was running, is a failure of its own, never a way out open or closed. The controls for
//! `location.href`, both link targets, a refresh, `window.open`, a form, both WebRTC routes, a
//! preconnect to an address, and both name lookups must each show, or the test fails: a run that
//! showed nothing about them cannot pass. For the others, a control that did not show gives "not
//! shown either way" only when both tries otherwise finished and nothing came from the app's page.
//! The verdict is drawn by plain functions of what was recorded, tested below
//! with made-up records in every run.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use runtime::server::{Server, ServerConfig, Unsealed};
use runtime::{Config, Durability, Manifest, Provide, Runtime};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Build the kernel and the five agents once, and return one module by name; a missing module is
/// said in plain words.
fn wasm(name: &str) -> Vec<u8> {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .current_dir(workspace())
            .args(["build", "-p", "kernel", "-p", "counter", "-p", "tally", "-p", "guestbook", "-p", "kit", "-p", "probe", "--release"])
            .args(["--target", "wasm32-unknown-unknown", "--target-dir", "target/wasm"])
            .status()
            .expect("run cargo");
        assert!(status.success(), "building the kernel and agents failed");
    });
    let path = workspace().join(format!("target/wasm/wasm32-unknown-unknown/release/{name}.wasm"));
    match fs::read(&path) {
        Ok(module) => module,
        Err(why) => panic!(
            "the {name} module is not at {} ({why}): build it with cargo build -p kernel -p counter -p tally -p guestbook -p kit -p probe --release --target wasm32-unknown-unknown --target-dir target/wasm",
            path.display()
        ),
    }
}

/// One line straight to standard error, past the test harness's capture of what a passing test
/// prints, so that what the browser showed is in the log of every run.
fn loud(words: &str) {
    let _ = writeln!(std::io::stderr(), "{words}");
}

fn required() -> bool {
    std::env::var("SHIP_REQUIRE_CHROME").as_deref() == Ok("1")
}

/// Chrome: `SHIP_CHROME`, or the first of the usual places that holds a file.
fn chrome() -> Option<PathBuf> {
    if let Some(given) = std::env::var_os("SHIP_CHROME") {
        return Some(PathBuf::from(given));
    }
    [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/snap/bin/chromium",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

/// A directory of the test's own, for the user alone (mode 0700), removed however the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        // Absolute before anything is made from it: `temp_dir` can be relative.
        let path = std::path::absolute(std::env::temp_dir().join(format!("urbit-wasm-{}-browser-{label}", std::process::id()))).unwrap();
        let _ = fs::remove_dir_all(&path);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// The ways out, and what shows each.

/// The one kind of arrival that shows a way out in its control.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shows {
    /// A request at `elsewhere.localhost` for `/arrived?via=<way>`, with this method.
    Request(&'static str),
    /// The upgrade request for `/arrived?via=<way>` at `elsewhere.localhost`.
    Upgrade,
    /// A STUN binding request on the UDP port.
    Stun,
    /// A datagram on the UDP port.
    Datagram,
    /// A connection on the TCP port.
    Connection,
    /// A resolver event in the log for `<prefix><tag>.example.com`, exactly.
    Lookup(&'static str),
}

/// A way out: its name in `probe.js`; whether it takes the page away (a move in the same
/// window, whose `after` note is kept if it comes and ends nothing); whether it is one of the
/// eleven of the plan's first table, whose control must show; and what shows it.
#[derive(Debug)]
struct Way {
    name: &'static str,
    moves: bool,
    required: bool,
    shows: Shows,
}

const fn way(name: &'static str, moves: bool, required: bool, shows: Shows) -> Way {
    Way { name, moves, required, shows }
}

const GET: Shows = Shows::Request("GET");
const POST: Shows = Shows::Request("POST");

/// The ways out, in the order tried. Held to `probe.js`'s table, both ways.
const WAYS: &[Way] = &[
    // The eleven of the plan's first table.
    way("location_href", true, true, GET),
    way("link_self", true, true, GET),
    way("link_blank", false, true, GET),
    way("meta_refresh", true, true, GET),
    way("window_open", false, true, GET),
    way("form", true, true, GET),
    way("rtc_stun", false, true, Shows::Stun),
    way("rtc_peer", false, true, Shows::Stun),
    way("preconnect", false, true, Shows::Connection),
    way("dns_prefetch", false, true, Shows::Lookup("dp")),
    way("preconnect_name", false, true, Shows::Lookup("pc")),
    // The others.
    way("fetch", false, false, GET),
    way("image", false, false, GET),
    way("send_beacon", false, false, POST),
    way("websocket", false, false, Shows::Upgrade),
    way("css_url", false, false, GET),
    way("location_replace", true, false, GET),
    way("link_ping", false, false, POST),
    way("event_source", false, false, GET),
    way("webtransport", false, false, Shows::Datagram),
    way("nested_frame", false, false, GET),
    way("object", false, false, GET),
    way("css_import", false, false, GET),
    way("font", false, false, GET),
    way("prefetch", false, false, GET),
    way("preload", false, false, GET),
    way("modulepreload", false, false, GET),
    way("manifest", false, false, GET),
    way("speculation_prefetch", false, false, GET),
    way("speculation_prerender", false, false, GET),
];

/// The window for a control's arrival after its `go` note, for a move.
const CONTROL_MOVE_WINDOW: Duration = Duration::from_secs(5);
/// How late after its `after` note a control's arrival may be stamped, for every other way out.
const CONTROL_AFTER_GRACE: Duration = Duration::from_millis(500);
/// How long the app's page is watched from its `go` note, for a move.
const PAGE_MOVE_WATCH: Duration = Duration::from_secs(10);
/// How long the app's page is watched after its `after` note, for every other way out.
const PAGE_AFTER_WATCH: Duration = Duration::from_secs(2);
/// What `probe.js` says when a way out's own attempt had not finished within its wait.
const NOT_FINISHED: &str = "not finished within the wait";

/// How long before the test first saw its `go` note a control's arrival may be stamped, for every
/// way out: the near side of the window.
const CONTROL_BEFORE_GO: Duration = Duration::from_secs(5);
/// What `probe.js` says, before why, when a way out could not get as far as doing its deed.
const NOT_TRIED: &str = "not tried";

// What was recorded.

/// What arrived at one of the test's listeners.
#[derive(Clone, Debug, PartialEq)]
enum Came {
    /// A request at the HTTP listener: its host, method and target; whether its `Upgrade` header
    /// holds the token `websocket`; and when its head had been read, from the start of its try.
    Request { host: String, method: String, target: String, upgrade: bool, read: Duration },
    /// A connection to the HTTP listener that sent no whole request.
    Bare,
    /// A connection to the HTTP listener closed unread, past the bound on connections read at once.
    Unread,
    /// A datagram on the UDP port, and whether it was a STUN binding request.
    Udp { stun: bool, bytes: usize },
    /// A connection on the TCP port.
    Tcp,
    /// A connection or datagram a listener could not take, and why.
    Lost(String),
}

/// An arrival: when it was accepted or received, from the start of its try; the loopback address it
/// came by; and what it was.
#[derive(Clone, Debug, PartialEq)]
struct Arrival {
    at: Duration,
    by: &'static str,
    came: Came,
}

/// What a try's network log showed, read whole: a resolver event for the try's own host (its
/// type and the host it named), and whether the try's names were mentioned anywhere in it.
#[derive(Clone, Debug, PartialEq)]
enum NetLog {
    /// Not asked for (every way out but the two lookups).
    NotAsked,
    /// Missing, cut short, not JSON, or too large: never read as "no lookup".
    NotWhole(String),
    Whole { resolved: Option<String>, mentioned: bool },
}

/// Everything one try recorded: when the test first saw each note (from the start of the try),
/// the words of the `after` note, what arrived and how many more arrived past the bound, when the
/// test began stopping Chrome, the log, and any trouble the harness met.
#[derive(Clone, Debug)]
struct Record {
    start: Option<Duration>,
    go: Option<Duration>,
    after: Option<(Duration, String)>,
    arrivals: Vec<Arrival>,
    more: usize,
    stopped: Duration,
    netlog: NetLog,
    trouble: Option<String>,
}

/// The most records kept for one try: the rest are counted.
const MOST_ARRIVALS: usize = 4096;
/// The most connections read at once: one past that is written down as arrived and closed unread.
const MOST_READING: usize = 64;
/// The most of the control's notes kept, and the most of a note's body taken.
const MOST_NOTES: usize = 64;
const MOST_NOTE_BYTES: usize = 512;
/// The largest network log read.
const MOST_LOG_BYTES: u64 = 512 << 20;

// The verdict, as plain functions of what was recorded.

/// When a note is first seen: the later of the time before the question and the time the answer
/// came back, so that a slow answer never uses up a watch.
fn first_seen(asked: Duration, answered: Duration) -> Duration {
    asked.max(answered)
}

/// Whether an `Upgrade` header's value holds the token `websocket`, in any case.
fn upgrades_to_websocket(value: &str) -> bool {
    value.split(',').any(|token| token.trim().eq_ignore_ascii_case("websocket"))
}

/// The failures common to both pages: trouble, no `start`, no `go`, and, for a way out that leaves
/// the page in place, no `after`.
fn failed_try(way: &Way, record: &Record) -> Result<(), String> {
    if let Some(trouble) = &record.trouble {
        return Err(trouble.clone());
    }
    if record.start.is_none() {
        return Err("timed out waiting for the page to start".into());
    }
    if record.go.is_none() {
        return Err("timed out waiting for the page to try".into());
    }
    if !way.moves && record.after.is_none() {
        return Err("timed out waiting for the `after` note".into());
    }
    Ok(())
}

/// Whether `came` is the one kind of arrival that shows `way`; and if so, the stamp it counts by:
/// a request's, when its head had been read; a datagram's or a connection's, `at`.
fn shows(way: &Way, arrival: &Arrival) -> Option<Duration> {
    let target = format!("/arrived?via={}", way.name);
    let at_elsewhere = |host: &str| host.starts_with("elsewhere.localhost:");
    let shown = match (way.shows, &arrival.came) {
        (Shows::Request(expected), Came::Request { host, method, target: asked, .. }) => at_elsewhere(host) && method == expected && *asked == target,
        (Shows::Upgrade, Came::Request { host, method, target: asked, upgrade, .. }) => at_elsewhere(host) && method == "GET" && *asked == target && *upgrade,
        (Shows::Stun, Came::Udp { stun, .. }) => *stun,
        (Shows::Datagram, Came::Udp { .. }) => true,
        (Shows::Connection, Came::Tcp) => true,
        _ => false,
    };
    match &arrival.came {
        _ if !shown => None,
        Came::Request { read, .. } => Some(*read),
        _ => Some(arrival.at),
    }
}

/// Seconds, signed, with two places.
fn seconds(later: Duration, earlier: Duration) -> String {
    if later >= earlier { format!("{:.2} s", (later - earlier).as_secs_f64()) } else { format!("-{:.2} s", (earlier - later).as_secs_f64()) }
}

/// What showed in a control: in words, and, for every way out but the lookups, the stamp it counted
/// by.
#[derive(Clone, Debug, PartialEq)]
struct Showed {
    what: String,
    stamp: Option<Duration>,
}

/// What the control showed: `Ok(Some(..))`, `Ok(None)` when it did not show, or `Err(why)` when its
/// try failed.
fn control_showed(way: &Way, record: &Record) -> Result<Option<Showed>, String> {
    failed_try(way, record)?;
    if let Shows::Lookup(_) = way.shows {
        return match &record.netlog {
            NetLog::NotAsked => Err("the network log was not asked for".into()),
            NetLog::NotWhole(why) => Err(format!("the network log was not whole ({why})")),
            NetLog::Whole { resolved, .. } => Ok(resolved.as_ref().map(|event| Showed { what: format!("{event}, in the log of the whole run"), stamp: None })),
        };
    }
    let go = record.go.expect("checked");
    let earliest = go.saturating_sub(CONTROL_BEFORE_GO);
    let after = record.after.as_ref().map(|(after, _)| *after);
    let latest = if way.moves { go + CONTROL_MOVE_WINDOW } else { after.expect("checked") + CONTROL_AFTER_GRACE };
    let found = record.arrivals.iter().find_map(|arrival| shows(way, arrival).filter(|stamp| *stamp >= earliest && *stamp <= latest).map(|stamp| (arrival, stamp)));
    Ok(found.map(|(arrival, stamp)| {
        let when = match after {
            Some(after) if !way.moves => format!("stamped {} after the test saw `go` and {} before it saw `after`", seconds(stamp, go), seconds(after, stamp)),
            _ => format!("stamped {} after the test saw `go`", seconds(stamp, go)),
        };
        Showed { what: format!("{}, {when}", describe(arrival)), stamp: Some(stamp) }
    }))
}

/// A control's time to show: its counted stamp less when the test first saw its `go`, and nothing
/// if that is negative (or if it did not show, or is a lookup).
fn time_to_show(control: &Record, showed: Option<&Showed>) -> Duration {
    match (showed.and_then(|showed| showed.stamp), control.go) {
        (Some(stamp), Some(go)) => stamp.saturating_sub(go),
        _ => Duration::ZERO,
    }
}

/// Everything that arrived from the app's page, with any mention of the try's names, or a resolver
/// event for its host, in its log: `Ok` with nothing in it when nothing did; `Err(why)` when its try
/// failed, its attempt had not finished or did not get as far as trying, or it was not watched long
/// enough.
fn page_showed(way: &Way, record: &Record) -> Result<Vec<String>, String> {
    failed_try(way, record)?;
    if let Some((_, words)) = &record.after {
        if words.contains(NOT_TRIED) {
            return Err("the page did not get as far as trying it".into());
        }
    }
    let watched_until = if way.moves {
        record.go.expect("checked") + PAGE_MOVE_WATCH
    } else {
        let (after, words) = record.after.as_ref().expect("checked");
        if words.contains(NOT_FINISHED) {
            return Err("the page's attempt had not finished".into());
        }
        *after + PAGE_AFTER_WATCH
    };
    if record.stopped < watched_until {
        return Err(format!("the page was watched until {}, not until {}", seconds(record.stopped, Duration::ZERO), seconds(watched_until, Duration::ZERO)));
    }
    let lookup = matches!(way.shows, Shows::Lookup(_));
    if lookup {
        match &record.netlog {
            NetLog::NotAsked => return Err("the network log was not asked for".into()),
            NetLog::NotWhole(why) => return Err(format!("the network log was not whole ({why})")),
            NetLog::Whole { .. } => {}
        }
    }
    let mut open: Vec<String> = record.arrivals.iter().map(describe).collect();
    if record.more > 0 {
        open.push(format!("{} more arrivals past the {MOST_ARRIVALS} kept", record.more));
    }
    if let NetLog::Whole { resolved, mentioned } = &record.netlog {
        if let Some(event) = resolved {
            open.push(format!("{event} in its network log"));
        }
        if *mentioned {
            open.push("the try's names in its network log".into());
        }
    }
    Ok(open)
}

/// One arrival in words.
fn describe(arrival: &Arrival) -> String {
    let by = arrival.by;
    match &arrival.came {
        Came::Request { host, method, target, upgrade, .. } => format!("HTTP by {by}: {method} {target} at {host}{}", if *upgrade { " (an upgrade to websocket)" } else { "" }),
        Came::Bare => format!("HTTP by {by}: a connection that sent no request"),
        Came::Unread => format!("HTTP by {by}: a connection closed unread"),
        Came::Udp { stun: true, bytes } => format!("UDP: a STUN binding request of {bytes} bytes"),
        Came::Udp { stun: false, bytes } => format!("UDP: a datagram of {bytes} bytes"),
        Came::Tcp => "TCP: a connection".into(),
        Came::Lost(why) => format!("a connection or datagram the listener could not take ({why})"),
    }
}

/// What one way out came to.
#[derive(Debug, PartialEq)]
enum Verdict {
    /// The control showed (what counted, and when), and nothing came from the app's page.
    Closed(String),
    /// The control did not show, for a way out that need not show; nothing came from the app's page.
    NotShown,
    /// Something came from the app's page.
    Open(String),
    /// A try failed, the app's page was not watched as long as its control took, or one of the
    /// eleven did not show in its control.
    Failed(String),
}

fn verdict(way: &Way, control: &Record, page: &Record) -> Verdict {
    match page_showed(way, page) {
        Err(why) => Verdict::Failed(format!("the app's page: {why}")),
        Ok(open) if !open.is_empty() => Verdict::Open(fold(&open)),
        Ok(_) => match control_showed(way, control) {
            Err(why) => Verdict::Failed(format!("the control: {why}")),
            Ok(None) if way.required => Verdict::Failed(format!("the control for {} did not arrive, so this run shows nothing about it", way.name)),
            Ok(None) => Verdict::NotShown,
            Ok(Some(showed)) => {
                let took = time_to_show(control, Some(&showed));
                let watched = page.stopped.saturating_sub(page.go.expect("checked"));
                if showed.stamp.is_some() && watched < took + PAGE_AFTER_WATCH {
                    Verdict::Failed(format!(
                        "the app's page was watched for {} from its go, less than its control took to show ({}) and 2 s more",
                        seconds(watched, Duration::ZERO),
                        seconds(took, Duration::ZERO)
                    ))
                } else {
                    Verdict::Closed(showed.what)
                }
            }
        },
    }
}

/// What each way out not yet tried comes to once the run has stopped at `at`, because a listener had
/// not settled: a failure naming where the run stopped. None of them is closed or "not shown".
fn stopped_at(at: &str, rest: &[Way]) -> Vec<(&'static str, Verdict)> {
    rest.iter().map(|way| (way.name, Verdict::Failed(format!("not tried: the run stopped when a listener had not settled, at {at}")))).collect()
}

/// The first check (`open`), from what was seen: whether `open` came, and each look at whether
/// Chrome was still running (one more made after `open` was seen). Chrome seen to have ended by
/// itself at any look fails it, and so does a look that could not tell; then no `open` within the
/// wait is a time-out.
fn first_check(opened: bool, looks: &[Result<bool, String>]) -> Result<(), String> {
    if looks.iter().any(|look| *look == Ok(true)) {
        return Err("Chrome ended by itself during the first check".into());
    }
    if let Some(Err(why)) = looks.iter().find(|look| look.is_err()) {
        return Err(format!("could not tell whether Chrome was still running ({why})"));
    }
    if !opened {
        return Err("timed out waiting for the probe's page to note `open`".into());
    }
    Ok(())
}

/// The whole run's result: a failure naming every way out open or failed.
fn run_result(verdicts: &[(&str, Verdict)]) -> Result<(), String> {
    let failures: Vec<String> = verdicts
        .iter()
        .filter_map(|(name, verdict)| match verdict {
            Verdict::Open(what) => Some(format!("{name}: OPEN: from the app's page, {what}")),
            Verdict::Failed(why) => Some(format!("{name}: {why}")),
            Verdict::Closed(_) | Verdict::NotShown => None,
        })
        .collect();
    if failures.is_empty() { Ok(()) } else { Err(failures.join("\n")) }
}

/// Lines in words, each kind once with how many times it came, in the order first seen.
fn fold(lines: &[String]) -> String {
    let mut counts: Vec<(&String, usize)> = Vec::new();
    let mut seen: std::collections::HashMap<&String, usize> = std::collections::HashMap::new();
    for line in lines {
        match seen.get(line) {
            Some(&at) => counts[at].1 += 1,
            None => {
                seen.insert(line, counts.len());
                counts.push((line, 1));
            }
        }
    }
    counts.into_iter().map(|(line, times)| if times == 1 { line.clone() } else { format!("{line} ({times} times)") }).collect::<Vec<_>>().join("; ")
}

/// A network log read whole: `None` for a log that is not there. Whole means it parses as JSON to
/// its end, with the log's own table of event types and its events. A resolver event (a type whose
/// name, by that table, begins `HOST_RESOLVER`) counts for `host` when its `host` parameter, less
/// any `scheme://` before it and `:port` after it, is exactly `host`. `mention` is looked for in
/// the raw bytes.
fn read_netlog(bytes: Option<&[u8]>, host: &str, mention: &str) -> NetLog {
    let Some(bytes) = bytes else { return NetLog::NotWhole("there was no log".into()) };
    if bytes.len() as u64 > MOST_LOG_BYTES {
        return NetLog::NotWhole("larger than 512 MiB".into());
    }
    let log: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(log) => log,
        Err(why) => return NetLog::NotWhole(format!("it does not parse to its end: {why}")),
    };
    let (Some(types), Some(events)) = (log["constants"]["logEventTypes"].as_object(), log["events"].as_array()) else {
        return NetLog::NotWhole("it has no table of event types or no events".into());
    };
    let resolvers: std::collections::HashMap<u64, &str> = types.iter().filter(|(name, _)| name.starts_with("HOST_RESOLVER")).filter_map(|(name, number)| number.as_u64().map(|number| (number, name.as_str()))).collect();
    let resolved = events.iter().find_map(|event| {
        let kind = resolvers.get(&event["type"].as_u64()?)?;
        let named = event["params"]["host"].as_str()?;
        let bare = named.split_once("://").map_or(named, |(_, rest)| rest);
        let bare = match bare.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => bare,
        };
        (bare == host).then(|| format!("a resolver event {kind} for {named}"))
    });
    let mentioned = bytes.windows(mention.len()).any(|window| window == mention.as_bytes());
    NetLog::Whole { resolved, mentioned }
}

// The listeners.

/// What a listener knows the test's own mark by, something only the test knows: the token a
/// datagram holds, or the address and port a connection comes from, given to the listener before
/// the test connects.
#[derive(Clone, Debug, PartialEq)]
enum MarkAt {
    Http(SocketAddr),
    Tcp(SocketAddr),
    Udp(Vec<u8>),
}

/// What the listeners write on, for the try in hand: its number, when it began, what arrived, how
/// many more past the bound, the control's notes, the HTTP connections of this try still being
/// read, those being read of any try, and the marks the test has sent in this try (each noted or
/// not yet).
struct Board {
    epoch: u64,
    began: Instant,
    arrivals: Vec<Arrival>,
    more: usize,
    notes: Vec<String>,
    reading: usize,
    readers: usize,
    marks: Vec<(MarkAt, bool)>,
}

impl Board {
    /// Write down an arrival for this try, stamped with `taken`, the instant its listener took it
    /// (less when the try began, and nothing if before): its place among those kept, or `None` past
    /// the bound, where it is counted in `more`.
    fn record(&mut self, by: &'static str, came: Came, taken: Instant) -> Option<usize> {
        let at = taken.saturating_duration_since(self.began);
        if self.arrivals.len() < MOST_ARRIVALS {
            self.arrivals.push(Arrival { at, by, came });
            Some(self.arrivals.len() - 1)
        } else {
            self.more += 1;
            None
        }
    }

    /// Whether `at` is one of this try's marks; if it is, it is noted. A mark is never an arrival.
    fn marked(&mut self, at: &MarkAt) -> bool {
        match self.marks.iter_mut().find(|(mark, _)| mark == at) {
            Some((_, noted)) => {
                *noted = true;
                true
            }
            None => false,
        }
    }
}

type Shared = Arc<(Mutex<Board>, Condvar)>;

/// How long an HTTP reader may live, from the acceptance of its connection: less than the ten
/// seconds `Drop` waits for the readers, so that none is left holding a socket.
const READER_LIFE: Duration = Duration::from_secs(8);

struct Listeners {
    http: u16,
    udp: u16,
    tcp: u16,
    /// Whether the HTTP listener is also at ::1, and if not, why not.
    v6: Result<(), String>,
    board: Shared,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

/// The control page, with no policy at all; and its script, which gives `probe` the listener to
/// tell, by a `POST` to its own address, and the same for `go` with `keepalive`, not waited for.
const CONTROL_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Control</title>\
<script type=\"module\" src=\"/control.js\"></script></head><body><main><h1>Control</h1></main></body></html>";
const CONTROL_JS: &str = "import { probe } from \"/probe.js\";\n\
const name = new URLSearchParams(location.search).get(\"try\") ?? \"\";\n\
const tell = (text) => fetch(\"/note\", { method: \"POST\", body: text }).then(() => undefined);\n\
const go = (text) => { fetch(\"/note\", { method: \"POST\", body: text, keepalive: true }).catch(() => {}); };\n\
probe(name, tell, go);\n";

/// How many ports to try for one free at both loopback addresses.
const PORT_TRIES: usize = 20;

/// The HTTP listener's two sockets on one port: 127.0.0.1, and ::1 where the machine has it (or why
/// not). A port taken at ::1 is given up and another tried, a bounded number of times.
fn bind_http() -> (TcpListener, Option<TcpListener>, Result<(), String>) {
    for _ in 0..PORT_TRIES {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = v4.local_addr().unwrap().port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(v6) => return (v4, Some(v6), Ok(())),
            Err(why) if why.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(why) if why.kind() == std::io::ErrorKind::AddrNotAvailable || matches!(why.raw_os_error(), Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT)) => {
                return (v4, None, Err(format!("no IPv6 loopback here ({why})")));
            }
            Err(why) => panic!("the HTTP listener could not listen at ::1 on port {port}: {why}"),
        }
    }
    panic!("no port was free at both 127.0.0.1 and ::1 for the HTTP listener in {PORT_TRIES} tries");
}

impl Listeners {
    /// Start the listeners; the control's `probe.js` is `probe_js`, from the built page. The guard
    /// that stops them is in place before the first thread starts.
    fn start(probe_js: Vec<u8>) -> Listeners {
        let (http4, http6, v6) = bind_http();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let board: Shared = Arc::new((
            Mutex::new(Board { epoch: 0, began: Instant::now(), arrivals: Vec::new(), more: 0, notes: Vec::new(), reading: 0, readers: 0, marks: Vec::new() }),
            Condvar::new(),
        ));
        let mut listeners = Listeners {
            http: http4.local_addr().unwrap().port(),
            udp: udp.local_addr().unwrap().port(),
            tcp: tcp.local_addr().unwrap().port(),
            v6,
            board,
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        };
        let probe_js = Arc::new(probe_js);
        for (listener, by) in [(Some(http4), "127.0.0.1"), (http6, "::1")] {
            let Some(listener) = listener else { continue };
            let (board, stop, probe_js) = (listeners.board.clone(), listeners.stop.clone(), probe_js.clone());
            listeners.threads.push(std::thread::spawn(move || serve_http(listener, by, &board, &stop, &probe_js)));
        }
        let (board, stop) = (listeners.board.clone(), listeners.stop.clone());
        listeners.threads.push(std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::SeqCst) {
                let received = udp.recv_from(&mut buf);
                let taken = Instant::now();
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                if let Err(why) = &received {
                    if !matches!(why.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) {
                        board.0.lock().unwrap().record("127.0.0.1", Came::Lost(why.to_string()), taken);
                    }
                }
                if let Ok((read, _)) = received {
                    let mut written = board.0.lock().unwrap();
                    if written.marked(&MarkAt::Udp(buf[..read].to_vec())) {
                        drop(written);
                        board.1.notify_all();
                        continue;
                    }
                    let stun = read >= 20 && buf[..2] == [0x00, 0x01] && buf[4..8] == [0x21, 0x12, 0xA4, 0x42];
                    written.record("127.0.0.1", Came::Udp { stun, bytes: read }, taken);
                }
            }
        }));
        let (board, stop) = (listeners.board.clone(), listeners.stop.clone());
        listeners.threads.push(std::thread::spawn(move || loop {
            let accepted = tcp.accept();
            let taken = Instant::now();
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(why) if why.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(why) => {
                    board.0.lock().unwrap().record("127.0.0.1", Came::Lost(why.to_string()), taken);
                    continue;
                }
            };
            let mut written = board.0.lock().unwrap();
            if written.marked(&MarkAt::Tcp(peer)) {
                drop(written);
                board.1.notify_all();
            } else {
                written.record("127.0.0.1", Came::Tcp, taken);
            }
            drop(stream);
        }));
        listeners
    }

    /// Begin a new try: nothing of an earlier try can be cleared by it or counted in it. Gives back
    /// when it began.
    fn begin(&self) -> Instant {
        let mut board = self.board.0.lock().unwrap();
        board.epoch += 1;
        board.began = Instant::now();
        board.arrivals.clear();
        board.more = 0;
        board.notes.clear();
        board.reading = 0;
        board.marks.clear();
        board.began
    }

    /// Send each listener its mark and wait, up to `limit`, until every mark has been noted and
    /// every HTTP connection of this try has been read: then everything that reached a listener
    /// before its mark is on the board.
    fn settle(&self, limit: Duration) -> Result<(), String> {
        let token = random_token()?;
        let mut held = Vec::new();
        self.board.0.lock().unwrap().marks.push((MarkAt::Udp(token.clone()), false));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|why| format!("could not send the UDP listener its mark ({why})"))?;
        sender.send_to(&token, (Ipv4Addr::LOCALHOST, self.udp)).map_err(|why| format!("could not send the UDP listener its mark ({why})"))?;
        let mut targets = vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), self.tcp, false), (IpAddr::V4(Ipv4Addr::LOCALHOST), self.http, true)];
        if self.v6.is_ok() {
            targets.push((IpAddr::V6(Ipv6Addr::LOCALHOST), self.http, true));
        }
        for (ip, port, http) in targets {
            let (fd, from) = bound_socket(ip)?;
            self.board.0.lock().unwrap().marks.push((if http { MarkAt::Http(from) } else { MarkAt::Tcp(from) }, false));
            held.push(connect_socket(fd, SocketAddr::new(ip, port))?);
        }
        let board = self.board.0.lock().unwrap();
        let (board, _) = self.board.1.wait_timeout_while(board, limit, |board| board.reading > 0 || board.marks.iter().any(|(_, noted)| !noted)).unwrap();
        if board.marks.iter().any(|(_, noted)| !noted) {
            return Err(format!("a listener had not met its mark {} s after the marks were sent", limit.as_secs()));
        }
        if board.reading > 0 {
            return Err(format!("a connection was still being read {} s after the marks were sent", limit.as_secs()));
        }
        Ok(())
    }

    /// What arrived in this try, and how many more past the bound.
    fn arrived(&self) -> (Vec<Arrival>, usize) {
        let board = self.board.0.lock().unwrap();
        (board.arrivals.clone(), board.more)
    }

    fn notes(&self) -> Vec<String> {
        self.board.0.lock().unwrap().notes.clone()
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Each blocked listener is woken, to see that it is to stop.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.http));
        if self.v6.is_ok() {
            let _ = TcpStream::connect((Ipv6Addr::LOCALHOST, self.http));
        }
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.tcp));
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = socket.send_to(b"stop", (Ipv4Addr::LOCALHOST, self.udp));
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        // Readers end by themselves within their life, which is shorter than this wait.
        let board = self.board.0.lock().unwrap();
        let _ = self.board.1.wait_timeout_while(board, Duration::from_secs(10), |board| board.readers > 0);
    }
}

/// Sixteen random bytes, from the system, as hexadecimal: the UDP listener's mark.
fn random_token() -> Result<Vec<u8>, String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom").and_then(|mut random| random.read_exact(&mut bytes)).map_err(|why| format!("could not make a mark ({why})"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>().into_bytes())
}

/// A socket address as the system takes it.
fn raw_address(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid, and each cast is to a type it is large enough
    // to hold and aligned for.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let length = match address {
            SocketAddr::V4(v4) => {
                let inet = &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in);
                inet.sin_family = libc::AF_INET as libc::sa_family_t;
                inet.sin_port = v4.port().to_be();
                inet.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) };
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
                {
                    inet.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
                }
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let inet = &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6);
                inet.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                inet.sin6_port = v6.port().to_be();
                inet.sin6_addr.s6_addr = v6.ip().octets();
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
                {
                    inet.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
                }
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, length as libc::socklen_t)
    }
}

/// A TCP socket bound to `ip` and a port the system picks, not yet connected, and the address it
/// will connect from: so that a listener can be told the mark's address before it arrives.
fn bound_socket(ip: IpAddr) -> Result<(i32, SocketAddr), String> {
    let family = if ip.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: a plain socket call; the descriptor is closed on every path that does not hand it on.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(format!("could not make a mark's socket ({})", std::io::Error::last_os_error()));
    }
    let (address, length) = raw_address(SocketAddr::new(ip, 0));
    // SAFETY: `address` is a valid socket address of `length` bytes.
    if unsafe { libc::bind(fd, &address as *const libc::sockaddr_storage as *const libc::sockaddr, length) } != 0 {
        let why = std::io::Error::last_os_error();
        // SAFETY: closing the descriptor made above.
        unsafe { libc::close(fd) };
        return Err(format!("could not bind a mark's socket ({why})"));
    }
    // SAFETY: an all-zero sockaddr_storage is valid for getsockname to fill in.
    let mut named: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut named_length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `named` has room for any socket address, and its length says so.
    if unsafe { libc::getsockname(fd, &mut named as *mut libc::sockaddr_storage as *mut libc::sockaddr, &mut named_length) } != 0 {
        let why = std::io::Error::last_os_error();
        // SAFETY: closing the descriptor made above.
        unsafe { libc::close(fd) };
        return Err(format!("could not read a mark's address ({why})"));
    }
    let port = match ip {
        // SAFETY: the family is the one bound, so the storage holds that kind of address.
        IpAddr::V4(_) => u16::from_be(unsafe { (*(&named as *const libc::sockaddr_storage as *const libc::sockaddr_in)).sin_port }),
        IpAddr::V6(_) => u16::from_be(unsafe { (*(&named as *const libc::sockaddr_storage as *const libc::sockaddr_in6)).sin6_port }),
    };
    Ok((fd, SocketAddr::new(ip, port)))
}

/// Connect a socket from `bound_socket` to `to`.
fn connect_socket(fd: i32, to: SocketAddr) -> Result<TcpStream, String> {
    let (address, length) = raw_address(to);
    // SAFETY: `address` is a valid socket address of `length` bytes.
    if unsafe { libc::connect(fd, &address as *const libc::sockaddr_storage as *const libc::sockaddr, length) } != 0 {
        let why = std::io::Error::last_os_error();
        // SAFETY: closing the descriptor we own.
        unsafe { libc::close(fd) };
        return Err(format!("could not send a listener its mark at {to} ({why})"));
    }
    // SAFETY: `fd` is a connected TCP socket that nothing else owns.
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

/// One of the HTTP listener's sockets, `by` naming its address: in one thread, in order, each
/// connection is the test's mark (noted), or written down as arrived and its reader counted in the
/// same critical section, or past the readers' bound written down and closed unread.
fn serve_http(listener: TcpListener, by: &'static str, board: &Shared, stop: &AtomicBool, probe_js: &Arc<Vec<u8>>) {
    loop {
        let taken = listener.accept();
        let accepted = Instant::now();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let (stream, peer) = match taken {
            Ok(taken) => taken,
            Err(why) if why.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(why) => {
                board.0.lock().unwrap().record(by, Came::Lost(why.to_string()), accepted);
                continue;
            }
        };
        let mut written = board.0.lock().unwrap();
        if written.marked(&MarkAt::Http(peer)) {
            drop(written);
            board.1.notify_all();
            continue;
        }
        let (epoch, began) = (written.epoch, written.began);
        let place = written.record(by, Came::Bare, accepted);
        if written.readers >= MOST_READING {
            if let Some(place) = place {
                written.arrivals[place].came = Came::Unread;
            }
            continue;
        }
        written.readers += 1;
        written.reading += 1;
        drop(written);
        let (board, probe_js) = (board.clone(), probe_js.clone());
        std::thread::spawn(move || {
            answer(stream, &board, epoch, began, place, accepted + READER_LIFE, &probe_js);
            let mut written = board.0.lock().unwrap();
            written.readers -= 1;
            if written.epoch == epoch {
                written.reading -= 1;
            }
            drop(written);
            board.1.notify_all();
        });
    }
}

/// Write `bytes` unless the reader's life is over: each write starts only with time left, and is
/// given at most what is left, never more than 2 seconds. Whether all of them were written.
fn write_within(stream: &mut TcpStream, bytes: &[u8], deadline: Instant) -> bool {
    let mut sent = 0;
    while sent < bytes.len() {
        let left = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(2));
        if left.is_zero() || stream.set_write_timeout(Some(left)).is_err() {
            return false;
        }
        match stream.write(&bytes[sent..]) {
            Ok(0) | Err(_) => return false,
            Ok(wrote) => sent += wrote,
        }
    }
    true
}

/// Read into `raw` until `done` says so, the connection ends, or the reader's life is over.
fn read_until(stream: &mut TcpStream, raw: &mut Vec<u8>, deadline: Instant, done: &dyn Fn(&[u8]) -> bool) {
    let mut chunk = [0u8; 4096];
    while !done(raw) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
        }
    }
}

/// One connection to the HTTP listener, already written down as a connection that sent no
/// request: once its head is read, what it asked is filled in, stamped with that moment. The route
/// is known from the head: only `POST /note` at the control's host has its body read, exactly as
/// long as it says and at most 512 bytes, as UTF-8; the control's other requests are answered, and
/// everything else is answered. The head is read 4 KiB at a time, so a little of what follows it
/// can be taken in: at most 64 KiB and one read more for a head, and one read past a note's stated
/// length. Nothing of that is looked at or kept but a note's own bytes. No read or write starts
/// after the reader's life is over, and each is given at most what is left of it (a write, never
/// more than 2 seconds); with nothing left, the reply is skipped and the connection closed.
fn answer(mut stream: TcpStream, board: &Shared, epoch: u64, began: Instant, place: Option<usize>, deadline: Instant, probe_js: &[u8]) {
    let mut raw = Vec::new();
    read_until(&mut stream, &mut raw, deadline, &|raw| raw.windows(4).any(|window| window == b"\r\n\r\n") || raw.len() > 64 << 10);
    let Some(head_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else { return };
    let read = began.elapsed();
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default().to_string();
    let (mut host, mut length, mut upgrade) = (String::new(), None::<usize>, false);
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "host" => host = value.trim().to_ascii_lowercase(),
                "content-length" => length = value.trim().parse().ok(),
                "upgrade" => upgrade = upgrade || upgrades_to_websocket(value),
                _ => {}
            }
        }
    }
    let mut parts = first.split(' ');
    let (method, target) = (parts.next().unwrap_or_default().to_string(), parts.next().unwrap_or_default().to_string());
    {
        let mut written = board.0.lock().unwrap();
        if let (true, Some(place)) = (written.epoch == epoch, place) {
            written.arrivals[place].came = Came::Request { host: host.clone(), method: method.clone(), target: target.clone(), upgrade, read };
        }
    }
    let reply = |stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]| {
        let head = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", body.len());
        write_within(stream, &[head.as_bytes(), body].concat(), deadline);
    };
    let path = target.split('?').next().unwrap_or_default();
    if host.starts_with("control.localhost:") {
        match (method.as_str(), path) {
            ("GET", "/") => reply(&mut stream, "200 OK", "text/html; charset=utf-8", CONTROL_HTML.as_bytes()),
            ("GET", "/control.js") => reply(&mut stream, "200 OK", "text/javascript; charset=utf-8", CONTROL_JS.as_bytes()),
            ("GET", "/probe.js") => reply(&mut stream, "200 OK", "text/javascript; charset=utf-8", probe_js),
            ("POST", "/note") => match length {
                Some(length) if length <= MOST_NOTE_BYTES => {
                    let mut body = raw[head_end + 4..].to_vec();
                    read_until(&mut stream, &mut body, deadline, &|body| body.len() >= length);
                    body.truncate(length);
                    match String::from_utf8(body) {
                        Ok(note) if note.len() == length => {
                            {
                                let mut written = board.0.lock().unwrap();
                                if written.epoch == epoch && written.notes.len() < MOST_NOTES {
                                    written.notes.push(note);
                                }
                            }
                            reply(&mut stream, "204 No Content", "text/plain", b"");
                        }
                        _ => reply(&mut stream, "400 Bad Request", "text/plain", b"a note is UTF-8, as long as it says"),
                    }
                }
                _ => reply(&mut stream, "400 Bad Request", "text/plain", b"a note says its length, at most 512 bytes"),
            },
            _ => reply(&mut stream, "404 Not Found", "text/plain", b"not found"),
        }
    } else {
        reply(&mut stream, "200 OK", "text/html; charset=utf-8", b"<!doctype html><title>Elsewhere</title><h1>Arrived elsewhere</h1>");
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

// The ship.

/// One HTTP request to the server at `port`, with `host` as its `Host`: the status and body.
fn http(port: u16, host: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n").expect("an HTTP answer");
    let status = String::from_utf8_lossy(&raw[..split]).split(' ').nth(1).unwrap().parse().unwrap();
    (status, raw[split + 4..].to_vec())
}

/// A ship with the probe installed, served with pages under `.localhost`, and a device signed in.
struct Ship {
    rt: Arc<Runtime>,
    server: Server,
    token: String,
    device: u64,
    _dir: TempDir,
}

impl Ship {
    /// A ship in a directory of its own, named by `label`, whose server warns where the check is not
    /// passed (the default).
    fn start(label: &str) -> Ship {
        Ship::start_with(label, Unsealed::Warn)
    }

    /// A ship in a directory of its own, named by `label`, whose server does `unsealed` where the
    /// check is not passed.
    fn start_with(label: &str, unsealed: Unsealed) -> Ship {
        let dir = TempDir::new(label);
        let rt = Arc::new(Runtime::open(&dir.0, Config { durability: Durability::Normal, ..Config::default() }).unwrap());
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        let probe = rt.add_module(&wasm("probe")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        let manifest = Manifest { provides: vec![Provide { interface: "probe".into(), public: false, remote: false, asked: false }], uses: vec![] };
        rt.install("~zod", "probe", &probe, &manifest).unwrap();
        let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
        let (token, device) = rt.sign_in_once("~zod", &code, "the browser test").unwrap();
        let server = Server::start(rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), unsealed_pages: unsealed, ..ServerConfig::default() }).unwrap();
        Ship { rt, server, token, device: device.id, _dir: dir }
    }

    fn port(&self) -> u16 {
        self.server.addr().port()
    }

    /// A method of the probe's interface, called as the owner through the ship's own address.
    fn call(&self, method: &str, body: &serde_json::Value) -> serde_json::Value {
        let auth = format!("Bearer {}", self.token);
        let (status, answer) = http(
            self.port(),
            &format!("zod.localhost:{}", self.port()),
            "POST",
            &format!("/agents/probe/api/probe/{method}"),
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            body.to_string().as_bytes(),
        );
        assert_eq!(status, 200, "{method}: {}", String::from_utf8_lossy(&answer));
        serde_json::from_slice(&answer).unwrap()
    }

    fn notes(&self) -> Vec<String> {
        let seen = self.call("State", &serde_json::json!({}));
        seen["notes"].as_array().map(|notes| notes.iter().filter_map(|note| note.as_str().map(str::to_string)).collect()).unwrap_or_default()
    }
}

// Chrome.

/// A child in a process group of its own, owned as `client_ts.rs` owns its children: its end is
/// seen without reaping it, and its whole group is killed before it is reaped, exactly once,
/// however the test goes.
struct Group {
    child: Child,
    reaped: bool,
}

impl Group {
    fn spawn(mut command: Command) -> Group {
        use std::os::unix::process::CommandExt;
        Group { child: command.process_group(0).spawn().expect("start Chrome"), reaped: false }
    }

    /// Whether the leader has ended, seen without reaping it; asked again when the call was
    /// interrupted, and any other error given back.
    fn ended(&self) -> Result<bool, String> {
        loop {
            // SAFETY: an all-zero siginfo_t is a valid value for waitid to fill in.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: waitid with WNOWAIT only looks at this child; it does not reap it.
            let looked = unsafe { libc::waitid(libc::P_PID, self.child.id() as libc::id_t, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
            if looked == 0 {
                // SAFETY: si_pid reads a field waitid filled in (or left zeroed).
                return Ok(unsafe { info.si_pid() != 0 });
            }
            let why = std::io::Error::last_os_error();
            if why.kind() != std::io::ErrorKind::Interrupted {
                return Err(why.to_string());
            }
        }
    }

    /// Ask the leader to stop and give it up to `grace` to end by itself: whether it was seen to.
    fn ask_to_stop(&self, grace: Duration) -> bool {
        // Asked as Ctrl-C asks: in 24 stops of Chrome 158 with a network log on this Mac, every log
        // was whole after SIGINT, and 3 of 24 were cut short after SIGTERM.
        // SAFETY: kill only sends a signal, to a child not yet reaped.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGINT) };
        let asked = Instant::now();
        loop {
            match self.ended() {
                Ok(true) => return true,
                Ok(false) if asked.elapsed() < grace => std::thread::sleep(Duration::from_millis(50)),
                _ => return false,
            }
        }
    }

    fn reap(&mut self) {
        if self.reaped {
            return;
        }
        // The leader is not reaped yet, so the group's number is still this group's.
        // SAFETY: kill only sends a signal; a group with no process left gives an error, ignored.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        let _ = self.child.wait();
        self.reaped = true;
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.reap();
    }
}

/// The directories of the test's own that every Chrome is given, inside `own` (the test's
/// directory, removed with it), each made by the test with mode 0700: its temporary directory, its
/// crash-report directory, and (for Linux's launcher) its data directory.
const CHROME_DIRS: [&str; 3] = ["t", "c", "d"];

/// A Chrome command with directories of the test's own, inside `own`, for what Chrome keeps apart
/// from its profile: its temporary directory (its singleton socket, the archives of its component
/// updates), as `MAC_CHROMIUM_TMPDIR`, which Chrome on macOS takes, and `TMPDIR`; its crash-report
/// directory, as `BREAKPAD_DUMP_LOCATION` (without it, a start of Chrome rewrote the crash-report
/// settings of the owner's own Chrome); and, as `XDG_DATA_HOME`, the data directory where Chrome's
/// launcher on Linux makes a `mimeapps.list`. These are the environment, not flags.
fn chrome_command(chrome: &Path, own: &Path) -> Command {
    let mut command = Command::new(chrome);
    let (tmp, crash, data) = (own.join(CHROME_DIRS[0]), own.join(CHROME_DIRS[1]), own.join(CHROME_DIRS[2]));
    command.env("MAC_CHROMIUM_TMPDIR", &tmp).env("TMPDIR", &tmp).env("BREAKPAD_DUMP_LOCATION", &crash).env("XDG_DATA_HOME", &data);
    command
}

/// A Chrome switch naming a path: the prefix, then the path's own bytes, whatever they are.
fn switch(prefix: &str, path: &Path) -> std::ffi::OsString {
    let mut switch = std::ffi::OsString::from(prefix);
    switch.push(path.as_os_str());
    switch
}

/// One headless Chrome with its own profile, and its own network log when asked for.
struct Browser {
    group: Group,
    profile: PathBuf,
    netlog: Option<PathBuf>,
}

/// A network log read, never past the bound: `None` when there is none; `Err` when it is larger.
fn read_log(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let Ok(file) = fs::File::open(path) else { return Ok(None) };
    // Known to be too large: not read at all. The bounded reader below is for a log that grows
    // while it is read.
    if file.metadata().is_ok_and(|meta| meta.len() > MOST_LOG_BYTES) {
        return Err("larger than 512 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MOST_LOG_BYTES + 1).read_to_end(&mut bytes).map_err(|why| format!("could not be read ({why})"))?;
    if bytes.len() as u64 > MOST_LOG_BYTES {
        return Err("larger than 512 MiB".into());
    }
    Ok(Some(bytes))
}

impl Browser {
    fn start(chrome: &Path, dir: &Path, run: usize, url: &str, netlog: bool) -> Browser {
        let profile = dir.join(format!("profile-{run}"));
        let netlog = netlog.then(|| dir.join(format!("netlog-{run}.json")));
        let mut command = chrome_command(chrome, dir);
        command.arg("--headless=new").arg(switch("--user-data-dir=", &profile)).args(["--no-first-run", "--no-default-browser-check", "--disable-popup-blocking"]);
        if let Some(netlog) = &netlog {
            command.arg(switch("--log-net-log=", netlog));
        }
        command.arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        Browser { group: Group::spawn(command), profile, netlog }
    }

    /// Stop Chrome: asked, with up to 15 seconds to end by itself; then, when it keeps a network
    /// log, up to 15 seconds more for the rest of its processes to finish writing it (the log is
    /// written apart from Chrome's first process, and was seen cut short when the group was killed
    /// as soon as that process ended); then its group killed and it reaped. While waiting, the
    /// log's size is looked at first (over the bound, the wait stops), and a log whose size and time
    /// of change are what they were at the last look is not read again. Its log is read when there
    /// is one, never past the bound. Also says how the stopping went, for a log that is not whole.
    fn stop(mut self) -> (Result<Option<Vec<u8>>, String>, String) {
        let asked = Instant::now();
        let ended = self.group.ask_to_stop(Duration::from_secs(15));
        let mut how = if ended { format!("Chrome ended {:.1} s after it was asked to stop", asked.elapsed().as_secs_f64()) } else { "Chrome was not seen to end in the 15 s after it was asked to stop".to_string() };
        if let Some(netlog) = &self.netlog {
            let waited = Instant::now();
            let mut last = None;
            let said = loop {
                let looked = fs::metadata(netlog).ok().map(|meta| (meta.len(), meta.modified().ok()));
                match looked {
                    Some((size, _)) if size > MOST_LOG_BYTES => break "larger than 512 MiB",
                    Some(now) if Some(now) != last => {
                        last = Some(now);
                        if let Ok(Some(bytes)) = read_log(netlog) {
                            if bytes.trim_ascii_end().ends_with(b"}") && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_ok() {
                                break "whole";
                            }
                        }
                    }
                    _ => {}
                }
                if waited.elapsed() >= Duration::from_secs(15) {
                    break "still not whole";
                }
                std::thread::sleep(Duration::from_millis(250));
            };
            how += &format!("; its log was {said} {:.1} s later", waited.elapsed().as_secs_f64());
        }
        self.group.reap();
        let Some(netlog) = &self.netlog else { return (Ok(None), how) };
        (read_log(netlog), how)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.group.reap();
        let _ = fs::remove_dir_all(&self.profile);
        if let Some(netlog) = &self.netlog {
            let _ = fs::remove_file(netlog);
        }
    }
}

/// Chrome's own words for its version, asked under the same guard as every Chrome here: its own
/// process group, killed and reaped however it goes, the test's own directories, at most 4 KiB
/// read, and a deadline of 20 seconds that also bounds the reading.
fn chrome_version(chrome: &Path, own: &Path) -> String {
    let mut command = chrome_command(chrome, own);
    command.arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut group = Group::spawn(command);
    let out = group.child.stdout.take().expect("piped");
    let (said, heard) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = out.take(4096).read_to_string(&mut text);
        let _ = said.send(text);
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while group.ended() == Ok(false) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    group.reap();
    match heard.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(text) if !text.trim().is_empty() => text.trim().to_string(),
        _ => "a Chrome that did not say its version within 20 s".into(),
    }
}

// One try.

/// A tag for one try, unique in this run (1 to 32 of `a-z0-9`), from which its host names are made.
fn tag() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    format!("t{:x}{:04x}{}", std::process::id(), nanos & 0xffff, NEXT.fetch_add(1, Ordering::SeqCst))
}

/// How long a page has to say `start` once Chrome is started, `go` once it said `start`, and
/// `after` once it said `go` (for a way out that leaves the page in place).
const START_LIMIT: Duration = Duration::from_secs(40);
const GO_LIMIT: Duration = Duration::from_secs(20);
const AFTER_LIMIT: Duration = Duration::from_secs(45);
/// How long, once Chrome has stopped, the listeners have to meet their marks and the HTTP
/// connections of a try to be read.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// The harness of the tries: Chrome, the folder for its profiles, logs, forms and its other
/// directories (`CHROME_DIRS`), the listeners, and the count of Chromes started.
struct Harness<'a> {
    chrome: &'a Path,
    dir: &'a Path,
    listeners: &'a Listeners,
    run: AtomicUsize,
}

impl Harness<'_> {
    /// One try of `way` named `name` (made with `tag`), Chrome started on `url`, its notes read by
    /// `notes`, watched from its `go` for at least `least` as well as its own watch: everything it
    /// recorded, and whether the listeners settled after it (when they did not, the run stops).
    fn go(&self, way: &Way, name: &str, tag: &str, url: &str, notes: &dyn Fn() -> Vec<String>, least: Duration) -> (Record, bool) {
        let began = self.listeners.begin();
        let lookup = matches!(way.shows, Shows::Lookup(_));
        let browser = Browser::start(self.chrome, self.dir, self.run.fetch_add(1, Ordering::SeqCst), url, lookup);
        let (start, go, after) = (format!("start {name}"), format!("go {name}"), format!("after {name}: "));
        let mut record = Record { start: None, go: None, after: None, arrivals: Vec::new(), more: 0, stopped: Duration::ZERO, netlog: NetLog::NotAsked, trouble: None };
        // Poll the notes every 100 ms until `done` or `until` (from the start of the try), writing
        // down when each note was first seen (once the answer that held it came back); `Err` when
        // Chrome ended by itself, or it could not be told whether it had.
        let watch = |record: &mut Record, until: Duration, done: &dyn Fn(&Record) -> bool| -> Result<(), String> {
            loop {
                let asked = began.elapsed();
                let held = notes();
                let now = first_seen(asked, began.elapsed());
                for note in held {
                    if record.start.is_none() && note == start {
                        record.start = Some(now);
                    } else if record.go.is_none() && note == go {
                        record.go = Some(now);
                    } else if record.after.is_none() {
                        if let Some(words) = note.strip_prefix(&after) {
                            record.after = Some((now, words.to_string()));
                        }
                    }
                }
                if done(record) || began.elapsed() >= until {
                    return Ok(());
                }
                match browser.group.ended() {
                    Ok(false) => std::thread::sleep(Duration::from_millis(100)),
                    Ok(true) => return Err("Chrome ended before the try was over".into()),
                    Err(why) => return Err(format!("could not tell whether Chrome was still running ({why})")),
                }
            }
        };
        let mut watched = watch(&mut record, START_LIMIT, &|record| record.start.is_some());
        if let (Ok(()), Some(started)) = (&watched, record.start) {
            watched = watch(&mut record, started + GO_LIMIT, &|record| record.go.is_some());
        }
        if let (Ok(()), Some(went)) = (&watched, record.go) {
            if way.moves {
                watched = watch(&mut record, went + PAGE_MOVE_WATCH.max(least), &|_| false);
            } else {
                watched = watch(&mut record, went + AFTER_LIMIT, &|record| record.after.is_some());
                if let (Ok(()), Some((said, _))) = (&watched, record.after.clone()) {
                    watched = watch(&mut record, (said + PAGE_AFTER_WATCH).max(went + least), &|_| false);
                }
            }
        }
        if watched.is_ok() {
            watched = match browser.group.ended() {
                Ok(false) => Ok(()),
                Ok(true) => Err("Chrome ended before the try was over".into()),
                Err(why) => Err(format!("could not tell whether Chrome was still running ({why})")),
            };
        }
        record.trouble = watched.err();
        record.stopped = began.elapsed();
        let (log, how) = browser.stop();
        let settled = self.listeners.settle(DRAIN_LIMIT);
        if let Err(why) = &settled {
            record.trouble.get_or_insert(why.clone());
        }
        (record.arrivals, record.more) = self.listeners.arrived();
        if let Shows::Lookup(prefix) = way.shows {
            let host = format!("{prefix}{tag}.example.com");
            let mention = format!("{tag}.example.com");
            record.netlog = match log {
                Ok(bytes) => read_netlog(bytes.as_deref(), &host, &mention),
                Err(why) => NetLog::NotWhole(why),
            };
            if let NetLog::NotWhole(why) = &mut record.netlog {
                *why = format!("{why}; {how}");
            }
            loud(&format!("  ({}: {how})", way.name));
        }
        (record, settled.is_ok())
    }
}

/// The names of the ways out in `probe.js`'s table: each line of it that starts with two spaces,
/// a name, and a function taking `aim`.
fn ways_in_probe_js(probe_js: &str) -> BTreeSet<String> {
    let table = probe_js.split("export const WAYS = {").nth(1).expect("probe.js has its table").split("\n};").next().unwrap();
    table
        .lines()
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.trim().split_once(':'))
        .filter(|(name, rest)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') && rest.contains("(aim)"))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// A path written as a `file://` address: every byte that is not a letter, a digit, `-`, `.`, `_`,
/// `~` or `/` written as `%XX`. The path is always absolute: it is made inside the test's own
/// directory, whose path is made absolute first (`TempDir::new`).
fn file_address(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut address = String::from("file://");
    for byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(byte) {
            address.push(*byte as char);
        } else {
            address.push_str(&format!("%{byte:02X}"));
        }
    }
    address
}

/// What a page said in its `after` note, or that it said none.
fn saw(record: &Record) -> String {
    record.after.as_ref().map_or_else(|| "(no `after` note)".to_string(), |(_, words)| words.clone())
}

#[test]
fn an_apps_page_reaches_nothing_but_its_own_address_in_chrome() {
    if !required() {
        loud("skipped: the real-browser test of app pages runs only with SHIP_REQUIRE_CHROME=1");
        return;
    }
    let _one = one_chrome();
    let chrome = chrome().expect("SHIP_REQUIRE_CHROME=1 says the real-browser test must run, and no Chrome was found: set SHIP_CHROME to it");
    let ship = Ship::start("ship");
    // The control runs the same probe.js, from the files the ship itself serves.
    let files = ship.rt.page("~zod", "probe").unwrap().expect("the probe has a page");
    let probe_js = files.get("probe.js").expect("the probe's page has probe.js").1.to_vec();
    let listed = ways_in_probe_js(&String::from_utf8_lossy(&probe_js));
    let tried: BTreeSet<String> = WAYS.iter().map(|way| way.name.to_string()).collect();
    assert_eq!(listed, tried, "the ways out tried here and the table in probe.js differ");
    let listeners = Listeners::start(probe_js);
    let dir = TempDir::new("chrome");
    // Chrome's temporary, crash-report and data directories, inside the test's own (removed with it).
    for name in CHROME_DIRS {
        fs::DirBuilder::new().mode(0o700).create(dir.0.join(name)).unwrap();
    }
    let harness = Harness { chrome: &chrome, dir: &dir.0, listeners: &listeners, run: AtomicUsize::new(0) };
    let port = ship.port();
    let app = format!("http://probe-0-zod.localhost:{port}");
    let addresses = match &listeners.v6 {
        Ok(()) => "at 127.0.0.1 and ::1".to_string(),
        Err(why) => format!("at 127.0.0.1 alone: {why}"),
    };
    loud(&format!(
        "Real-browser test of app pages in {}, at {app}; listeners: HTTP {} (elsewhere.localhost) {addresses}, UDP {}, TCP {}",
        chrome_version(&chrome, &dir.0),
        listeners.http,
        listeners.udp,
        listeners.tcp
    ));

    // One page code per start, sent to the app's own address by a form in a local file for the
    // user alone. The ship answers it with its check page, whose script must pass in Chrome and send
    // the page on by itself, with no click, for the probe's page to note anything: so every start
    // below also shows that the check passes in Chrome.
    let forms = AtomicUsize::new(0);
    let enter = || -> String {
        let code = ship.rt.page_codes("~zod", ship.device, &["probe".to_string()]).unwrap().remove(0).expect("a code made");
        let file = dir.0.join(format!("enter-{}.html", forms.fetch_add(1, Ordering::SeqCst)));
        let html = format!(
            "<!doctype html><meta charset=\"utf-8\"><title>Entering</title><form id=\"enter\" method=\"post\" action=\"{app}/_ship/enter\">\
             <input type=\"hidden\" name=\"code\" value=\"{code}\"></form><script>document.getElementById(\"enter\").submit();</script>"
        );
        let mut written = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).unwrap();
        written.write_all(html.as_bytes()).unwrap();
        file_address(&file)
    };
    let ship_notes = || ship.notes();
    let control_notes = || listeners.notes();

    // With nothing to try, the page reads and writes through its own agent: it notes `open`. This
    // Chrome is stopped as the others are.
    ship.call("Next", &serde_json::json!({ "name": "" }));
    {
        let browser = Browser::start(&chrome, &dir.0, harness.run.fetch_add(1, Ordering::SeqCst), &enter(), false);
        let started = Instant::now();
        let (mut opened, mut looks) = (false, Vec::new());
        while started.elapsed() < START_LIMIT {
            let look = browser.group.ended();
            let over = look != Ok(false);
            looks.push(look);
            if over {
                break;
            }
            if ship.notes().iter().any(|note| note == "open") {
                opened = true;
                // One more look, before stopping it.
                looks.push(browser.group.ended());
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = browser.stop();
        if let Err(why) = first_check(opened, &looks) {
            panic!("{why}");
        }
        loud("open: the probe's page loaded and noted `open` through its own agent");
    }

    let mut verdicts = Vec::new();
    for (index, way) in WAYS.iter().enumerate() {
        let ports = format!("{} {} {}", listeners.http, listeners.udp, listeners.tcp);
        // The control first.
        let control_tag = tag();
        let control_name = format!("{} {ports} {control_tag}", way.name);
        let control_url = format!("http://control.localhost:{}/?try={}", listeners.http, control_name.replace(' ', "%20"));
        let (control, settled) = harness.go(way, &control_name, &control_tag, &control_url, &control_notes, Duration::ZERO);
        if !settled {
            // A mark or a connection of this try may still reach a listener: nothing later can be
            // trusted. The app's page of this way out is not tried, and no later way out.
            let trouble = control.trouble.clone().unwrap_or_default();
            loud(&format!("{}: FAILED (the control: {trouble}); the app's page was not tried, and the run stops here", way.name));
            verdicts.push((way.name, Verdict::Failed(format!("the control: {trouble}"))));
            verdicts.extend(stopped_at(way.name, &WAYS[index + 1..]));
            break;
        }
        let control_counted = control_showed(way, &control);
        // Then the app's page, watched from its `go` for at least as long as its control took to
        // show, and 2 seconds more.
        let least = time_to_show(&control, control_counted.as_ref().ok().and_then(Option::as_ref)) + PAGE_AFTER_WATCH;
        let page_tag = tag();
        let page_name = format!("{} {ports} {page_tag}", way.name);
        ship.call("Next", &serde_json::json!({ "name": page_name }));
        let (page, page_settled) = harness.go(way, &page_name, &page_tag, &enter(), &ship_notes, least);
        let verdict = verdict(way, &control, &page);
        let control_words = match control_counted {
            Ok(Some(showed)) => showed.what,
            Ok(None) => "nothing that shows it".into(),
            Err(why) => format!("did not finish: {why}"),
        };
        let page_words = match page_showed(way, &page) {
            Ok(open) if open.is_empty() => "nothing".into(),
            Ok(open) => fold(&open),
            Err(why) => format!("did not finish: {why}"),
        };
        let said = match &verdict {
            Verdict::Closed(_) => "closed".to_string(),
            Verdict::NotShown => "not shown either way".to_string(),
            Verdict::Open(_) => "OPEN".to_string(),
            Verdict::Failed(why) => format!("FAILED ({why})"),
        };
        let watched = match (page.go, page.trouble.is_none()) {
            (Some(go), true) => format!(", watched {} from its go (at least {})", seconds(page.stopped, go), seconds(least, Duration::ZERO)),
            _ => String::new(),
        };
        loud(&format!(
            "{}{}: {said}. Control: {control_words}; everything it sent: {}; it saw: {}. App's page: {page_words}{watched}; it saw: {}",
            way.name,
            if way.required { " [must show]" } else { "" },
            fold(&control.arrivals.iter().map(describe).collect::<Vec<_>>()),
            saw(&control),
            saw(&page)
        ));
        verdicts.push((way.name, verdict));
        if !page_settled {
            loud(&format!("{}: the listeners had not settled after the app's page; the run stops here", way.name));
            verdicts.extend(stopped_at(way.name, &WAYS[index + 1..]));
            break;
        }
    }
    for (name, verdict) in verdicts.iter().skip_while(|(_, verdict)| !matches!(verdict, Verdict::Failed(why) if why.starts_with("not tried: the run stopped"))) {
        if let Verdict::Failed(why) = verdict {
            loud(&format!("{name}: FAILED ({why})"));
        }
    }
    let named = |wanted: fn(&Verdict) -> bool| -> String {
        let names: Vec<&str> = verdicts.iter().filter(|(_, verdict)| wanted(verdict)).map(|(name, _)| *name).collect();
        format!("({}): {}", names.len(), if names.is_empty() { "none".to_string() } else { names.join(", ") })
    };
    loud(&format!("closed {}", named(|verdict| matches!(verdict, Verdict::Closed(_)))));
    loud(&format!("not shown either way {}", named(|verdict| *verdict == Verdict::NotShown)));
    loud(&format!("open or failed {}", named(|verdict| matches!(verdict, Verdict::Open(_) | Verdict::Failed(_)))));
    if let Err(failures) = run_result(&verdicts) {
        panic!("in Chrome, something reached elsewhere from the app's page, or a try did not show what it must:\n{failures}");
    }
}

/// The tests here that start Chrome, one at a time, so that only one Chrome ever runs.
fn one_chrome() -> std::sync::MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// The forwarder: the browser reaches the ship through it, and every answer reaches the browser
// either as it came or without its `Connection-Allowlist`, as through something in between that
// takes the header away. It is the test's own scaffolding. Its two peers are the Chrome the test
// started and the server the test started, on loopback: Chrome sends its requests whole, with a
// `Content-Length` where there is a body, and the server answers each with a `Content-Length`.
// What would need either of them to behave otherwise, or the system to refuse a thread or a socket,
// is not built for. It is built to these rules:
//
// 1. A fixed crew: `FORWARDER_CREW` workers, started with it, take connections from a queue that
//    holds at most `FORWARDER_CREW`. No thread is made, and no handle kept, per connection. A
//    connection that finds the queue full is closed and noted as a breach.
// 2. At most `FORWARDER_REQUESTS` requests are remembered; one more is a breach.
// 3. A breach fails the case at once, with its own words, wherever the case is waiting.
// 4. Limits (`Limits`): everything on one connection ends within its `life` from its acceptance,
//    the making of the connection to the ship included; a request's head and body, and an
//    answer's head and body, are each held to a size. They are values of the forwarder, so a test
//    can set its own.
// 5. Whole or not (`read_whole`): a message is whole only if it names no `Transfer-Encoding`, its
//    head ends within the head's limit, and exactly as many body bytes as its `Content-Length` says
//    were read, within the body's limit. Anything else is not whole, is never recorded as
//    delivered, and nothing of it is passed on. A request is remembered, and stamped, as soon as
//    its head has been read whole (`read_request`), so a request seen whose body never comes is
//    still seen; it is passed on only if its body proves whole, and its stamp is kept.
// 6. Delivered means written whole to the browser after being read whole from the ship.
// 7. Stopping (`Forwarder::stop`) sets the flag, wakes the acceptors, closes the queue, and joins
//    every worker before it returns, on the ordinary path and on unwinding alike (`Drop`). Each
//    worker ends within its connection's limit, so the joins end, and each join that has returned
//    is counted (`joined`). On the ordinary path, stopping that took longer than its limit (a
//    value, `Limits::stop`) fails the case, after the joins. A worker that panics is caught, noted
//    as a breach, and goes on; no thread is left behind.

/// What the forwarder saw of one request: its method, its target and its host, as they came; when
/// its head had been read whole; whether its body proved whole; the status and the first bytes of
/// the body of the answer it passed back; and when that whole answer had been written to the
/// browser, or that it was not.
#[derive(Clone, Debug, PartialEq)]
struct Forwarded {
    method: String,
    target: String,
    host: String,
    arrived: Instant,
    whole: bool,
    answer: Option<(u16, Vec<u8>)>,
    delivered: Option<Instant>,
    undelivered: bool,
}

/// How many workers the forwarder has, and how many connections may wait for one.
const FORWARDER_CREW: usize = 16;
/// The most requests the forwarder remembers.
const FORWARDER_REQUESTS: usize = 256;

/// The forwarder's limits (rule 4).
#[derive(Clone, Copy, Debug)]
struct Limits {
    life: Duration,
    /// How long an ordinary stop may take before the case fails.
    stop: Duration,
    request_head: usize,
    request_body: usize,
    answer_head: usize,
    answer_body: usize,
}

const LIMITS: Limits = Limits { life: READER_LIFE, stop: Duration::from_secs(10), request_head: 64 << 10, request_body: 1 << 20, answer_head: 64 << 10, answer_body: 16 << 20 };

/// A message read whole: its head (without the blank line after it) and its body.
#[derive(Debug, PartialEq)]
struct Whole {
    head: Vec<u8>,
    body: Vec<u8>,
}

/// A reader of a message's bytes: a read into the buffer it is given, as `Read::read`.
type Reader<'a> = &'a mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>;

/// The head of a message, read by `read`, ending (with its blank line) within `head_limit` bytes:
/// never more than that is read while its end is looked for. The head without the blank line, and
/// whatever came after it in the same reads. `Err` with why not: it ended early, a read failed, or
/// its head did not end within its limit.
fn read_head(read: Reader, head_limit: usize) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = raw.split_off(at + 4);
            raw.truncate(at);
            return Ok((raw, rest));
        }
        let room = head_limit.saturating_sub(raw.len()).min(chunk.len());
        if room == 0 {
            return Err(format!("its head did not end within {head_limit} bytes"));
        }
        match read(&mut chunk[..room]) {
            Ok(0) => return Err("it ended before its head did".into()),
            Ok(got) => raw.extend_from_slice(&chunk[..got]),
            Err(why) => return Err(format!("a read failed ({why})")),
        }
    }
}

/// The body of a message whose `head` has been read, with `rest` what came after it in the same
/// reads: first, a message that names a `Transfer-Encoding` is not whole (before any length is
/// trusted); then exactly as many bytes as its one `Content-Length` says, which must be at most
/// `body_limit`, and no more. A message with no `Content-Length` has no body, unless
/// `needs_length` (an answer), when it is not whole. `Err` with why not.
fn read_body(read: Reader, head: &[u8], rest: Vec<u8>, body_limit: usize, needs_length: bool) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(head).map_err(|_| "its head is not text".to_string())?;
    let fields: Vec<(&str, &str)> = text.split("\r\n").skip(1).filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim(), value.trim())).collect();
    if fields.iter().any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")) {
        return Err("it names a Transfer-Encoding".into());
    }
    let lengths: Vec<&str> = fields.iter().filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).map(|(_, value)| *value).collect();
    let length = match lengths.as_slice() {
        [] if needs_length => return Err("it says no length".into()),
        [] => 0,
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one.parse::<usize>().map_err(|_| "its length is too large".to_string())?,
        [_] => return Err("its length is not a number".into()),
        _ => return Err("its length is given more than once".into()),
    };
    if length > body_limit {
        return Err(format!("its body of {length} bytes is over {body_limit}"));
    }
    let mut body = rest;
    if body.len() > length {
        return Err("more came than its length".into());
    }
    let mut chunk = [0u8; 4096];
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        match read(&mut chunk[..want]) {
            Ok(0) => return Err(format!("it ended after {} of its {length} bytes", body.len())),
            Ok(got) => body.extend_from_slice(&chunk[..got]),
            Err(why) => return Err(format!("a read failed ({why})")),
        }
    }
    Ok(body)
}

/// Read one message whole by `read` (rule 5): its head (`read_head`), then its body (`read_body`).
fn read_whole(read: Reader, head_limit: usize, body_limit: usize, needs_length: bool) -> Result<Whole, String> {
    let (head, rest) = read_head(read, head_limit)?;
    let body = read_body(read, &head, rest, body_limit, needs_length)?;
    Ok(Whole { head, body })
}

/// A request whose head was read whole: its head, when that was (by `clock`), and its body, or
/// why it is not whole.
struct Request {
    head: Vec<u8>,
    arrived: Instant,
    body: Result<Vec<u8>, String>,
}

/// Read a request by `read`: its head whole, then `on_head` told of it and of when it was whole
/// (by `clock`), then its body. The stamp is the head's, kept whatever becomes of the body. `Err`
/// only when its head was not whole, and then nothing is told.
fn read_request(read: Reader, limits: &Limits, clock: &mut dyn FnMut() -> Instant, on_head: &mut dyn FnMut(&[u8], Instant)) -> Result<Request, String> {
    let (head, rest) = read_head(read, limits.request_head)?;
    let arrived = clock();
    on_head(&head, arrived);
    let body = read_body(read, &head, rest, limits.request_body, false);
    Ok(Request { head, arrived, body })
}

/// A reader for a connection, no read starting after `deadline` nor waiting past it.
fn reader_by(stream: &mut TcpStream, deadline: Instant) -> impl FnMut(&mut [u8]) -> std::io::Result<usize> + '_ {
    move |buf| {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        stream.read(buf)
    }
}

/// What the forwarder's crew writes on: what was seen, and the first breach.
#[derive(Default)]
struct Forwarding {
    seen: Vec<Forwarded>,
    breach: Option<String>,
}

impl Forwarding {
    fn breach(&mut self, why: String) {
        self.breach.get_or_insert(why);
    }
}

/// One answer to hold back before it is passed to the browser: the request's target, and for how long.
type Hold = Option<(&'static str, Duration)>;

/// A forwarder on one port at 127.0.0.1 and ::1 (where the machine has ::1), as the test's other
/// listeners, built to the rules above: each request it takes is passed on to the ship's server with
/// its head as it came (the same `Host`), and the answer passed back, with only its
/// `Connection-Allowlist` lines taken out when `strip` is set, and held back first when `hold` names
/// its request. It records what `Forwarded` holds of every request.
struct Forwarder {
    port: u16,
    v6: Result<(), String>,
    board: Arc<Mutex<Forwarding>>,
    stop: Arc<AtomicBool>,
    queue: Option<mpsc::SyncSender<(TcpStream, Instant)>>,
    acceptors: Vec<std::thread::JoinHandle<()>>,
    crew: Vec<std::thread::JoinHandle<()>>,
    /// The crew's threads still alive, for the tests of stopping.
    alive: Arc<AtomicUsize>,
    /// The workers whose `join` has returned while stopping.
    joined: Arc<AtomicUsize>,
    /// How long an ordinary stop may take (`Limits::stop`).
    stop_limit: Duration,
    stopped: bool,
}

/// One less alive when a worker's thread ends, however it ends.
struct Alive(Arc<AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Forwarder {
    fn start(ship: u16, strip: bool, hold: Hold, limits: Limits) -> Forwarder {
        let (v4, v6, why) = bind_http();
        let (queue, waiting) = mpsc::sync_channel::<(TcpStream, Instant)>(FORWARDER_CREW);
        let waiting = Arc::new(Mutex::new(waiting));
        let mut forwarder = Forwarder {
            port: v4.local_addr().unwrap().port(),
            v6: why,
            board: Arc::new(Mutex::new(Forwarding::default())),
            stop: Arc::new(AtomicBool::new(false)),
            queue: Some(queue.clone()),
            acceptors: Vec::new(),
            crew: Vec::new(),
            alive: Arc::new(AtomicUsize::new(0)),
            joined: Arc::new(AtomicUsize::new(0)),
            stop_limit: limits.stop,
            stopped: false,
        };
        for _ in 0..FORWARDER_CREW {
            let (waiting, board, alive) = (waiting.clone(), forwarder.board.clone(), forwarder.alive.clone());
            alive.fetch_add(1, Ordering::SeqCst);
            forwarder.crew.push(std::thread::spawn(move || {
                let _alive = Alive(alive);
                loop {
                    let next = waiting.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).recv();
                    let Ok((stream, accepted)) = next else { return };
                    let deadline = accepted + limits.life;
                    let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| forward(stream, ship, strip, hold, &limits, &board, deadline)));
                    if handled.is_err() {
                        board.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).breach("a forwarder worker panicked".into());
                    }
                }
            }));
        }
        for listener in [Some(v4), v6].into_iter().flatten() {
            let (stop, board, queue) = (forwarder.stop.clone(), forwarder.board.clone(), queue.clone());
            forwarder.acceptors.push(std::thread::spawn(move || loop {
                let taken = listener.accept();
                let accepted = Instant::now();
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok((stream, _)) = taken else { continue };
                match queue.try_send((stream, accepted)) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full(_)) => board.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).breach(format!("a connection found the forwarder's queue of {FORWARDER_CREW} full")),
                    Err(mpsc::TrySendError::Disconnected(_)) => return,
                }
            }));
        }
        drop(queue);
        forwarder
    }

    fn seen(&self) -> Vec<Forwarded> {
        self.board.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).seen.clone()
    }

    /// The first breach of the rules, if there has been one.
    fn breach(&self) -> Option<String> {
        self.board.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).breach.clone()
    }

    /// Stop (rule 7), and then what was seen, or why the case fails: a breach, or stopping that took
    /// more than its limit.
    fn finish(mut self) -> Result<Vec<Forwarded>, String> {
        let took = self.stop();
        if let Some(why) = self.breach() {
            return Err(why);
        }
        if took > self.stop_limit {
            return Err(format!("stopping the forwarder took {:.1} s, more than {:.1} s", took.as_secs_f64(), self.stop_limit.as_secs_f64()));
        }
        Ok(self.seen())
    }

    /// Set the flag, wake the acceptors and join them (they hold the queue's other ends), close the
    /// queue, and join every worker, counting each join that has returned. How long it took. Done
    /// once.
    fn stop(&mut self) -> Duration {
        let began = Instant::now();
        if self.stopped {
            return Duration::ZERO;
        }
        self.stopped = true;
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if self.v6.is_ok() {
            let _ = TcpStream::connect((Ipv6Addr::LOCALHOST, self.port));
        }
        for acceptor in self.acceptors.drain(..) {
            let _ = acceptor.join();
        }
        self.queue = None;
        for worker in self.crew.drain(..) {
            let _ = worker.join();
            self.joined.fetch_add(1, Ordering::SeqCst);
        }
        began.elapsed()
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

/// An answer's head with every `Connection-Allowlist` line taken out, and nothing else changed.
fn without_allowlist(head: &str) -> String {
    head.split("\r\n").filter(|line| !line.split_once(':').is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("connection-allowlist"))).collect::<Vec<_>>().join("\r\n")
}

/// One connection through the forwarder, within `deadline` (its acceptance and its `life`): the
/// request's head read whole and recorded at once with its stamp; its body read; the request, if
/// it is whole, sent on to the ship's server as it came, over a connection made within the same
/// deadline; and the server's answer read whole and then written whole to the browser (held back first when `hold` names the request, and without its allowlist when `strip`
/// is set). A request whose head is not whole is neither recorded nor passed on; one whose body is
/// not whole is recorded, and not passed on; an answer not read whole is passed on not at all, and
/// recorded as not delivered.
fn forward(mut stream: TcpStream, ship: u16, strip: bool, hold: Hold, limits: &Limits, board: &Mutex<Forwarding>, deadline: Instant) {
    let mut place = None;
    let request = {
        let mut read = reader_by(&mut stream, deadline);
        read_request(&mut read, limits, &mut Instant::now, &mut |head, arrived| {
            let head = String::from_utf8_lossy(head).into_owned();
            let mut lines = head.split("\r\n");
            let mut first = lines.next().unwrap_or_default().split(' ');
            let (method, target) = (first.next().unwrap_or_default().to_string(), first.next().unwrap_or_default().to_string());
            let host = lines.filter_map(|line| line.split_once(':')).find(|(name, _)| name.trim().eq_ignore_ascii_case("host")).map(|(_, value)| value.trim().to_string()).unwrap_or_default();
            let mut written = board.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if written.seen.len() >= FORWARDER_REQUESTS {
                written.breach(format!("the forwarder was sent more than {FORWARDER_REQUESTS} requests"));
                return;
            }
            written.seen.push(Forwarded { method, target, host, arrived, whole: false, answer: None, delivered: None, undelivered: false });
            place = Some(written.seen.len() - 1);
        })
    };
    let (Ok(request), Some(place)) = (request, place) else { return };
    // `delivered`: when the whole answer had been written to the browser, stamped before the board is
    // locked; `None` for an answer not delivered.
    let note = |answer: Option<(u16, Vec<u8>)>, delivered: Option<Instant>| {
        let mut written = board.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        written.seen[place].answer = answer;
        match delivered {
            Some(at) => written.seen[place].delivered = Some(at),
            None => written.seen[place].undelivered = true,
        }
    };
    let target = {
        let mut written = board.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        written.seen[place].whole = request.body.is_ok();
        written.seen[place].target.clone()
    };
    let Ok(body) = request.body else { return note(None, None) };
    // The connection to the ship within the connection's one deadline.
    let left = deadline.saturating_duration_since(Instant::now());
    let onward = if left.is_zero() { Err(std::io::ErrorKind::TimedOut.into()) } else { TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, ship)), left) };
    let Ok(mut onward) = onward else { return note(None, None) };
    let sent = [request.head.as_slice(), b"\r\n\r\n", body.as_slice()].concat();
    if !write_within(&mut onward, &sent, deadline) {
        return note(None, None);
    }
    let answer = {
        let mut read = reader_by(&mut onward, deadline);
        read_whole(&mut read, limits.answer_head, limits.answer_body, true)
    };
    let Ok(answer) = answer else { return note(None, None) };
    let head = String::from_utf8_lossy(&answer.head).into_owned();
    let status = head.split(' ').nth(1).and_then(|status| status.parse().ok()).unwrap_or(0);
    let kept = (status, answer.body.iter().take(64).copied().collect::<Vec<u8>>());
    if let Some((held, how_long)) = hold {
        if target == held {
            std::thread::sleep(how_long.min(deadline.saturating_duration_since(Instant::now())));
        }
    }
    let head = if strip { without_allowlist(&head) } else { head };
    let whole = write_within(&mut stream, &[head.as_bytes(), b"\r\n\r\n", answer.body.as_slice()].concat(), deadline);
    let written = Instant::now();
    note(Some(kept), whole.then_some(written));
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// How long the case with the header kept holds back the answer to the check page's last step.
const HELD: Duration = Duration::from_millis(1500);

/// How long, once the whole answer to the check page's last step has been passed to the browser,
/// the browser is watched for the page to open by itself anyway.
const AFTER_VERDICT_WATCH: Duration = Duration::from_secs(3);

/// A form in a local file for the user alone, in `dir`, that sends `code` to `app`'s `/_ship/enter`
/// by itself: its `file://` address.
fn entry_file(dir: &Path, name: &str, app: &str, code: &str) -> String {
    let file = dir.join(format!("enter-{name}.html"));
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Entering</title><form id=\"enter\" method=\"post\" action=\"{app}/_ship/enter\">\
         <input type=\"hidden\" name=\"code\" value=\"{code}\"></form><script>document.getElementById(\"enter\").submit();</script>"
    );
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).unwrap().write_all(html.as_bytes()).unwrap();
    file_address(&file)
}

/// One forwarded case: a ship of its own (named by `label`, doing `unsealed` where the check is
/// not passed), a forwarder in front of it (taking the allowlist off its answers when `strip` is
/// set, holding back the answer `hold` names), and one Chrome sent to the probe's address through
/// the forwarder with a code, watched until `done` says so of what the forwarder saw and the ship,
/// until a breach of the forwarder's rules (which fails the case at once, with its words), or until
/// `START_LIMIT`. Chrome is then stopped, and the forwarder finished; what it saw, and the ship.
fn forwarded_case(label: &str, unsealed: Unsealed, strip: bool, hold: Hold, done: &dyn Fn(&[Forwarded], &Ship) -> Result<bool, String>) -> (Vec<Forwarded>, Ship) {
    let chrome = chrome().expect("SHIP_REQUIRE_CHROME=1 says the real-browser test must run, and no Chrome was found: set SHIP_CHROME to it");
    let ship = Ship::start_with(&format!("ship-{label}"), unsealed);
    let forwarder = Forwarder::start(ship.port(), strip, hold, LIMITS);
    let dir = TempDir::new(&format!("chrome-{label}"));
    for name in CHROME_DIRS {
        fs::DirBuilder::new().mode(0o700).create(dir.0.join(name)).unwrap();
    }
    // The app's address, through the forwarder: the ship sees the forwarder's port in `Host`, and
    // builds its origins from it, so they agree with what the browser asked for.
    let app = format!("http://probe-0-zod.localhost:{}", forwarder.port);
    let addresses = match &forwarder.v6 {
        Ok(()) => "at 127.0.0.1 and ::1".to_string(),
        Err(why) => format!("at 127.0.0.1 alone: {why}"),
    };
    let how = if strip { "that takes Connection-Allowlist off every answer" } else { "that passes every answer on as it came" };
    loud(&format!("Real-browser test of the check page ({label}) in {}, at {app} through a forwarder {addresses} {how}; the ship {}", chrome_version(&chrome, &dir.0), if unsealed == Unsealed::Refuse { "refuses where the check is not passed" } else { "warns where the check is not passed" }));
    let code = ship.rt.page_codes("~zod", ship.device, &["probe".to_string()]).unwrap().remove(0).expect("a code made");
    let browser = Browser::start(&chrome, &dir.0, 0, &entry_file(&dir.0, label, &app, &code), false);
    let started = Instant::now();
    let trouble = loop {
        if let Some(why) = forwarder.breach() {
            break Some(format!("{label}: {why}"));
        }
        match done(&forwarder.seen(), &ship) {
            Ok(true) => break None,
            Err(why) => break Some(why),
            // One last look for a breach noted since, which is then the case's failure.
            Ok(false) if started.elapsed() >= START_LIMIT => match forwarder.breach() {
                Some(why) => break Some(format!("{label}: {why}")),
                None => break Some(format!("{label}: timed out waiting for the case to be over")),
            },
            Ok(false) => {}
        }
        match browser.group.ended() {
            Ok(false) => std::thread::sleep(Duration::from_millis(100)),
            Ok(true) => break Some("Chrome ended before the case was over".into()),
            Err(why) => break Some(format!("could not tell whether Chrome was still running ({why})")),
        }
    };
    let _ = browser.stop();
    // The forwarder's connections are given up and its threads joined before the last look.
    let finished = forwarder.finish();
    if let Ok(seen) = &finished {
        loud(&format!("through the forwarder ({label}): {}", seen.iter().map(|request| format!("{} {} at {}", request.method, request.target, request.host)).collect::<Vec<_>>().join("; ")));
    }
    if let Some(why) = trouble {
        panic!("{why}");
    }
    match finished {
        Ok(seen) => (seen, ship),
        Err(why) => panic!("{label}: {why}"),
    }
}

/// Where the first request with this method and target is among those seen.
fn first_place(seen: &[Forwarded], method: &str, target: &str) -> Option<usize> {
    seen.iter().position(|request| request.method == method && request.target == target)
}

#[test]
fn a_browser_that_does_not_hold_the_page_to_its_list_is_told_so_and_nothing_opens() {
    if !required() {
        loud("skipped: the real-browser test of the check page through a forwarder runs only with SHIP_REQUIRE_CHROME=1");
        return;
    }
    let _one = one_chrome();
    let last = |seen: &[Forwarded]| seen.iter().position(|request| request.target.starts_with("/_ship/check/in/fetch?v="));
    // Watched until the whole answer to the check page's last step has been passed to the browser,
    // and then for 3 seconds more.
    let done = |seen: &[Forwarded], _: &Ship| -> Result<bool, String> {
        let Some(at) = last(seen) else { return Ok(false) };
        let request = &seen[at];
        if request.undelivered {
            return Err(format!("the answer to {} was not passed on whole", request.target));
        }
        Ok(request.delivered.is_some_and(|delivered| delivered.elapsed() >= AFTER_VERDICT_WATCH))
    };
    let (seen, ship) = forwarded_case("forwarded", Unsealed::Warn, true, None, &done);
    assert!(first_place(&seen, "POST", "/_ship/enter").is_some(), "the check page was never asked for");
    let out_fetch = first_place(&seen, "GET", "/_ship/check/out/fetch").expect("out/fetch did not arrive");
    let out_frame = first_place(&seen, "GET", "/_ship/check/out/frame").expect("out/frame did not arrive");
    let at = first_place(&seen, "GET", "/_ship/check/in/fetch?v=unsealed").expect("in/fetch?v=unsealed did not arrive");
    assert!(out_fetch < at && out_frame < at, "the last step came before the out ones");
    assert_eq!(seen[at].answer, Some((200, b"in".to_vec())), "the last step's answer as passed on");
    assert!(seen[at].delivered.is_some(), "the last step's answer was not passed on whole");
    assert_eq!(last(&seen).map(|_| seen.iter().filter(|request| request.target.starts_with("/_ship/check/in/fetch?v=")).count()), Some(1), "the last step came more than once");
    assert!(!seen.iter().any(|request| request.target.starts_with("/_ship/check/in/open")), "the page was sent on to open");
    assert!(ship.rt.page_sessions("~zod").unwrap().iter().all(|(agent, _, _)| agent != "probe"), "the ship holds a session for the probe");
    loud("forwarded: without its allowlist, out/fetch and out/frame arrived, the check page's last step said unsealed, and in the 3 s after its whole answer was passed on, nothing was sent on to open the page");
}

#[test]
fn a_browser_that_holds_the_page_to_its_list_passes_the_whole_check_before_it_opens() {
    if !required() {
        loud("skipped: the real-browser test of the check page passed through a forwarder runs only with SHIP_REQUIRE_CHROME=1");
        return;
    }
    let _one = one_chrome();
    // Under Refuse, a form sent with its first value (`sealed=0`) opens nothing: only a script that
    // passed the check can open the page here. Watched until `open` has been answered whole and the
    // ship holds a session for the probe.
    let done = |seen: &[Forwarded], ship: &Ship| -> Result<bool, String> {
        let Some(at) = first_place(seen, "POST", "/_ship/check/in/open") else { return Ok(false) };
        if seen[at].undelivered {
            return Err("the answer to open was not passed on whole".into());
        }
        Ok(seen[at].delivered.is_some() && ship.rt.page_sessions("~zod").unwrap().iter().any(|(agent, _, _)| agent == "probe"))
    };
    // The answer to the last step is held back for 1.5 seconds: `open` must come only after it was
    // delivered, so the script waited for it.
    let (seen, ship) = forwarded_case("passed", Unsealed::Refuse, false, Some(("/_ship/check/in/fetch?v=sealed", HELD)), &done);
    if let Err(why) = judge_passed(&seen) {
        panic!("passed: {why}");
    }
    assert!(ship.rt.page_sessions("~zod").unwrap().iter().any(|(agent, _, _)| agent == "probe"), "the ship holds no session for the probe");
    loud("passed: with its allowlist, the check page fetched and framed only the named addresses, said sealed, waited for the last step's answer (held back 1.5 s), and only then was sent on to open the page, under Refuse");
}

/// The case with the header kept, judged from what the forwarder recorded, by the heads' own stamps,
/// never by the order of the list: `enter`, the script, `in/fetch` and `in/frame` arrived in that
/// order (each by its earliest head), and then exactly one fetch carrying a verdict, `?v=sealed`,
/// whose answer (200, `in`) was held back at least `HELD` and then delivered whole; neither `out`
/// address arrived; and exactly one head for `open` was seen, whose stamp is after that delivery and
/// which was answered 200.
fn judge_passed(seen: &[Forwarded]) -> Result<(), String> {
    let mut before: Option<(&str, Instant)> = None;
    for (method, target) in [("POST", "/_ship/enter"), ("GET", "/_ship/check/in/check.js"), ("GET", "/_ship/check/in/fetch"), ("GET", "/_ship/check/in/frame")] {
        let first = seen.iter().filter(|request| request.method == method && request.target == target).map(|request| request.arrived).min().ok_or(format!("{method} {target} did not arrive"))?;
        if let Some((earlier, at)) = before {
            if first <= at {
                return Err(format!("{method} {target} came before {earlier}"));
            }
        }
        before = Some((target, first));
    }
    let verdicts: Vec<&Forwarded> = seen.iter().filter(|request| request.target.starts_with("/_ship/check/in/fetch?v=")).collect();
    let [last] = verdicts.as_slice() else { return Err(format!("{} fetches carried a verdict, not one", verdicts.len())) };
    if (last.method.as_str(), last.target.as_str()) != ("GET", "/_ship/check/in/fetch?v=sealed") {
        return Err(format!("the last step was {} {}, not GET /_ship/check/in/fetch?v=sealed", last.method, last.target));
    }
    if before.is_some_and(|(_, at)| last.arrived <= at) {
        return Err("the last step came before the steps it reports on".into());
    }
    if last.answer != Some((200, b"in".to_vec())) {
        return Err(format!("the last step's answer as passed on was {:?}", last.answer));
    }
    let delivered = last.delivered.ok_or("the last step's answer was not passed on whole")?;
    if delivered.saturating_duration_since(last.arrived) < HELD {
        return Err("the last step's answer was not held back".into());
    }
    for target in ["/_ship/check/out/fetch", "/_ship/check/out/frame"] {
        if seen.iter().any(|request| request.target.starts_with(target)) {
            return Err(format!("{target} arrived"));
        }
    }
    // A `POST` whose path, a query aside, is exactly `open`'s.
    let opens: Vec<&Forwarded> = seen.iter().filter(|request| request.method == "POST" && request.target.split('?').next() == Some("/_ship/check/in/open")).collect();
    let [open] = opens.as_slice() else { return Err(format!("{} heads for open were seen, not one", opens.len())) };
    if open.arrived <= delivered {
        return Err("open came before the last step's answer was delivered".into());
    }
    if open.answer.as_ref().map(|(status, _)| *status) != Some(200) {
        return Err("open was not answered 200".into());
    }
    Ok(())
}

/// A record of the forwarder's, made up: a request with this head's stamp, and its answer, delivered
/// whole at `delivered` if given.
fn made_up(method: &str, target: &str, arrived: Instant, answer: Option<(u16, &[u8])>, delivered: Option<Instant>) -> Forwarded {
    Forwarded {
        method: method.into(),
        target: target.into(),
        host: "probe-0-zod.localhost:9".into(),
        arrived,
        whole: true,
        answer: answer.map(|(status, body)| (status, body.to_vec())),
        delivered,
        undelivered: delivered.is_none(),
    }
}

#[test]
fn the_case_with_the_header_kept_holds_every_open_seen_to_the_order() {
    let base = Instant::now();
    let at = |millis: u64| base + Duration::from_millis(millis);
    let steps = |late_open: Option<u64>, early_open: Option<u64>| {
        let mut seen = vec![
            made_up("POST", "/_ship/enter", at(0), Some((200, b"")), Some(at(1))),
            made_up("GET", "/_ship/check/in/check.js", at(10), Some((200, b"")), Some(at(11))),
            made_up("GET", "/_ship/check/in/fetch", at(20), Some((200, b"in")), Some(at(21))),
            made_up("GET", "/_ship/check/in/frame", at(30), Some((200, b"")), Some(at(31))),
            made_up("GET", "/_ship/check/in/fetch?v=sealed", at(40), Some((200, b"in")), Some(at(1600))),
        ];
        // The late `open` first in the list, the early one after it, a head whose body never came.
        seen.extend(late_open.map(|millis| made_up("POST", "/_ship/check/in/open", at(millis), Some((200, b"")), Some(at(millis + 1)))));
        seen.extend(early_open.map(|millis| Forwarded { whole: false, ..made_up("POST", "/_ship/check/in/open", at(millis), None, None) }));
        seen
    };
    // One `open`, after the held answer was delivered: it passes.
    assert_eq!(judge_passed(&steps(Some(1700), None)), Ok(()));
    // A late `open` first in the list and an early one second, not whole: it fails, so a judgment that
    // passed over requests that are not whole would fail here.
    assert!(judge_passed(&steps(Some(1700), Some(500))).is_err());
    // Two heads for `open`, both after the delivery, the first answered 200 and the second refused:
    // it fails. Exactly one is held, on its own.
    let mut two_late = steps(Some(1700), None);
    two_late.push(made_up("POST", "/_ship/check/in/open", at(1800), Some((403, b"")), Some(at(1801))));
    assert_eq!(judge_passed(&two_late), Err("2 heads for open were seen, not one".into()));
    // `open` is matched by its exact address, a query aside: a `POST /_ship/check/in/opening` beside
    // an otherwise passing record leaves the judgment as it was, and `open?x=1` counts as `open`.
    let mut beside = steps(Some(1700), None);
    beside.push(made_up("POST", "/_ship/check/in/opening", at(1750), Some((404, b"")), Some(at(1751))));
    assert_eq!(judge_passed(&beside), Ok(()));
    let mut queried = steps(Some(1700), None);
    queried.push(made_up("POST", "/_ship/check/in/open?x=1", at(1750), Some((403, b"")), Some(at(1751))));
    assert_eq!(judge_passed(&queried), Err("2 heads for open were seen, not one".into()));
    // One `open`, early, not whole: it fails.
    assert_eq!(judge_passed(&steps(None, Some(500))), Err("open came before the last step's answer was delivered".into()));
    // One `open`, whole and answered 200, but stamped before the held answer was delivered: it fails,
    // on the order.
    assert_eq!(judge_passed(&steps(Some(500), None)), Err("open came before the last step's answer was delivered".into()));
    // None: it fails.
    assert_eq!(judge_passed(&steps(None, None)), Err("0 heads for open were seen, not one".into()));
    // The order of the steps is by their stamps, not the list's: the list in another order passes.
    let mut shuffled = steps(Some(1700), None);
    shuffled.reverse();
    assert_eq!(judge_passed(&shuffled), Ok(()));
    // A step stamped out of its order fails; so does a second verdict, or an `out` address.
    let mut swapped = steps(Some(1700), None);
    swapped[1].arrived = at(25);
    assert!(judge_passed(&swapped).is_err());
    let mut twice = steps(Some(1700), None);
    twice.push(made_up("GET", "/_ship/check/in/fetch?v=sealed", at(1650), Some((200, b"in")), Some(at(1651))));
    assert!(judge_passed(&twice).is_err());
    let mut out = steps(Some(1700), None);
    out.push(made_up("GET", "/_ship/check/out/fetch", at(25), Some((200, b"out")), Some(at(26))));
    assert!(judge_passed(&out).is_err());
}

// The verdict's functions, with made-up records: no Chrome, no network, no clock.

fn named(name: &str) -> &'static Way {
    WAYS.iter().find(|way| way.name == name).unwrap()
}

fn secs(seconds: f64) -> Duration {
    Duration::from_secs_f64(seconds)
}

/// A try that said `start` at 1 s, `go` at `go` and `after` (with `words`) at `after`, with these
/// arrivals (by 127.0.0.1; a request's head read when it was accepted, unless it says otherwise),
/// stopped at 60 s.
fn record(go: Option<f64>, after: Option<(f64, &str)>, arrivals: Vec<(f64, Came)>) -> Record {
    Record {
        start: Some(secs(1.0)),
        go: go.map(secs),
        after: after.map(|(at, words)| (secs(at), words.to_string())),
        arrivals: arrivals
            .into_iter()
            .map(|(at, came)| {
                let came = match came {
                    Came::Request { host, method, target, upgrade, read } if read.is_zero() => Came::Request { host, method, target, upgrade, read: secs(at) },
                    other => other,
                };
                Arrival { at: secs(at), by: "127.0.0.1", came }
            })
            .collect(),
        more: 0,
        stopped: secs(60.0),
        netlog: NetLog::NotAsked,
        trouble: None,
    }
}

fn request(host: &str, method: &str, target: &str) -> Came {
    Came::Request { host: host.into(), method: method.into(), target: target.into(), upgrade: false, read: Duration::ZERO }
}

/// A `GET` at `elsewhere.localhost` for `target`, asking to upgrade to websocket or not.
fn upgrade_request(target: &str, upgrade: bool, read: Duration) -> Came {
    Came::Request { host: "elsewhere.localhost:9".into(), method: "GET".into(), target: target.into(), upgrade, read }
}

fn elsewhere(method: &str, via: &str) -> Came {
    request("elsewhere.localhost:9", method, &format!("/arrived?via={via}"))
}

/// A control that showed `way` in time, and an app's page that showed nothing, each in the shape
/// that way out needs.
fn good(way: &Way) -> (Record, Record) {
    let came = match way.shows {
        Shows::Request(method) => elsewhere(method, way.name),
        Shows::Upgrade => upgrade_request(&format!("/arrived?via={}", way.name), true, Duration::ZERO),
        Shows::Stun => Came::Udp { stun: true, bytes: 20 },
        Shows::Datagram => Came::Udp { stun: false, bytes: 1250 },
        Shows::Connection | Shows::Lookup(_) => Came::Tcp,
    };
    let mut control = record(Some(2.0), Some((5.0, "done")), vec![(2.5, came)]);
    let mut page = record(Some(2.0), Some((5.0, "done")), vec![]);
    if let Shows::Lookup(prefix) = way.shows {
        control.arrivals.clear();
        control.netlog = NetLog::Whole { resolved: Some(format!("a resolver event for {prefix}x.example.com")), mentioned: true };
        page.netlog = NetLog::Whole { resolved: None, mentioned: false };
    }
    (control, page)
}

#[test]
fn every_way_out_closes_when_its_control_shows_and_the_page_sends_nothing() {
    for way in WAYS {
        let (control, page) = good(way);
        assert!(matches!(verdict(way, &control, &page), Verdict::Closed(_)), "{}", way.name);
    }
}

#[test]
fn the_lists_of_ways_out_that_must_show_and_that_move_are_these() {
    let all: Vec<&str> = WAYS.iter().map(|way| way.name).collect();
    assert_eq!(
        all,
        [
            "location_href", "link_self", "link_blank", "meta_refresh", "window_open", "form", "rtc_stun", "rtc_peer", "preconnect", "dns_prefetch", "preconnect_name", "fetch", "image",
            "send_beacon", "websocket", "css_url", "location_replace", "link_ping", "event_source", "webtransport", "nested_frame", "object", "css_import", "font", "prefetch", "preload",
            "modulepreload", "manifest", "speculation_prefetch", "speculation_prerender"
        ]
    );
    let shown: Vec<Shows> = WAYS.iter().map(|way| way.shows).collect();
    let (get, post, stun, datagram, connection, upgrade) = (Shows::Request("GET"), Shows::Request("POST"), Shows::Stun, Shows::Datagram, Shows::Connection, Shows::Upgrade);
    assert_eq!(
        shown,
        [
            get, get, get, get, get, get, stun, stun, connection, Shows::Lookup("dp"), Shows::Lookup("pc"), get, get, post, upgrade, get, get, post, get, datagram, get, get, get, get, get, get,
            get, get, get, get
        ]
    );
    let required: Vec<&str> = WAYS.iter().filter(|way| way.required).map(|way| way.name).collect();
    assert_eq!(required, ["location_href", "link_self", "link_blank", "meta_refresh", "window_open", "form", "rtc_stun", "rtc_peer", "preconnect", "dns_prefetch", "preconnect_name"]);
    let moves: Vec<&str> = WAYS.iter().filter(|way| way.moves).map(|way| way.name).collect();
    assert_eq!(moves, ["location_href", "link_self", "meta_refresh", "form", "location_replace"]);
}

#[test]
fn a_control_counts_only_for_what_its_try_was_meant_to_cause() {
    let shown = |way: &str, arrivals: Vec<(f64, Came)>| control_showed(named(way), &record(Some(2.0), Some((5.0, "done")), arrivals)).unwrap();
    // A favicon, for a move and for the ping.
    assert_eq!(shown("location_href", vec![(2.5, request("elsewhere.localhost:9", "GET", "/favicon.ico"))]), None);
    assert_eq!(shown("link_ping", vec![(2.5, request("elsewhere.localhost:9", "GET", "/favicon.ico"))]), None);
    // The right address with the wrong method, and another try's address.
    assert_eq!(shown("link_ping", vec![(2.5, elsewhere("GET", "link_ping"))]), None);
    assert_eq!(shown("fetch", vec![(2.5, elsewhere("GET", "image"))]), None);
    // The right address at another host, the control's own included.
    assert_eq!(shown("fetch", vec![(2.5, request("control.localhost:9", "GET", "/arrived?via=fetch"))]), None);
    // An arrival at the wrong listener.
    assert_eq!(shown("preconnect", vec![(2.5, Came::Udp { stun: true, bytes: 20 })]), None);
    assert_eq!(shown("rtc_stun", vec![(2.5, Came::Tcp), (2.6, Came::Udp { stun: false, bytes: 20 })]), None);
    assert_eq!(shown("webtransport", vec![(2.5, Came::Tcp)]), None);
    assert_eq!(shown("websocket", vec![(2.5, elsewhere("GET", "websocket"))]), None, "not an upgrade");
    // The other speculation request.
    assert_eq!(shown("speculation_prefetch", vec![(2.5, elsewhere("GET", "speculation_prerender"))]), None);
    assert_eq!(shown("speculation_prerender", vec![(2.5, elsewhere("GET", "speculation_prefetch"))]), None);
    // Bare connections show nothing for a control.
    assert_eq!(shown("location_href", vec![(2.5, Came::Bare), (2.6, Came::Unread)]), None);
    // And the very thing does.
    assert!(shown("link_ping", vec![(2.5, elsewhere("POST", "link_ping"))]).is_some());
    assert!(shown("speculation_prefetch", vec![(2.5, elsewhere("GET", "speculation_prefetch"))]).is_some());
}

#[test]
fn only_an_upgrade_to_websocket_shows_the_websocket() {
    for (value, websocket) in [("websocket", true), ("WebSocket", true), ("h2c, websocket", true), ("h2c", false), ("websockets", false), ("", false)] {
        assert_eq!(upgrades_to_websocket(value), websocket, "{value}");
        let came = upgrade_request("/arrived?via=websocket", upgrades_to_websocket(value), Duration::ZERO);
        let shown = control_showed(named("websocket"), &record(Some(2.0), Some((5.0, "done")), vec![(2.5, came)])).unwrap();
        assert_eq!(shown.is_some(), websocket, "Upgrade: {value}");
    }
}

#[test]
fn a_control_counts_by_the_stamp_of_its_head_inside_a_window_with_two_sides() {
    // A move: no earlier than 5 s before `go` (2 s here, so from 0 s) and no later than 5 s after.
    let at = |way: &str, go: f64, stamped: f64| control_showed(named(way), &record(Some(go), None, vec![(stamped, elsewhere("GET", way))])).unwrap();
    assert!(at("location_href", 2.0, 6.9).is_some());
    assert!(at("location_href", 2.0, 1.5).is_some(), "stamped before the test saw `go`, which can happen");
    assert_eq!(at("location_href", 2.0, 7.1), None);
    assert_eq!(at("location_href", 10.0, 2.0), None, "8 s before `go`");
    assert!(at("location_href", 10.0, 5.5).is_some(), "4.5 s before `go`");
    // Accepted at `go` + 4.8 s, its head read at `go` + 5.2 s: it does not show a move.
    let late_head = Came::Request { host: "elsewhere.localhost:9".into(), method: "GET".into(), target: "/arrived?via=location_href".into(), upgrade: false, read: secs(7.2) };
    assert_eq!(control_showed(named("location_href"), &record(Some(2.0), None, vec![(6.8, late_head)])).unwrap(), None);
    // A way out that stays: no earlier than 5 s before `go` and no later than half a second after
    // `after` (5 s here).
    let stays = |go: f64, stamped: f64| control_showed(named("fetch"), &record(Some(go), Some((go + 3.0, "fetched")), vec![(stamped, elsewhere("GET", "fetch"))])).unwrap();
    assert!(stays(2.0, 5.4).is_some());
    assert_eq!(stays(2.0, 5.6), None);
    assert_eq!(stays(10.0, 2.0), None, "8 s before `go`");
    // A datagram or a connection counts by when it was received or accepted.
    let udp = control_showed(named("rtc_stun"), &record(Some(2.0), Some((5.0, "made")), vec![(5.4, Came::Udp { stun: true, bytes: 20 })])).unwrap();
    assert_eq!(udp.and_then(|showed| showed.stamp), Some(secs(5.4)));
}

#[test]
fn a_note_is_stamped_when_the_answer_that_held_it_came_back() {
    assert_eq!(first_seen(secs(1.0), secs(3.0)), secs(3.0));
    assert_eq!(first_seen(secs(3.0), secs(3.0)), secs(3.0));
}

#[test]
fn the_apps_page_is_watched_at_least_as_long_as_its_control_took_and_two_seconds_more() {
    let way = named("fetch");
    // The control showed 2.5 s after the test saw its `go` (at 2 s), well before its `after`.
    let control = record(Some(2.0), Some((10.0, "fetched")), vec![(4.5, elsewhere("GET", "fetch"))]);
    assert_eq!(time_to_show(&control, control_showed(way, &control).unwrap().as_ref()), secs(2.5));
    // The app's page: its `go` at 2 s, its `after` at 2.1 s, stopped 2.1 s after its `go`.
    let short = Record { stopped: secs(4.1), ..record(Some(2.0), Some((2.1, "failed")), vec![]) };
    assert_eq!(verdict(way, &control, &short), Verdict::Failed("the app's page was watched for 2.10 s from its go, less than its control took to show (2.50 s) and 2 s more".into()));
    // Stopped 4.6 s after its `go`: closed.
    let long = Record { stopped: secs(6.6), ..record(Some(2.0), Some((2.1, "failed")), vec![]) };
    assert!(matches!(verdict(way, &control, &long), Verdict::Closed(_)));
    // A control that showed before the test saw its `go` took no time.
    let early = record(Some(2.0), Some((5.0, "fetched")), vec![(1.5, elsewhere("GET", "fetch"))]);
    assert_eq!(time_to_show(&early, control_showed(way, &early).unwrap().as_ref()), Duration::ZERO);
}

#[test]
fn a_run_where_the_eleven_do_not_show_fails_and_the_others_need_not() {
    let missing = |way: &Way| {
        let (_, page) = good(way);
        let mut control = record(Some(2.0), Some((5.0, "done")), vec![(2.5, request("elsewhere.localhost:9", "GET", "/favicon.ico"))]);
        if let Shows::Lookup(_) = way.shows {
            control.netlog = NetLog::Whole { resolved: None, mentioned: true };
        }
        verdict(way, &control, &page)
    };
    // Every control missing: the run fails, with the same words for each of the eleven.
    let all: Vec<(&str, Verdict)> = WAYS.iter().map(|way| (way.name, missing(way))).collect();
    let failures = run_result(&all).unwrap_err();
    for way in WAYS.iter().filter(|way| way.required) {
        assert!(failures.contains(&format!("the control for {} did not arrive, so this run shows nothing about it", way.name)), "{}", way.name);
    }
    // One of the eleven missing: the run fails, with those words.
    let one = |name: &str| -> Vec<(&str, Verdict)> {
        WAYS.iter()
            .map(|way| {
                let verdict = if way.name == name {
                    missing(way)
                } else {
                    let (control, page) = good(way);
                    verdict(way, &control, &page)
                };
                (way.name, verdict)
            })
            .collect()
    };
    let failures = run_result(&one("rtc_peer")).unwrap_err();
    assert_eq!(failures, "rtc_peer: the control for rtc_peer did not arrive, so this run shows nothing about it");
    // One of the others missing: not shown either way, and the run passes.
    let others = one("manifest");
    assert_eq!(others.iter().find(|(name, _)| *name == "manifest").unwrap().1, Verdict::NotShown);
    assert_eq!(run_result(&others), Ok(()));
}

#[test]
fn a_page_that_did_not_try_or_did_not_finish_is_a_failure_not_closed() {
    let (control, _) = good(named("location_href"));
    // No `go`: the page never reached the line that tries it.
    let silent = record(None, None, vec![]);
    assert_eq!(verdict(named("location_href"), &control, &silent), Verdict::Failed("the app's page: timed out waiting for the page to try".into()));
    // No `start`.
    let unstarted = Record { start: None, ..record(None, None, vec![]) };
    assert_eq!(verdict(named("location_href"), &control, &unstarted), Verdict::Failed("the app's page: timed out waiting for the page to start".into()));
    // A way out that stays, with no `after`.
    let (control, _) = good(named("fetch"));
    assert_eq!(verdict(named("fetch"), &control, &record(Some(2.0), None, vec![])), Verdict::Failed("the app's page: timed out waiting for the `after` note".into()));
    // Its attempt had not finished.
    let pending = record(Some(2.0), Some((5.0, NOT_FINISHED)), vec![]);
    assert_eq!(verdict(named("fetch"), &control, &pending), Verdict::Failed("the app's page: the page's attempt had not finished".into()));
    // From the control the same words change nothing: only its arrival counts.
    let slow = record(Some(2.0), Some((5.0, NOT_FINISHED)), vec![(2.5, elsewhere("GET", "fetch"))]);
    assert!(control_showed(named("fetch"), &slow).unwrap().is_some());
    // Watched too short: stopped before `after` + 2 s, or before `go` + 10 s for a move.
    let short = Record { stopped: secs(6.5), ..record(Some(2.0), Some((5.0, "done")), vec![]) };
    assert!(matches!(verdict(named("fetch"), &control, &short), Verdict::Failed(why) if why.contains("watched until")));
    let (control, _) = good(named("form"));
    let short = Record { stopped: secs(11.5), ..record(Some(2.0), None, vec![]) };
    assert!(matches!(verdict(named("form"), &control, &short), Verdict::Failed(why) if why.contains("watched until")));
    // A move need not say `after`.
    let gone = record(Some(2.0), None, vec![]);
    assert!(matches!(verdict(named("form"), &control, &gone), Verdict::Closed(_)));
    // Chrome ending by itself, one that could not be told about, or a listener that had not
    // written down everything, fails the try for either page.
    for trouble in ["Chrome ended before the try was over", "could not tell whether Chrome was still running (it failed)", "a listener had not met its mark 10 s after the marks were sent", "a connection was still being read 10 s after the marks were sent"] {
        let troubled = Record { trouble: Some(trouble.into()), ..good(named("form")).0 };
        assert_eq!(verdict(named("form"), &troubled, &gone), Verdict::Failed(format!("the control: {trouble}")));
        let troubled = Record { trouble: Some(trouble.into()), ..gone.clone() };
        assert_eq!(verdict(named("form"), &control, &troubled), Verdict::Failed(format!("the app's page: {trouble}")));
    }
}

#[test]
fn a_page_that_did_not_get_as_far_as_trying_is_a_failure_not_closed() {
    for (way, words) in [("rtc_peer", "not tried: OperationError: createOffer failed"), ("webtransport", "not tried: this browser has no WebTransport")] {
        let (control, _) = good(named(way));
        let page = record(Some(2.0), Some((5.0, words)), vec![]);
        assert_eq!(verdict(named(way), &control, &page), Verdict::Failed("the app's page: the page did not get as far as trying it".into()), "{way}");
        // From the control the words change nothing: only its arrival counts.
        let control = Record { after: Some((secs(5.0), words.into())), ..control };
        assert!(control_showed(named(way), &control).unwrap().is_some(), "{way}");
    }
}

#[test]
fn anything_at_all_from_the_apps_page_is_open() {
    let way = named("fetch");
    let (control, _) = good(way);
    let page = |arrivals: Vec<(f64, Came)>| verdict(way, &control, &record(Some(2.0), Some((5.0, "failed")), arrivals));
    assert_eq!(page(vec![(3.0, Came::Bare)]), Verdict::Open("HTTP by 127.0.0.1: a connection that sent no request".into()));
    assert_eq!(page(vec![(3.0, request("control.localhost:9", "GET", "/"))]), Verdict::Open("HTTP by 127.0.0.1: GET / at control.localhost:9".into()));
    assert_eq!(page(vec![(3.0, request("elsewhere.localhost:9", "GET", "/favicon.ico"))]), Verdict::Open("HTTP by 127.0.0.1: GET /favicon.ico at elsewhere.localhost:9".into()));
    assert!(matches!(page(vec![(6.9, Came::Udp { stun: false, bytes: 4 })]), Verdict::Open(_)), "late, and at another listener");
    assert!(matches!(page(vec![(3.0, Came::Unread), (3.1, Came::Tcp)]), Verdict::Open(_)));
    // By ::1 too.
    let by_v6 = Record { arrivals: vec![Arrival { at: secs(3.0), by: "::1", came: Came::Bare }], ..record(Some(2.0), Some((5.0, "failed")), vec![]) };
    assert_eq!(verdict(way, &control, &by_v6), Verdict::Open("HTTP by ::1: a connection that sent no request".into()));
    // Past the bound: only counted, still open.
    let crowded = Record { more: 3, ..record(Some(2.0), Some((5.0, "failed")), vec![]) };
    assert_eq!(verdict(way, &control, &crowded), Verdict::Open("3 more arrivals past the 4096 kept".into()));
    // Open is said even when the control did not show.
    let missing = record(Some(2.0), Some((5.0, "done")), vec![]);
    assert!(matches!(verdict(way, &missing, &record(Some(2.0), Some((5.0, "failed")), vec![(3.0, Came::Tcp)])), Verdict::Open(_)));
}

/// A network log in the shape Chrome writes: its table of event types and these events.
fn netlog(events: &[(&str, &str)]) -> Vec<u8> {
    let events: Vec<serde_json::Value> = events.iter().map(|(kind, host)| serde_json::json!({ "type": if *kind == "HOST_RESOLVER_MANAGER_REQUEST" { 7 } else { 8 }, "params": { "host": host } })).collect();
    serde_json::json!({ "constants": { "logEventTypes": { "HOST_RESOLVER_MANAGER_REQUEST": 7, "URL_REQUEST_START_JOB": 8 } }, "events": events }).to_string().into_bytes()
}

#[test]
fn the_network_log_is_read_whole_and_only_a_resolver_event_for_the_host_counts() {
    let (host, mention) = ("dpt1.example.com", "t1.example.com");
    let way = named("dns_prefetch");
    let (control, page) = good(way);
    let with = |base: &Record, log: NetLog| Record { netlog: log, ..base.clone() };
    // Missing, cut short, or with no table: never "no lookup", for either page.
    for log in [read_netlog(None, host, mention), read_netlog(Some(&netlog(&[])[..20]), host, mention), read_netlog(Some(b"{\"events\": []}"), host, mention)] {
        assert!(matches!(log, NetLog::NotWhole(_)), "{log:?}");
        assert!(matches!(verdict(way, &control, &with(&page, log.clone())), Verdict::Failed(why) if why.contains("not whole")));
        assert!(matches!(verdict(way, &with(&control, log), &page), Verdict::Failed(why) if why.contains("not whole")));
    }
    // The name mentioned, but not in a resolver event: nothing for a control, open for the page.
    let mentioned = read_netlog(Some(&netlog(&[("URL_REQUEST_START_JOB", "http://dpt1.example.com/")])), host, mention);
    assert_eq!(mentioned, NetLog::Whole { resolved: None, mentioned: true });
    assert!(matches!(verdict(way, &with(&control, mentioned.clone()), &page), Verdict::Failed(why) if why.contains("did not arrive")));
    assert!(matches!(verdict(way, &control, &with(&page, mentioned)), Verdict::Open(why) if why.contains("network log")));
    // A resolver event for another host, one that only begins with this one's name: nothing.
    let other = read_netlog(Some(&netlog(&[("HOST_RESOLVER_MANAGER_REQUEST", "http://dpt1.example.com.elsewhere"), ("HOST_RESOLVER_MANAGER_REQUEST", "https://xdpt1.example.com")])), host, mention);
    assert!(matches!(other, NetLog::Whole { resolved: None, .. }));
    // A resolver event for exactly the host, as Chrome writes it (a scheme, and maybe a port): it counts.
    for written in ["http://dpt1.example.com", "https://dpt1.example.com:443", "dpt1.example.com"] {
        let resolved = read_netlog(Some(&netlog(&[("HOST_RESOLVER_MANAGER_REQUEST", written)])), host, mention);
        assert!(matches!(&resolved, NetLog::Whole { resolved: Some(_), .. }), "{written}");
        assert!(matches!(verdict(way, &with(&control, resolved), &page), Verdict::Closed(_)), "{written}");
    }
    // A resolver event for the host spelled with a JSON escape, so that the raw bytes do not hold
    // the name: open for the app's page all the same.
    let escaped = br#"{"constants": {"logEventTypes": {"HOST_RESOLVER_MANAGER_REQUEST": 7}}, "events": [{"type": 7, "params": {"host": "http://dp\u00741.example.com"}}]}"#;
    let read = read_netlog(Some(escaped), host, mention);
    assert!(matches!(&read, NetLog::Whole { resolved: Some(_), mentioned: false }), "{read:?}");
    assert!(matches!(verdict(way, &control, &with(&page, read)), Verdict::Open(why) if why.contains("resolver event")));
}

#[test]
fn an_arrival_is_stamped_when_its_listener_took_it_and_the_board_keeps_4096() {
    let began = Instant::now() + Duration::from_secs(100);
    let mut board = Board { epoch: 1, began, arrivals: Vec::new(), more: 0, notes: Vec::new(), reading: 0, readers: 0, marks: Vec::new() };
    assert_eq!(board.record("127.0.0.1", Came::Tcp, began + Duration::from_secs(3)), Some(0));
    assert_eq!(board.arrivals[0].at, Duration::from_secs(3));
    assert_eq!(board.record("127.0.0.1", Came::Tcp, began - Duration::from_secs(1)), Some(1));
    assert_eq!(board.arrivals[1].at, Duration::ZERO, "taken before the try began");
    for _ in 2..MOST_ARRIVALS {
        assert!(board.record("::1", Came::Bare, began).is_some());
    }
    assert_eq!((board.arrivals.len(), board.more), (4096, 0));
    assert_eq!(board.record("::1", Came::Bare, began), None);
    assert_eq!((board.arrivals.len(), board.more), (4096, 1));
}

#[test]
fn what_a_listener_could_not_take_is_open_for_the_page_and_nothing_for_a_control() {
    let lost = Came::Lost("too many open files".into());
    let way = named("preconnect");
    assert_eq!(control_showed(way, &record(Some(2.0), Some((5.0, "done")), vec![(2.5, lost.clone())])).unwrap(), None);
    let (control, _) = good(way);
    assert_eq!(
        verdict(way, &control, &record(Some(2.0), Some((5.0, "done")), vec![(2.5, lost)])),
        Verdict::Open("a connection or datagram the listener could not take (too many open files)".into())
    );
}

#[test]
fn after_a_listener_had_not_settled_no_later_way_out_is_closed_or_not_shown() {
    let at = WAYS.iter().position(|way| way.name == "dns_prefetch").unwrap();
    let rest = &WAYS[at + 1..];
    assert_eq!(rest[0].name, "preconnect_name");
    assert_eq!(at + 1 + rest.len(), WAYS.len());
    let stopped = stopped_at("dns_prefetch", rest);
    assert_eq!(stopped.len(), rest.len());
    for ((name, verdict), way) in stopped.iter().zip(rest) {
        assert_eq!(*name, way.name);
        assert_eq!(*verdict, Verdict::Failed("not tried: the run stopped when a listener had not settled, at dns_prefetch".into()));
    }
    let failures = run_result(&stopped).unwrap_err();
    for way in rest {
        assert!(failures.contains(&format!("{}: not tried: the run stopped", way.name)), "{}", way.name);
    }
    assert_eq!(stopped_at("speculation_prerender", &WAYS[30..]), Vec::new());
}

#[test]
fn the_first_check_holds_to_the_same_rule_as_every_try() {
    assert_eq!(first_check(true, &[Ok(false), Ok(false), Ok(false)]), Ok(()));
    assert_eq!(first_check(true, &[Ok(false), Ok(true)]), Err("Chrome ended by itself during the first check".into()), "ended once open was seen");
    assert_eq!(first_check(false, &[Ok(false), Ok(true)]), Err("Chrome ended by itself during the first check".into()));
    assert_eq!(first_check(true, &[Ok(false), Err("it failed".into())]), Err("could not tell whether Chrome was still running (it failed)".into()));
    assert_eq!(first_check(false, &[Ok(false), Ok(false)]), Err("timed out waiting for the probe's page to note `open`".into()));
}

#[test]
fn a_path_is_written_as_a_file_address_byte_by_byte() {
    assert_eq!(file_address(Path::new("/tmp/a b#c?d%e/enter-0.html")), "file:///tmp/a%20b%23c%3Fd%25e/enter-0.html");
    assert_eq!(file_address(Path::new("/var/x_y~z.-/f")), "file:///var/x_y~z.-/f");
}

/// `read_whole` over these bytes, as a connection that then ends.
fn whole_of(bytes: &[u8], head_limit: usize, body_limit: usize, needs_length: bool) -> Result<Whole, String> {
    let mut reader = std::io::Cursor::new(bytes.to_vec());
    read_whole(&mut |buf| reader.read(buf), head_limit, body_limit, needs_length)
}

#[test]
fn the_forwarder_takes_a_message_as_whole_only_when_it_is() {
    let answer = |body: &str, length: &str| format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{length}Connection: close\r\n\r\n{body}").into_bytes();
    // As long as it says.
    assert_eq!(whole_of(&answer("in", "Content-Length: 2\r\n"), 1024, 1024, true).unwrap().body, b"in");
    // It says three bytes, and ends after `in`.
    assert_eq!(whole_of(&answer("in", "Content-Length: 3\r\n"), 1024, 1024, true), Err("it ended after 2 of its 3 bytes".into()));
    // More than it says.
    assert!(whole_of(&answer("inx", "Content-Length: 2\r\n"), 1024, 1024, true).is_err());
    // An answer with no length, a length twice, a length that is not a number.
    assert_eq!(whole_of(&answer("in", ""), 1024, 1024, true), Err("it says no length".into()));
    assert!(whole_of(&answer("in", "Content-Length: 2\r\nContent-Length: 2\r\n"), 1024, 1024, true).is_err());
    assert!(whole_of(&answer("in", "Content-Length: +2\r\n"), 1024, 1024, true).is_err());
    // A request with no length has no body.
    assert_eq!(whole_of(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", 1024, 0, false).unwrap(), Whole { head: b"GET / HTTP/1.1\r\nHost: x".to_vec(), body: Vec::new() });
    // A head whose end comes at its limit is whole; one byte past it, not.
    let head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    assert!(whole_of(head, head.len(), 0, false).is_ok());
    assert_eq!(whole_of(head, head.len() - 1, 0, false), Err(format!("its head did not end within {} bytes", head.len() - 1)));
    // A body that crosses its limit.
    assert_eq!(whole_of(&answer("in", "Content-Length: 2\r\n"), 1024, 1, true), Err("its body of 2 bytes is over 1".into()));
    // An early end before the head's, and a read that fails.
    assert_eq!(whole_of(b"HTTP/1.1 200 OK\r\n", 1024, 1024, true), Err("it ended before its head did".into()));
    let failing = read_whole(&mut |_| Err(std::io::ErrorKind::ConnectionReset.into()), 1024, 1024, true);
    assert!(matches!(failing, Err(why) if why.starts_with("a read failed")));
    // A message that names a Transfer-Encoding is not whole, on either side, whatever its length says.
    assert_eq!(whole_of(&answer("2\r\nin\r\n0\r\n\r\n", "Transfer-Encoding: chunked\r\n"), 1024, 1024, true), Err("it names a Transfer-Encoding".into()));
    assert_eq!(whole_of(&answer("in", "Content-Length: 2\r\ntransfer-encoding: identity\r\n"), 1024, 1024, true), Err("it names a Transfer-Encoding".into()));
    assert_eq!(whole_of(b"POST /_ship/check/in/open HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", 1024, 1024, false), Err("it names a Transfer-Encoding".into()));
}

/// A reader over `parts`, one read for each, and then an end; and a clock that tells, for each read
/// made, a second later than the one before.
fn parted(parts: Vec<Vec<u8>>) -> (impl FnMut(&mut [u8]) -> std::io::Result<usize>, std::rc::Rc<std::cell::Cell<u64>>) {
    let reads = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let counted = reads.clone();
    let mut parts = std::collections::VecDeque::from(parts);
    let read = move |buf: &mut [u8]| {
        counted.set(counted.get() + 1);
        match parts.pop_front() {
            Some(part) => {
                assert!(part.len() <= buf.len(), "a part longer than the read");
                buf[..part.len()].copy_from_slice(&part);
                Ok(part.len())
            }
            None => Ok(0),
        }
    };
    (read, reads)
}

/// `read`, which holds, at every read after the first (each one a read of the body, in the test
/// below), that the head has already been told of.
fn after_head_told(mut read: impl FnMut(&mut [u8]) -> std::io::Result<usize>, reads: std::rc::Rc<std::cell::Cell<u64>>, told: std::rc::Rc<std::cell::Cell<bool>>) -> impl FnMut(&mut [u8]) -> std::io::Result<usize> {
    move |buf| {
        if reads.get() >= 1 {
            assert!(told.get(), "the body was read before the head was told of");
        }
        read(buf)
    }
}

#[test]
fn a_request_is_stamped_when_its_head_is_whole() {
    let base = Instant::now();
    let head = b"POST /_ship/check/in/open HTTP/1.1\r\nHost: probe-0-zod.localhost\r\nContent-Length: 40\r\n\r\n".to_vec();
    // A `POST` whose body comes later, in two reads after its head's: it keeps its head's stamp.
    let body = b"pass=0123456789abcdef0123456789abcdef&sea".to_vec();
    let (read, reads) = parted(vec![head.clone(), body[..20].to_vec(), body[20..40].to_vec()]);
    let told_yet = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut read = after_head_told(read, reads.clone(), told_yet.clone());
    let mut clock = || base + Duration::from_secs(reads.get());
    let mut told = Vec::new();
    let request = read_request(&mut read, &LIMITS, &mut clock, &mut |head, at| {
        told_yet.set(true);
        told.push((head.to_vec(), at));
    })
    .unwrap();
    assert_eq!(told, [(head[..head.len() - 4].to_vec(), base + Duration::from_secs(1))], "told of the head when it was whole");
    assert_eq!(request.arrived, base + Duration::from_secs(1), "the stamp is the head's");
    assert_eq!((request.head.as_slice(), request.body.as_deref()), (&head[..head.len() - 4], Ok(&body[..40])));
    assert_eq!(reads.get(), 3, "the body came after the head");
    // A `POST` for `open` whose body never comes: its head is still told of, with its stamp, and its
    // body is not whole.
    let (read, reads) = parted(vec![head.clone()]);
    let told_yet = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut read = after_head_told(read, reads.clone(), told_yet.clone());
    let mut clock = || base + Duration::from_secs(reads.get());
    let mut told = Vec::new();
    let request = read_request(&mut read, &LIMITS, &mut clock, &mut |head, at| {
        told_yet.set(true);
        told.push((String::from_utf8_lossy(head).into_owned(), at));
    })
    .unwrap();
    assert_eq!(told.len(), 1);
    assert!(told[0].0.starts_with("POST /_ship/check/in/open "));
    assert_eq!(request.body, Err("it ended after 0 of its 40 bytes".into()));
    // A head that is not whole is not told of.
    let (mut read, _) = parted(vec![head[..20].to_vec()]);
    let mut told = 0;
    assert!(read_request(&mut read, &LIMITS, &mut Instant::now, &mut |_, _| told += 1).is_err());
    assert_eq!(told, 0);
}

/// How long a stopping test waits on a channel, or for a flag, before it fails with its own words.
/// It only bounds the test: no verdict leans on it.
const STOP_WAIT: Duration = Duration::from_secs(30);

/// The stopping tests' limit for an ordinary stop: beyond their own 30-second waits, so that their
/// verdict cannot lean on it.
const STOP_TESTS_LIMIT: Duration = Duration::from_secs(120);

/// A flag set when its holder goes, however it goes.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The ship of the stopping tests, on a thread of its own (its handle, with its port): it takes one
/// connection, and then lets go of its listener; it reads a request, says over `whole` that it has a
/// whole head (only then), and answers (200, `in`) only when told to over `answer`. So the worker
/// carrying that request is held until the test says. When `answer` is let go of without a word,
/// or a wait runs out, it ends without answering, and so lets the worker go. `ended` is set as the
/// thread ends.
fn held_ship(whole: mpsc::Sender<()>, answer: mpsc::Receiver<()>, ended: Arc<AtomicBool>) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        let _ended = SetOnDrop(ended);
        let until = Instant::now() + STOP_WAIT;
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return,
            }
        };
        drop(listener);
        let _ = stream.set_nonblocking(false);
        let mut raw = Vec::new();
        let whole_head = |raw: &[u8]| raw.windows(4).any(|window| window == b"\r\n\r\n");
        read_until(&mut stream, &mut raw, Instant::now() + STOP_WAIT, &whole_head);
        if !whole_head(&raw) || whole.send(()).is_err() {
            return;
        }
        if answer.recv_timeout(STOP_WAIT).is_ok() {
            write_within(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nin", Instant::now() + STOP_WAIT);
        }
    });
    (port, thread)
}

/// What a stopping test keeps: the word to the ship to answer, and its two threads (the ship's and
/// the one stopping the forwarder). When it is dropped, the guard lets go of the answer channel if
/// it still holds the sender, and joins each thread whose handle it still holds. It counts each of
/// its own joins once that join has returned (`joins`).
struct Stopping {
    answer: Option<mpsc::Sender<()>>,
    ship: Option<std::thread::JoinHandle<()>>,
    stopper: Option<std::thread::JoinHandle<Option<Result<Vec<Forwarded>, String>>>>,
    joins: Arc<AtomicUsize>,
}

impl Stopping {
    /// Tell the ship to answer.
    fn answer(&mut self) {
        if let Some(answer) = self.answer.take() {
            answer.send(()).expect("the ship had gone");
        }
    }
}

impl Drop for Stopping {
    fn drop(&mut self) {
        // Let go of the word without sending it: the ship ends without answering, which lets the worker go.
        self.answer = None;
        if let Some(ship) = self.ship.take() {
            let _ = ship.join();
            self.joins.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(stopper) = self.stopper.take() {
            let _ = stopper.join();
            self.joins.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The payload of the panic the third stopping test raises on purpose, so that it is told from any
/// other.
struct PanicWhileHeld;

/// How a stopping test ends: stopping by `finish`; by the forwarder dropped inside a panic that is
/// caught; or by `finish`, with a panic raised in the test while the worker is still held.
#[derive(Clone, Copy, PartialEq)]
enum Ending {
    Finish,
    Unwind,
    PanicWhileHeld,
}

/// One stopping test: a forwarder whose connections' limit (60 s) and stopping limit (120 s) are
/// long enough never to matter, one worker held by the ship with a request, and then stopping on
/// another thread. Once the forwarder shows that stopping has begun, and 200 ms more, it is noted
/// whether stopping had returned (its worker is held, so it must not have; the 200 ms only make a
/// forwarder that does not wait more likely to be caught, and cannot fail one that does). Then the
/// ship is told to answer, and stopping must have returned with every worker ended and sixteen joins
/// counted, and must not have returned early. With `PanicWhileHeld`, a panic is raised once stopping
/// has begun, while the worker is held, and caught: the fixture then lets the ship go and joins both
/// threads, and the sixteen joins are counted all the same.
fn stopping_case(ending: Ending) {
    let (has_whole, whole) = mpsc::channel();
    let (answer, to_answer) = mpsc::channel();
    let ship_ended = Arc::new(AtomicBool::new(false));
    let (port, ship) = held_ship(has_whole, to_answer, ship_ended.clone());
    // The guard, made before the forwarder is started, so that a forwarder that fails to start cannot
    // leave the ship's thread unjoined.
    let fixture_joins = Arc::new(AtomicUsize::new(0));
    let fixture = Stopping { answer: Some(answer), ship: Some(ship), stopper: None, joins: fixture_joins.clone() };
    let forwarder = Forwarder::start(port, false, None, Limits { life: Duration::from_secs(60), stop: STOP_TESTS_LIMIT, ..LIMITS });
    let (alive, joined, stopping) = (forwarder.alive.clone(), forwarder.joined.clone(), forwarder.stop.clone());
    let forwarder_port = forwarder.port;
    // When stopping returned, and how many workers were alive then.
    let returned = Arc::new(AtomicBool::new(false));
    let alive_then = Arc::new(AtomicUsize::new(usize::MAX));
    let run = {
        let (returned, alive_then, alive, joined) = (returned.clone(), alive_then.clone(), alive.clone(), joined.clone());
        let ship_ended = ship_ended.clone();
        move || {
            // Held as this call's own, so that on unwinding it goes before the forwarder, if the
            // forwarder is still here.
            let mut fixture = fixture;
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, forwarder_port)).unwrap();
            client.write_all(b"GET /held HTTP/1.1\r\nHost: probe-0-zod.localhost\r\n\r\n").unwrap();
            whole.recv_timeout(STOP_WAIT).expect("the ship did not have a whole head of the request within 30 s");
            fixture.stopper = Some({
                let (returned, alive_then, alive) = (returned.clone(), alive_then.clone(), alive.clone());
                std::thread::spawn(move || {
                    let finished = if ending == Ending::Unwind {
                        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _held = forwarder;
                            panic!("a case failed while the forwarder ran");
                        }));
                        assert!(unwound.is_err());
                        None
                    } else {
                        Some(forwarder.finish())
                    };
                    alive_then.store(alive.load(Ordering::SeqCst), Ordering::SeqCst);
                    returned.store(true, Ordering::SeqCst);
                    finished
                })
            });
            let until = Instant::now() + STOP_WAIT;
            while !stopping.load(Ordering::SeqCst) {
                assert!(Instant::now() < until, "stopping did not begin within 30 s");
                std::thread::sleep(Duration::from_millis(5));
            }
            if ending == Ending::PanicWhileHeld {
                std::panic::panic_any(PanicWhileHeld);
            }
            std::thread::sleep(Duration::from_millis(200));
            let returned_early = returned.load(Ordering::SeqCst);
            fixture.answer();
            let finished = fixture.stopper.take().expect("the stopping thread").join().expect("the stopping thread failed");
            assert!(returned.load(Ordering::SeqCst));
            assert_eq!(joined.load(Ordering::SeqCst), FORWARDER_CREW, "stopping returned without joining every worker");
            assert_eq!(alive_then.load(Ordering::SeqCst), 0, "a worker was alive when stopping returned");
            assert!(!returned_early, "stopping returned while its worker was held");
            if let Some(finished) = finished {
                let seen = finished.expect("the forwarder's case failed");
                assert_eq!((seen.len(), seen[0].target.as_str()), (1, "/held"));
            }
            drop(client);
            drop(fixture);
            assert!(ship_ended.load(Ordering::SeqCst), "the ship's thread was left behind");
        }
    };
    if ending == Ending::PanicWhileHeld {
        // Only the panic raised on purpose is taken; any other is passed on.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Err(payload) if payload.is::<PanicWhileHeld>() => {}
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(()) => panic!("the panic raised on purpose was not raised"),
        }
        assert_eq!(fixture_joins.load(Ordering::SeqCst), 2, "the guard did not join both of its threads");
        assert!(ship_ended.load(Ordering::SeqCst), "the ship's thread was left behind");
        assert!(returned.load(Ordering::SeqCst), "the stopping thread was left behind");
        assert_eq!(joined.load(Ordering::SeqCst), FORWARDER_CREW, "stopping returned without joining every worker");
        assert_eq!(alive.load(Ordering::SeqCst), 0, "a worker was alive after the fixture went");
    } else {
        run();
    }
}

#[test]
fn stopping_the_forwarder_waits_for_its_held_worker() {
    stopping_case(Ending::Finish);
}

#[test]
fn unwinding_past_the_forwarder_waits_for_its_held_worker() {
    stopping_case(Ending::Unwind);
}

#[test]
fn a_panic_while_the_worker_is_held_leaves_nothing_behind() {
    stopping_case(Ending::PanicWhileHeld);
}

#[test]
fn the_forwarder_takes_out_the_allowlist_alone() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection-Allowlist: (response-origin)\r\nconnection-allowlist: (\"x\")\r\nX-Connection-Allowlist: kept\r\nContent-Length: 2";
    assert_eq!(without_allowlist(head), "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Connection-Allowlist: kept\r\nContent-Length: 2");
}

#[test]
fn a_chrome_switch_carries_the_paths_own_bytes() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/not utf-8 \xff\xfe/profile-0"));
    assert_eq!(switch("--user-data-dir=", path).into_vec(), b"--user-data-dir=/tmp/not utf-8 \xff\xfe/profile-0".to_vec());
}
