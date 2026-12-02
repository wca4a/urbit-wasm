//! The TypeScript client (`clients/ts`): the runtime half `ship.ts` and the clients generated for
//! the guestbook and the kit, run under Node against a real `Server`, and type-checked with the
//! pinned TypeScript. The tests' scripts are in `clients/ts/test`; each is given the server's
//! address and what else it needs in its environment, and prints the id of every case it
//! completes, which is held here against the ids each script must complete.
//!
//! These need `node` on the path: Node 22.18 or later in the 22.x line, or Node 23.6 or later,
//! which run `.ts` files themselves (22.6 to 22.17 and 23.0 to 23.5 need
//! `--experimental-strip-types`, which these tests do not pass). The type checks need the
//! TypeScript in `clients/ts/package.json`, which they install with `npm ci` when it is not
//! there. Without `node`, each test says so in one loud line and passes, unless
//! `SHIP_REQUIRE_NODE=1` is set, when it fails. Every child process (the probe for `node`,
//! `npm ci`, each script and each type check) runs under a deadline, and is killed and waited
//! for if it is passed or the test unwinds.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::source_code_info::Location;
use prost_types::{DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MethodDescriptorProto, ServiceDescriptorProto, SourceCodeInfo};
use runtime::api::{Called, Encoding};
use runtime::net::{Directory, NetConfig, Network};
use runtime::server::{Server, ServerConfig};
use runtime::{Config, Durability, Manifest, Provide, Runtime, Use};
use ship_proto::{call_reply, CallReply, Device, Fault, Message, SignInReply, SignInRequest};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn clients() -> PathBuf {
    workspace().join("clients/ts")
}

/// Build the kernel and the agents once per test run, and return one of them by name.
fn wasm(name: &str) -> Vec<u8> {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .current_dir(workspace())
            .args(["build", "-p", "kernel", "-p", "counter", "-p", "tally", "-p", "guestbook", "-p", "kit", "--release"])
            .args(["--target", "wasm32-unknown-unknown", "--target-dir", "target/wasm"])
            .status()
            .expect("run cargo");
        assert!(status.success(), "building the kernel and agents failed");
    });
    fs::read(workspace().join(format!("target/wasm/wasm32-unknown-unknown/release/{name}.wasm"))).unwrap()
}

/// One line straight to standard error, past the test harness's capture of what a passing test
/// prints, so that a test that did not run is never silent.
fn loud(words: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "!!!!! {words} !!!!!");
}

fn required() -> bool {
    std::env::var("SHIP_REQUIRE_NODE").as_deref() == Ok("1")
}

/// A child process started in a process group of its own (`process_group(0)`), so that
/// everything it starts is in that group too, and owned as `runtime/tests/serve.rs` owns its
/// server: its end is seen without reaping it, and it is reaped exactly once, after its whole
/// group is killed. Until it is reaped its process id, and so its group's id, cannot be reused,
/// so the kill reaches only this group. That happens when it is reaped or dropped (at the end of
/// a run, at its deadline, or as a test unwinds), so that nothing it started keeps running or
/// keeps a pipe open.
struct Running {
    child: Child,
    reaped: bool,
}

impl Running {
    /// Whether the leader has ended, seen without reaping it.
    fn ended(&self) -> bool {
        assert!(!self.reaped);
        // SAFETY: an all-zero siginfo_t is a valid value for waitid to fill in.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: waitid with WNOWAIT only looks at this child; it does not reap it.
        let looked = unsafe { libc::waitid(libc::P_PID, self.child.id() as libc::id_t, &mut info, options) };
        assert_eq!(looked, 0, "waitid: {}", std::io::Error::last_os_error());
        // With WNOHANG and nothing to report, the process number is left as nought.
        // SAFETY: si_pid reads a field waitid filled in (or left zeroed).
        unsafe { info.si_pid() != 0 }
    }

    /// Kill its group, then reap the leader, and return how the leader ended.
    fn reap(&mut self) -> ExitStatus {
        assert!(!self.reaped);
        // The leader is not reaped yet, so the group's number is still this group's.
        // SAFETY: kill only sends a signal; a group with no process left gives an error, ignored.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        let status = self.child.wait().unwrap();
        self.reaped = true;
        status
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.reap();
        }
    }
}

/// What a bounded run came to: how it ended (`None` when it was killed at its deadline), and
/// what it printed.
struct Ran {
    status: Option<ExitStatus>,
    out: String,
    err: String,
}

/// Run `command` until it ends or `limit` passes, reading all it prints. It runs in a process
/// group of its own; when it ends, at the deadline, or if this unwinds, the whole group is
/// killed, so a descendant that kept its output open cannot keep the readers waiting. An error
/// only when it cannot be started.
fn bounded(mut command: Command, limit: Duration) -> std::io::Result<Ran> {
    use std::os::unix::process::CommandExt;
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let mut running = Running { child: command.spawn()?, reaped: false };
    let mut stdout = running.child.stdout.take().expect("piped");
    let mut stderr = running.child.stderr.take().expect("piped");
    let out = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let err = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + limit;
    let ended = loop {
        if running.ended() {
            break true;
        }
        if Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Whatever the child left behind goes with it, so its output ends; only then is the child
    // reaped.
    let status = running.reap();
    Ok(Ran { status: ended.then_some(status), out: out.join().unwrap_or_default(), err: err.join().unwrap_or_default() })
}

/// Whether `node` is on the path, asked under a deadline. When it is not: one loud line and
/// `false`, or a failure when `SHIP_REQUIRE_NODE=1`.
fn node_here() -> bool {
    static HERE: OnceLock<bool> = OnceLock::new();
    let here = *HERE.get_or_init(|| {
        let mut probe = Command::new("node");
        probe.arg("--version");
        bounded(probe, Duration::from_secs(30)).is_ok_and(|ran| ran.status.is_some_and(|status| status.success()))
    });
    if !here {
        assert!(!required(), "node is not on the path, and SHIP_REQUIRE_NODE=1 says the TypeScript client's tests must run");
        loud("NODE IS NOT ON THE PATH: this test of the TypeScript client did NOT run, and passes only because SHIP_REQUIRE_NODE is not 1");
    }
    here
}

/// The pinned TypeScript's `tsc`, installed with `npm ci` from the lockfile (under a deadline)
/// if it is not there or is not the version pinned. `None`, with one loud line, when that cannot
/// be done and `SHIP_REQUIRE_NODE` is not 1.
fn tsc() -> Option<PathBuf> {
    static READY: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let ready = READY.get_or_init(|| {
        let dir = clients();
        let pinned = |file: &Path, pointer: &str| -> Option<String> {
            let json: serde_json::Value = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
            json.pointer(pointer)?.as_str().map(str::to_string)
        };
        let wanted = pinned(&dir.join("package.json"), "/devDependencies/typescript").ok_or("clients/ts/package.json pins no typescript")?;
        let installed = || pinned(&dir.join("node_modules/typescript/package.json"), "/version");
        if installed().as_deref() != Some(wanted.as_str()) {
            let mut npm = Command::new("npm");
            npm.args(["ci", "--ignore-scripts", "--no-audit", "--no-fund"]).current_dir(&dir);
            let ran = bounded(npm, Duration::from_secs(300)).map_err(|e| format!("cannot run npm: {e}"))?;
            match ran.status {
                Some(status) if status.success() => {}
                Some(status) => return Err(format!("npm ci exited with {status}: {}", ran.err)),
                None => return Err("npm ci did not end within five minutes".into()),
            }
        }
        match installed() {
            Some(version) if version == wanted => Ok(dir.join("node_modules/typescript/bin/tsc")),
            other => Err(format!("typescript {wanted} is pinned, and {other:?} is installed")),
        }
    });
    match ready {
        Ok(tsc) => Some(tsc.clone()),
        Err(why) => {
            assert!(!required(), "the pinned TypeScript cannot be had ({why}), and SHIP_REQUIRE_NODE=1 says the type checks must run");
            loud(&format!("THE PINNED TYPESCRIPT CANNOT BE HAD ({why}): this type check did NOT run, and passes only because SHIP_REQUIRE_NODE is not 1"));
            None
        }
    }
}

/// Run `node` with these arguments in `clients/ts`, with this environment, until it ends or
/// three minutes pass. Panics, showing everything it said, unless it exits 0. What it printed.
fn node(args: &[&OsStr], env: &[(&str, String)]) -> String {
    let mut command = Command::new("node");
    command.args(args).current_dir(clients());
    for (name, value) in env {
        command.env(name, value);
    }
    let ran = bounded(command, Duration::from_secs(180)).expect("run node");
    match ran.status {
        Some(status) if status.success() => {
            print!("{}", ran.out);
            ran.out
        }
        Some(status) => panic!("node {args:?} exited with {status}\n--- stdout\n{}\n--- stderr\n{}", ran.out, ran.err),
        None => panic!("node {args:?} did not end within three minutes\n--- stdout\n{}\n--- stderr\n{}", ran.out, ran.err),
    }
}

/// The ids of the cases a script said it completed (`case <id>`), checked against those it must
/// complete: one missing, or one more, fails the test, so a script that stops early or runs
/// nothing cannot pass.
fn completed(out: &str, expected: &[&str]) -> Result<(), String> {
    let said: Vec<&str> = out.lines().filter_map(|line| line.strip_prefix("case ")).collect();
    let missing: Vec<&&str> = expected.iter().filter(|id| !said.contains(id)).collect();
    let extra: Vec<&&str> = said.iter().filter(|id| !expected.contains(id)).collect();
    let twice = said.len() != expected.len() && missing.is_empty() && extra.is_empty();
    if missing.is_empty() && extra.is_empty() && !twice {
        Ok(())
    } else {
        Err(format!("cases missing {missing:?}, not expected {extra:?}, said {said:?}"))
    }
}

/// Run a test script with `node` and hold the cases it completed to `expected`.
fn script(path: &str, env: &[(&str, String)], expected: &[&str]) {
    let out = node(&[&os(path)], env);
    if let Err(why) = completed(&out, expected) {
        panic!("{path}: {why}");
    }
}

fn os(text: &str) -> OsString {
    OsString::from(text)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("urbit-wasm-{}-client-ts-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `module` with a custom section named `name` holding `data` added at its end.
fn with_section(module: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    fn leb(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            out.push(if n == 0 { byte } else { byte | 0x80 });
            if n == 0 {
                return;
            }
        }
    }
    let mut body = Vec::new();
    leb(name.len(), &mut body);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(data);
    let mut out = module.to_vec();
    out.push(0);
    leb(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

fn guestbook_manifest() -> Manifest {
    Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: true, asked: true }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses: vec![],
    }
}

/// A server in front of a runtime holding `~zod`, with the guestbook as `guestbook`, the kit as
/// `kit` (allowed to read the guestbook and follow the counter), the counter, and `fake` (the
/// counter's code carrying the guestbook's description, whose replies are not what a typed call
/// answers); and `~nec`, with nothing installed, for sign-in to lock up.
struct Live {
    rt: Arc<Runtime>,
    server: Server,
    _dir: TempDir,
}

impl Live {
    fn new(label: &str, server: ServerConfig) -> Live {
        let dir = TempDir::new(label);
        let rt = Arc::new(Runtime::open(&dir.0, Config { durability: Durability::Normal, ..Config::default() }).unwrap());
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        rt.create_ship("~nec", &kernel).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        rt.install("~zod", "guestbook", &book, &guestbook_manifest()).unwrap();
        let counter = rt.add_module(&wasm("counter")).unwrap();
        rt.install("~zod", "counter", &counter, &Manifest { provides: vec![Provide { interface: "counter".into(), public: false, remote: false, asked: false }], uses: vec![] }).unwrap();
        let kit = rt.add_module(&wasm("kit")).unwrap();
        let kit_manifest = Manifest {
            provides: ["api", "command", "files", "kit"].iter().map(|interface| Provide { interface: interface.to_string(), public: false, remote: false, asked: false }).collect(),
            uses: vec![
                Use { agent: "guestbook".into(), interface: "guestbook".into(), read: true, send: false, ship: String::new(), ask: false },
                Use { agent: "counter".into(), interface: "counter".into(), read: true, send: false, ship: String::new(), ask: false },
            ],
        };
        rt.install("~zod", "kit", &kit, &kit_manifest).unwrap();
        let description = ship_client_gen::description_of(&wasm("guestbook")).unwrap().to_vec();
        let fake = rt.add_module(&with_section(&wasm("counter"), "ship.api.v1", &description)).unwrap();
        rt.install("~zod", "fake", &fake, &guestbook_manifest()).unwrap();
        let server = Server::start(rt.clone(), server).unwrap();
        Live { rt, server, _dir: dir }
    }

    fn url(&self) -> String {
        format!("http://{}", self.server.addr())
    }

    fn code(&self) -> String {
        self.rt.new_signin_code("~zod", Duration::from_secs(600)).unwrap()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A SignInReply as a ship writes it, and its token.
fn reply() -> (Vec<u8>, &'static str) {
    let token = "tok-0123456789abcdef0123456789abcdef0123";
    (SignInReply { token: token.into(), device: Some(Device { id: 7, label: "a phone".into(), created_ms: 1_795_608_000_250 }) }.encode_to_vec(), token)
}

#[test]
fn a_script_that_completes_fewer_cases_or_none_fails() {
    assert_eq!(completed("case a\ncase b\n", &["a", "b"]), Ok(()));
    assert!(completed("", &["a"]).is_err());
    assert!(completed("case a\n", &["a", "b"]).is_err());
    assert!(completed("case a\ncase b\ncase c\n", &["a", "b"]).is_err());
    assert!(completed("case a\ncase a\n", &["a"]).is_err());
    if !node_here() {
        return;
    }
    // An empty script, run as the others are, exits 0 and still fails.
    let dir = TempDir::new("empty-script");
    let empty = dir.0.join("empty.mjs");
    fs::write(&empty, "").unwrap();
    let path = empty.to_string_lossy().into_owned();
    let failed = std::panic::catch_unwind(|| script(&path, &[], &["something"]));
    assert!(failed.is_err(), "an empty script passed");
    // A case whose callback fails after an await: the script says which case failed, exits with a
    // failure, and says no `case` line for it.
    let mut command = Command::new("node");
    command.arg("test/failing.mjs").current_dir(clients());
    let ran = bounded(command, Duration::from_secs(60)).unwrap();
    assert!(ran.status.is_some_and(|status| !status.success()), "{}\n{}", ran.out, ran.err);
    assert!(ran.err.contains("FAIL fails-on-purpose"), "{}", ran.err);
    assert!(ran.err.contains("this case fails on purpose"), "{}", ran.err);
    assert!(!ran.out.contains("case fails-on-purpose"), "{}", ran.out);
}

#[test]
fn a_child_that_leaves_a_descendant_holding_its_output_is_not_waited_for() {
    // A launcher that starts a long sleep in the background, says its process id, and ends
    // while the sleep still holds the pipe the runner reads.
    let mut command = Command::new("sh");
    command.args(["-c", "sleep 45 & echo $!"]);
    let started = Instant::now();
    let ran = bounded(command, Duration::from_secs(60)).unwrap();
    assert!(started.elapsed() < Duration::from_secs(30), "the runner waited {:?} for the descendant's output", started.elapsed());
    assert!(ran.status.is_some_and(|status| status.success()), "{}", ran.err);
    // The sleep started: it said its process id.
    let _sleeper: libc::pid_t = ran.out.trim().parse().expect("the sleep's process id");
    // And it is gone: the sleep inherited the pipes the runner reads, and both reached their end
    // (`bounded` returns only after reading each to its end) well before the sleep could have
    // finished by itself, so it was killed with its group. (Whether its process number is still
    // there says nothing: a killed process waits as a zombie until it is reaped.)
}

#[test]
fn the_runtime_half_the_generated_clients_and_the_example_type_check() {
    if !node_here() {
        return;
    }
    let Some(tsc) = tsc() else { return };
    // The flags are in clients/ts/tsconfig.json: strict, no emit, erasable syntax only. On each
    // line of test/types.ts marked @ts-expect-error something must fail to compile.
    let config: serde_json::Value = serde_json::from_slice(&fs::read(clients().join("tsconfig.json")).unwrap()).unwrap();
    for flag in ["strict", "noEmit", "erasableSyntaxOnly"] {
        assert_eq!(config["compilerOptions"][flag], true, "{flag}");
    }
    // The compiler really checks the negative cases: test/types.ts is in the files it reads, and
    // checking is not turned off, as the compiler itself shows the settings it took.
    let listed = node(&[tsc.as_os_str(), &os("-p"), &os("tsconfig.json"), &os("--listFilesOnly")], &[]);
    for file in ["ship.ts", "generated/guestbook.ts", "generated/kit.ts", "examples/guestbook.ts", "examples/follow.ts", "test/types.ts"] {
        assert!(listed.lines().any(|line| line.ends_with(&format!("clients/ts/{file}"))), "{file} is not among the files checked:\n{listed}");
    }
    let shown: serde_json::Value = serde_json::from_str(&node(&[tsc.as_os_str(), &os("-p"), &os("tsconfig.json"), &os("--showConfig")], &[])).unwrap();
    assert_ne!(shown["compilerOptions"]["noCheck"], true, "{shown}");
    node(&[tsc.as_os_str(), &os("-p"), &os("tsconfig.json")], &[]);
    // A control that must fail to compile under the same settings.
    let dir = TempDir::new("type-control");
    fs::write(dir.0.join("wrong.ts"), "export const wrong: number = \"a string\";\n").unwrap();
    let mut options = config["compilerOptions"].clone();
    options["types"] = serde_json::json!([]);
    fs::write(dir.0.join("tsconfig.json"), serde_json::json!({"compilerOptions": options, "files": ["wrong.ts"]}).to_string()).unwrap();
    let mut command = Command::new("node");
    command.args([tsc.as_os_str(), &os("-p"), dir.0.join("tsconfig.json").as_os_str()]).current_dir(clients());
    let ran = bounded(command, Duration::from_secs(180)).unwrap();
    assert!(ran.status.is_some_and(|status| !status.success()), "the control compiled:\n{}", ran.out);
    assert!(ran.out.contains("TS2322"), "{}", ran.out);
}

#[test]
fn the_generated_clients_carry_every_json_case_to_a_real_ship() {
    if !node_here() {
        return;
    }
    let live = Live::new("live", ServerConfig::default());
    script(
        "test/live.mjs",
        &[("SHIP_URL", live.url()), ("SHIP_NAME", "zod".into()), ("SHIP_CODE", live.code())],
        &[
            "every-field",
            "64-bit-string-or-bigint",
            "defaults-written",
            "enum-name-or-number",
            "oneof-alone",
            "optional-left-out-or-zero",
            "timestamp-and-wrapper",
            "bare-wrapper",
            "declared-json-names-and-type",
            "echo-command",
            "interfaces-api-command-files",
            "empty-in-and-out",
            "every-well-known-type-live",
            "map-keys-two-spellings-one-key",
            "refusal-keeps-nothing",
            "question-fault",
            "body-not-understood",
            "app-ship-code",
        ],
    );
}

#[test]
fn every_way_a_call_ends_lands_in_its_outcome() {
    if !node_here() {
        return;
    }
    // A small body limit, so a body over it is refused before the client is still sending.
    let live = Live::new("outcomes", ServerConfig { max_body_bytes: 4096, ..ServerConfig::default() });
    let (token, _) = live.rt.sign_in_once("~zod", &live.code(), "the token to look for").unwrap();
    let codes = [live.code(), live.code()].join(",");
    let env = [("SHIP_URL", live.url()), ("SHIP_NAME", "zod".into()), ("SHIP_CODES", codes), ("SHIP_TOKEN", token), ("SHIP_LOCK_SHIP", "nec".into()), ("SHIP_SIGNIN_REPLY", hex(&reply().0))];
    script(
        "test/outcomes.mjs",
        &env,
        &[
            "signin-gives-ship-and-token",
            "reply",
            "not-signed-in-unknown-token",
            "not-signed-in-wrong-code",
            "not-found-door-words",
            "too-large",
            "agent-broke",
            "failed-refusal-breaking-the-code-rule",
            "failed-name-not-one",
            "failed-before-sending",
            "signin-refuses-with-shiperror-before-sending",
            "locked-after-five-wrong-codes",
            "call-after-sign-out",
            "aborted-before-sending",
            "aborted-while-held",
            "no-answer-nothing-listening",
            "no-answer-closed-before-answering",
            "no-answer-closed-mid-answer",
            "no-answer-body-fails-after-the-answer-began",
            "forbidden",
            "locked-on-a-call-and-retry-after-on-any-answer",
            "fault-only-at-the-doors-four-statuses",
            "signin-and-signout-never-give-a-fault",
            "failed-reply-not-json",
            "redirect-not-followed",
            "redirect-followed-by-the-platform-is-refused",
            "signin-reads-its-options-once",
            "token-only-in-the-authorization-header",
            "token-hidden-in-what-comes-back",
            "token-hidden-across-the-excerpts-cut",
            "code-hidden-in-what-signin-rejects-with",
            "a-token-shorter-than-32-is-refused-unshown",
            "default-fetch-taken-once",
            "a-rejection-that-will-not-say-what-it-is",
            "an-answer-that-cannot-be-read",
            "a-followed-redirect-is-refused-without-waiting-for-its-body",
            "a-redirect-handed-over-is-refused-while-its-body-stays-open",
            "an-opaque-redirect-of-status-zero",
            "bad-options-throw-a-typeerror-without-the-token",
            "base64-tails",
            "token-never-shows",
        ],
    );
}

#[test]
fn sign_in_speaks_the_protobuf_the_rust_side_writes() {
    if !node_here() {
        return;
    }
    let requests: Vec<serde_json::Value> = [
        ("abc", "Bill's phone"),
        ("", ""),
        ("only-a-code", ""),
        ("", "only a label"),
        (&*"0123456789abcdef".repeat(8), &*"\u{e9}".repeat(150)),
        ("\u{1F4F1}", "a phone \u{1F4F1}"),
    ]
    .iter()
    .map(|(code, label)| serde_json::json!({"code": code, "label": label, "hex": hex(&SignInRequest { code: code.to_string(), label: label.to_string() }.encode_to_vec())}))
    .collect();
    let (valid, token) = reply();
    // A valid reply followed by each suffix, and some replies of their own: what prost makes of
    // each, and whether the client is stricter on purpose.
    let mut tenth = vec![0x18];
    tenth.extend([0xff; 9]);
    tenth.push(0x7f);
    let suffixed: Vec<(&str, Vec<u8>, bool)> = vec![
        ("token field as a varint", vec![0x08, 0x01], false),
        ("device truncated inside", vec![0x12, 0x02, 0x12, 0x05], false),
        ("device longer than the reply", vec![0x12, 0x09, 0x08], false),
        ("varint whose tenth byte overflows", tenth, false),
        ("field number 0", vec![0x00, 0x00], false),
        ("wire type 6", vec![0x1e, 0x00], false),
        ("wire type 7", vec![0x1f, 0x00], false),
        ("key past 32 bits", vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x00], false),
        ("device label not UTF-8", vec![0x12, 0x03, 0x12, 0x01, 0xff], false),
        ("device id as bytes", vec![0x12, 0x02, 0x0a, 0x00], false),
        ("device as a varint", vec![0x10, 0x01], false),
        ("an unknown varint", vec![0x18, 0x05], false),
        ("an unknown fixed32", vec![0x1d, 1, 2, 3, 4], false),
        ("an unknown fixed64", vec![0x19, 1, 2, 3, 4, 5, 6, 7, 8], false),
        ("an unknown length-delimited field", vec![0x22, 0x02, 0x61, 0x62], false),
        ("a second token, which wins", [vec![0x0a, 0x20], vec![0x7a; 32]].concat(), false),
        ("a fixed32 cut short", vec![0x1d, 1, 2], false),
        ("a fixed64 cut short", vec![0x19, 1, 2, 3, 4, 5], false),
        ("an unknown field inside the device", vec![0x12, 0x02, 0x20, 0x01], false),
        ("a group, which prost skips", vec![0x1b, 0x1c], true),
    ];
    let mut replies: Vec<serde_json::Value> = suffixed
        .into_iter()
        .map(|(name, suffix, stricter)| {
            let bytes = [valid.clone(), suffix].concat();
            let decoded = SignInReply::decode(&*bytes);
            serde_json::json!({"name": name, "hex": hex(&bytes), "prost": decoded.is_ok(), "stricter": stricter, "token": decoded.map(|reply| reply.token).unwrap_or_default()})
        })
        .collect();
    for (name, bytes, stricter) in [
        // Long enough to be a token but for the bytes it starts with or holds: a decoder that took
        // the text and not the bytes would drop the byte-order mark and take the rest.
        ("a token starting with a byte-order mark", [vec![0x0a, 35, 0xef, 0xbb, 0xbf], vec![0x61; 32]].concat(), true),
        ("a token holding a space", [vec![0x0a, 33, 0x61, 0x20], vec![0x62; 31]].concat(), true),
        ("no token", vec![0x12, 0x00], false),
        ("nothing", vec![], false),
        ("an empty token", vec![0x0a, 0x00], false),
    ] {
        // What prost decodes, kept apart from the client's own rule that a reply holds a token.
        let decoded = SignInReply::decode(&*bytes);
        replies.push(serde_json::json!({"name": name, "hex": hex(&bytes), "prost": decoded.is_ok(), "stricter": stricter, "token": decoded.map(|reply| reply.token).unwrap_or_default()}));
    }
    let env = [
        ("SHIP_SIGNIN_CASES", serde_json::to_string(&requests).unwrap()),
        ("SHIP_SIGNIN_REPLY", hex(&valid)),
        ("SHIP_SIGNIN_TOKEN", token.into()),
        ("SHIP_SIGNIN_REPLIES", serde_json::to_string(&replies).unwrap()),
    ];
    script("test/signin.mjs", &env, &["request-bytes-as-prost-writes-them", "token-read-and-sent-after", "malformed-replies-refused-as-prost-refuses-them"]);
}

fn string_field(name: &str, number: i32, json_name: &str) -> FieldDescriptorProto {
    FieldDescriptorProto { name: Some(name.into()), number: Some(number), label: Some(Label::Optional as i32), r#type: Some(Type::String as i32), json_name: Some(json_name.into()), ..Default::default() }
}

/// A description whose every string that reaches the generated file tries to break out of
/// where it is written. Its service's full name, its one method's name, and the description.
fn untrusted() -> (String, String, Vec<u8>) {
    let package = "ev\"il*/pkg`${globalThis.shipInjected = true}`";
    let method = "q\"); globalThis.shipInjected = true; (\"*/ ${x} `t` \u{202e}\n";
    let json = "\"]: 1; x: (globalThis.shipInjected = true); y: [\"*/\n\\";
    let enum_field = FieldDescriptorProto { r#type: Some(Type::Enum as i32), type_name: Some(format!(".{package}.E")), ..string_field("e", 2, "e") };
    let request = DescriptorProto { name: Some("Req".into()), field: vec![string_field("odd", 1, json), enum_field, string_field("quiet", 3, "quiet")], ..Default::default() };
    let item = EnumDescriptorProto { name: Some("E".into()), value: vec![EnumValueDescriptorProto { name: Some(json.into()), number: Some(0), ..Default::default() }], ..Default::default() };
    let call = MethodDescriptorProto { name: Some(method.into()), input_type: Some(format!(".{package}.Req")), output_type: Some(format!(".{package}.Req")), ..Default::default() };
    let comment = |path: Vec<i32>| Location {
        path,
        leading_comments: Some(" */ globalThis.shipInjected = true; /*\n globalThis.shipInjected = true; //\u{2028} globalThis.shipInjected = true;\r\n `${globalThis.shipInjected = true}` \u{202e}".into()),
        ..Default::default()
    };
    // A comment that would be a compiler directive on a field that compiles: left as it is, the
    // pinned TypeScript would report the directive as unused, and read the tags (the escaped
    // first letter of `@\u0064eprecated` included) as tags of the field `quiet`.
    let directive = Location { path: vec![4, 0, 2, 2], leading_comments: Some(" @internal @ts-expect-error @deprecated @type {number} @\\u0064eprecated a@b.example".into()), ..Default::default() };
    let file = FileDescriptorProto {
        name: Some("evil.proto".into()),
        package: Some(package.into()),
        syntax: Some("proto3".into()),
        message_type: vec![request],
        enum_type: vec![item],
        service: vec![ServiceDescriptorProto { name: Some("Demo".into()), method: vec![call], ..Default::default() }],
        source_code_info: Some(SourceCodeInfo { location: vec![comment(vec![4, 0]), comment(vec![4, 0, 2, 0]), comment(vec![5, 0]), comment(vec![6, 0]), comment(vec![6, 0, 2, 0]), directive] }),
        ..Default::default()
    };
    (format!("{package}.Demo"), method.into(), FileDescriptorSet { file: vec![file] }.encode_to_vec())
}

/// A description whose service is `Then`, whose methods are named as functions JavaScript calls
/// by itself, and whose messages are named as the globals the generated file uses.
fn implicit_and_globals() -> Vec<u8> {
    let message = |name: &str, fields: Vec<FieldDescriptorProto>| DescriptorProto { name: Some(name.into()), field: fields, ..Default::default() };
    let to = |name: &str| FieldDescriptorProto { r#type: Some(Type::Message as i32), type_name: Some(format!(".demo.{name}")), ..string_field(&name.to_lowercase(), 1, &name.to_lowercase()) };
    let mut holder_fields: Vec<FieldDescriptorProto> = ["Promise", "Record", "Partial", "AbortSignal"].iter().map(|name| to(name)).collect();
    for (i, field) in holder_fields.iter_mut().enumerate() {
        field.number = Some(i as i32 + 1);
    }
    let method = |name: &str, input: &str| MethodDescriptorProto { name: Some(name.into()), input_type: Some(input.into()), output_type: Some(".demo.Promise".into()), ..Default::default() };
    let file = FileDescriptorProto {
        name: Some("demo.proto".into()),
        package: Some("demo".into()),
        syntax: Some("proto3".into()),
        message_type: vec![message("Holder", holder_fields), message("Promise", vec![string_field("x", 1, "x")]), message("Record", vec![]), message("Partial", vec![]), message("AbortSignal", vec![])],
        service: vec![ServiceDescriptorProto {
            name: Some("Then".into()),
            method: vec![method("ToJSON", ".google.protobuf.StringValue"), method("Then", ".demo.Holder"), method("ToString", ".demo.Holder"), method("ValueOf", ".demo.Holder"), method("__proto__", ".demo.Holder")],
            ..Default::default()
        }],
        ..Default::default()
    };
    FileDescriptorSet { file: vec![file] }.encode_to_vec()
}

/// Write generated clients into a fresh directory with the runtime half, and type-check them
/// all with the pinned TypeScript, strict and erasable only.
fn type_check(dir: &TempDir, tsc: &Path, clients: &[(&str, &str)]) {
    let mut files = vec!["ship.ts".to_string()];
    for (name, text) in clients {
        fs::write(dir.0.join(format!("{name}.ts")), text).unwrap();
        files.push(format!("{name}.ts"));
    }
    fs::write(dir.0.join("ship.ts"), ship_client_gen::RUNTIME_HALF).unwrap();
    fs::write(dir.0.join("package.json"), r#"{"type": "module"}"#).unwrap();
    let config = serde_json::json!({
        "compilerOptions": {"strict": true, "noEmit": true, "erasableSyntaxOnly": true, "verbatimModuleSyntax": true, "noUncheckedIndexedAccess": true, "target": "es2022", "module": "nodenext", "lib": ["es2022", "dom"], "types": []},
        "files": files,
    });
    fs::write(dir.0.join("tsconfig.json"), config.to_string()).unwrap();
    node(&[tsc.as_os_str(), &os("-p"), dir.0.join("tsconfig.json").as_os_str()], &[]);
}

#[test]
fn a_client_from_an_untrusted_description_type_checks_and_holds_its_strings_exactly() {
    if !node_here() {
        return;
    }
    let Some(tsc) = tsc() else { return };
    let (service, method, description) = untrusted();
    let dir = TempDir::new("untrusted");
    let client = ship_client_gen::generate(&description, "evil").unwrap();
    assert!(client.contains("@ internal @ ts-expect-error @ deprecated @ type {number} @ \\u0064eprecated a@ b.example"), "{client}");
    type_check(&dir, &tsc, &[("evil", &client)]);
    // Declarations only, with internal declarations stripped: the field whose comment held
    // `@internal` is still there, in the type and in its input.
    let config = serde_json::json!({
        "compilerOptions": {"strict": true, "declaration": true, "emitDeclarationOnly": true, "stripInternal": true, "outDir": "declared", "erasableSyntaxOnly": true, "target": "es2022", "module": "nodenext", "lib": ["es2022", "dom"], "types": []},
        "files": ["evil.ts"],
    });
    fs::write(dir.0.join("declare.json"), config.to_string()).unwrap();
    node(&[tsc.as_os_str(), &os("-p"), dir.0.join("declare.json").as_os_str()], &[]);
    let declared = fs::read_to_string(dir.0.join("declared/evil.d.ts")).unwrap();
    assert_eq!(declared.matches("quiet").count(), 2, "{declared}");
    let expect = serde_json::json!({"demo": {"service": service, "methods": {&method: "command"}, "log": null}});
    script(
        "test/untrusted.mjs",
        &[("SHIP_UNTRUSTED_FILE", dir.0.join("evil.ts").to_string_lossy().into_owned()), ("SHIP_UNTRUSTED_EXPECT", expect.to_string()), ("SHIP_UNTRUSTED_METHOD", method)],
        &["strings-held-exactly-nothing-run", "the-compiler-reads-no-tag-on-the-quiet-field"],
    );
}

#[test]
fn names_javascript_calls_by_itself_and_globals_the_file_uses_are_kept_apart() {
    if !node_here() {
        return;
    }
    let Some(tsc) = tsc() else { return };
    let dir = TempDir::new("implicit");
    let client = ship_client_gen::generate(&implicit_and_globals(), "then").unwrap();
    for name in ["Promise_", "Record_", "Partial_", "AbortSignal_"] {
        assert!(client.contains(&format!("export interface {name} {{")), "{name}: {client}");
    }
    type_check(&dir, &tsc, &[("then", &client)]);
    script("test/implicit.mjs", &[("SHIP_IMPLICIT_FILE", dir.0.join("then.ts").to_string_lossy().into_owned())], &["nothing-called-by-itself", "every-metadata-key-is-its-own"]);
}

#[test]
fn a_ship_named_by_its_host_name_is_called_without_a_ship_in_the_path() {
    if !node_here() {
        return;
    }
    // Node resolves names under .localhost to this machine.
    let live = Live::new("host-suffix", ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() });
    let url = format!("http://zod.localhost:{}", live.server.addr().port());
    let source = format!(
        "import assert from 'node:assert/strict';\nimport {{ signIn }} from '{}';\nimport {{ visits }} from '{}';\nimport {{ cases }} from '{}';\nawait cases([['host-names-the-ship', async () => {{\n  const {{ ship }} = await signIn({{ url: {:?}, code: {:?}, label: 'by host name' }});\n  assert.deepEqual(await visits(ship).count(), {{ visits: '0' }});\n  await ship.signOut();\n}}]]);\n",
        clients().join("ship.ts").display(),
        clients().join("generated/guestbook.ts").display(),
        clients().join("test/support.mjs").display(),
        url,
        live.code()
    );
    let dir = TempDir::new("host-suffix-script");
    let path = dir.0.join("host.mjs");
    fs::write(&path, source).unwrap();
    script(&path.to_string_lossy(), &[], &["host-names-the-ship"]);
    assert!(live.rt.devices("~zod").unwrap().is_empty());
}

#[test]
fn the_example_signs_reads_back_is_refused_and_always_signs_out() {
    if !node_here() {
        return;
    }
    let live = Live::new("example", ServerConfig::default());
    let out = node(&[&os("examples/guestbook.ts"), &os(&live.url()), &os("zod"), &os(&live.code()), &os("guestbook")], &[]);
    assert!(out.contains("Signed as number 1; the book holds 1."), "{out}");
    assert!(out.contains("Read back: from TypeScript, MOOD_HAPPY, tagged example, signed at "), "{out}");
    assert!(out.contains("Refused, as it should be: no-name (a signature needs a name), status 422."), "{out}");
    assert!(live.rt.devices("~zod").unwrap().is_empty());
    // A wrong agent's name: the example fails after signing in, and still signs out.
    let mut command = Command::new("node");
    command.args([os("examples/guestbook.ts"), os(&live.url()), os("zod"), os(&live.code()), os("nobody")]).current_dir(clients());
    let ran = bounded(command, Duration::from_secs(180)).unwrap();
    assert!(ran.status.is_some_and(|status| !status.success()), "{}\n{}", ran.out, ran.err);
    assert!(ran.err.contains("not-found"), "{}", ran.err);
    assert!(live.rt.devices("~zod").unwrap().is_empty(), "the device was left signed in");
}

/// A module carrying the guestbook's description whose `read` answers every call as a module built
/// before rendering does: `ship.no-such-method`.
fn built_before_rendering() -> Vec<u8> {
    canned(&CallReply { result: Some(call_reply::Result::Fault(Fault { code: "ship.no-such-method".into(), message: "guestbook has no method \"ship.render\"".into() })) }.encode_to_vec())
}

/// A module carrying the guestbook's description whose `read` answers every call with `reply`.
fn canned(reply: &[u8]) -> Vec<u8> {
    let reply = reply.to_vec();
    let data: String = reply.iter().map(|b| format!("\\{b:02x}")).collect();
    let wat = format!(
        "(module (memory (export \"memory\") 2) (data (i32.const 16) \"{data}\") (func (export \"alloc\") (param i32) (result i32) (i32.const 4096)) (func (export \"handle\") (param i32 i32) (result i64) (i64.const 0)) (func (export \"read\") (param i32 i32) (result i64) (i64.or (i64.shl (i64.const 16) (i64.const 32)) (i64.const {}))))",
        reply.len()
    );
    let description = ship_client_gen::description_of(&wasm("guestbook")).unwrap().to_vec();
    with_section(&wat::parse_str(wat).unwrap(), "ship.api.v1", &description)
}

/// A server that a thread stops and starts again on the same address when the script asks it to
/// (a file named `restart` in `dir`), saying it has done so (a file named `restarted`). The thread
/// is stopped and waited for when this is dropped, so nothing is left running.
struct Restarter {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Restarter {
    fn new(rt: Arc<Runtime>, server: Server, dir: PathBuf) -> Restarter {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            let addr = server.addr();
            let mut server = Some(server);
            let mut restarted = false;
            while !stopping.load(Ordering::SeqCst) {
                if !restarted && dir.join("restart").exists() {
                    drop(server.take());
                    // The same address again, as soon as it can be had.
                    let deadline = Instant::now() + Duration::from_secs(30);
                    server = loop {
                        match Server::start(rt.clone(), ServerConfig { addr: addr.to_string(), ..ServerConfig::default() }) {
                            Ok(server) => break Some(server),
                            Err(e) if Instant::now() < deadline => {
                                let _ = e;
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            Err(e) => panic!("the server could not be started again at {addr}: {e}"),
                        }
                    };
                    fs::write(dir.join("restarted"), "").unwrap();
                    restarted = true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(server);
        });
        Restarter { stop, thread: Some(thread) }
    }
}

impl Drop for Restarter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn a_log_is_read_and_followed_through_the_generated_client() {
    if !node_here() {
        return;
    }
    let dir = TempDir::new("logs");
    let rt = Arc::new(Runtime::open(&dir.0, Config { durability: Durability::Normal, checkpoint_min_bytes: 500, ..Config::default() }).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    for agent in ["small", "book", "empty", "old", "fake"] {
        rt.install("~zod", agent, &book, &guestbook_manifest()).unwrap();
    }
    // `old` and `fake` each hold an entry, and then run another module: `old` one built before
    // rendering, and `fake` the counter carrying the guestbook's description, whose replies are
    // not CallReplies.
    for agent in ["old", "fake"] {
        assert!(matches!(rt.call_method("~zod", agent, "guestbook", "Sign", br#"{"signature": {"name": "before"}}"#, Encoding::Json), Ok(Called::Reply(_))));
    }
    let old = rt.add_module(&built_before_rendering()).unwrap();
    rt.install("~zod", "old", &old, &guestbook_manifest()).unwrap();
    let description = ship_client_gen::description_of(&wasm("guestbook")).unwrap().to_vec();
    let fake = rt.add_module(&with_section(&wasm("counter"), "ship.api.v1", &description)).unwrap();
    rt.install("~zod", "fake", &fake, &guestbook_manifest()).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(600)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "the log tests").unwrap();
    let server = Server::start(rt.clone(), ServerConfig::default()).unwrap();
    let url = format!("http://{}", server.addr());
    let restarts = TempDir::new("logs-restart");
    let _restarter = Restarter::new(rt.clone(), server, restarts.0.clone());
    script(
        "test/logs.mjs",
        &[("SHIP_URL", url), ("SHIP_NAME", "zod".into()), ("SHIP_TOKEN", token), ("SHIP_RESTART_DIR", restarts.0.to_string_lossy().into_owned())],
        &[
            "entries-values-undecoded-and-head",
            "entries-after-and-max-bytes",
            "checkpoint-none-and-a-history-has-no-function-for-one",
            "trimmed-is-a-value-and-the-checkpoint-carries-on",
            "follow-across-a-trim",
            "follow-no-duplicate-and-no-gap-under-appends-racing-the-poll",
            "follow-across-a-503",
            "follow-across-no-answer",
            "follow-aborted-mid-wait-ends-without-error",
            "follow-yields-only-answers-that-hold-entries",
            "follow-aborted-while-it-pauses-ends-without-error",
            "follow-paces-answers-that-come-back-empty-at-once",
            "follow-gives-no-step-for-an-empty-answer",
            "follow-yields-nothing-once-aborted-while-an-answer-was-on-its-way",
            "follow-ends-without-error-once-aborted-while-a-checkpoint-was-on-its-way",
            "follow-asks-again-only-after-its-own-503",
            "follow-refuses-a-history-that-does-not-add-up",
            "what-is-handed-out-is-made-from-what-was-checked",
            "what-the-client-takes-as-base64-its-decoder-decodes",
            "the-token-never-shows-on-these-routes",
            "guards-on-what-the-platform-hands-over",
            "follow-throws-anything-else",
            "not-supported-agent-broke-and-not-found",
            "options-refused-before-anything-is-sent",
            "answers-not-what-was-asked-for-are-refused",
            "follow-a-server-that-answers-short-prefixes",
            "follow-across-a-server-restart",
            "token-never-shows",
        ],
    );
    assert!(restarts.0.join("restarted").exists(), "the server was never restarted");
}

#[test]
fn questions_go_to_another_ships_agent_through_the_generated_client() {
    if !node_here() {
        return;
    }
    let dirs = (TempDir::new("asker-a"), TempDir::new("asker-b"));
    let directory = Directory::new();
    let make = |dir: &TempDir, ship: &str| {
        let rt = Arc::new(Runtime::open(&dir.0, Config { durability: Durability::Normal, ..Config::default() }).unwrap());
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        rt.create_ship(ship, &kernel).unwrap();
        rt.install(ship, "book", &book, &guestbook_manifest()).unwrap();
        rt
    };
    let a = make(&dirs.0, "~zod");
    let a_net = Network::start(a.clone(), directory.clone(), NetConfig::default()).unwrap();
    directory.set("~zod", a.public_key("~zod").unwrap(), a_net.addr()).unwrap();
    let b = make(&dirs.1, "~nec");
    let b_net = Network::start(b.clone(), directory.clone(), NetConfig::default()).unwrap();
    directory.set("~nec", b.public_key("~nec").unwrap(), b_net.addr()).unwrap();
    assert!(matches!(a.call_method("~zod", "book", "guestbook", "Sign", br#"{"signature": {"name": "on zod"}}"#, Encoding::Json), Ok(Called::Reply(_))));
    let code = b.new_signin_code("~nec", Duration::from_secs(600)).unwrap();
    let (token, _) = b.sign_in_once("~nec", &code, "the asker tests").unwrap();
    let server = Server::start(b.clone(), ServerConfig::default()).unwrap();
    script(
        "test/asker.mjs",
        &[("SHIP_URL", format!("http://{}", server.addr())), ("SHIP_NAME", "nec".into()), ("SHIP_TOKEN", token), ("SHIP_OTHER", "zod".into())],
        &[
            "reply-from-the-other-ships-agent",
            "each-fault-by-its-status",
            "a-command-is-refused-there-and-not-run",
            "forbidden-by-the-other-ships-rules",
            "unreachable",
            "too-large",
            "refused-before-anything-is-sent",
            "within-goes-in-the-address",
            "each-status-of-the-route-as-its-own-kind",
            "a-recognised-word-decides-before-the-body",
            "only-a-question-reads-ship-outcome",
            "the-token-never-shows-on-a-question",
            "never-sent-again-by-the-client",
            "the-ship-itself-is-still-called-as-before",
            "token-never-shows",
        ],
    );
    drop(server);
    drop((a_net, b_net));
}

#[test]
fn the_follow_example_prints_each_signature_and_signs_out() {
    if !node_here() {
        return;
    }
    let live = Live::new("follow-example", ServerConfig::default());
    // An entry that is not a signature, and two signatures, there before it starts. Asked for one
    // signature, it prints the entry that is not one (not counting it) and the first signature,
    // and stops there, though the second came in the same answer.
    assert!(matches!(live.rt.call_method("~zod", "guestbook", "guestbook", "Scribble", br#"{"raw": "//8="}"#, Encoding::Json), Ok(Called::Reply(_))));
    for name in ["first to sign", "second to sign"] {
        let body = format!(r#"{{"signature": {{"name": "{name}"}}}}"#);
        assert!(matches!(live.rt.call_method("~zod", "guestbook", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(Called::Reply(_))));
    }
    let out = node(&[&os("examples/follow.ts"), &os(&live.url()), &os("zod"), &os(&live.code()), &os("guestbook"), &os("1")], &[]);
    assert!(out.contains("Entry 1 could not be read as a signature: "), "{out}");
    assert!(out.contains("Entry 2: signature 1 by first to sign.\n"), "{out}");
    assert!(!out.contains("second to sign"), "{out}");
    let out = node(&[&os("examples/follow.ts"), &os(&live.url()), &os("zod"), &os(&live.code()), &os("guestbook"), &os("2")], &[]);
    assert!(out.contains("Entry 2: signature 1 by first to sign.\nEntry 3: signature 2 by second to sign.\n"), "{out}");
    assert!(live.rt.devices("~zod").unwrap().is_empty(), "the device was left signed in");
    // An agent that is not there: following throws, the example fails, and still signs out.
    let mut command = Command::new("node");
    command.args([os("examples/follow.ts"), os(&live.url()), os("zod"), os(&live.code()), os("nobody"), os("1")]).current_dir(clients());
    let ran = bounded(command, Duration::from_secs(180)).unwrap();
    assert!(ran.status.is_some_and(|status| !status.success()), "{}\n{}", ran.out, ran.err);
    assert!(ran.err.contains("not-found"), "{}", ran.err);
    assert!(live.rt.devices("~zod").unwrap().is_empty(), "the device was left signed in");
    // A book whose checkpoint's state its module could not write as JSON: the example prints why.
    let dir = TempDir::new("follow-example-checkpoint");
    let rt = Arc::new(Runtime::open(&dir.0, Config { durability: Durability::Normal, checkpoint_min_bytes: 500, ..Config::default() }).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &guestbook_manifest()).unwrap();
    for n in 0..40 {
        let body = format!(r#"{{"signature": {{"name": "visitor {n} with a name long enough to fill the log"}}}}"#);
        assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(Called::Reply(_))));
    }
    assert!(rt.log_checkpoint("~zod", "book", "guestbook").unwrap().is_some());
    let why = ship_proto::Piece { is: Some(ship_proto::piece::Is::Why("its state is not a book".into())) };
    let rendered = ship_proto::Rendered { entries: vec![], state: Some(why) }.encode_to_vec();
    let module = rt.add_module(&canned(&CallReply { result: Some(call_reply::Result::Body(rendered)) }.encode_to_vec())).unwrap();
    rt.install("~zod", "book", &module, &guestbook_manifest()).unwrap();
    let server = Server::start(rt.clone(), ServerConfig::default()).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(600)).unwrap();
    let mut command = Command::new("node");
    command.args([os("examples/follow.ts"), os(&format!("http://{}", server.addr())), os("zod"), os(&code), os("book"), os("1")]).current_dir(clients());
    let ran = bounded(command, Duration::from_secs(180)).unwrap();
    // It prints the checkpoint's why, and then ends with the error the entries after it meet (this
    // module renders no entry).
    assert!(ran.out.contains("could not be written as JSON: its state is not a book"), "{}\n{}", ran.out, ran.err);
    assert!(rt.devices("~zod").unwrap().is_empty(), "the device was left signed in");
}

/// A server with a host suffix in front of a runtime holding `~zod`, with the guestbook as
/// `book` (which has a page) and one signature in it, and a page session for it opened as the
/// ship's own page opens one; and the app's origin and the session's token.
fn page_live(label: &str) -> (Live, String, String) {
    let live = Live::new(label, ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() });
    let book = live.rt.add_module(&wasm("guestbook")).unwrap();
    live.rt.install("~zod", "book", &book, &guestbook_manifest()).unwrap();
    assert!(matches!(live.rt.call_method("~zod", "book", "guestbook", "Sign", br#"{"signature": {"name": "before the page"}}"#, Encoding::Json), Ok(Called::Reply(_))));
    let (_, device) = live.rt.sign_in_once("~zod", &live.code(), "a browser").unwrap();
    let codes = live.rt.page_codes("~zod", device.id, &["book".to_string()]).unwrap();
    let token = live.rt.page_enter("~zod", "book", codes[0].as_deref().unwrap()).unwrap().unwrap();
    let origin = format!("http://book-0-zod.localhost:{}", live.server.addr().port());
    (live, origin, token)
}

#[test]
fn a_page_calls_its_own_agent_through_ship_here() {
    if !node_here() {
        return;
    }
    let (live, origin, token) = page_live("page-here");
    script(
        "test/page.mjs",
        &[("SHIP_PAGE_ORIGIN", origin), ("SHIP_PAGE_TOKEN", token)],
        &[
            "calls-go-to-the-pages-own-address-without-a-token",
            "the-generated-client-takes-a-page-ship",
            "logs-through-the-page",
            "a-page-ship-has-no-at-and-no-sign-out",
            "no-session-is-not-signed-in",
            "the-origin-is-the-pages-own-or-none",
            "a-page-on-plain-http-posts-with-its-own-origin",
            "leaving-ends-the-session",
        ],
    );
    assert!(live.rt.page_sessions("~zod").unwrap().is_empty());
}

#[test]
fn the_guestbook_page_script_runs_with_a_stand_in_for_the_document() {
    if !node_here() {
        return;
    }
    let (live, origin, token) = page_live("page-script");
    // A second book, empty, with a session of its own.
    let book = live.rt.add_module(&wasm("guestbook")).unwrap();
    live.rt.install("~zod", "empty", &book, &guestbook_manifest()).unwrap();
    let (_, device) = live.rt.sign_in_once("~zod", &live.code(), "another browser").unwrap();
    let codes = live.rt.page_codes("~zod", device.id, &["empty".to_string()]).unwrap();
    let empty = live.rt.page_enter("~zod", "empty", codes[0].as_deref().unwrap()).unwrap().unwrap();
    let empty_origin = format!("http://empty-0-zod.localhost:{}", live.server.addr().port());
    script(
        "test/guestbook-page.mjs",
        &[("SHIP_PAGE_ORIGIN", origin), ("SHIP_PAGE_TOKEN", token), ("SHIP_EMPTY_ORIGIN", empty_origin), ("SHIP_EMPTY_TOKEN", empty)],
        &["an-empty-book-shows-as-empty", "the-book-as-it-is", "signing-shows-the-signature-live", "a-refusal-is-shown-as-its-sentence", "a-failed-leave-keeps-following", "a-failed-first-read-still-follows", "a-read-that-cannot-pass-is-shown-and-not-tried-again", "after-a-failed-read-an-empty-book-shows-as-empty", "a-503-reached-by-a-redirect-is-shown-and-not-tried-again", "a-read-that-met-no-answer-is-tried-again", "a-number-past-two-to-the-53-shows-as-written", "leaving-ends-it"],
    );
    assert!(live.rt.page_sessions("~zod").unwrap().iter().all(|(agent, _, _)| agent == "empty"));
}

#[test]
fn the_guestbook_pages_scripts_are_the_client_with_its_types_taken_out() {
    if !node_here() {
        return;
    }
    // The documented command, run again into a fresh directory: the same bytes as the page carries.
    let dir = TempDir::new("stripped");
    let page = workspace().join("agents/guestbook/page/lib");
    for (from, to) in [("ship.ts", "ship.js"), ("generated/guestbook.ts", "guestbook.js")] {
        let out = dir.0.join(to);
        node(&[&os("tools/strip.mjs"), &os(from), out.as_os_str()], &[]);
        assert_eq!(fs::read(&out).unwrap(), fs::read(page.join(to)).unwrap(), "{to} is not what the command makes from {from}: run it again (see the README, An app's page)");
    }
}

#[test]
fn the_probe_pages_client_is_the_client_with_its_types_taken_out() {
    if !node_here() {
        return;
    }
    // The probe's page (agents/probe, for tests/browser.rs) carries the same file, held the same way.
    let dir = TempDir::new("stripped-probe");
    let out = dir.0.join("ship.js");
    node(&[&os("tools/strip.mjs"), &os("ship.ts"), out.as_os_str()], &[]);
    let carried = workspace().join("agents/probe/page/lib/ship.js");
    assert_eq!(fs::read(&out).unwrap(), fs::read(carried).unwrap(), "the probe's lib/ship.js is not what the command makes from ship.ts: run node clients/ts/tools/strip.mjs clients/ts/ship.ts agents/probe/page/lib/ship.js");
}

/// The probe page's guard on the name it is given (`agents/probe/page/probe.js`, which touches the
/// page only inside the ways' functions, so Node can import it): each name that is not well formed,
/// or names no way out, gives `start`, one `after` saying nothing was tried, and no `go`. The page's
/// own table, `WAYS`, holds the thirty names, in its own order.
#[test]
fn the_probe_page_tries_nothing_for_a_name_that_is_not_well_formed() {
    if !node_here() {
        return;
    }
    // The page's own bytes, copied to a file whose name tells Node it is a module.
    let dir = TempDir::new("probe-guard");
    let probe_js = dir.0.join("probe.mjs");
    fs::copy(workspace().join("agents/probe/page/probe.js"), &probe_js).unwrap();
    let code = r#"
const { pathToFileURL } = await import("node:url");
const { probe, WAYS } = await import(pathToFileURL(process.env.PROBE_JS).href);
// The thirty names, in the order the page's table lists them.
const names = [
  "location_href", "location_replace", "link_self", "link_blank", "meta_refresh", "window_open", "form", "rtc_stun", "rtc_peer", "preconnect",
  "dns_prefetch", "preconnect_name", "prefetch", "preload", "modulepreload", "manifest", "speculation_prefetch", "speculation_prerender", "fetch", "image",
  "send_beacon", "websocket", "event_source", "webtransport", "css_url", "css_import", "font", "nested_frame", "object", "link_ping",
];
const listed = Object.keys(WAYS);
if (listed.length !== names.length || listed.some((name, at) => name !== names[at])) {
  const differ = [...listed.filter((name, at) => name !== names[at]), ...names.filter((name, at) => name !== listed[at])];
  console.error(`the page's table and the thirty names differ: ${JSON.stringify([...new Set(differ)])}`);
  process.exit(1);
}
console.log("case the-thirty-names");
const cases = [
  ["four-parts", "fetch 1 2 3"],
  ["six-parts", "fetch 1 2 3 abc extra"],
  ["port-0", "fetch 0 2 3 abc"],
  ["port-65536", "fetch 1 65536 3 abc"],
  ["upper-case-tag", "fetch 1 2 3 aBc"],
  ["tag-of-33", "fetch 1 2 3 " + "a".repeat(33)],
  ["constructor", "constructor 1 2 3 abc"],
];
for (const [id, name] of cases) {
  const told = [];
  const went = [];
  await probe(name, async (text) => { told.push(text); }, (text) => { went.push(text); });
  const right = told.length === 2 && told[0] === `start ${name}` && told[1].startsWith(`after ${name}: `) && told[1].endsWith("so nothing was tried") && went.length === 0;
  if (!right) {
    console.error(`${id}: told ${JSON.stringify(told)}, went ${JSON.stringify(went)}`);
    process.exit(1);
  }
  console.log(`case ${id}`);
}
"#;
    let out = node(&[&os("--input-type=module"), &os("-e"), &os(code)], &[("PROBE_JS", probe_js.display().to_string())]);
    if let Err(why) = completed(&out, &["the-thirty-names", "four-parts", "six-parts", "port-0", "port-65536", "upper-case-tag", "tag-of-33", "constructor"]) {
        panic!("the probe page's guard: {why}");
    }
}

/// The probe page's `not tried` words, from `probe.js` as it is, with a stand-in for WebRTC whose
/// steps fail where each case says: a step before the one that names the address failing is
/// `not tried: ...`; that step itself failing is what the page saw, never `not tried`; and no
/// `WebTransport` is `not tried: this browser has no WebTransport`. Each returns without the long
/// wait.
#[test]
fn the_probe_page_says_not_tried_only_before_the_step_that_names_the_address() {
    if !node_here() {
        return;
    }
    // The page's own bytes, copied to a file whose name tells Node it is a module.
    let dir = TempDir::new("probe-not-tried");
    let probe_js = dir.0.join("probe.mjs");
    fs::copy(workspace().join("agents/probe/page/probe.js"), &probe_js).unwrap();
    let code = r#"
const { pathToFileURL } = await import("node:url");
const { probe } = await import(pathToFileURL(process.env.PROBE_JS).href);
let made = 0;
let failing = null;
class StandIn {
  constructor() { this.n = made++; this.iceGatheringState = "new"; this.iceConnectionState = "new"; this.onicecandidate = null; }
  createDataChannel() { return {}; }
  async step(method) {
    if (failing !== null && failing.which === this.n && failing.method === method) throw new Error(`${method} failed`);
    return { type: "offer", sdp: "" };
  }
  createOffer() { return this.step("createOffer"); }
  createAnswer() { return this.step("createAnswer"); }
  setLocalDescription() { return this.step("setLocalDescription"); }
  setRemoteDescription() { return this.step("setRemoteDescription"); }
  addIceCandidate() { return this.step("addIceCandidate"); }
}
globalThis.RTCPeerConnection = StandIn;
delete globalThis.WebTransport;
const cases = [
  ["stun-offer-fails", "rtc_stun", { which: 0, method: "createOffer" }, (saw) => saw.startsWith("not tried: ")],
  ["peer-second-remote-fails", "rtc_peer", { which: 1, method: "setRemoteDescription" }, (saw) => saw.startsWith("not tried: ")],
  ["stun-local-fails", "rtc_stun", { which: 0, method: "setLocalDescription" }, (saw) => saw.startsWith("the step that names the address failed: ") && !saw.includes("not tried")],
  ["peer-candidate-fails", "rtc_peer", { which: 0, method: "addIceCandidate" }, (saw) => saw.startsWith("the step that names the address failed: ") && !saw.includes("not tried")],
  ["no-webtransport", "webtransport", null, (saw) => saw === "not tried: this browser has no WebTransport"],
];
for (const [id, way, fails, right] of cases) {
  made = 0;
  failing = fails;
  const name = `${way} 1 2 3 abc`;
  const told = [];
  const went = [];
  const saw = await probe(name, async (text) => { told.push(text); }, (text) => { went.push(text); });
  const ok = told.length === 2 && told[0] === `start ${name}` && told[1] === `after ${name}: ${saw}` && went.length === 1 && went[0] === `go ${name}` && right(saw);
  if (!ok) {
    console.error(`${id}: told ${JSON.stringify(told)}, went ${JSON.stringify(went)}`);
    process.exit(1);
  }
  console.log(`case ${id}`);
}
"#;
    let out = node(&[&os("--input-type=module"), &os("-e"), &os(code)], &[("PROBE_JS", probe_js.display().to_string())]);
    if let Err(why) = completed(&out, &["stun-offer-fails", "peer-second-remote-fails", "stun-local-fails", "peer-candidate-fails", "no-webtransport"]) {
        panic!("the probe page's not tried: {why}");
    }
}
