//! An app's web page, served by the ship: the page's files travel in the agent's module
//! (`ship.page.v1`), checked at install. Each app with a page is served at
//! `<agent>-0-<ship><suffix>`, its files and a narrow door to that one agent; and the owner opens a page from the ship's own page with a one-time code, which gives
//! the app's address a session of its own. Every rule of the walls (the plan's section 4) is here
//! as an HTTP test, sent with the headers a browser sends and without them.
//!
//! What a browser sends is written out by hand. For the form on the ship's own page that opens
//! an app's page there are two worlds. Where the two addresses are two sites to the browser (under
//! `.localhost`, or a suffix on the public suffix list) it sends `Sec-Fetch-Site: cross-site` and
//! `Origin: null` (the ship's page says `Referrer-Policy: same-origin`); where they are the same
//! site (`zod.example.net` and `book-0-zod.example.net`, with `example.net` not on the list) it
//! sends `Sec-Fetch-Site: same-site`. `enter` looks at neither: the code is the proof. Both are
//! sent, and none at all. The tests' own suffix is `.localhost`, which reaches this machine; the
//! server reads only the headers.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use runtime::server::{Server, ServerConfig};
use runtime::{seal, Config, Durability, Error, Manifest, Provide, Runtime};
use ship_proto::page::{Page, PageFile};
use ship_proto::Message;

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Build the kernel and the agents once per test run, and return one of them by name.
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
    fs::read(&path).unwrap_or_else(|why| panic!("the {name} module is not at {} ({why}): it is built with the kernel and the other agents for wasm32", path.display()))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("urbit-wasm-{}-pages-{label}", std::process::id()));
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

fn fast() -> Config {
    Config { durability: Durability::Normal, ..Config::default() }
}

fn book_manifest() -> Manifest {
    Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: true, asked: true }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses: vec![],
    }
}

fn counter_manifest() -> Manifest {
    Manifest { provides: vec![Provide { interface: "counter".into(), public: false, remote: false, asked: false }], uses: vec![] }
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

/// The bytes of every data segment of a module.
fn data_segments(module: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for payload in wasmparser::Parser::new(0).parse_all(module) {
        if let wasmparser::Payload::DataSection(reader) = payload.unwrap() {
            for data in reader {
                found.push(data.unwrap().data.to_vec());
            }
        }
    }
    found
}

/// Every custom section named `name` in a module.
fn sections(module: &[u8], name: &str) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for payload in wasmparser::Parser::new(0).parse_all(module) {
        if let wasmparser::Payload::CustomSection(reader) = payload.unwrap() {
            if reader.name() == name {
                found.push(reader.data().to_vec());
            }
        }
    }
    found
}

fn file(path: &str, media_type: &str, body: &[u8]) -> PageFile {
    PageFile { path: path.into(), media_type: media_type.into(), body: body.to_vec() }
}

/// A page section holding these files, in this order.
fn page_of(files: Vec<PageFile>) -> Vec<u8> {
    Page { files }.encode_to_vec()
}

/// A small page whose `index.html` says `words`.
fn small_page(words: &str) -> Vec<u8> {
    page_of(vec![file("index.html", "text/html", words.as_bytes())])
}

/// The page policy, written out here apart from the server's constant, so that a change to
/// either shows.
const PAGE_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; webrtc 'block'";
const APP_API_POLICY: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";
/// The usual connection allowlist of answers at an app's address, other than the check page and the
/// refused page.
const PAGE_ALLOWLIST: &str = "(response-origin)";
const SHIP_PAGE_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
/// The policy of the server's own words at an app's address (the refused page).
const APP_WORDS_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
/// The policy of the two documents the check page frames.
const CHECK_FRAME_POLICY: &str = "default-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

/// The check page's policy at the app whose origin is `app`, written out here apart from the
/// server's.
fn check_policy(app: &str) -> String {
    format!("default-src 'none'; script-src {app}/_ship/check/in/check.js; connect-src 'self'; frame-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}

/// The check page's allowlist at the app whose origin is `app`, on the ship whose origin is `ship`.
fn check_allowlist(app: &str, ship: &str) -> String {
    format!("(\"{app}/_ship/check/in/*\" \"{ship}/\")")
}

/// The refused page's allowlist, on the ship whose origin is `ship`.
fn refused_allowlist(ship: &str) -> String {
    format!("(\"{ship}/\")")
}

/// An answer: its status, its headers (names in lower case), and its body.
#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// One HTTP request, with `host` as its `Host` header (or none), to the server at `port`.
fn http(port: u16, host: Option<&str>, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nContent-Length: {}\r\n", body.len());
    if let Some(host) = host {
        head += &format!("Host: {host}\r\n");
    }
    for (name, value) in headers {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n").expect("an HTTP answer");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers = lines.filter_map(|line| line.split_once(": ")).map(|(name, value)| (name.to_ascii_lowercase(), value.to_string())).collect();
    Answer { status, headers, body: raw[split + 4..].to_vec() }
}

/// What a browser sends with the form on the ship's own page that opens an app's page, where the
/// two addresses are two sites (as under `.localhost`).
const FROM_SHIP: [(&str, &str); 5] = [
    ("Sec-Fetch-Site", "cross-site"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Dest", "document"),
    ("Origin", "null"),
    ("Content-Type", "application/x-www-form-urlencoded"),
];

/// What a browser sends with the form on the check page, at the app's own address: the page says
/// `Referrer-Policy: no-referrer`, so `Origin` is `null`, and `Sec-Fetch-Site` says it is the app's
/// own.
const FROM_CHECK: [(&str, &str); 5] = [
    ("Sec-Fetch-Site", "same-origin"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Dest", "document"),
    ("Origin", "null"),
    ("Content-Type", "application/x-www-form-urlencoded"),
];

/// A server in front of a runtime holding `~zod`, with the guestbook installed as `book` and as
/// `other` (two apps with the same page) and the counter (no page), and `~nec` with the
/// guestbook as `book`; and a browser signed in to `~zod`.
struct Site {
    rt: Arc<Runtime>,
    _server: Server,
    token: String,
    device: u64,
    port: u16,
    _dir: TempDir,
}

fn site(label: &str) -> Site {
    site_with(label, fast(), ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() })
}

fn site_with(label: &str, cfg: Config, server: ServerConfig) -> Site {
    let dir = TempDir::new(label);
    let rt = Arc::new(Runtime::open(&dir.0, cfg).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    let counter = rt.add_module(&wasm("counter")).unwrap();
    for ship in ["~zod", "~nec"] {
        rt.create_ship(ship, &kernel).unwrap();
        rt.install(ship, "book", &book, &book_manifest()).unwrap();
    }
    rt.install("~zod", "other", &book, &book_manifest()).unwrap();
    rt.install("~zod", "counter", &counter, &counter_manifest()).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, device) = rt.sign_in_once("~zod", &code, "a browser").unwrap();
    let server = Server::start(rt.clone(), server).unwrap();
    let port = server.addr().port();
    Site { rt, _server: server, token, device: device.id, port, _dir: dir }
}

impl Site {
    /// `label.localhost:<port>`.
    fn host(&self, label: &str) -> String {
        format!("{label}.localhost:{}", self.port)
    }

    /// An origin of this server: `http://label.localhost:<port>`.
    fn origin(&self, label: &str) -> String {
        format!("http://{}", self.host(label))
    }

    fn at(&self, label: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        http(self.port, Some(&self.host(label)), method, path, headers, body)
    }

    fn ship_cookie(&self) -> String {
        format!("ship_token={}", self.token)
    }

    /// The ship's own page, as the signed-in browser sees it at the ship's own address.
    fn home(&self) -> Answer {
        let answer = self.at("zod", "GET", "/", &[("Cookie", &self.ship_cookie())], b"");
        assert_eq!(answer.status, 200, "{}", hide(&answer.text()));
        answer
    }

    /// The code in the ship's own page that opens `agent`'s page.
    fn code(&self, agent: &str) -> String {
        code_in(&self.home().text(), &format!("{}/_ship/enter", self.origin(&format!("{agent}-0-zod"))))
    }

    /// The form on the ship's own page sent to `agent`'s address, with `code`.
    fn enter(&self, agent: &str, code: &str) -> Answer {
        self.at(&format!("{agent}-0-zod"), "POST", "/_ship/enter", &FROM_SHIP, format!("code={code}").as_bytes())
    }

    /// The check page's form sent to `agent`'s address, with this body.
    fn send_open(&self, agent: &str, body: &str) -> Answer {
        self.at(&format!("{agent}-0-zod"), "POST", "/_ship/check/in/open", &FROM_CHECK, body.as_bytes())
    }

    /// The pass the check page holds after the form on the ship's own page is sent to `agent`'s
    /// address with a fresh code.
    fn pass(&self, agent: &str) -> String {
        let answer = self.enter(agent, &self.code(agent));
        assert_eq!(answer.status, 200, "{}", hide(&answer.text()));
        assert!(cookie_token(&answer).is_none(), "the check page set a cookie");
        pass_in(&answer.text())
    }

    /// Open `agent`'s page from the ship's own page, as a browser does, through the check page
    /// (sent on with `sealed=1`, as its script does where the check passes), and return the
    /// session's token from the cookie set.
    fn open(&self, agent: &str) -> String {
        let answer = self.send_open(agent, &format!("pass={}&sealed=1", self.pass(agent)));
        assert_eq!(answer.status, 200, "{}", hide(&answer.text()));
        cookie_token(&answer).expect("a session cookie")
    }

    /// A request at `agent`'s address holding the page session `token`, with these headers too.
    fn page(&self, agent: &str, token: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
        let cookie = format!("ship_page={token}");
        let mut all = vec![("Cookie", cookie.as_str())];
        all.extend_from_slice(headers);
        self.at(&format!("{agent}-0-zod"), method, path, &all, body)
    }

    /// A JSON call to `agent`'s door through its page, as the page's own script makes one.
    fn call(&self, agent: &str, token: &str, path: &str, body: &str) -> Answer {
        let origin = self.origin(&format!("{agent}-0-zod"));
        self.page(agent, token, "POST", path, &[("Sec-Fetch-Site", "same-origin"), ("Origin", &origin), ("Content-Type", "application/json")], body.as_bytes())
    }
}

/// Every `Set-Cookie` an answer carries, in order.
fn set_cookies(answer: &Answer) -> Vec<&str> {
    answer.headers.iter().filter(|(name, _)| name == "set-cookie").map(|(_, value)| value.as_str()).collect()
}

/// A browser's cookies as a `Cookie` header.
fn jar_header(jar: &[(String, String)]) -> String {
    jar.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ")
}

/// A browser's cookies after an answer: each `Set-Cookie` sets its name, or with `Max-Age=0`
/// takes it away.
fn apply(jar: &mut Vec<(String, String)>, answer: &Answer) {
    for set in set_cookies(answer) {
        let (pair, _) = set.split_once(';').unwrap_or((set, ""));
        let (name, value) = pair.split_once('=').unwrap();
        jar.retain(|(held, _)| held != name);
        if !set.contains("Max-Age=0") {
            jar.push((name.to_string(), value.to_string()));
        }
    }
}

/// The codes `page_codes` makes, each of which must have been made.
fn issued(rt: &Runtime, ship: &str, device: u64, agents: &[&str]) -> Vec<String> {
    let agents: Vec<String> = agents.iter().map(|agent| agent.to_string()).collect();
    rt.page_codes(ship, device, &agents).unwrap().into_iter().map(|code| code.expect("a code made")).collect()
}

/// Text fit for an assertion's message: every run of 32 or more hexadecimal digits (a code, a
/// token, or a hash of one) is hidden, so that no failure prints a secret. Nothing else is cut.
fn hide(text: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        out += if run.len() >= 32 { "[hidden]" } else { &run };
        run.clear();
        out.push(c);
    }
    out.pop();
    out
}

/// The value of the hidden `code` field of the form whose action is `action`.
fn code_in(html: &str, action: &str) -> String {
    let form = format!("action=\"{action}\"><input type=\"hidden\" name=\"code\" value=\"");
    let at = html.find(&form).unwrap_or_else(|| panic!("no form for {action} in {}", hide(html))) + form.len();
    html[at..at + 32].to_string()
}

/// The value of the hidden `pass` field of the check page's form.
fn pass_in(html: &str) -> String {
    let field = "<input type=\"hidden\" name=\"pass\" value=\"";
    let at = html.find(field).unwrap_or_else(|| panic!("no pass in {}", hide(html))) + field.len();
    html[at..at + 32].to_string()
}

/// A session of `agent`'s page on `ship` from `code`, as the server makes one: the code traded for
/// a pass, and the pass for a session.
fn session_of(rt: &Runtime, ship: &str, agent: &str, code: &str) -> String {
    let pass = rt.page_enter(ship, agent, code).unwrap().expect("a pass");
    rt.page_open(ship, agent, &pass).unwrap().expect("a session")
}

/// The check page's form sent with `pass` (and `sealed=1`) to the server at `port` for `host`, and
/// the session's token from the cookie set.
fn open_at(port: u16, host: &str, pass: &str) -> Option<String> {
    cookie_token(&http(port, Some(host), "POST", "/_ship/check/in/open", &FROM_CHECK, format!("pass={pass}&sealed=1").as_bytes()))
}

/// The token a `Set-Cookie: ship_page=...` (or `__Host-ship_page=...`) holds, if the answer sets
/// one with a value.
fn cookie_token(answer: &Answer) -> Option<String> {
    let set = answer.header("set-cookie")?;
    let token = set.strip_prefix("ship_page=").or_else(|| set.strip_prefix("__Host-ship_page="))?.split(';').next()?;
    (!token.is_empty()).then(|| token.to_string())
}

/// The guestbook's page files, as they are on disk.
fn page_files() -> Vec<(String, Vec<u8>)> {
    let dir = workspace().join("agents/guestbook/page");
    ["app.js", "index.html", "lib/guestbook.js", "lib/ship.js", "style.css"].iter().map(|path| (path.to_string(), fs::read(dir.join(path)).unwrap())).collect()
}

fn index_html() -> Vec<u8> {
    fs::read(workspace().join("agents/guestbook/page/index.html")).unwrap()
}

#[test]
fn the_guestbook_carries_its_page_whole_in_its_module() {
    let module = wasm("guestbook");
    let found = sections(&module, "ship.page.v1");
    assert_eq!(found.len(), 1);
    // In the module once, in its section, and not also in its data.
    assert_eq!(module.windows(found[0].len()).filter(|window| *window == found[0].as_slice()).count(), 1);
    let page = Page::decode(&*found[0]).unwrap();
    let listed: Vec<(&str, &str)> = page.files.iter().map(|file| (file.path.as_str(), file.media_type.as_str())).collect();
    assert_eq!(
        listed,
        [("app.js", "text/javascript"), ("index.html", "text/html"), ("lib/guestbook.js", "text/javascript"), ("lib/ship.js", "text/javascript"), ("style.css", "text/css")]
    );
    for (file, (path, body)) in page.files.iter().zip(page_files()) {
        assert_eq!((file.path.as_str(), &file.body), (path.as_str(), &body), "{path}");
    }
    // No asset is in any of the module's data segments, each one whole (every file is long
    // enough to be its own marker), while each is in the section.
    let data = data_segments(&module);
    for (path, body) in page_files() {
        assert!(body.len() >= 64, "{path} is too short to stand for itself");
        assert!(found[0].windows(body.len()).any(|window| window == body.as_slice()), "{path} is in the section");
        for segment in &data {
            assert!(!segment.windows(body.len()).any(|window| window == body.as_slice()), "{path} is in a data segment");
        }
    }
    assert!(!data.is_empty(), "the module has data segments to look in");
    // The runtime reads the same files from the installed agent; an agent with no page has none.
    let site = site("release-page");
    let files = site.rt.page("~zod", "book").unwrap().unwrap();
    assert_eq!(files.len(), 5);
    assert_eq!(files.get("index.html"), Some(("text/html; charset=utf-8", index_html().as_slice())));
    assert!(site.rt.page("~zod", "counter").unwrap().is_none());
    assert!(site.rt.page("~zod", "nobody").unwrap().is_none());
    assert_eq!(site.rt.page_agents("~zod").unwrap(), ["book", "other"]);
    // What the page shows has no em dash, as nothing written for this project does.
    for (path, body) in page_files() {
        assert!(!String::from_utf8_lossy(&body).contains('\u{2014}'), "{path}");
    }
}

#[test]
fn an_install_is_refused_for_each_rule_a_page_breaks() {
    let dir = TempDir::new("install-rules");
    let rt = Runtime::open(&dir.0, Config { max_page_bytes: 64 << 10, ..fast() }).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let counter = wasm("counter");
    let index = || file("index.html", "text/html", b"<p>hi</p>");
    let many: Vec<PageFile> = (0..2001).map(|n| if n == 0 { index() } else { file(&format!("f{n}.txt"), "text/plain", b"") }).collect();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("twice", with_section(&with_section(&counter, "ship.page.v1", &small_page("a")), "ship.page.v1", &small_page("b")), "the module has more than one ship.page.v1 section"),
        ("large", with_section(&counter, "ship.page.v1", &small_page(&"x".repeat(70 << 10))), "this runtime takes at most 65536 (max_page_bytes)"),
        ("notpage", with_section(&counter, "ship.page.v1", &[0x10, 0x01]), "the section is not a page"),
        ("cut", with_section(&counter, "ship.page.v1", &[0x0a, 0x09, 0x0a]), "the section is not a page"),
        ("many", with_section(&counter, "ship.page.v1", &page_of(many)), "a page may hold at most 2000"),
        ("path", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("../up.js", "text/javascript", b"")])), "file 1's path \"../up.js\" is not 1 to 8 parts"),
        ("absolute", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("/a.js", "text/javascript", b"")])), "file 1's path \"/a.js\" is not"),
        ("reserved", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("_ship/api.js", "text/javascript", b"")])), "file 1's path \"_ship/api.js\" is under _ship/, which is the ship's"),
        ("reserved-case", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("_SHIP", "text/plain", b"")])), "is under _ship/"),
        ("type", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("a.js", "application/x-evil", b"")])), "file 1's media type \"application/x-evil\" is not one a page may have"),
        ("type-params", with_section(&counter, "ship.page.v1", &page_of(vec![file("index.html", "text/html; charset=utf-8", b"")])), "file 0's media type \"text/html; charset=utf-8\" is not one"),
        ("same", with_section(&counter, "ship.page.v1", &page_of(vec![index(), file("A.css", "text/css", b""), file("a.CSS", "text/css", b"")])), "file 2's path \"a.CSS\" is another file's too"),
        ("noindex", with_section(&counter, "ship.page.v1", &page_of(vec![file("app.js", "text/javascript", b"")])), "the page has no index.html"),
    ];
    for (agent, module, words) in cases {
        let hash = rt.add_module(&module).unwrap();
        match rt.install("~zod", agent, &hash, &counter_manifest()) {
            Err(Error::BadModule(why)) => {
                assert!(why.starts_with("ship.page.v1: ") && why.contains(words), "{agent}: {why}");
            }
            other => panic!("{agent}: {other:?}"),
        }
        // Refused before the kernel was asked: nothing of it is there.
        assert!(matches!(rt.description("~zod", agent), Err(Error::UnknownAgent(_))), "{agent}");
    }
    assert!(rt.page_agents("~zod").unwrap().is_empty());
    // The same module with a page that keeps the rules installs, and is listed.
    let hash = rt.add_module(&with_section(&counter, "ship.page.v1", &small_page("fine"))).unwrap();
    rt.install("~zod", "fine", &hash, &counter_manifest()).unwrap();
    assert_eq!(rt.page_agents("~zod").unwrap(), ["fine"]);
}

#[test]
fn host_names_are_matched_exactly_and_without_regard_to_case() {
    let site = site("hosts");
    // A ship whose own name holds `--`, as a comet's does, with the guestbook too.
    let kernel = site.rt.add_module(&wasm("kernel")).unwrap();
    let book = site.rt.add_module(&wasm("guestbook")).unwrap();
    site.rt.create_ship("sampel--palnet", &kernel).unwrap();
    site.rt.install("sampel--palnet", "book", &book, &book_manifest()).unwrap();
    let port = site.port;
    let home = |ship: &str| Some(format!("http://{ship}.localhost:{port}/"));
    let cases: Vec<(String, &str, u16, Option<String>)> = vec![
        // An app's address, with no session: sent to its ship's own page.
        (format!("book-0-zod.localhost:{port}"), "/", 303, home("zod")),
        (format!("BOOK-0-ZOD.LocalHost:{port}"), "/", 303, home("zod")),
        ("book-0-zod.localhost:00080".to_string(), "/", 303, Some("http://zod.localhost:80/".to_string())),
        ("book-0-zod.localhost".to_string(), "/", 303, Some("http://zod.localhost/".to_string())),
        (format!("nobody-0-zod.localhost:{port}"), "/", 303, home("zod")),
        (format!("{}-0-zod.localhost:{port}", "a".repeat(57)), "/", 303, home("zod")),
        // Split at the LAST `-0-`: an agent's name may hold `-0-` and `--`, a ship's holds neither
        // a digit nor so `-0-`, and may hold `--`.
        (format!("a-0-b-0-zod.localhost:{port}"), "/", 303, home("zod")),
        (format!("a--b-0-zod.localhost:{port}"), "/", 303, home("zod")),
        (format!("book-0-sampel--palnet.localhost:{port}"), "/", 303, home("sampel--palnet")),
        // A label with no digit is never an app's: a ship's own address, as before, a comet's
        // among them, and one no ship holds.
        (format!("zod.localhost:{port}"), "/", 303, Some("/signin".to_string())),
        (format!("sampel--palnet.localhost:{port}"), "/", 303, Some("/signin".to_string())),
        (format!("book--zod.localhost:{port}"), "/", 303, Some("/signin".to_string())),
        (format!("127.0.0.1:{port}"), "/ships/zod/", 303, Some("/ships/zod/signin".to_string())),
        // An app's address never falls through to a ship's paths.
        (format!("book-0-zod.localhost:{port}"), "/ships/zod/", 303, home("zod")),
        // A label with a digit is never a ship's: refused unless it is a good app's label for a
        // held ship.
        (format!("{}-0-zod.localhost:{port}", "a".repeat(58)), "/", 404, None),
        (format!("book-0-fen.localhost:{port}"), "/", 404, None),
        (format!("kernel-0-zod.localhost:{port}"), "/", 404, None),
        (format!("9book-0-zod.localhost:{port}"), "/", 404, None),
        (format!("book-0-zod-0-x.localhost:{port}"), "/", 404, None),
        (format!("book-0-zod.x.localhost:{port}"), "/", 404, None),
        (format!("book-0-~zod.localhost:{port}"), "/", 404, None),
        (format!("book-1-zod.localhost:{port}"), "/", 404, None),
        (format!("zod9.localhost:{port}"), "/", 404, None),
        (format!("zod9.localhost:{port}"), "/ships/zod/", 404, None),
        // A host that does not end in the suffix is not an app's, whatever it holds.
        (format!("book-0-zod.notlocalhost:{port}"), "/", 404, None),
        (format!("book-0-zod.localhost.example:{port}"), "/", 404, None),
    ];
    for (host, path, status, location) in cases {
        let answer = http(port, Some(&host), "GET", path, &[], b"");
        assert_eq!((answer.status, answer.header("location").map(str::to_string)), (status, location), "{host} {path}: {}", hide(&answer.text()));
        if status == 404 {
            assert!(answer.text() == "not found", "{host}: {}", hide(&answer.text()));
        }
    }
    // A port that is not one is refused before anything is matched, and never reaches a ship's
    // paths.
    for host in ["book-0-zod.localhost:99999", "book-0-zod.localhost:0", "book-0-zod.localhost:", "book-0-zod.localhost:bad", "book-0-zod.localhost:123456", "book-0-zod.localhost:000080", "zod.localhost:bad", "zod.localhost:-1"] {
        for path in ["/", "/ships/zod/signin"] {
            let answer = http(port, Some(host), "GET", path, &[], b"");
            assert_eq!(answer.status, 400, "{host} {path}");
        }
    }
    // The 400 comes as soon as the head is read: before a refusal that depends on later fields,
    // and before any `100 Continue` or wait for a body.
    let chunked = http(port, Some("book-0-zod.localhost:bad"), "POST", "/", &[("Transfer-Encoding", "chunked")], b"");
    assert_eq!((chunked.status, chunked.text().as_str()), (400, "the request's host is not a host name with a port of 1 to 65535"));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(b"POST /ships/zod/signin HTTP/1.1\r\nHost: zod.localhost:bad\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n").unwrap();
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"HTTP/1.1 400");
    // With a session, the comet's app address serves the page: the split is real.
    let code = site.rt.new_signin_code("sampel--palnet", Duration::from_secs(60)).unwrap();
    let (_, device) = site.rt.sign_in_once("sampel--palnet", &code, "b").unwrap();
    let codes = issued(&site.rt, "sampel--palnet", device.id, &["book"]);
    let token = session_of(&site.rt, "sampel--palnet", "book", &codes[0]);
    let answer = http(port, Some(&format!("book-0-sampel--palnet.localhost:{port}")), "GET", "/", &[("Cookie", &format!("ship_page={token}"))], b"");
    assert_eq!((answer.status, answer.body), (200, index_html()));
}

#[test]
fn no_ship_made_or_brought_in_later_can_take_an_open_pages_address() {
    const CODE: &str = "test-test-test-test-test-test-test-test";
    let site = site("transition");
    let token = site.open("book");
    let kernel = site.rt.add_module(&wasm("kernel")).unwrap();
    // Ships of every name near the app's: none can hold a digit, so none is the app's label.
    for name in ["book-zod", "book--zod", "bookzod", "zod-book", "book-o-zod"] {
        site.rt.create_ship(name, &kernel).unwrap();
        let answer = site.page("book", &token, "GET", "/", &[], b"");
        assert_eq!((answer.status, &answer.body), (200, &index_html()), "after {name}");
    }
    assert!(matches!(site.rt.create_ship("book-0-zod", &kernel), Err(Error::InvalidName(_))));
    // One brought in from elsewhere too.
    let elsewhere = TempDir::new("transition-elsewhere");
    let other = Runtime::open(&elsewhere.0, fast()).unwrap();
    let other_kernel = other.add_module(&wasm("kernel")).unwrap();
    other.create_ship("zod-book--zod", &other_kernel).unwrap();
    other.set_recovery_key("zod-book--zod", seal::recovery_public(CODE)).unwrap();
    let out = TempDir::new("transition-out");
    other.export_ship("zod-book--zod", &out.0).unwrap();
    site.rt.import_ship(&out.0, "zod-book--zod", CODE).unwrap();
    let answer = site.page("book", &token, "GET", "/", &[], b"");
    assert_eq!((answer.status, &answer.body), (200, &index_html()));
}

#[test]
fn the_ships_own_page_lists_its_apps_and_opens_one_with_a_code() {
    let site = site("open");
    let home = site.home();
    let html = home.text();
    // Only the apps with pages, in order, each a form sent to its own address.
    assert!(html.contains("<h2>Apps</h2>"), "{}", hide(&html));
    let book_form = format!("action=\"{}/_ship/enter\"", site.origin("book-0-zod"));
    let other_form = format!("action=\"{}/_ship/enter\"", site.origin("other-0-zod"));
    assert!(html.find(&book_form).unwrap() < html.find(&other_form).unwrap(), "{}", hide(&html));
    assert!(!html.contains("counter-0-zod"), "{}", hide(&html));
    assert!(html.contains("action=\"/pages/book/end\""), "{}", hide(&html));
    // The page's policy lets its forms go to exactly those addresses, and no script runs on it.
    assert_eq!(
        home.header("content-security-policy").map(str::to_string),
        Some(format!("default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {} {}; frame-ancestors 'none'", site.origin("book-0-zod"), site.origin("other-0-zod")))
    );
    assert_eq!(home.header("referrer-policy"), Some("same-origin"));
    assert!(!html.contains("<script"), "{}", hide(&html));
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 2);
    // The form sent: the ship's check page at the app's own address, holding a pass and setting no
    // cookie (see the check page's own test).
    let code = code_in(&html, &format!("{}/_ship/enter", site.origin("book-0-zod")));
    let entered = site.enter("book", &code);
    assert_eq!((entered.status, entered.header("location"), entered.header("content-type")), (200, None, Some("text/html; charset=utf-8")));
    assert!(entered.header("set-cookie").is_none(), "the check page set a cookie");
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
    // Its form sent on: a page at the app's own address that sets the session's cookie, for that
    // address alone and kept as long as the ship's own, and goes on to the page by itself.
    let opened = site.send_open("book", &format!("pass={}&sealed=1", pass_in(&entered.text())));
    assert_eq!((opened.status, opened.header("location"), opened.header("content-type")), (200, None, Some("text/html; charset=utf-8")));
    let entered = opened;
    let arrival = entered.text();
    assert!(arrival.contains("<meta http-equiv=\"refresh\" content=\"0; url=/\">") && arrival.contains("<a href=\"/\">Open the page</a>"), "{}", hide(&arrival));
    assert!(!arrival.contains("<script") && !arrival.contains('\u{2014}'), "{}", hide(&arrival));
    let set = entered.header("set-cookie").unwrap();
    let token = cookie_token(&entered).unwrap();
    assert!(token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()), "the session's token is 64 hexadecimal digits");
    // The cookie's name and value, and its attributes apart, so that no failure prints the token.
    let (pair, attributes) = set.split_once("; ").unwrap();
    assert!(pair == format!("ship_page={token}"), "the cookie names ship_page and holds the token");
    assert_eq!(attributes, "Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict");
    assert_eq!(site.rt.page_sessions("~zod").unwrap().iter().map(|(agent, device, _)| (agent.as_str(), *device)).collect::<Vec<_>>(), [("book", site.device)]);
    let page = site.page("book", &token, "GET", "/", &[], b"");
    assert_eq!((page.status, page.header("content-type"), &page.body), (200, Some("text/html; charset=utf-8"), &index_html()));
    // Behind TLS: the cookie is marked Secure, and the forms go to https addresses.
    let secure = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), secure_cookies: true, ..ServerConfig::default() }).unwrap();
    let port = secure.addr().port();
    let home = http(port, Some(&format!("zod.localhost:{port}")), "GET", "/", &[("Cookie", &site.ship_cookie())], b"");
    let code = code_in(&home.text(), &format!("https://book-0-zod.localhost:{port}/_ship/enter"));
    let checked = http(port, Some(&format!("book-0-zod.localhost:{port}")), "POST", "/_ship/enter", &FROM_SHIP, format!("code={code}").as_bytes());
    assert_eq!(checked.status, 200, "{}", hide(&checked.text()));
    assert_eq!(checked.header("content-security-policy").map(str::to_string), Some(check_policy(&format!("https://book-0-zod.localhost:{port}"))));
    let body = format!("pass={}&sealed=1", pass_in(&checked.text()));
    let entered = http(port, Some(&format!("book-0-zod.localhost:{port}")), "POST", "/_ship/check/in/open", &FROM_CHECK, body.as_bytes());
    assert_eq!(entered.status, 200, "{}", hide(&entered.text()));
    let set = entered.header("set-cookie").unwrap();
    assert!(set.starts_with("__Host-ship_page="), "the cookie is __Host-ship_page behind TLS");
    assert_eq!(set.split_once("; ").unwrap().1, "Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict; Secure");
}

#[test]
fn an_app_with_no_address_is_listed_without_a_form() {
    let site = site("no-address");
    // An agent whose address's label would begin `xn--` (named `xn--book`, or `xn-`, whose label
    // is `xn--0-zod`) is listed with a sentence and no form of any kind, and has no address.
    let book = site.rt.add_module(&wasm("guestbook")).unwrap();
    for agent in ["xn--book", "xn-"] {
        site.rt.install("~zod", agent, &book, &book_manifest()).unwrap();
    }
    let home = site.home();
    let html = home.text();
    for agent in ["xn--book", "xn-"] {
        let row = format!("<li>{agent} <span class=\"error\">Its address would begin with xn--, which a host name keeps for other uses, so its page has no address of its own.</span></li>");
        assert!(html.contains(&row), "{agent}: {}", hide(&html));
        let label = format!("{agent}-0-zod");
        assert!(!html.contains(&label) && !html.contains(&format!("/pages/{agent}/end")), "{agent}: {}", hide(&html));
        assert!(!home.header("content-security-policy").unwrap().contains(&label));
        assert_eq!(site.at(&label, "GET", "/", &[], b"").status, 404, "{agent}");
        assert!(site.rt.page_codes("~zod", site.device, &[agent.to_string()]).unwrap()[0].is_none(), "no code for {agent}");
    }
    // Every form the ship's page offers is for a label that does not begin `xn--`.
    for form in html.split("action=\"").skip(1) {
        assert!(!form.starts_with("http://xn--"), "a form for a label beginning xn--");
    }
    // An app whose whole host name would pass 253 bytes under the server's suffix has none: not
    // listed, no code, and its address names nothing.
    let suffix = format!(".{}.{}.{}.{}", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(61));
    let long = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(suffix.clone()), ..ServerConfig::default() }).unwrap();
    let port = long.addr().port();
    let home = http(port, Some(&format!("zod{suffix}:{port}")), "GET", "/", &[("Cookie", &site.ship_cookie())], b"");
    assert_eq!(home.status, 200);
    assert!(!home.text().contains("/_ship/enter") && !home.text().contains("<li>book "), "{}", hide(&home.text()));
    assert_eq!(http(port, Some(&format!("book-0-zod{suffix}:{port}")), "GET", "/", &[], b"").status, 404);
}

#[test]
fn an_app_with_no_address_counts_among_the_64_listed() {
    let site = site("no-address-counted");
    // xn- (no address), then enough z agents to pass the limit: with book and other, the ship's
    // page shows 64 rows, xn- among them with its sentence, and 63 Open forms.
    let book = site.rt.add_module(&wasm("guestbook")).unwrap();
    site.rt.install("~zod", "xn-", &book, &book_manifest()).unwrap();
    let app = site.rt.add_module(&with_section(&wasm("counter"), "ship.page.v1", &small_page("an app"))).unwrap();
    for n in 0..64 {
        site.rt.install("~zod", &format!("z{n:03}"), &app, &counter_manifest()).unwrap();
    }
    let html = site.home().text();
    let apps = html.split("<h2>Apps</h2>").nth(1).unwrap().split("<h2>Signed-in devices</h2>").next().unwrap().to_string();
    assert_eq!(apps.matches("<li>").count(), 64);
    assert!(apps.contains("<li>xn- <span class=\"error\">Its address would begin with xn--, which a host name keeps for other uses, so its page has no address of its own.</span></li>"));
    assert_eq!(apps.matches("/_ship/enter\"").count(), 63);
    assert!(apps.contains("<li>z060 ") && !apps.contains("<li>z061 "), "the 64 are book, other, xn- and z000 to z060");
}

#[test]
fn a_code_opens_one_agents_page_once() {
    let site = site("codes");
    let back = format!("<a href=\"{}/\">Back to ~zod</a>", site.origin("zod"));
    let refused = |answer: &Answer| {
        assert_eq!((answer.status, answer.header("content-type")), (403, Some("text/html; charset=utf-8")), "{}", hide(&answer.text()));
        assert!(answer.text().contains(&back), "{}", hide(&answer.text()));
        assert!(cookie_token(answer).is_none());
    };
    let checked = |answer: &Answer| {
        assert_eq!(answer.status, 200, "{}", hide(&answer.text()));
        assert!(cookie_token(answer).is_none() && answer.text().contains("name=\"pass\""), "{}", hide(&answer.text()));
    };
    // Used once, then not again.
    let code = site.code("book");
    checked(&site.enter("book", &code));
    refused(&site.enter("book", &code));
    // A code for one agent does not open another's, and is used up by trying.
    let code = site.code("book");
    refused(&site.enter("other", &code));
    refused(&site.enter("book", &code));
    // Nor another ship's: presented to another ship it is refused, and stays good where it was
    // made, once.
    let code = site.code("book");
    let nec = http(site.port, Some(&site.host("book-0-nec")), "POST", "/_ship/enter", &FROM_SHIP, format!("code={code}").as_bytes());
    assert_eq!(nec.status, 403);
    assert!(nec.text().contains(&format!("<a href=\"{}/\">Back to ~nec</a>", site.origin("nec"))), "{}", hide(&nec.text()));
    assert!(site.rt.page_sessions("~nec").unwrap().is_empty());
    checked(&site.enter("book", &code));
    refused(&site.enter("book", &code));
    // Out of time.
    let codes: Vec<String> = site.rt.page_codes_for("~zod", site.device, &["book".to_string()], Duration::from_millis(1)).unwrap().into_iter().flatten().collect();
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(20) {
        std::thread::sleep(Duration::from_millis(5));
    }
    refused(&site.enter("book", &codes[0]));
    // Its device signed out between the code's making and its use.
    let signin = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, second) = site.rt.sign_in_once("~zod", &signin, "second").unwrap();
    let codes = issued(&site.rt, "~zod", second.id, &["book"]);
    assert!(site.rt.revoke_device("~zod", second.id).unwrap());
    refused(&site.enter("book", &codes[0]));
    // Not a code at all.
    for wrong in ["", "zz", &"A".repeat(32), &"0".repeat(31), &"0".repeat(33), "0123456789abcdef0123456789abcde%"] {
        refused(&site.enter("book", wrong));
    }
    // None of that opened a session: a good code makes a pass, and only the pass opens the page.
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
}

#[test]
fn opening_a_page_takes_a_good_code_and_nothing_else() {
    let site = site("enter-headers");
    let ship = site.origin("zod");
    let other = site.origin("other-0-zod");
    let form = ("Content-Type", "application/x-www-form-urlencoded");
    let page_cookie = format!("ship_page={}", site.open("other"));
    let ship_cookie = site.ship_cookie();
    // Whatever a browser says of where the form came from, in either world, or nothing: a good
    // code opens the page. Nor do cookies of either kind change anything.
    let worlds: Vec<Vec<(&str, &str)>> = vec![
        vec![("Sec-Fetch-Site", "cross-site"), ("Origin", "null"), form],
        vec![("Sec-Fetch-Site", "same-site"), ("Origin", ship.as_str()), form],
        vec![("Sec-Fetch-Site", "same-site"), ("Origin", "null"), form],
        vec![form],
        vec![("Sec-Fetch-Site", "same-origin"), form],
        vec![("Sec-Fetch-Site", "none"), form],
        vec![("Origin", "http://evil.example"), ("Referer", "http://evil.example/"), form],
        vec![("Sec-Fetch-Site", "same-site"), ("Origin", other.as_str()), form],
        vec![("Cookie", page_cookie.as_str()), form],
        vec![("Cookie", ship_cookie.as_str()), form],
    ];
    for (case, headers) in worlds.iter().enumerate() {
        let answer = site.at("book-0-zod", "POST", "/_ship/enter", headers, format!("code={}", site.code("book")).as_bytes());
        assert_eq!(answer.status, 200, "world {case}");
        assert!(cookie_token(&answer).is_none(), "world {case}: no cookie yet");
        assert!(cookie_token(&site.send_open("book", &format!("pass={}&sealed=1", pass_in(&answer.text())))).is_some(), "world {case}: the pass opens it");
    }
    // The same headers with a code that is not good: refused, in every one.
    for (case, headers) in worlds.iter().enumerate() {
        assert_eq!(site.at("book-0-zod", "POST", "/_ship/enter", headers, b"code=00000000000000000000000000000000").status, 403, "world {case}");
    }
    // A form holding the code and nothing else, sent as a form; nothing else is taken.
    let code = site.code("book");
    for (case, headers, body) in [
        ("not a form", vec![("Sec-Fetch-Site", "cross-site")], format!("code={code}")),
        ("plain text", vec![("Content-Type", "text/plain")], format!("code={code}")),
        ("JSON", vec![("Content-Type", "application/json")], format!("{{\"code\": \"{code}\"}}")),
        ("a field after", vec![form], format!("code={code}&x=1")),
        ("a field before", vec![form], format!("x=1&code={code}")),
        ("no name", vec![form], code.clone()),
        ("a capital", vec![form], format!("Code={code}")),
    ] {
        assert_eq!(site.at("book-0-zod", "POST", "/_ship/enter", &headers, body.as_bytes()).status, 403, "{case}");
    }
    // A good code spelled otherwise than the ship's own page spells it: a percent-encoded name,
    // or a percent-encoded digit. Each is refused before it is read as a code, so that same code,
    // fresh, then opens the page in its literal spelling.
    for case in ["an encoded name", "an encoded digit"] {
        let code = site.code("book");
        let spelled = if case == "an encoded name" { format!("%63ode={code}") } else { format!("code=%{:02x}{}", code.as_bytes()[0], &code[1..]) };
        assert_eq!(site.at("book-0-zod", "POST", "/_ship/enter", &[form], spelled.as_bytes()).status, 403, "{case}");
        assert_eq!(site.enter("book", &code).status, 200, "{case}: the same code in its literal spelling");
    }
    // A token is no credential here, whatever else the request holds.
    let bearer = format!("Bearer {}", site.token);
    let mut with_token = FROM_SHIP.to_vec();
    with_token.push(("Authorization", &bearer));
    assert_eq!(site.at("book-0-zod", "POST", "/_ship/enter", &with_token, format!("code={code}").as_bytes()).status, 401);
    // None of those was looked at as a code, so it still opens the page.
    assert_eq!(site.enter("book", &code).status, 200);
    let answer = site.at("book-0-zod", "GET", "/_ship/enter", &[], b"");
    assert_eq!((answer.status, answer.header("allow")), (405, Some("POST")));
}

#[test]
fn a_page_session_reaches_only_its_own_agent() {
    let site = site("own-agent");
    let token = site.open("book");
    // Its own agent's door and logs, as the owner: `visits` is open to nobody but the owner.
    let signed = site.call("book", &token, "/_ship/api/guestbook/Sign", r#"{"signature": {"name": "through the page"}}"#);
    assert_eq!((signed.status, signed.header("content-type")), (200, Some("application/json")), "{}", hide(&signed.text()));
    let visited = site.call("book", &token, "/_ship/api/visits/Visit", r#"{"who": "the page"}"#);
    assert_eq!(visited.status, 200, "{}", hide(&visited.text()));
    let entries = site.page("book", &token, "GET", "/_ship/api/guestbook/log/entries", &[], b"");
    assert_eq!(entries.status, 200, "{}", hide(&entries.text()));
    let json: serde_json::Value = serde_json::from_slice(&entries.body).unwrap();
    assert_eq!(json["entries"][0]["value"]["name"], "through the page");
    let checkpoint = site.page("book", &token, "GET", "/_ship/api/guestbook/log/checkpoint", &[], b"");
    assert_eq!((checkpoint.status, checkpoint.text()), (200, "null".to_string()));
    // What it did went to its own agent only.
    let others = site.rt.call_method("~zod", "other", "guestbook", "Lookup", b"{}", runtime::api::Encoding::Json).unwrap();
    assert!(matches!(others, runtime::api::Called::Reply(body) if !String::from_utf8_lossy(&body).contains("through the page")));
    // The ship's own routes are not here: a GET of their addresses is the page's own index.
    for path in ["/devices", "/key", "/signin", "/logs/book/guestbook/entries", "/logs/book/guestbook/head", "/agents/book/api", "/agents/other/api", "/files/kept", "/agents/book/files", "/ships/zod/devices", "/pages/book/end"] {
        let answer = site.page("book", &token, "GET", path, &[], b"");
        assert_eq!((answer.status, &answer.body), (200, &index_html()), "{path}");
    }
    // Nor for anything else: not one of them runs.
    let devices = site.rt.devices("~zod").unwrap().len();
    let origin = site.origin("book-0-zod");
    let own = [("Sec-Fetch-Site", "same-origin"), ("Origin", origin.as_str())];
    for path in ["/signout", "/agents/book/command", "/devices/1/revoke", "/ask/nec/book/guestbook", "/agents/other/api/guestbook/Sign", "/signin", "/pages/book/end", "/agents/book/files/uploads"] {
        let answer = site.page("book", &token, "POST", path, &own, b"{}");
        assert_eq!((answer.status, answer.header("allow")), (405, Some("GET")), "{path}");
    }
    assert_eq!(site.rt.devices("~zod").unwrap().len(), devices);
    assert_eq!(site.page("book", &token, "DELETE", "/devices/1", &own, b"").status, 405);
    // There is no way to name another agent: under /_ship/ only this agent's door and logs.
    for path in ["/_ship/agents/other/api/guestbook/Sign", "/_ship/api/guestbook", "/_ship/api", "/_ship/devices", "/_ship"] {
        assert_eq!(site.page("book", &token, "POST", path, &own, b"{}").status, 404, "{path}");
    }
    // The session is not another app's, nor the same app's on another ship of this server.
    assert_eq!(site.page("other", &token, "GET", "/", &[], b"").status, 303);
    assert_eq!(site.call("other", &token, "/_ship/api/guestbook/Lookup", "{}").status, 401);
    let nec = format!("ship_page={token}");
    assert_eq!(http(site.port, Some(&site.host("book-0-nec")), "GET", "/", &[("Cookie", &nec)], b"").status, 303);
    assert_eq!(http(site.port, Some(&site.host("book-0-nec")), "GET", "/_ship/api/guestbook/log/entries", &[("Cookie", &nec)], b"").status, 401);
}

#[test]
fn credentials_of_the_wrong_kind_are_refused_where_they_do_not_belong() {
    let site = site("wrong-kind");
    let token = site.open("book");
    let bearer = format!("Bearer {}", site.token);
    let origin = site.origin("book-0-zod");
    let json = [("Sec-Fetch-Site", "same-origin"), ("Origin", origin.as_str()), ("Content-Type", "application/json")];
    // A device's token at an app's address: refused, in a header, and in the ship's cookie.
    assert_eq!(site.at("book-0-zod", "GET", "/", &[("Authorization", &bearer)], b"").status, 401);
    let mut both = json.to_vec();
    both.push(("Authorization", &bearer));
    assert_eq!(site.page("book", &token, "POST", "/_ship/api/guestbook/Lookup", &both, b"{}").status, 401);
    assert_eq!(site.page("book", &token, "GET", "/", &[("Authorization", "Bearer ")], b"").status, 401);
    let ship_cookie = site.ship_cookie();
    let answer = site.at("book-0-zod", "GET", "/", &[("Cookie", &ship_cookie)], b"");
    assert_eq!((answer.status, answer.header("location").map(str::to_string)), (303, Some(format!("{}/", site.origin("zod")))));
    let mut cookie_json = json.to_vec();
    cookie_json.push(("Cookie", &ship_cookie));
    assert_eq!(site.at("book-0-zod", "POST", "/_ship/api/guestbook/Lookup", &cookie_json, b"{}").status, 401);
    // A page session at the ship's own address, by host and by path: not signed in.
    let page_cookie = format!("ship_page={token}");
    let answer = site.at("zod", "GET", "/", &[("Cookie", &page_cookie)], b"");
    assert_eq!((answer.status, answer.header("location")), (303, Some("/signin")));
    assert_eq!(site.at("zod", "GET", "/devices", &[("Cookie", &page_cookie)], b"").status, 401);
    assert_eq!(site.at("zod", "POST", "/signout", &[("Cookie", &page_cookie), ("Sec-Fetch-Site", "same-origin")], b"").status, 401);
    assert_eq!(site.at("zod", "POST", "/agents/book/api/guestbook/Lookup", &[("Cookie", &page_cookie), ("Sec-Fetch-Site", "same-origin"), ("Content-Type", "application/json")], b"{}").status, 401);
    assert_eq!(http(site.port, Some(&format!("127.0.0.1:{}", site.port)), "GET", "/ships/zod/devices", &[("Cookie", &page_cookie)], b"").status, 401);
    assert_eq!(site.rt.devices("~zod").unwrap().len(), 1);
    // And at another app's address.
    assert_eq!(site.page("other", &token, "GET", "/", &[], b"").status, 303);
    // The ship's cookie beside the page's does not get in the way: the page's decides.
    let both = format!("ship_token={}; ship_page={token}", site.token);
    assert_eq!(site.at("book-0-zod", "GET", "/", &[("Cookie", &both)], b"").status, 200);
}

#[test]
fn a_request_at_an_app_address_other_than_get_must_come_from_its_own_page() {
    let site = site("own-page");
    let token = site.open("book");
    let origin = site.origin("book-0-zod");
    let ship = site.origin("zod");
    let other = site.origin("other-0-zod");
    let kind = ("Content-Type", "application/json");
    let call = |headers: &[(&str, &str)]| {
        let mut all = vec![kind];
        all.extend_from_slice(headers);
        site.page("book", &token, "POST", "/_ship/api/guestbook/Lookup", &all, b"{}").status
    };
    for headers in [
        vec![],
        vec![("Sec-Fetch-Site", "same-site")],
        vec![("Sec-Fetch-Site", "cross-site")],
        vec![("Sec-Fetch-Site", "none")],
        vec![("Origin", ship.as_str())],
        vec![("Origin", other.as_str())],
        vec![("Origin", "null")],
        vec![("Sec-Fetch-Site", "same-site"), ("Origin", origin.as_str())],
    ] {
        assert_eq!(call(&headers), 403, "{headers:?}");
    }
    // The whole origin is compared with the app's own: scheme, host and port.
    let (https, port_off, no_port, longer) = (format!("https://book-0-zod.localhost:{}", site.port), format!("{origin}1"), "http://book-0-zod.localhost".to_string(), format!("{origin}/"));
    for wrong in [&https, &port_off, &no_port, &longer, &format!("http://book-0-zod.localhost.:{}", site.port)] {
        assert_eq!(call(&[("Origin", wrong.as_str())]), 403, "{wrong}");
    }
    assert_eq!(call(&[("Sec-Fetch-Site", "same-origin")]), 200);
    assert_eq!(call(&[("Origin", origin.as_str())]), 200);
    assert_eq!(call(&[("Origin", origin.to_ascii_uppercase().as_str())]), 200);
    // An absent port is the scheme's default: the same origin spelled with or without `:80` is
    // the app's own, and another port or scheme is not.
    let at_80 = |host: &str, origin: &str| {
        let cookie = format!("ship_page={token}");
        http(site.port, Some(host), "POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Origin", origin), kind], b"{}").status
    };
    assert_eq!(at_80("book-0-zod.localhost:80", "http://book-0-zod.localhost"), 200);
    assert_eq!(at_80("book-0-zod.localhost", "http://book-0-zod.localhost:80"), 200);
    assert_eq!(at_80("book-0-zod.localhost", "http://book-0-zod.localhost"), 200);
    assert_eq!(at_80("book-0-zod.localhost:80", "http://book-0-zod.localhost:81"), 403);
    assert_eq!(at_80("book-0-zod.localhost:80", "https://book-0-zod.localhost"), 403);
    assert_eq!(at_80("book-0-zod.localhost", "https://book-0-zod.localhost:80"), 403);
    // Behind TLS the app's own origin is `https`: an `http` one with the same host and port is
    // refused, and the `https` one taken.
    let secure = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), secure_cookies: true, ..ServerConfig::default() }).unwrap();
    let port = secure.addr().port();
    let codes = issued(&site.rt, "~zod", site.device, &["book"]);
    let at = |method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| http(port, Some(&format!("book-0-zod.localhost:{port}")), method, path, headers, body);
    let locked = open_at(port, &format!("book-0-zod.localhost:{port}"), &pass_in(&at("POST", "/_ship/enter", &FROM_SHIP, format!("code={}", codes[0]).as_bytes()).text())).unwrap();
    let cookie = format!("__Host-ship_page={locked}");
    for (scheme, status) in [("http", 403), ("https", 200)] {
        let origin = format!("{scheme}://book-0-zod.localhost:{port}");
        assert_eq!(at("POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Origin", &origin), kind], b"{}").status, status, "{scheme}");
    }
    // And there an absent port is 443.
    let at_443 = |host: &str, origin: &str| http(port, Some(host), "POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Origin", origin), kind], b"{}").status;
    assert_eq!(at_443("book-0-zod.localhost:443", "https://book-0-zod.localhost"), 200);
    assert_eq!(at_443("book-0-zod.localhost", "https://book-0-zod.localhost:443"), 200);
    assert_eq!(at_443("book-0-zod.localhost:443", "https://book-0-zod.localhost:80"), 403);
    assert_eq!(at_443("book-0-zod.localhost:443", "http://book-0-zod.localhost"), 403);
    // Leaving too; and a GET needs nothing.
    assert_eq!(site.page("book", &token, "POST", "/_ship/leave", &[("Sec-Fetch-Site", "cross-site")], b"").status, 403);
    assert_eq!(site.page("book", &token, "GET", "/_ship/api/guestbook/log/entries", &[("Sec-Fetch-Site", "cross-site")], b"").status, 200);
    assert_eq!(site.page("book", &token, "GET", "/", &[], b"").status, 200);
}

#[test]
fn every_answer_at_an_app_address_keeps_the_page_to_itself() {
    let site = site("policy");
    let token = site.open("book");
    let page_headers_with = |answer: &Answer, policy: &str, allowlist: &str, what: &str| {
        assert_eq!(answer.header("content-security-policy"), Some(policy), "{what}");
        assert_eq!(answer.header("cross-origin-opener-policy"), Some("same-origin"), "{what}");
        assert_eq!(answer.header("referrer-policy"), Some("no-referrer"), "{what}");
        assert_eq!(answer.header("x-content-type-options"), Some("nosniff"), "{what}");
        assert_eq!(answer.header("cache-control"), Some("no-store"), "{what}");
        assert_eq!(answer.headers.iter().filter(|(name, _)| name == "content-security-policy").count(), 1, "{what}");
        // Exactly one allowlist on every answer there, whatever its policy: the answer's own, for
        // the check page and the refused page, and the page's on every other.
        let allowlists: Vec<&str> = answer.headers.iter().filter(|(name, _)| name == "connection-allowlist").map(|(_, value)| value.as_str()).collect();
        assert_eq!(allowlists, [allowlist], "{what}");
    };
    let page_headers = |answer: &Answer, policy: &str, what: &str| page_headers_with(answer, policy, PAGE_ALLOWLIST, what);
    let types: HashMap<&str, &str> = [("app.js", "text/javascript; charset=utf-8"), ("index.html", "text/html; charset=utf-8"), ("lib/guestbook.js", "text/javascript; charset=utf-8"), ("lib/ship.js", "text/javascript; charset=utf-8"), ("style.css", "text/css; charset=utf-8")].into();
    for (path, body) in page_files() {
        let answer = site.page("book", &token, "GET", &format!("/{path}"), &[], b"");
        assert_eq!((answer.status, answer.header("content-type"), &answer.body), (200, Some(types[path.as_str()]), &body), "{path}");
        page_headers(&answer, PAGE_POLICY, &path);
    }
    page_headers(&site.page("book", &token, "GET", "/a/route", &[], b""), PAGE_POLICY, "the index for a route");
    page_headers(&site.page("book", &token, "GET", "/missing.png", &[], b""), PAGE_POLICY, "a file that is not there");
    page_headers(&site.at("book-0-zod", "GET", "/", &[], b""), PAGE_POLICY, "a page with no session");
    page_headers(&site.at("book-0-zod", "POST", "/_ship/api/guestbook/Lookup", &[], b"{}"), PAGE_POLICY, "a call with no session");
    page_headers(&site.call("book", &token, "/_ship/api/guestbook/Lookup", "{}"), APP_API_POLICY, "a call");
    page_headers(&site.page("book", &token, "GET", "/_ship/api/guestbook/log/entries", &[], b""), APP_API_POLICY, "a log");
    page_headers(&site.page("book", &token, "POST", "/_ship/api/guestbook/Lookup", &[("Sec-Fetch-Site", "same-origin")], b"{}"), APP_API_POLICY, "a call that is not JSON");
    // A refusal the server makes because the head itself breaks its limits (here, too many
    // fields) is made before the host is looked at: the server's fixed words, and no page
    // headers, even at an app's address.
    let many: Vec<(String, String)> = (0..100).map(|n| (format!("X-Field-{n}"), "1".to_string())).collect();
    let many: Vec<(&str, &str)> = many.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let crowded = site.at("book-0-zod", "GET", "/", &many, b"");
    assert_eq!((crowded.status, crowded.text().as_str(), crowded.header("content-security-policy")), (400, "a header is malformed", None));
    // A refusal made later, before the request was routed, once its host is known to be an app's.
    let early = site.at("book-0-zod", "POST", "/_ship/api/guestbook/Lookup", &[("Transfer-Encoding", "chunked")], b"");
    assert_eq!(early.status, 501);
    page_headers(&early, PAGE_POLICY, "a body not sent with a length");
    // The ship's own address keeps its own headers for the same refusal.
    let ship = site.at("zod", "POST", "/agents/book/api/guestbook/Lookup", &[("Transfer-Encoding", "chunked")], b"");
    assert_eq!((ship.status, ship.header("content-security-policy"), ship.header("cross-origin-opener-policy"), ship.header("connection-allowlist")), (501, None, None, None));
    // Nor does anything at the ship's own address carry the allowlist: its page, signed in or not.
    for answer in [site.home(), site.at("zod", "GET", "/", &[], b""), site.at("zod", "GET", "/signin", &[], b"")] {
        assert_eq!(answer.header("connection-allowlist"), None, "{}", answer.status);
    }
    // No service worker: after the Authorization check, any request saying it is for one is
    // refused, whatever its path.
    for path in ["/app.js", "/sw.js", "/", "/_ship/api/guestbook/Lookup"] {
        let answer = site.page("book", &token, "GET", path, &[("Service-Worker", "script")], b"");
        assert_eq!(answer.status, 403, "{path}");
        page_headers(&answer, PAGE_POLICY, "a service worker's script");
    }
    assert_eq!(site.page("book", &token, "GET", "/sw.js", &[("Service-Worker", "script"), ("Authorization", "Bearer x")], b"").status, 401);
    let (app, ship) = (site.origin("book-0-zod"), site.origin("zod"));
    let checked = site.enter("book", &site.code("book"));
    page_headers_with(&checked, &check_policy(&app), &check_allowlist(&app, &ship), "the check page a good code arrives at");
    page_headers(&site.send_open("book", &format!("pass={}&sealed=1", pass_in(&checked.text()))), PAGE_POLICY, "the page a good pass arrives at");
    page_headers_with(&site.enter("book", "0123"), APP_WORDS_POLICY, &refused_allowlist(&ship), "a refused code");
    page_headers_with(&site.send_open("book", &format!("pass={}&sealed=1", "0".repeat(32))), APP_WORDS_POLICY, &refused_allowlist(&ship), "a refused pass");
    page_headers(&site.at("book-0-zod", "POST", "/_ship/check/in/open", &FROM_SHIP, b""), PAGE_POLICY, "a pass sent from elsewhere");
    // The check page's five fixed answers.
    for (path, policy) in [("/_ship/check/in/check.js", APP_API_POLICY), ("/_ship/check/in/fetch", APP_API_POLICY), ("/_ship/check/out/fetch", APP_API_POLICY), ("/_ship/check/in/frame", CHECK_FRAME_POLICY), ("/_ship/check/out/frame", CHECK_FRAME_POLICY)] {
        let answer = site.at("book-0-zod", "GET", path, &[], b"");
        assert_eq!(answer.status, 200, "{path}");
        page_headers(&answer, policy, path);
        assert_eq!(page_headers_count(&answer), 1, "{path}");
    }
    // A refusal before routing, at the check page's address, with the page's list.
    let early = site.at("book-0-zod", "POST", "/_ship/check/in/open", &[("Transfer-Encoding", "chunked")], b"");
    assert_eq!(early.status, 501);
    page_headers(&early, PAGE_POLICY, "a refusal before routing at the check page's address");
}

/// How many `Connection-Allowlist` fields an answer carries.
fn page_headers_count(answer: &Answer) -> usize {
    answer.headers.iter().filter(|(name, _)| name == "connection-allowlist").count()
}

#[test]
fn nothing_an_app_supplies_is_served_at_the_ships_own_origin() {
    let site = site("ship-origin");
    let cookie = site.ship_cookie();
    let by_path = format!("127.0.0.1:{}", site.port);
    for (path, body) in page_files() {
        for (host, at) in [(site.host("zod"), format!("/{path}")), (by_path.clone(), format!("/ships/zod/{path}"))] {
            let answer = http(site.port, Some(&host), "GET", &at, &[("Cookie", &cookie)], b"");
            assert_eq!(answer.status, 404, "{host}{at}");
            assert_ne!(answer.body, body, "{host}{at}");
        }
    }
    // Nor the routes of an app's address: at the ship's they are no route at all.
    for (method, path) in [("POST", "/_ship/enter"), ("POST", "/_ship/leave"), ("POST", "/_ship/api/guestbook/Lookup"), ("GET", "/_ship/api/guestbook/log/entries")] {
        let answer = site.at("zod", method, path, &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin"), ("Content-Type", "application/json")], b"{}");
        assert_eq!(answer.status, 404, "{method} {path}");
    }
    // The ship's own page holds nothing of an app's page.
    let html = site.home().text();
    assert!(!html.contains("Sign the book") && !html.contains("app.js"), "{}", hide(&html));
}

#[test]
fn where_a_request_is_sent_is_built_from_checked_names() {
    let site = site("checked");
    let port = site.port;
    // An odd spelling of the host: what comes back is the name the server built.
    let odd = "BOOK-0-Zod.LOCALHOST:00080";
    let answer = http(port, Some(odd), "GET", "/somewhere", &[], b"");
    assert_eq!(answer.header("location"), Some("http://zod.localhost:80/"));
    let refused = http(port, Some(odd), "POST", "/_ship/enter", &FROM_SHIP, b"code=0123");
    assert!(refused.text().contains("<a href=\"http://zod.localhost:80/\">Back to ~zod</a>"), "{}", hide(&refused.text()));
    assert!(!refused.text().to_lowercase().contains("book-0-zod.localhost:000"), "{}", hide(&refused.text()));
    let home = http(port, Some(&format!("ZOD.LocalHost:{port}")), "GET", "/", &[("Cookie", &site.ship_cookie())], b"");
    assert!(home.text().contains(&format!("action=\"http://book-0-zod.localhost:{port}/_ship/enter\"")), "{}", hide(&home.text()));
    // No answer carries anything of the request's host as it was written: the check page's policy
    // and allowlist, and the refused page's allowlist, are built from the checked names too.
    let code = site.code("book");
    let checked = http(port, Some(odd), "POST", "/_ship/enter", &FROM_SHIP, format!("code={code}").as_bytes());
    assert_eq!(checked.status, 200);
    assert_eq!(checked.header("content-security-policy").map(str::to_string), Some(check_policy("http://book-0-zod.localhost:80")));
    assert_eq!(checked.header("connection-allowlist").map(str::to_string), Some(check_allowlist("http://book-0-zod.localhost:80", "http://zod.localhost:80")));
    assert_eq!(refused.header("connection-allowlist").map(str::to_string), Some(refused_allowlist("http://zod.localhost:80")));
    let body = format!("pass={}&sealed=1", pass_in(&checked.text()));
    let entered = http(port, Some(odd), "POST", "/_ship/check/in/open", &FROM_CHECK, body.as_bytes());
    assert_eq!(entered.status, 200);
    // Only what carries an address is looked at: the redirect, the policy, the allowlist, and the
    // cookie's attributes (never its value, a random token that could hold those digits by chance;
    // nor the check page's body, which holds a random pass).
    let written = "00080";
    for answer in [&answer, &refused, &home, &checked, &entered] {
        let mut addressed: Vec<(&str, &str)> = ["location", "content-security-policy", "connection-allowlist"].iter().filter_map(|name| answer.header(name).map(|value| (*name, value))).collect();
        addressed.extend(set_cookies(answer).into_iter().map(|set| ("set-cookie attributes", set.split_once(';').map_or("", |(_, attributes)| attributes))));
        for (name, value) in addressed {
            assert!(!value.contains("BOOK") && !value.contains("Zod") && !value.contains(written), "{name}");
        }
    }
    // The cookie names no domain: it goes back to the app's address alone.
    let attributes = entered.header("set-cookie").unwrap().split_once(';').map_or("", |(_, attributes)| attributes).to_lowercase();
    assert!(!attributes.contains("domain"), "the cookie names a domain");
}

#[test]
fn with_no_suffix_there_are_no_pages_and_the_server_is_as_before() {
    let site = site_with("no-suffix", fast(), ServerConfig::default());
    let port = site.port;
    let cookie = site.ship_cookie();
    // An app's host is no app's: no ship is named by host, so the path decides, as before.
    let answer = http(port, Some(&format!("book-0-zod.localhost:{port}")), "GET", "/", &[], b"");
    assert_eq!((answer.status, answer.text()), (404, "not found".to_string()));
    assert_eq!(answer.header("content-security-policy"), None);
    let answer = http(port, Some(&format!("book-0-zod.localhost:{port}")), "GET", "/ships/zod/", &[("Cookie", &cookie)], b"");
    assert_eq!(answer.status, 200);
    // The ship's own page lists no apps, has the policy it always had, and makes no codes.
    assert!(!answer.text().contains("Apps"), "{}", hide(&answer.text()));
    assert_eq!(answer.header("content-security-policy"), Some(SHIP_PAGE_POLICY));
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 0);
    // The ship's cookie is read from the first `Cookie` field alone, as at the base: a good one
    // in a second field, behind an unrelated first, signs nothing in.
    let devices = |fields: &[(&str, &str)]| http(port, Some(&format!("127.0.0.1:{port}")), "GET", "/ships/zod/devices", fields, b"").status;
    assert_eq!(devices(&[("Cookie", "theme=dark"), ("Cookie", &cookie)]), 401);
    assert_eq!(devices(&[("Cookie", &cookie), ("Cookie", "theme=dark")]), 200);
    // No route of pages answers.
    let own = [("Cookie", cookie.as_str()), ("Sec-Fetch-Site", "same-origin")];
    for (method, path) in [("POST", "/ships/zod/pages/book/end"), ("GET", "/ships/zod/pages/book/end"), ("POST", "/ships/zod/_ship/enter")] {
        let answer = http(port, Some(&format!("127.0.0.1:{port}")), method, path, &own, b"");
        assert!((answer.status, answer.text().as_str(), answer.header("allow")) == (404, "not found", None), "{method} {path}: {} {}", answer.status, hide(&answer.text()));
    }
    // A suffix that is not a plain host name gives no pages either, and is read as before.
    let odd = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(".local_host".into()), ..ServerConfig::default() }).unwrap();
    let port = odd.addr().port();
    let answer = http(port, Some(&format!("book--zod.local_host:{port}")), "GET", "/", &[], b"");
    assert_eq!((answer.status, answer.header("location")), (303, Some("/signin")));
    let home = http(port, Some(&format!("zod.local_host:{port}")), "GET", "/", &[("Cookie", &cookie)], b"");
    assert_eq!((home.status, home.header("content-security-policy")), (200, Some(SHIP_PAGE_POLICY)));
    assert!(!home.text().contains("Apps"));
    // With pages, a ship reached by its path lists none either: its forms could not come from
    // the same site as the apps' addresses.
    let pages = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() }).unwrap();
    let port = pages.addr().port();
    let home = http(port, Some(&format!("127.0.0.1:{port}")), "GET", "/ships/zod/", &[("Cookie", &cookie)], b"");
    assert_eq!((home.status, home.header("content-security-policy")), (200, Some(SHIP_PAGE_POLICY)));
    assert!(!home.text().contains("Apps"));
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 0);
    // With pages and without TLS the ship's cookie is still read from the first field alone,
    // by path and by host.
    let first_only = |host: String, path: &str| http(port, Some(&host), "GET", path, &[("Cookie", "theme=dark"), ("Cookie", &cookie)], b"").status;
    assert_eq!(first_only(format!("127.0.0.1:{port}"), "/ships/zod/devices"), 401);
    assert_eq!(first_only(format!("zod.localhost:{port}"), "/devices"), 401);
}

#[test]
fn sessions_end_with_their_device_on_leaving_and_with_their_page() {
    let site = site("lifecycle");
    let origin = site.origin("book-0-zod");
    let own = [("Sec-Fetch-Site", "same-origin"), ("Origin", origin.as_str())];
    // Leaving ends that session alone, and clears the cookie.
    let (book, other) = (site.open("book"), site.open("other"));
    let left = site.page("book", &book, "POST", "/_ship/leave", &own, b"");
    assert_eq!(left.status, 204);
    assert!(left.header("set-cookie") == Some("ship_page=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"), "leaving clears the page's cookie");
    assert_eq!(site.page("book", &book, "GET", "/", &[], b"").status, 303);
    assert_eq!(site.page("other", &other, "GET", "/", &[], b"").status, 200);
    // The owner ends one app's sessions from the ship's own page.
    let again = site.open("book");
    let cookie = site.ship_cookie();
    let ended = site.at("zod", "POST", "/pages/book/end", &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin")], b"");
    assert_eq!((ended.status, ended.header("location")), (200, None));
    assert!(ended.text().contains("<p>The sessions of book&#39;s page were ended, on every device.</p>") && ended.text().contains("Signed-in devices"), "the ship's page saying so");
    assert_eq!(site.page("book", &again, "GET", "/", &[], b"").status, 303);
    assert_eq!(site.page("other", &other, "GET", "/", &[], b"").status, 200);
    assert_eq!(site.at("zod", "POST", "/pages/book/end", &[("Cookie", &cookie)], b"").status, 403);
    assert_eq!(site.at("zod", "POST", "/pages/book/end", &[("Authorization", &format!("Bearer {}", site.token))], b"").status, 204);
    assert_eq!(site.at("zod", "POST", "/pages/Book/end", &[("Authorization", &format!("Bearer {}", site.token))], b"").status, 400);
    let wrong = site.at("zod", "GET", "/pages/book/end", &[("Cookie", &cookie)], b"");
    assert_eq!((wrong.status, wrong.header("allow")), (405, Some("POST")));
    // Signing the device out ends every session made from its codes.
    let book = site.open("book");
    assert_eq!(site.at("zod", "POST", "/signout", &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin")], b"").status, 303);
    assert_eq!(site.page("book", &book, "GET", "/", &[], b"").status, 303);
    assert_eq!(site.page("other", &other, "GET", "/", &[], b"").status, 303);
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 0);
    // A new module with a page keeps the session; its page is the new one.
    let signin = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, device) = site.rt.sign_in_once("~zod", &signin, "again").unwrap();
    let codes = issued(&site.rt, "~zod", device.id, &["book"]);
    let book = session_of(&site.rt, "~zod", "book", &codes[0]);
    let new = site.rt.add_module(&with_section(&wasm("counter"), "ship.page.v1", &small_page("<p>a new page</p>"))).unwrap();
    site.rt.install("~zod", "book", &new, &counter_manifest()).unwrap();
    let answer = site.page("book", &book, "GET", "/", &[], b"");
    assert_eq!((answer.status, answer.text()), (200, "<p>a new page</p>".to_string()));
    // One without a page ends it, and the app is no longer listed.
    let plain = site.rt.add_module(&wasm("counter")).unwrap();
    site.rt.install("~zod", "book", &plain, &counter_manifest()).unwrap();
    assert_eq!(site.page("book", &book, "GET", "/", &[], b"").status, 303);
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
    assert_eq!(site.rt.page_agents("~zod").unwrap(), ["other"]);
    // Given its page back, the app is listed again, and its old session stays ended.
    let guestbook = site.rt.add_module(&wasm("guestbook")).unwrap();
    site.rt.install("~zod", "book", &guestbook, &book_manifest()).unwrap();
    assert_eq!(site.rt.page_agents("~zod").unwrap(), ["book", "other"]);
    assert_eq!(site.page("book", &book, "GET", "/", &[], b"").status, 303);
}

#[test]
fn codes_waiting_and_sessions_held_are_bounded() {
    // The bounds as the plan states them, written out here so that a change to any shows.
    assert_eq!((runtime::page::MOST_CODES, runtime::page::MOST_SESSIONS, runtime::page::MOST_LISTED), (512, 1024, 64));
    assert_eq!((runtime::page::CACHE_ENTRIES, runtime::page::CACHE_BYTES, runtime::page::CODE_MILLIS, runtime::page::PASS_MILLIS), (8, 32 << 20, 120_000, 600_000));
    let site = site("bounds");
    // 600 codes made: the newest 512 are kept, the oldest dropped.
    let agents = vec!["book".to_string(); 600];
    let codes: Vec<String> = site.rt.page_codes("~zod", site.device, &agents).unwrap().into_iter().flatten().collect();
    assert_eq!(codes.len(), 600);
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 512);
    assert!(site.rt.page_enter("~zod", "book", &codes[87]).unwrap().is_none());
    let pass = site.rt.page_enter("~zod", "book", &codes[88]).unwrap().expect("a pass");
    // A pass waits among the codes, under the same bound.
    assert_eq!(site.rt.page_codes_waiting("~zod").unwrap(), 512);
    assert!(site.rt.page_open("~zod", "book", &pass).unwrap().is_some());
    // 1030 sessions opened (and the one just above): the newest 1024 are kept.
    let mut tokens = Vec::new();
    for _ in 0..1030 {
        let code = issued(&site.rt, "~zod", site.device, &["book"]).remove(0);
        tokens.push(session_of(&site.rt, "~zod", "book", &code));
    }
    assert_eq!(site.rt.page_sessions("~zod").unwrap().len(), 1024);
    assert_eq!(site.rt.page_session("~zod", "book", &tokens[5]).unwrap(), None);
    assert_eq!(site.rt.page_session("~zod", "book", &tokens[6]).unwrap(), Some(site.device));
    // 70 apps with pages and one whose address's label would be 64 bytes, first by name: the ship's
    // own page lists 64, by name, and leaves the long one out before counting.
    let app = site.rt.add_module(&with_section(&wasm("counter"), "ship.page.v1", &small_page("an app"))).unwrap();
    let long = "a".repeat(58);
    site.rt.install("~zod", &long, &app, &counter_manifest()).unwrap();
    assert!(site.rt.page("~zod", &long).unwrap().is_some());
    for n in 0..70 {
        site.rt.install("~zod", &format!("app{n:03}"), &app, &counter_manifest()).unwrap();
    }
    let listed = site.rt.page_agents("~zod").unwrap();
    assert_eq!((listed.len(), listed[0].as_str(), listed[63].as_str()), (64, "app000", "app063"));
    let html = site.home().text();
    assert_eq!(html.matches("/_ship/enter\"").count(), 64);
    assert!(!html.contains(&long), "the long name is shown");
    // Nor is a code made for it, asked directly; nor does its address name an app.
    assert!(site.rt.page_codes("~zod", site.device, &[long.clone()]).unwrap()[0].is_none(), "no code for the long name");
    assert_eq!(site.at(&format!("{long}-0-zod"), "GET", "/", &[], b"").status, 404);
}

/// Whether the ship's own page as signed in shows its devices and the button that signs out.
fn shows_devices(html: &str) -> bool {
    html.contains("<h2>Signed-in devices</h2>") && html.contains("a browser <span class=\"muted\">(this one)</span>") && html.contains("Sign out of this browser")
}

#[test]
fn the_ships_own_page_renders_when_no_code_can_be_made() {
    const CANNOT: &str = "<span class=\"error\">Its page cannot be opened just now.</span>";
    // A full ship at schema 14: filled through its counter until not one more count goes in, then
    // its page loaded until the codes it makes no longer fit. Every load shows the page; once a
    // code cannot be made, each app shows the sentence in place of its form.
    let full = site_with("full-home", Config { max_ship_bytes: 512 << 10, ..fast() }, ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() });
    let mut n = 0;
    for size in [3000, 300, 30, 1] {
        while full.rt.deliver("~zod", "counter", format!("inc k{n:06}{}", "x".repeat(size)).as_bytes()).is_ok() {
            n += 1;
        }
    }
    assert!(n > 10, "{n}");
    let mut seen = None;
    for load in 0..600 {
        let html = full.home().text();
        assert!(shows_devices(&html), "load {load}: {}", hide(&html));
        if html.contains(CANNOT) {
            seen = Some(html);
            break;
        }
    }
    let html = seen.expect("the codes always fit");
    assert_eq!(html.matches(CANNOT).count(), 2, "{}", hide(&html));
    assert!(!html.contains("/_ship/enter") && html.contains("action=\"/pages/book/end\""), "{}", hide(&html));
    // A module whose bytes cannot be read: the same sentence, for each app it serves.
    let other = site("unreadable");
    let hash = other.rt.add_module(&wasm("guestbook")).unwrap();
    fs::remove_file(other._dir.0.join("blobs").join(format!("{hash}.wasm"))).unwrap();
    let html = other.home().text();
    assert!(shows_devices(&html), "{}", hide(&html));
    assert_eq!(html.matches(CANNOT).count(), 2, "{}", hide(&html));
    assert!(!html.contains("/_ship/enter"), "{}", hide(&html));
}

#[test]
fn a_session_is_good_only_while_its_agent_has_a_page() {
    let dir = TempDir::new("reopen");
    let (token, device) = {
        let rt = Runtime::open(&dir.0, fast()).unwrap();
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        rt.install("~zod", "book", &book, &book_manifest()).unwrap();
        let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
        let (_, device) = rt.sign_in_once("~zod", &code, "a browser").unwrap();
        let codes = issued(&rt, "~zod", device.id, &["book"]);
        (session_of(&rt, "~zod", "book", &codes[0]), device.id)
    };
    // Opened again under a limit the page is over: the agent has no page now, so it is not
    // listed, and its session, still held, opens nothing.
    let rt = Arc::new(Runtime::open(&dir.0, Config { max_page_bytes: 1024, ..fast() }).unwrap());
    assert!(rt.page("~zod", "book").unwrap().is_none());
    assert!(rt.page_agents("~zod").unwrap().is_empty());
    assert_eq!(rt.page_session("~zod", "book", &token).unwrap(), Some(device));
    let server = Server::start(rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() }).unwrap();
    let port = server.addr().port();
    let host = format!("book-0-zod.localhost:{port}");
    let cookie = format!("ship_page={token}");
    assert_eq!(http(port, Some(&host), "GET", "/", &[("Cookie", &cookie)], b"").status, 303);
    let origin = format!("http://{host}");
    let call = http(port, Some(&host), "POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin"), ("Origin", &origin), ("Content-Type", "application/json")], b"{}");
    assert_eq!(call.status, 401);
}

#[test]
fn a_page_is_its_files_byte_for_byte_and_its_index_for_its_own_routes() {
    let site = site("files");
    let token = site.open("book");
    let get = |path: &str| site.page("book", &token, "GET", path, &[], b"");
    let style = fs::read(workspace().join("agents/guestbook/page/style.css")).unwrap();
    assert_eq!(get("/style.css").body, style);
    assert_eq!(get("/style.css?v=2").body, style);
    assert_eq!(get("/st%79le.css").body, style);
    for route in ["/", "/signatures", "/a/b/c", "/a.b/c", "/index.html", "/style.css/"] {
        let answer = get(route);
        assert_eq!((answer.status, answer.body), (200, index_html()), "{route}");
    }
    for missing in ["/STYLE.CSS", "/lib%2Fship.js", "/missing.js", "/lib/missing.js", "/.hidden", "/%2e%2e/x.js"] {
        assert_eq!(get(missing).status, 404, "{missing}");
    }
    // Only GET, and under /_ship/ only the routes there are.
    let origin = site.origin("book-0-zod");
    let own = [("Sec-Fetch-Site", "same-origin"), ("Origin", origin.as_str())];
    let head = site.page("book", &token, "HEAD", "/", &own, b"");
    assert_eq!((head.status, head.header("allow")), (405, Some("GET")));
    assert_eq!(site.at("book-0-zod", "HEAD", "/", &[], b"").status, 401);
    for (method, path, allow) in [("GET", "/_ship/api/guestbook/Sign", "POST"), ("POST", "/_ship/api/guestbook/log/entries", "GET"), ("GET", "/_ship/leave", "POST")] {
        let answer = site.page("book", &token, method, path, &own, b"");
        assert_eq!((answer.status, answer.header("allow")), (405, Some(allow)), "{method} {path}");
    }
    for path in ["/_ship/x", "/_SHIP/enter", "/_Ship/api/guestbook/log/entries", "/_ship/api/guestbook/log/head", "/_ship/"] {
        assert_eq!(get(path).status, 404, "{path}");
    }
    // The door here takes JSON alone.
    let answer = site.page("book", &token, "POST", "/_ship/api/guestbook/Lookup", &[own[0], own[1], ("Content-Type", "application/x-protobuf")], b"");
    assert_eq!(answer.status, 415);
    let answer = site.page("book", &token, "POST", "/_ship/api/guestbook/Lookup", &own, b"{}");
    assert_eq!(answer.status, 415);
}

#[test]
fn pages_read_are_kept_within_bounds() {
    let dir = TempDir::new("cache");
    // Pages up to 8 MiB, so that the bytes kept bind before the count does.
    let rt = Runtime::open(&dir.0, Config { max_page_bytes: 8 << 20, ..fast() }).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let counter = wasm("counter");
    // Ten small pages, more than are kept.
    for n in 0..10 {
        let hash = rt.add_module(&with_section(&counter, "ship.page.v1", &small_page(&format!("page {n}")))).unwrap();
        rt.install("~zod", &format!("small{n}"), &hash, &counter_manifest()).unwrap();
        assert_eq!(rt.page("~zod", &format!("small{n}")).unwrap().unwrap().get("index.html").unwrap().1, format!("page {n}").as_bytes());
        assert!(rt.pages_held().0 <= runtime::page::CACHE_ENTRIES, "{:?}", rt.pages_held());
    }
    assert_eq!(rt.pages_held().0, runtime::page::CACHE_ENTRIES);
    // Pages of almost 6 MiB each: what is kept stays within its bytes, fewer than the count allows.
    let large = 6_000_000;
    for n in 0..10 {
        let page = page_of(vec![file("index.html", "text/html", &vec![b'a' + n as u8; large])]);
        let hash = rt.add_module(&with_section(&counter, "ship.page.v1", &page)).unwrap();
        rt.install("~zod", &format!("large{n}"), &hash, &counter_manifest()).unwrap();
        assert_eq!(rt.page("~zod", &format!("large{n}")).unwrap().unwrap().bytes(), large + "index.html".len() + 96);
        let (count, bytes) = rt.pages_held();
        assert!(count <= runtime::page::CACHE_ENTRIES && bytes <= runtime::page::CACHE_BYTES, "{count} {bytes}");
    }
    let (count, bytes) = rt.pages_held();
    assert!(count < runtime::page::CACHE_ENTRIES && bytes > 4 * large, "{count} {bytes}");
}

#[test]
fn a_ship_moved_elsewhere_keeps_its_open_pages_and_not_its_codes() {
    const CODE: &str = "test-test-test-test-test-test-test-test";
    let site = site("moved");
    let token = site.open("book");
    site.home();
    assert!(site.rt.page_codes_waiting("~zod").unwrap() > 0);
    let out = TempDir::new("moved-out");
    site.rt.set_recovery_key("~zod", seal::recovery_public(CODE)).unwrap();
    site.rt.export_ship("~zod", &out.0).unwrap();
    let elsewhere = TempDir::new("moved-elsewhere");
    let second = Runtime::open(&elsewhere.0, fast()).unwrap();
    second.import_ship(&out.0, "~zod", CODE).unwrap();
    assert_eq!(second.page_session("~zod", "book", &token).unwrap(), Some(site.device));
    assert_eq!(second.page_session("~zod", "other", &token).unwrap(), None);
    assert_eq!(second.page_agents("~zod").unwrap(), ["book", "other"]);
    assert_eq!(second.page_codes_waiting("~zod").unwrap(), 0);
}

#[test]
fn behind_tls_cookies_are_host_locked_so_no_page_beside_the_ship_can_plant_one() {
    let site = site("host-locked");
    let secure = Server::start(site.rt.clone(), ServerConfig { ship_host_suffix: Some(".localhost".into()), secure_cookies: true, ..ServerConfig::default() }).unwrap();
    let port = secure.addr().port();
    let at = |host: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| http(port, Some(&format!("{host}.localhost:{port}")), method, path, headers, body);
    // Signing in at the ship's address by host sets the host-locked name.
    let code = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let signed = at("zod", "POST", "/signin", &[("Content-Type", "application/x-www-form-urlencoded")], format!("code={code}&label=locked").as_bytes());
    let set = signed.header("set-cookie").unwrap().to_string();
    assert!(set.starts_with("__Host-ship_token=") && set.ends_with("; Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict; Secure"), "the host-locked cookie");
    let token = set.strip_prefix("__Host-ship_token=").unwrap().split(';').next().unwrap().to_string();
    // A plain cookie from before is expired by the same answer.
    assert!(set_cookies(&signed).get(1) == Some(&"ship_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"), "sign-in expires the plain cookie, holding nothing");
    // By path it is the plain name, as before.
    let code = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let by_path = http(port, Some(&format!("127.0.0.1:{port}")), "POST", "/ships/zod/signin", &[("Content-Type", "application/x-www-form-urlencoded")], format!("code={code}").as_bytes());
    assert!(by_path.header("set-cookie").unwrap().starts_with("ship_token=") && by_path.header("set-cookie").unwrap().contains("Path=/ships/zod;"));
    // Five planted plain cookies ahead of the real one: the host-locked one is the one read.
    let planted: String = (0..5).map(|n| format!("ship_token=planted{n}; ")).collect();
    let crowded = format!("{planted}__Host-ship_token={token}");
    assert_eq!(at("zod", "GET", "/devices", &[("Cookie", &crowded)], b"").status, 200);
    // Where one host-locked cookie is offered, only those are looked at: a good plain one beside a
    // bad host-locked one does not get in.
    let mixed = format!("__Host-ship_token=bad; ship_token={}", site.token);
    assert_eq!(at("zod", "GET", "/devices", &[("Cookie", &mixed)], b"").status, 401);
    // With none offered, the plain name still signs in: a browser signed in before keeps it.
    assert_eq!(at("zod", "GET", "/devices", &[("Cookie", &site.ship_cookie())], b"").status, 200);
    // Signing a browser out clears both names: a browser whose jar spans the change (a live plain
    // cookie from before, and the host-locked one) is signed out after it.
    let code = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (before, _) = site.rt.sign_in_once("~zod", &code, "before").unwrap();
    let mut jar = vec![("ship_token".to_string(), before.clone()), ("__Host-ship_token".to_string(), token.clone())];
    let out = at("zod", "POST", "/signout", &[("Cookie", &jar_header(&jar)), ("Sec-Fetch-Site", "same-origin")], b"");
    assert!(set_cookies(&out) == ["__Host-ship_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure", "ship_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"], "sign-out clears both names, holding nothing");
    apply(&mut jar, &out);
    assert!(jar.is_empty());
    assert_eq!(at("zod", "GET", "/devices", &[("Cookie", &jar_header(&jar))], b"").status, 401);
    // Through the plain name too.
    let code = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (plain, _) = site.rt.sign_in_once("~zod", &code, "plain").unwrap();
    let out = at("zod", "POST", "/signout", &[("Cookie", &format!("ship_token={plain}")), ("Sec-Fetch-Site", "same-origin")], b"");
    assert_eq!(set_cookies(&out).len(), 2);
    // A second Cookie field does not hide a host-locked cookie: offered in either field, it is the
    // only name looked at.
    let split = at("zod", "GET", "/devices", &[("Cookie", &format!("ship_token={before}")), ("Cookie", "__Host-ship_token=bad")], b"");
    assert_eq!(split.status, 401);
    let _ = before;
    // A page's session: host-locked, read under that name alone, with planted ones ahead of it.
    let codes = issued(&site.rt, "~zod", site.device, &["book", "other"]);
    let book = open_at(port, &format!("book-0-zod.localhost:{port}"), &pass_in(&at("book-0-zod", "POST", "/_ship/enter", &FROM_SHIP, format!("code={}", codes[0]).as_bytes()).text())).unwrap();
    let other = open_at(port, &format!("other-0-zod.localhost:{port}"), &pass_in(&at("other-0-zod", "POST", "/_ship/enter", &FROM_SHIP, format!("code={}", codes[1]).as_bytes()).text())).unwrap();
    // Behind TLS a page's cookie is found in any `Cookie` field; without TLS in the first alone.
    let fields = [("Cookie", "theme=dark".to_string()), ("Cookie", format!("__Host-ship_page={book}"))];
    let fields: Vec<(&str, &str)> = fields.iter().map(|(name, value)| (*name, value.as_str())).collect();
    assert_eq!(at("book-0-zod", "GET", "/", &fields, b"").status, 200);
    let plain_codes = issued(&site.rt, "~zod", site.device, &["book"]);
    let plain_book = cookie_token(&site.send_open("book", &format!("pass={}&sealed=1", pass_in(&site.enter("book", &plain_codes[0]).text())))).unwrap();
    let second = format!("ship_page={plain_book}");
    assert_eq!(site.at("book-0-zod", "GET", "/", &[("Cookie", "theme=dark"), ("Cookie", &second)], b"").status, 303);
    assert_eq!(site.at("book-0-zod", "GET", "/", &[("Cookie", &second), ("Cookie", "theme=dark")], b"").status, 200);
    // (A browser lets no other address set a `__Host-` cookie, so what can be planted is plain.)
    let planted: String = (0..5).map(|n| format!("ship_page=planted{n}; ship_token=planted{n}; ")).collect();
    assert_eq!(at("book-0-zod", "GET", "/", &[("Cookie", &format!("{planted}__Host-ship_page={book}"))], b"").status, 200);
    // A plain cookie holding a good session, this app's or another's, is not read; nor is another
    // app's session under the host-locked name.
    for cookie in [format!("ship_page={book}"), format!("ship_page={other}"), format!("__Host-ship_page={other}")] {
        assert_eq!(at("book-0-zod", "GET", "/", &[("Cookie", &cookie)], b"").status, 303, "{}", hide(&cookie));
    }
    // Leaving clears the host-locked name.
    let left = at("book-0-zod", "POST", "/_ship/leave", &[("Cookie", &format!("__Host-ship_page={book}")), ("Sec-Fetch-Site", "same-origin")], b"");
    assert!(left.header("set-cookie") == Some("__Host-ship_page=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"), "leaving clears the host-locked page cookie");
}

/// The probe's page files, as they are on disk.
fn probe_files() -> Vec<(String, Vec<u8>)> {
    let dir = workspace().join("agents/probe/page");
    ["app.js", "index.html", "lib/ship.js", "probe.js"].iter().map(|path| (path.to_string(), fs::read(dir.join(path)).unwrap())).collect()
}

/// The probe agent, which the real-browser test (`tests/browser.rs`) drives: its page whole in its
/// module and served under the page policy and the allowlist; a note of at most 512 bytes, the
/// last 64 kept; a name of at most 64 bytes; and its owner answered at the ship's own address and
/// from its page, which calls as the owner.
#[test]
fn the_probe_keeps_its_notes_in_bounds_and_its_page_is_served_whole() {
    let site = site("probe");
    let probe = site.rt.add_module(&wasm("probe")).unwrap();
    let manifest = Manifest { provides: vec![Provide { interface: "probe".into(), public: false, remote: false, asked: false }], uses: vec![] };
    site.rt.install("~zod", "probe", &probe, &manifest).unwrap();
    // Its page, in its module, as on disk.
    let page = Page::decode(&*sections(&wasm("probe"), "ship.page.v1").remove(0)).unwrap();
    let mut carried: Vec<(String, Vec<u8>)> = page.files.into_iter().map(|file| (file.path, file.body)).collect();
    carried.sort();
    assert_eq!(carried, probe_files());
    // Served at its own address, each file under the page policy and the allowlist.
    let token = site.open("probe");
    for (path, body) in probe_files() {
        let answer = site.page("probe", &token, "GET", &format!("/{path}"), &[], b"");
        assert_eq!((answer.status, &answer.body), (200, &body), "{path}");
        assert_eq!((answer.header("content-security-policy"), answer.header("connection-allowlist")), (Some(PAGE_POLICY), Some(PAGE_ALLOWLIST)), "{path}");
    }
    // The owner, at the ship's own address.
    let auth = format!("Bearer {}", site.token);
    let owner = |method: &str, body: String| site.at("zod", "POST", &format!("/agents/probe/api/probe/{method}"), &[("Authorization", &auth), ("Content-Type", "application/json")], body.as_bytes());
    let state = |answer: Answer| -> (Vec<String>, String) {
        assert_eq!(answer.status, 200, "{}", answer.text());
        let seen: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        let notes = seen["notes"].as_array().map(|notes| notes.iter().map(|note| note.as_str().unwrap().to_string()).collect()).unwrap_or_default();
        (notes, seen["name"].as_str().unwrap_or_default().to_string())
    };
    let note = |text: &str| owner("Note", serde_json::json!({ "text": text }).to_string());
    assert_eq!(state(owner("State", "{}".into())), (vec![], String::new()));
    assert_eq!(note(&"x".repeat(512)).status, 200);
    let refused = note(&"x".repeat(513));
    assert!(refused.status != 200 && refused.text().contains("too-long"), "{} {}", refused.status, refused.text());
    // Counted in bytes, not characters: 171 three-byte characters are 513 bytes.
    assert!(note(&"\u{2026}".repeat(171)).text().contains("too-long"));
    assert_eq!(note(&"\u{2026}".repeat(170)).status, 200);
    for n in 0..70 {
        assert_eq!(note(&format!("note {n}")).status, 200);
    }
    let (notes, _) = state(owner("State", "{}".into()));
    assert_eq!(notes, (6..70).map(|n| format!("note {n}")).collect::<Vec<_>>(), "the last 64, oldest first");
    let next = |name: &str| owner("Next", serde_json::json!({ "name": name }).to_string());
    assert_eq!(next(&"n".repeat(64)).status, 200);
    let refused = next(&"n".repeat(65));
    assert!(refused.status != 200 && refused.text().contains("too-long"), "{} {}", refused.status, refused.text());
    assert_eq!(state(owner("State", "{}".into())).1, "n".repeat(64));
    // From its page, which calls as the owner.
    assert_eq!(site.call("probe", &token, "/_ship/api/probe/Note", r#"{"text": "from the page"}"#).status, 200);
    let (notes, name) = state(site.call("probe", &token, "/_ship/api/probe/State", "{}"));
    assert_eq!((notes.last().map(String::as_str), name), (Some("from the page"), "n".repeat(64)));
    // Another app's session is nothing at the probe's address.
    let book = site.open("book");
    assert_eq!(site.call("probe", &book, "/_ship/api/probe/State", "{}").status, 401);
}

// The browser check (step S2): a good code gives the ship's check page, which holds a pass, and the
// pass sent on from it opens the page.

/// The check page's words, written out here apart from the server's.
const COULD_NOT: &str = "Your ship could not check whether this browser stops this page from sending what you see here to other places.";
const DOES_NOT: &str = "This browser does not stop this page from sending what you see here to other places.";
const UNDER_EITHER: &str = "Your ship asks every browser to do that, and recent versions of Chrome do. If you open the page here it can still use only this one app on your ship, but it could pass on what it learns.";
const REFUSES: &str = "This ship opens a page only in a browser that passes this check.";

/// A site whose server refuses to open a page where the check was not passed.
fn refusing_site(label: &str) -> Site {
    site_with(label, fast(), ServerConfig { ship_host_suffix: Some(".localhost".into()), unsealed_pages: runtime::server::Unsealed::Refuse, ..ServerConfig::default() })
}

#[test]
fn a_good_code_gives_the_check_page_and_no_cookie_and_the_pass_in_it_opens() {
    let site = site("check-page");
    let (app, ship) = (site.origin("book-0-zod"), site.origin("zod"));
    let checked = site.enter("book", &site.code("book"));
    let html = checked.text();
    assert_eq!((checked.status, checked.header("content-type")), (200, Some("text/html; charset=utf-8")), "{}", hide(&html));
    assert!(set_cookies(&checked).is_empty(), "the check page set a cookie");
    assert_eq!(checked.header("content-security-policy").map(str::to_string), Some(check_policy(&app)));
    let allowlists: Vec<&str> = checked.headers.iter().filter(|(name, _)| name == "connection-allowlist").map(|(_, value)| value.as_str()).collect();
    assert_eq!(allowlists, [check_allowlist(&app, &ship).as_str()]);
    // The policy lets fetches and frames reach every address of the app's own origin, the `out`
    // ones included: only the allowlist tells `in` from `out`.
    assert!(check_policy(&app).contains("connect-src 'self';") && check_policy(&app).contains("frame-src 'self';"));
    for (name, value) in [("cross-origin-opener-policy", "same-origin"), ("referrer-policy", "no-referrer"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
        assert_eq!(checked.header(name), Some(value), "{name}");
    }
    // Its words, word for word, in a block a style rule shows after a second with no script; the
    // "does not" form hidden for the script to show; the form with the pass and `sealed=0`, and its
    // button; a link back to the ship; and one script, the ship's own, at its fixed address.
    let pass = pass_in(&html);
    assert!(pass.len() == 32 && pass.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "a pass is 32 small hexadecimal digits");
    for part in [
        "<title>Opening book</title>".to_string(),
        "<h1>Opening book</h1><div class=\"check\"><p id=\"checking\">Checking this browser.</p><div id=\"words\">".to_string(),
        "#words{animation:ship-check-hiding 1s step-end}".to_string(),
        "@keyframes ship-check-hiding{from,to{visibility:hidden}}".to_string(),
        format!("<p id=\"unknown\">{COULD_NOT}</p>"),
        format!("<p id=\"unsealed\" hidden>{DOES_NOT}</p>"),
        format!("<p>{UNDER_EITHER}</p>"),
        format!("<form id=\"open\" method=\"post\" action=\"/_ship/check/in/open\"><input type=\"hidden\" name=\"pass\" value=\"{pass}\"><input type=\"hidden\" name=\"sealed\" value=\"0\"><button type=\"submit\">Open anyway</button></form>"),
        format!("<p><a href=\"{ship}/\">Back to ~zod</a></p></div></div>"),
        "<script type=\"module\" src=\"/_ship/check/in/check.js\"></script>".to_string(),
    ] {
        assert!(html.contains(&part), "{} not in {}", hide(&part), hide(&html));
    }
    assert_eq!(html.matches("<script").count(), 1, "{}", hide(&html));
    assert!(!html.contains(REFUSES) && !html.contains('\u{2014}'));
    // The pass is in the body once, in its field, and in no header.
    assert_eq!(html.matches(pass.as_str()).count(), 1, "the pass is in the body more than once");
    assert!(checked.headers.iter().all(|(_, value)| !value.contains(pass.as_str())), "the pass is in a header");
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
    // The pass sent on, with `sealed=0` (what "Open anyway" sends) as with `sealed=1`: the arrival
    // page, and a session for that agent and device.
    let opened = site.send_open("book", &format!("pass={pass}&sealed=0"));
    assert_eq!(opened.status, 200, "{}", hide(&opened.text()));
    let token = cookie_token(&opened).expect("a session cookie");
    assert!(opened.text().contains("<meta http-equiv=\"refresh\" content=\"0; url=/\">"), "{}", hide(&opened.text()));
    assert_eq!(site.rt.page_sessions("~zod").unwrap().iter().map(|(agent, device, _)| (agent.as_str(), *device)).collect::<Vec<_>>(), [("book", site.device)]);
    assert_eq!(site.page("book", &token, "GET", "/", &[], b"").body, index_html());
    let token = cookie_token(&site.send_open("book", &format!("pass={}&sealed=1", site.pass("book")))).expect("a session cookie");
    assert_eq!(site.page("book", &token, "GET", "/", &[], b"").status, 200);
}

#[test]
fn under_refuse_a_page_opens_only_where_the_check_was_passed() {
    let site = refusing_site("check-refuse");
    let ship = site.origin("zod");
    let checked = site.enter("book", &site.code("book"));
    let html = checked.text();
    let pass = pass_in(&html);
    // No button: a sentence in its place, and the form kept for the script to send.
    assert!(html.contains(&format!("<form id=\"open\" method=\"post\" action=\"/_ship/check/in/open\"><input type=\"hidden\" name=\"pass\" value=\"{pass}\"><input type=\"hidden\" name=\"sealed\" value=\"0\"></form><p>{REFUSES}</p>")), "{}", hide(&html));
    assert!(!html.contains("Open anyway") && !html.contains("<button"), "{}", hide(&html));
    assert!(html.contains(COULD_NOT) && html.contains(DOES_NOT) && html.contains(UNDER_EITHER));
    // `sealed=0`: the refused page, with its words, its list, and no session.
    let refused = site.send_open("book", &format!("pass={pass}&sealed=0"));
    assert_eq!(refused.status, 403);
    assert!(refused.text().contains("<p>This ship opens a page only in a browser that passes its check.</p>"), "{}", hide(&refused.text()));
    assert!(refused.text().contains(&format!("<a href=\"{ship}/\">Back to ~zod</a>")));
    assert_eq!(refused.header("connection-allowlist").map(str::to_string), Some(refused_allowlist(&ship)));
    assert!(cookie_token(&refused).is_none());
    assert!(site.rt.page_sessions("~zod").unwrap().is_empty());
    // `sealed=1`: opens, with a fresh pass and with the same one (refused before it was looked at).
    assert!(cookie_token(&site.send_open("book", &format!("pass={pass}&sealed=1"))).is_some(), "the same pass, sealed=1");
    assert!(cookie_token(&site.send_open("book", &format!("pass={}&sealed=1", site.pass("book")))).is_some(), "a fresh pass, sealed=1");
    assert_eq!(site.rt.page_sessions("~zod").unwrap().len(), 2);
}

#[test]
fn a_pass_opens_once_for_its_agent_while_its_device_is_signed_in_and_its_agent_listed() {
    let site = site("passes");
    let ship = site.origin("zod");
    let refused = |answer: &Answer| {
        assert_eq!((answer.status, answer.header("content-type")), (403, Some("text/html; charset=utf-8")), "{}", hide(&answer.text()));
        assert!(answer.text().contains(&format!("<a href=\"{ship}/\">Back to ~zod</a>")), "{}", hide(&answer.text()));
        assert_eq!(answer.header("connection-allowlist").map(str::to_string), Some(refused_allowlist(&ship)));
        assert!(cookie_token(answer).is_none());
    };
    let open = |agent: &str, pass: &str| site.send_open(agent, &format!("pass={pass}&sealed=1"));
    // Once.
    let pass = site.pass("book");
    assert_eq!(open("book", &pass).status, 200);
    refused(&open("book", &pass));
    // For its own agent, and used up by trying another's.
    let pass = site.pass("book");
    refused(&open("other", &pass));
    refused(&open("book", &pass));
    // Not another ship's: presented there it is refused, and stays good where it was made.
    let pass = site.pass("book");
    let nec = http(site.port, Some(&site.host("book-0-nec")), "POST", "/_ship/check/in/open", &FROM_CHECK, format!("pass={pass}&sealed=1").as_bytes());
    assert_eq!(nec.status, 403);
    assert!(nec.text().contains(&format!("<a href=\"{}/\">Back to ~nec</a>", site.origin("nec"))), "{}", hide(&nec.text()));
    assert!(site.rt.page_sessions("~nec").unwrap().is_empty());
    assert_eq!(open("book", &pass).status, 200);
    // Its device signed out between the pass's making and its use.
    let signin = site.rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (_, second) = site.rt.sign_in_once("~zod", &signin, "second").unwrap();
    let pass = site.rt.page_enter("~zod", "book", &issued(&site.rt, "~zod", second.id, &["book"])[0]).unwrap().unwrap();
    assert!(site.rt.revoke_device("~zod", second.id).unwrap());
    refused(&open("book", &pass));
    // Its agent no longer listed (given a module without a page): refused.
    let pass = site.pass("other");
    let counter = site.rt.add_module(&wasm("counter")).unwrap();
    site.rt.install("~zod", "other", &counter, &counter_manifest()).unwrap();
    refused(&open("other", &pass));
    // Ending the app's sessions from the ship's page drops its waiting passes.
    let pass = site.pass("book");
    assert_eq!(site.at("zod", "POST", "/pages/book/end", &[("Authorization", &format!("Bearer {}", site.token))], b"").status, 204);
    refused(&open("book", &pass));
    // A code offered as a pass opens nothing, nor a pass offered as a code; each stays good for
    // what it is.
    let code = site.code("book");
    refused(&open("book", &code));
    let pass = pass_in(&site.enter("book", &code).text());
    refused(&site.enter("book", &pass));
    assert_eq!(open("book", &pass).status, 200);
    // Good for ten minutes (the expiry itself is held inside the crate, `page_tests.rs`).
    assert_eq!(runtime::page::PASS_MILLIS, 600_000);
    // Not a pass at all.
    for wrong in ["", "zz", &"A".repeat(32), &"0".repeat(31), &"0".repeat(33), &"0".repeat(32)] {
        refused(&open("book", wrong));
    }
}

#[test]
fn opening_takes_a_pass_in_the_check_pages_own_spelling_and_nothing_else() {
    let site = site("open-shape");
    let form = ("Content-Type", "application/x-www-form-urlencoded");
    let own = ("Sec-Fetch-Site", "same-origin");
    let pass = site.pass("book");
    // Upper-case digits with a letter among them for certain, so never the pass itself.
    let upper = format!("A{}", pass[1..].to_ascii_uppercase());
    let encoded = format!("%{:02x}{}", pass.as_bytes()[0], &pass[1..]);
    for (case, headers, body) in [
        ("not a form", vec![own], format!("pass={pass}&sealed=1")),
        ("plain text", vec![own, ("Content-Type", "text/plain")], format!("pass={pass}&sealed=1")),
        ("JSON", vec![own, ("Content-Type", "application/json")], format!("{{\"pass\": \"{pass}\", \"sealed\": 1}}")),
        ("the other order", vec![own, form], format!("sealed=1&pass={pass}")),
        ("no sealed", vec![own, form], format!("pass={pass}")),
        ("sealed of 2", vec![own, form], format!("pass={pass}&sealed=2")),
        ("sealed empty", vec![own, form], format!("pass={pass}&sealed=")),
        ("a field after", vec![own, form], format!("pass={pass}&sealed=1&x=1")),
        ("a field before", vec![own, form], format!("x=1&pass={pass}&sealed=1")),
        ("a capital", vec![own, form], format!("Pass={pass}&sealed=1")),
        ("capital digits", vec![own, form], format!("pass={upper}&sealed=1")),
        ("an encoded digit", vec![own, form], format!("pass={encoded}&sealed=1")),
        ("an encoded name", vec![own, form], format!("%70ass={pass}&sealed=1")),
        ("a space", vec![own, form], format!("pass={pass}&sealed=1 ")),
    ] {
        let answer = site.at("book-0-zod", "POST", "/_ship/check/in/open", &headers, body.as_bytes());
        assert_eq!(answer.status, 403, "{case}");
        assert!(answer.text().contains("It was not opened with the form on the ship&#39;s check page."), "{case}: {}", hide(&answer.text()));
    }
    // None of those was looked at as a pass, so it still opens the page, in its own spelling.
    assert!(cookie_token(&site.send_open("book", &format!("pass={pass}&sealed=1"))).is_some());
    let answer = site.at("book-0-zod", "GET", "/_ship/check/in/open", &[], b"");
    assert_eq!((answer.status, answer.header("allow")), (405, Some("POST")));
}

#[test]
fn opening_holds_a_browser_that_says_where_it_came_from_to_the_apps_own_page() {
    let site = site("open-own-page");
    let (app, other) = (site.origin("book-0-zod"), site.origin("other-0-zod"));
    let form = ("Content-Type", "application/x-www-form-urlencoded");
    // A browser that says where the request came from must say the app's own page: anything else
    // is 403, and the pass is not looked at.
    let pass = site.pass("book");
    let body = format!("pass={pass}&sealed=1");
    for site_said in ["cross-site", "same-site", "none", "Same-Site"] {
        for origin in [None, Some(app.as_str()), Some("null")] {
            let mut headers = vec![form, ("Sec-Fetch-Site", site_said)];
            headers.extend(origin.map(|origin| ("Origin", origin)));
            let answer = site.at("book-0-zod", "POST", "/_ship/check/in/open", &headers, body.as_bytes());
            assert_eq!((answer.status, answer.text().as_str()), (403, "this request did not come from the app's own page"), "{headers:?}");
            assert!(cookie_token(&answer).is_none());
        }
    }
    // Every `Sec-Fetch-Site` field is looked at: `same-origin` beside `cross-site`, in either order,
    // is 403, and the pass is not looked at.
    for fields in [[("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "cross-site")], [("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Site", "same-origin")]] {
        let mut headers = vec![form];
        headers.extend(fields);
        let answer = site.at("book-0-zod", "POST", "/_ship/check/in/open", &headers, body.as_bytes());
        assert_eq!((answer.status, answer.text().as_str()), (403, "this request did not come from the app's own page"), "{headers:?}");
        assert!(cookie_token(&answer).is_none());
    }
    // Two fields that both say `same-origin`, in different case, open (a fresh pass).
    let both = format!("pass={}&sealed=1", site.pass("book"));
    let opened = site.at("book-0-zod", "POST", "/_ship/check/in/open", &[form, ("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "SAME-ORIGIN")], both.as_bytes());
    assert!(cookie_token(&opened).is_some(), "two same-origin fields: {}", hide(&opened.text()));
    // The first pass is still good: `same-origin` in one field opens, in any case.
    let opened = site.at("book-0-zod", "POST", "/_ship/check/in/open", &[form, ("Sec-Fetch-Site", "Same-Origin")], body.as_bytes());
    assert!(cookie_token(&opened).is_some(), "{}", hide(&opened.text()));
    // A browser that says nothing of where it came from is not shut out: there the pass is the
    // proof, and `Origin`, `Referer` and cookies are not looked at (a fresh pass each time).
    let page_cookie = format!("ship_page={}", site.open("other"));
    let ship_cookie = site.ship_cookie();
    for headers in [
        vec![form, ("Origin", "null")],
        vec![form, ("Origin", app.as_str())],
        vec![form, ("Origin", other.as_str())],
        vec![form, ("Origin", "http://elsewhere.example"), ("Referer", "http://elsewhere.example/")],
        vec![form],
        vec![form, ("Cookie", page_cookie.as_str())],
        vec![form, ("Cookie", ship_cookie.as_str())],
    ] {
        let body = format!("pass={}&sealed=1", site.pass("book"));
        let answer = site.at("book-0-zod", "POST", "/_ship/check/in/open", &headers, body.as_bytes());
        assert_eq!(answer.status, 200, "{headers:?}: {}", hide(&answer.text()));
        assert!(cookie_token(&answer).is_some(), "{headers:?}: a session cookie");
    }
    // And there, no pass, or one that is not good, opens nothing.
    let sessions = site.rt.page_sessions("~zod").unwrap().len();
    for body in ["", "sealed=1", &format!("pass={}&sealed=1", "0".repeat(32))] {
        assert_eq!(site.at("book-0-zod", "POST", "/_ship/check/in/open", &[form], body.as_bytes()).status, 403, "{body:?}");
    }
    assert_eq!(site.rt.page_sessions("~zod").unwrap().len(), sessions);
}

#[test]
fn the_check_pages_five_fixed_answers_are_the_same_for_everyone() {
    let site = site("check-fixed");
    let token = site.open("book");
    let script = fs::read(workspace().join("runtime/src/page_check.js")).unwrap();
    let frame = |word: &str| format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{word}</title></head><body></body></html>").into_bytes();
    let fixed: [(&str, &str, Vec<u8>, &str); 5] = [
        ("/_ship/check/in/check.js", "text/javascript; charset=utf-8", script, APP_API_POLICY),
        ("/_ship/check/in/fetch", "text/plain; charset=utf-8", b"in".to_vec(), APP_API_POLICY),
        ("/_ship/check/out/fetch", "text/plain; charset=utf-8", b"out".to_vec(), APP_API_POLICY),
        ("/_ship/check/in/frame", "text/html; charset=utf-8", frame("in"), CHECK_FRAME_POLICY),
        ("/_ship/check/out/frame", "text/html; charset=utf-8", frame("out"), CHECK_FRAME_POLICY),
    ];
    let cookie = format!("ship_page={token}");
    for (path, kind, body, policy) in &fixed {
        // With this app's session, with none, at an app with no page, at an agent not installed, and
        // at another ship's app; and with a query, which is not looked at.
        let answers = [
            site.at("book-0-zod", "GET", path, &[("Cookie", &cookie)], b""),
            site.at("book-0-zod", "GET", path, &[], b""),
            site.at("book-0-zod", "GET", &format!("{path}?v=unsealed"), &[], b""),
            site.at("counter-0-zod", "GET", path, &[], b""),
            site.at("nothing-0-zod", "GET", path, &[("Cookie", &cookie)], b""),
            http(site.port, Some(&site.host("book-0-nec")), "GET", path, &[], b""),
        ];
        for answer in &answers {
            assert_eq!((answer.status, answer.header("content-type"), &answer.body), (200, Some(*kind), body), "{path}");
            assert_eq!(answer.header("content-security-policy"), Some(*policy), "{path}");
            assert_eq!(answer.header("connection-allowlist"), Some(PAGE_ALLOWLIST), "{path}");
            assert_eq!(page_headers_count(answer), 1, "{path}");
            assert!(set_cookies(answer).is_empty(), "{path}");
        }
        for method in ["POST", "HEAD", "PUT"] {
            let answer = site.at("book-0-zod", method, path, &[("Sec-Fetch-Site", "same-origin")], b"");
            assert_eq!((answer.status, answer.header("allow")), (405, Some("GET")), "{method} {path}");
        }
        // Not at the ship's own address.
        assert_eq!(site.at("zod", "GET", path, &[("Cookie", &site.ship_cookie())], b"").status, 404, "{path}");
    }
    // They leave the ship as it was: asked for with every ship asleep, they wake none.
    site.rt.sleep_idle(Duration::ZERO);
    assert_eq!(site.rt.awake(), 0);
    for (path, ..) in &fixed {
        assert_eq!(site.at("book-0-zod", "GET", path, &[("Cookie", &cookie)], b"").status, 200, "{path}");
        assert_eq!(site.at("nothing-0-zod", "GET", path, &[], b"").status, 200, "{path}");
    }
    assert_eq!(site.rt.awake(), 0, "a fixed answer woke a ship");
    // Nothing else is there under /_ship/check/.
    for path in ["/_ship/check", "/_ship/check/in", "/_ship/check/out/check.js", "/_ship/check/out/open", "/_ship/check/in/other", "/_ship/check/in/fetch/x"] {
        assert_eq!(site.at("book-0-zod", "GET", path, &[], b"").status, 404, "{path}");
    }
}
