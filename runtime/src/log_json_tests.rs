//! A described interface's log in JSON, and a JSON question to another ship: the routes beside the
//! JSON door (`GET /agents/<agent>/api/<interface>/log/entries` and `.../log/checkpoint`, and `POST
//! /ask/<ship>/<agent>/api/<interface>/<method>`), the rendering they ask the agent for
//! (`ship.render`), and what each request holds and gives back. Inside the crate, so that the
//! requests waiting can be counted (`Server::waiting`), the server's own flag read, a render held
//! where it is about to begin (`Gates`), and the render calls counted (`Inner::note`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ship_proto::{call_reply, Call, CallReply, Fault, Manifest, Message, Provide, ReadRequest, Use};

use super::{Server, ServerConfig};
use crate::api::{self, Encoding, BEYOND_LIMITS, RENDER};
use crate::net::{Directory, NetConfig, Network};
use crate::{Config, Durability, Runtime};

fn wasm(name: &str) -> Vec<u8> {
    crate::net::router_tests::wasm(name)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("urbit-wasm-{}-logjson-{label}", std::process::id()));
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

fn eventually(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < within, "waited {within:?} for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The guestbook's manifest: both interfaces, `guestbook` open to other ships' questions and
/// commands, `visits` to neither; and leave to ask `book` on `remote`, if given.
fn book_manifest(remote: Option<&str>) -> Manifest {
    let uses = remote.map(|ship| vec![Use { agent: "book".into(), interface: "guestbook".into(), read: false, send: true, ship: ship.trim_start_matches('~').into(), ask: true }]).unwrap_or_default();
    Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: true, asked: true }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses,
    }
}

fn providing(interfaces: &[&str]) -> Manifest {
    Manifest { provides: interfaces.iter().map(|interface| Provide { interface: interface.to_string(), public: false, remote: false, asked: false }).collect(), uses: vec![] }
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

/// The guestbook's description, as its module carries it.
fn guestbook_description() -> Vec<u8> {
    api::section(&wasm("guestbook"), usize::MAX).unwrap().unwrap().to_vec()
}

/// Bytes as a WebAssembly text string.
fn wat_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

/// A module carrying the guestbook's description whose `read` answers every call with `reply`
/// (or traps, for `None`): a module built before rendering, or one that renders wrongly, as a
/// test needs it.
fn canned(reply: Option<&[u8]>) -> Vec<u8> {
    canned_at(reply, 16)
}

/// The same, with the reply at `at` in the module's memory (past where a request is put, for a
/// large one).
fn canned_at(reply: Option<&[u8]>, at: usize) -> Vec<u8> {
    let read = match reply {
        Some(reply) => format!("(i64.or (i64.shl (i64.const {at}) (i64.const 32)) (i64.const {}))", reply.len()),
        None => "unreachable".to_string(),
    };
    let pages = (at + reply.map_or(0, <[u8]>::len)) / 65536 + 2;
    let wat = format!(
        "(module (memory (export \"memory\") {pages}) (data (i32.const {at}) \"{}\") (func (export \"alloc\") (param i32) (result i32) (i32.const 4096)) (func (export \"handle\") (param i32 i32) (result i64) (i64.const 0)) (func (export \"read\") (param i32 i32) (result i64) {read}))",
        wat_bytes(reply.unwrap_or_default())
    );
    with_section(&wat::parse_str(wat).unwrap(), "ship.api.v1", &guestbook_description())
}

/// A module carrying the guestbook's description whose `read` answers a render of k entries with
/// k pieces, each the JSON string of `json` letters, whatever the entries are: a module that turns
/// each tiny entry into as much JSON as it likes. A call carrying an entry whose first byte is
/// 0xEE traps. Its `read` with `spin` set never returns.
fn inflater(json: usize, spin: bool) -> Vec<u8> {
    inflating(json, spin, false)
}

/// The same, answering each entry with a `why` of `size` NUL characters in place of JSON.
fn nul_whys(size: usize) -> Vec<u8> {
    inflating_with(size, false, Some(0), None)
}

/// The same, with a why of `size` double quotes, each written as two bytes once escaped.
fn quote_whys(size: usize) -> Vec<u8> {
    inflating_with(size, false, Some(b'"'), None)
}

fn inflating(json: usize, spin: bool, why: bool) -> Vec<u8> {
    inflating_with(json, spin, why.then_some(0), None)
}

/// A module that answers a render of one entry as `inflater` does, and a render of more with
/// `many`, a whole `CallReply`, whatever they are: an agent whose answer to a batch is something
/// else than its answer to one entry.
fn split(json: usize, many: &[u8]) -> Vec<u8> {
    inflating_with(json, false, None, Some(many))
}

/// `why` is the byte a why is filled with, for whys in place of JSON.
fn inflating_with(json: usize, spin: bool, why: Option<u8>, many: Option<&[u8]>) -> Vec<u8> {
    const MANY_AT: usize = 8 << 20;
    let (many_data, many_answer) = match many {
        Some(many) => (
            format!("(data (i32.const {MANY_AT}) \"{}\")", wat_bytes(many)),
            format!("(if (i32.gt_u (local.get $count) (i32.const 1)) (then (return (i64.or (i64.shl (i64.const {MANY_AT}) (i64.const 32)) (i64.const {})))))", many.len()),
        ),
        None => (String::new(), String::new()),
    };
    // A piece: tag 1 (JSON) or 2 (why), its length, its text: a quoted run of letters, or NULs.
    let (piece_tag, inner, open, fill, close) = match why {
        Some(fill) => (18, json, "", fill, ""),
        None => (10, json + 2, "(call $byte (i32.const 34))", 97, "(call $byte (i32.const 34))"),
    };
    let body = if spin {
        "(loop $forever (br $forever)) (unreachable)".to_string()
    } else {
        format!(
            r#"(local $end i32) (local $count i32) (local $tag i32) (local $p i32) (local $r i32) (local $n i32)
            ;; Past the Call's method (tag, length 11, "ship.render") to its body's tag.
            (global.set $pos (i32.add (local.get 0) (i32.const 14)))
            (local.set $end (call $varint))
            (local.set $end (i32.add (local.get $end) (global.get $pos)))
            (block $counted (loop $each
              (br_if $counted (i32.ge_u (global.get $pos) (local.get $end)))
              (local.set $tag (i32.load8_u (global.get $pos)))
              (global.set $pos (i32.add (global.get $pos) (i32.const 1)))
              (local.set $n (call $varint))
              ;; An entry whose first byte is 0xEE makes the call trap, alone or with others.
              (if (i32.and (i32.eq (local.get $tag) (i32.const 10)) (i32.and (i32.gt_u (local.get $n) (i32.const 0)) (i32.eq (i32.load8_u (global.get $pos)) (i32.const 238)))) (then unreachable))
              (global.set $pos (i32.add (global.get $pos) (local.get $n)))
              (if (i32.eq (local.get $tag) (i32.const 10)) (then (local.set $count (i32.add (local.get $count) (i32.const 1)))))
              (br $each)))
            {many_answer}
            ;; A piece: tag 1, the JSON's length, a quote, the letters, a quote. An entry of the
            ;; Rendered: tag 1, the piece's length, the piece.
            (local.set $p (i32.add (i32.add (i32.const 1) (call $width (i32.const {inner}))) (i32.const {inner})))
            ;; (A why has no quotes; a JSON string has two.)
            (local.set $r (i32.mul (local.get $count) (i32.add (i32.add (i32.const 1) (call $width (local.get $p))) (local.get $p))))
            (global.set $out (i32.const 1048576))
            (call $byte (i32.const 10)) (call $put (local.get $r))
            (local.set $n (local.get $count))
            (block $written (loop $piece
              (br_if $written (i32.eqz (local.get $n)))
              (call $byte (i32.const 10)) (call $put (local.get $p))
              (call $byte (i32.const {piece_tag})) (call $put (i32.const {inner}))
              {open}
              (memory.fill (global.get $out) (i32.const {fill}) (i32.const {json}))
              (global.set $out (i32.add (global.get $out) (i32.const {json})))
              {close}
              (local.set $n (i32.sub (local.get $n) (i32.const 1)))
              (br $piece)))
            (i64.or (i64.shl (i64.const 1048576) (i64.const 32)) (i64.extend_i32_u (i32.sub (global.get $out) (i32.const 1048576))))"#,
        )
    };
    let wat = format!(
        r#"(module
          (memory (export "memory") 256)
          {many_data}
          (global $pos (mut i32) (i32.const 0))
          (global $out (mut i32) (i32.const 0))
          (func $varint (result i32) (local $v i32) (local $shift i32) (local $b i32)
            (loop $more
              (local.set $b (i32.load8_u (global.get $pos)))
              (global.set $pos (i32.add (global.get $pos) (i32.const 1)))
              (local.set $v (i32.or (local.get $v) (i32.shl (i32.and (local.get $b) (i32.const 127)) (local.get $shift))))
              (local.set $shift (i32.add (local.get $shift) (i32.const 7)))
              (br_if $more (i32.and (local.get $b) (i32.const 128))))
            (local.get $v))
          (func $width (param $v i32) (result i32)
            (if (result i32) (i32.lt_u (local.get $v) (i32.const 128)) (then (i32.const 1))
              (else (if (result i32) (i32.lt_u (local.get $v) (i32.const 16384)) (then (i32.const 2))
                (else (if (result i32) (i32.lt_u (local.get $v) (i32.const 2097152)) (then (i32.const 3)) (else (i32.const 4))))))))
          (func $byte (param $b i32) (i32.store8 (global.get $out) (local.get $b)) (global.set $out (i32.add (global.get $out) (i32.const 1))))
          (func $put (param $v i32)
            (block $done (loop $more
              (if (i32.lt_u (local.get $v) (i32.const 128)) (then (call $byte (local.get $v)) (br $done)))
              (call $byte (i32.or (i32.and (local.get $v) (i32.const 127)) (i32.const 128)))
              (local.set $v (i32.shr_u (local.get $v) (i32.const 7)))
              (br $more))))
          (func (export "alloc") (param i32) (result i32) (i32.const 4096))
          (func (export "handle") (param i32 i32) (result i64) (i64.const 0))
          (func (export "read") (param i32 i32) (result i64) {body}))"#
    );
    with_section(&wat::parse_str(wat).unwrap(), "ship.api.v1", &guestbook_description())
}

/// A module whose command reads `agent`'s `interface` with `payload` once and answers with what
/// came back: another agent on the ship, asking what only the owner may ask.
fn prober(agent: &str, interface: &str, payload: &[u8]) -> Vec<u8> {
    let request = ReadRequest { agent: agent.into(), interface: interface.into(), payload: payload.to_vec() }.encode_to_vec();
    let wat = format!(
        "(module (import \"host\" \"read\" (func $read (param i32 i32 i32 i32) (result i64))) (memory (export \"memory\") 2) (data (i32.const 16) \"{}\") (func (export \"alloc\") (param i32) (result i32) (i32.const 4096)) (func (export \"handle\") (param i32 i32) (result i64) (local $n i64) (local.set $n (call $read (i32.const 16) (i32.const {}) (i32.const 8192) (i32.const 50000))) (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (local.get $n))))",
        wat_bytes(&request),
        request.len()
    );
    wat::parse_str(wat).unwrap()
}

fn render_call(entries: Vec<Vec<u8>>, state: Option<Vec<u8>>) -> Vec<u8> {
    Call { method: RENDER.into(), body: ship_proto::Render { entries, state }.encode_to_vec(), json: false }.encode_to_vec()
}

fn rendered(reply: &[u8]) -> ship_proto::Rendered {
    match CallReply::decode(reply).unwrap().result {
        Some(call_reply::Result::Body(body)) => ship_proto::Rendered::decode(&*body).unwrap(),
        other => panic!("not rendered: {other:?}"),
    }
}

fn piece(piece: &ship_proto::Piece) -> Result<serde_json::Value, String> {
    match piece.is.as_ref().unwrap() {
        ship_proto::piece::Is::Json(json) => Ok(serde_json::from_str(json).unwrap()),
        ship_proto::piece::Is::Why(why) => Err(why.clone()),
    }
}

/// What the guestbook's `Signature` is, encoded by hand: a name, and a mood by its number.
fn signature_bytes(name: &str, mood: u8) -> Vec<u8> {
    let mut out = vec![0x12, name.len() as u8];
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[0x20, mood]);
    out
}

/// A runtime with `~zod`, the guestbook as `book`, the kit as `kit`, the counter as `counter`
/// (untyped), and a device signed in to `~zod`; and the server in front of it.
struct Ship {
    rt: Arc<Runtime>,
    server: Option<Server>,
    token: String,
    _dir: TempDir,
}

impl Ship {
    fn new(label: &str, cfg: Config, server: ServerConfig) -> Ship {
        let dir = TempDir::new(label);
        let rt = Arc::new(Runtime::open(&dir.0, cfg).unwrap());
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        rt.install("~zod", "book", &book, &book_manifest(None)).unwrap();
        let kit = rt.add_module(&wasm("kit")).unwrap();
        rt.install("~zod", "kit", &kit, &providing(&["api", "command", "files", "kit"])).unwrap();
        let counter = rt.add_module(&wasm("counter")).unwrap();
        rt.install("~zod", "counter", &counter, &providing(&["counter"])).unwrap();
        let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
        let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
        let server = Server::start(rt.clone(), server).unwrap();
        Ship { rt, server: Some(server), token, _dir: dir }
    }

    fn server(&self) -> &Server {
        self.server.as_ref().unwrap()
    }

    fn get(&self, path: &str) -> (u16, String, Vec<u8>) {
        let auth = format!("Bearer {}", self.token);
        http(self.server().addr(), "GET", &format!("/ships/zod{path}"), &[("Authorization", &auth)], b"")
    }

    /// A GET whose answer is JSON when it says so, and otherwise the server's words as a string.
    fn json(&self, path: &str) -> (u16, serde_json::Value) {
        let (status, head, body) = self.get(path);
        (status, value_of(&head, &body))
    }

    fn sign(&self, agent: &str, name: &str) -> u64 {
        match self.rt.call_method("~zod", agent, "guestbook", "Sign", format!(r#"{{"signature": {{"name": {name:?}}}}}"#).as_bytes(), Encoding::Json).unwrap() {
            api::Called::Reply(body) => serde_json::from_slice::<serde_json::Value>(&body).unwrap()["number"].as_str().unwrap().parse().unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn scribble(&self, agent: &str, raw: &[u8]) {
        let body = format!(r#"{{"raw": "{}"}}"#, api::base64(raw));
        assert!(matches!(self.rt.call_method("~zod", agent, "guestbook", "Scribble", body.as_bytes(), Encoding::Json), Ok(api::Called::Reply(_))));
    }

    /// The signature the door's `Get` answers for `number`, as JSON.
    fn got(&self, number: u64) -> serde_json::Value {
        match self.rt.call_method("~zod", "book", "guestbook", "Get", format!(r#"{{"number": {number}}}"#).as_bytes(), Encoding::Json).unwrap() {
            api::Called::Reply(body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn renders(&self, from: usize) -> usize {
        self.rt.inner.notes_of("render call", "book/guestbook", from).len()
    }
}

fn value_of(head: &str, body: &[u8]) -> serde_json::Value {
    if head.lines().any(|line| line.eq_ignore_ascii_case("content-type: application/json")) {
        serde_json::from_slice(body).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(body)))
    } else {
        serde_json::Value::String(String::from_utf8_lossy(body).into_owned())
    }
}

/// One HTTP request; the status, the head, and the body of the answer.
fn http(addr: std::net::SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n").expect("an HTTP answer");
    let top = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = top.split(' ').nth(1).unwrap().parse().unwrap();
    (status, top, raw[split + 4..].to_vec())
}

/// Start a request on a connection of its own and return the connection, its answer unread.
fn begin(addr: std::net::SocketAddr, path: &str, token: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
    stream
}

fn finish(mut stream: TcpStream) -> (u16, String, Vec<u8>) {
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n").expect("an HTTP answer");
    let top = String::from_utf8_lossy(&raw[..split]).into_owned();
    (top.split(' ').nth(1).unwrap().parse().unwrap(), top, raw[split + 4..].to_vec())
}

/// The word an answer's head names its outcome by (`Ship-Outcome`), if it names one.
fn outcome(head: &str) -> Option<&str> {
    head.lines().find_map(|line| line.strip_prefix("Ship-Outcome: "))
}

const ENTRIES: &str = "/agents/book/api/guestbook/log/entries";
const CHECKPOINT: &str = "/agents/book/api/guestbook/log/checkpoint";

// The bound on render calls.

/// The calls `render_batches` makes for `count` entries when a call falls exactly when `fails`
/// says (a limit or a trap: `Err(())`), the sizes of its batches, and the pieces placed: in order,
/// `None` for an entry whose call fell with it alone. Nothing stops it early.
fn batches(count: usize, fails: impl Fn(&std::ops::Range<usize>) -> bool) -> (usize, Vec<usize>, Vec<Option<usize>>) {
    let (mut sizes, mut placed) = (Vec::new(), Vec::new());
    let done = api::render_batches(
        count,
        |range| {
            sizes.push(range.len());
            Ok::<_, ()>(if fails(&range) { Err(()) } else { Ok(range.collect::<Vec<usize>>()) })
        },
        |i, piece| {
            assert_eq!(i, placed.len(), "placed out of order");
            placed.push(piece.ok());
            Ok(true)
        },
        || true,
    )
    .unwrap();
    assert_eq!(done, count);
    (sizes.len(), sizes, placed)
}

/// `floor(log2(n))`, and `ceil(log2(n + 1))`.
fn log2_floor(n: usize) -> usize {
    (usize::BITS - 1 - n.leading_zeros()) as usize
}

fn log2_ceil_plus_one(n: usize) -> usize {
    (usize::BITS - n.leading_zeros()) as usize
}

#[test]
fn rendering_grows_from_one_entry_halves_on_a_limit_and_is_bounded_in_calls() {
    // Nothing to render: no call.
    assert_eq!(batches(0, |_| true).0, 0);
    // Everything fits: one entry, then twice as many each time, ceil(log2(n + 1)) calls.
    for count in [1, 2, 3, 7, 8, 100, 1024] {
        let (calls, sizes, placed) = batches(count, |_| false);
        assert_eq!(calls, log2_ceil_plus_one(count), "{count}: {sizes:?}");
        assert_eq!(sizes[0], 1);
        assert_eq!(placed, (0..count).map(Some).collect::<Vec<_>>());
    }
    assert_eq!(batches(7, |_| false).1, [1, 2, 4]);
    // Every call falling (a limit, or a trap on every call): each entry alone, given as not
    // rendered, n calls.
    for count in [1, 2, 3, 64, 1000] {
        let (calls, _, placed) = batches(count, |_| true);
        assert_eq!(calls, count);
        assert_eq!(placed, vec![None; count]);
    }
    // A call over more than `most` entries falls (a limit on the reply's size, say): every entry
    // comes out, in order, within n + floor(log2(n)) calls, and no batch after a fall is larger
    // than half the one that fell.
    for (count, most) in [(10, 3), (1000, 7), (1024, 1), (37, 36), (1024, 300), (1000, 2), (100, 40)] {
        let (calls, sizes, placed) = batches(count, |range| range.len() > most);
        assert!(calls <= count + log2_floor(count), "{count} {most}: {calls} calls, {sizes:?}");
        assert_eq!(placed, (0..count).map(Some).collect::<Vec<_>>());
        if let Some(failed) = sizes.iter().position(|size| *size > most) {
            assert!(sizes[failed + 1..].iter().all(|size| *size <= sizes[failed] / 2), "{sizes:?}");
        }
    }
    // Only entry 5 falls (its call traps, say), alone or with others: it alone is given as not
    // rendered, and the page is never stuck on it.
    let (calls, _, placed) = batches(9, |range| range.contains(&5));
    assert!(calls <= 9 + log2_floor(9), "{calls}");
    assert_eq!(placed, (0..9).map(|n| (n != 5).then_some(n)).collect::<Vec<_>>());
    // The worst case is about n: calls falling whenever more than one, every entry alone after.
    let (calls, _, _) = batches(1000, |range| range.len() > 1);
    assert_eq!(calls, 1001);
    // `more` is asked before every call but the first; no means stop, with a prefix, and the first
    // call is always made.
    let mut calls = 0;
    let mut asked = 0;
    let done = api::render_batches(
        10,
        |range| {
            calls += 1;
            Ok::<_, ()>(Ok::<_, ()>(range.collect::<Vec<usize>>()))
        },
        |_, _| Ok(true),
        || {
            asked += 1;
            asked < 2
        },
    )
    .unwrap();
    assert_eq!((done, calls, asked), (3, 2, 2));
    let done = api::render_batches(10, |range| Ok::<_, ()>(Ok::<_, ()>(range.collect::<Vec<usize>>())), |_, _| Ok(true), || false).unwrap();
    assert_eq!(done, 1, "the first call is always made");
    // An entry `place` does not take stops rendering there: nothing after it, and no more calls.
    let mut calls = 0;
    let done = api::render_batches(10, |range| { calls += 1; Ok::<_, ()>(Ok::<_, ()>(range.collect::<Vec<usize>>())) }, |i, _| Ok(i < 2), || true).unwrap();
    assert_eq!((done, calls), (2, 2));
    // A call's error ends it there.
    let mut calls = 0;
    assert_eq!(api::render_batches::<usize, (), &str>(8, |_| { calls += 1; if calls == 3 { Err("stop") } else { Ok(Err(())) } }, |_, _| Ok(true), || true), Err("stop"));
    assert_eq!(calls, 3);
}

/// The time budget, with the elapsed time given: another call is made at exactly twice
/// `max_event_millis`, and none a millisecond past it.
#[test]
fn the_time_budget_is_twice_max_event_millis() {
    for millis in [100, 5000, 1] {
        let budget = Duration::from_millis(2 * millis);
        assert!(api::time_left(Duration::ZERO, millis));
        assert!(api::time_left(budget, millis), "{millis}");
        assert!(!api::time_left(budget + Duration::from_millis(1), millis), "{millis}");
        assert!(!api::time_left(budget + Duration::from_nanos(1), millis), "{millis}");
    }
    assert_eq!(api::RENDER_TIME_FACTOR, 2);
}

// Rendering through `Runtime::read`.

/// `ship.render` through the owner's read: entries that decode, one that does not, an unknown
/// enum number, a state; a history's state; an interface with no log; another agent asking; an
/// owner's command; and JSON.
#[test]
fn the_owner_alone_renders_a_log_through_read() {
    let ship = Ship::new("render-read", fast(), ServerConfig::default());
    let rt = &ship.rt;
    let one = ship.sign("book", "one");
    let entries = vec![signature_bytes("one", 1), vec![0xff, 0xff, 0xff], signature_bytes("odd", 7), Vec::new()];
    let state = vec![0x0a, 7, 0x08, one as u8, 0x12, 3, b'o', b'n', b'e', 0x10, 1];
    let out = rendered(&rt.read("~zod", "book", "guestbook", &render_call(entries.clone(), Some(state))).unwrap());
    assert_eq!(out.entries.len(), 4);
    assert_eq!(piece(&out.entries[0]).unwrap()["name"], "one");
    assert_eq!(piece(&out.entries[0]).unwrap()["mood"], "MOOD_HAPPY");
    let undecoded = ship_proto::LogHead::decode(&[0xff, 0xff, 0xff][..]).unwrap_err().to_string();
    assert_eq!(piece(&out.entries[1]), Err(undecoded));
    let odd = piece(&out.entries[2]).unwrap_err();
    assert!(odd.starts_with("it decodes, and cannot be written as JSON: "), "{odd}");
    assert_eq!(piece(&out.entries[3]).unwrap()["mood"], "MOOD_UNSPECIFIED");
    let state = piece(out.state.as_ref().unwrap()).unwrap();
    assert_eq!(state, serde_json::json!({"signatures": [{"number": one.to_string(), "name": "one", "stamp": "", "mood": "MOOD_UNSPECIFIED", "tags": [], "scores": {}, "signedAt": "0"}], "next": "1"}));
    // A history: its entries render, and a state handed to it is why it has none.
    let visit = vec![0x0a, 4, b'~', b'n', b'e', b'c'];
    let history = rendered(&rt.read("~zod", "book", "visits", &render_call(vec![visit], Some(vec![]))).unwrap());
    assert_eq!(piece(&history.entries[0]).unwrap(), serde_json::json!({"who": "~nec"}));
    assert_eq!(piece(history.state.as_ref().unwrap()), Err("this log is a history, and has no state".to_string()));
    // An interface with no log: exactly what an unknown method is answered with.
    let unknown = |interface: &str| CallReply { result: Some(call_reply::Result::Fault(Fault { code: "ship.no-such-method".into(), message: format!("{interface} has no method \"ship.render\"") })) };
    assert_eq!(CallReply::decode(&*rt.read("~zod", "kit", "kit", &render_call(entries.clone(), None)).unwrap()).unwrap(), unknown("kit"));
    // Another agent on this ship asking, though it may read the interface: the same.
    let probe = rt.add_module(&prober("book", "guestbook", &render_call(entries.clone(), None))).unwrap();
    let uses = vec![Use { agent: "book".into(), interface: "guestbook".into(), read: true, send: false, ship: String::new(), ask: false }];
    rt.install("~zod", "probe", &probe, &Manifest { provides: providing(&["probe"]).provides, uses }).unwrap();
    let probed = rt.deliver("~zod", "probe", b"").unwrap().reply;
    assert_eq!(CallReply::decode(&*probed).unwrap(), unknown("guestbook"));
    // As a command, the owner's: refused as an unknown method is, nothing kept.
    match rt.deliver_on("~zod", "book", "guestbook", &render_call(entries.clone(), None)) {
        Err(crate::Error::Rejected(crate::Rejection::Refused(fault))) => assert_eq!(fault.code, "ship.no-such-method"),
        other => panic!("{other:?}"),
    }
    // JSON asked: not understood.
    let json = Call { method: RENDER.into(), body: b"{}".to_vec(), json: true }.encode_to_vec();
    match CallReply::decode(&*rt.read("~zod", "book", "guestbook", &json).unwrap()).unwrap().result {
        Some(call_reply::Result::Fault(fault)) => assert_eq!(fault.code, "ship.not-understood"),
        other => panic!("{other:?}"),
    }
}

/// The probe agent (`agents/probe`, for the real-browser test) refuses an agent on its own ship
/// that is not the owner, even one the owner let read its interface: its own `owner-only` fault,
/// from its own handler; and answers the owner the same question.
#[test]
fn the_probe_refuses_another_agent_with_its_own_fault() {
    let dir = TempDir::new("probe-owner");
    let rt = Runtime::open(&dir.0, fast()).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let probe = rt.add_module(&wasm("probe")).unwrap();
    rt.install("~zod", "probe", &probe, &providing(&["probe"])).unwrap();
    // `State`, as a typed question: an empty body.
    let asked = Call { method: "State".into(), body: Vec::new(), json: false }.encode_to_vec();
    let asker = rt.add_module(&prober("probe", "probe", &asked)).unwrap();
    let uses = vec![Use { agent: "probe".into(), interface: "probe".into(), read: true, send: false, ship: String::new(), ask: false }];
    rt.install("~zod", "asker", &asker, &Manifest { provides: providing(&["asker"]).provides, uses }).unwrap();
    let answered = rt.deliver("~zod", "asker", b"").unwrap().reply;
    match CallReply::decode(&*answered).unwrap().result {
        Some(call_reply::Result::Fault(fault)) => assert_eq!((fault.code.as_str(), fault.message.as_str()), ("owner-only", "only the ship's owner may use the probe")),
        other => panic!("{other:?}"),
    }
    // The owner, asking the same: answered.
    match CallReply::decode(&*rt.read("~zod", "probe", "probe", &asked).unwrap()).unwrap().result {
        Some(call_reply::Result::Body(_)) => {}
        other => panic!("{other:?}"),
    }
}

/// A module whose command stores `value` under the key `seen` and answers nothing: what an earlier
/// module under the probe's name could have left.
fn seen_writer(value: &[u8]) -> Vec<u8> {
    let wat = format!(
        "(module (import \"host\" \"kv_put\" (func $put (param i32 i32 i32 i32))) (memory (export \"memory\") 2) (data (i32.const 16) \"seen\") (data (i32.const 64) \"{}\") (func (export \"alloc\") (param i32) (result i32) (i32.const 8192)) (func (export \"handle\") (param i32 i32) (result i64) (call $put (i32.const 16) (i32.const 4) (i32.const 64) (i32.const {})) (i64.const 0)))",
        wat_bytes(value),
        value.len()
    );
    wat::parse_str(wat).unwrap()
}

/// A module whose command stores under `seen` a `Seen` of `count` one-byte notes (`x`) and the empty
/// name written out (`0x12 0x00`): `3 * count + 2` bytes, made in the module's memory by a loop so
/// that a value near the 1 MiB limit of one stored value costs nothing to carry.
fn seen_filler(count: u32) -> Vec<u8> {
    let length = 3 * count + 2;
    let pages = (65536 + length).div_ceil(65536) + 1;
    let wat = format!(
        "(module (import \"host\" \"kv_put\" (func $put (param i32 i32 i32 i32))) (memory (export \"memory\") {pages}) (data (i32.const 16) \"seen\") \
         (func (export \"alloc\") (param i32) (result i32) (i32.const 4096)) \
         (func (export \"handle\") (param i32 i32) (result i64) (local $i i32) (local $at i32) (local.set $at (i32.const 65536)) \
         (block $done (loop $more (br_if $done (i32.ge_u (local.get $i) (i32.const {count}))) \
         (i32.store8 (local.get $at) (i32.const 10)) (i32.store8 offset=1 (local.get $at) (i32.const 1)) (i32.store8 offset=2 (local.get $at) (i32.const 120)) \
         (local.set $at (i32.add (local.get $at) (i32.const 3))) (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $more))) \
         (i32.store8 (local.get $at) (i32.const 18)) (i32.store8 offset=1 (local.get $at) (i32.const 0)) \
         (call $put (i32.const 16) (i32.const 4) (i32.const 65536) (i32.const {length})) (i64.const 0)))"
    );
    wat::parse_str(wat).unwrap()
}

/// A protobuf field holding `bytes`, as the probe's `Seen` and `NextRequest` write a string.
fn string_field(number: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(number << 3 | 2);
    let mut length = bytes.len();
    while length >= 0x80 {
        out.push((length as u8 & 0x7f) | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
    out.extend_from_slice(bytes);
}

/// The probe's `Seen` read back by hand: its notes and its name.
fn seen_of(bytes: &[u8]) -> (Vec<String>, String) {
    let (mut notes, mut name, mut at) = (Vec::new(), String::new(), 0);
    while at < bytes.len() {
        let tag = bytes[at];
        at += 1;
        let (mut length, mut shift) = (0usize, 0);
        loop {
            let byte = bytes[at];
            at += 1;
            length |= ((byte & 0x7f) as usize) << shift;
            shift += 7;
            if byte < 0x80 {
                break;
            }
        }
        let text = String::from_utf8(bytes[at..at + length].to_vec()).unwrap();
        at += length;
        match tag {
            0x0a => notes.push(text),
            0x12 => name = text,
            other => panic!("an unexpected field {other:#x}"),
        }
    }
    (notes, name)
}

/// What an earlier module left under `seen` that decodes but is out of bounds is held to the
/// probe's bounds when the probe, replacing it under the same name, loads it: a note over 512 bytes
/// dropped, the last 64 notes kept, a name over 64 bytes made empty; and still within them after a
/// `Next`. A stored value longer than the probe could have written (33,026 bytes) is not decoded at
/// all, up to one near the 1 MiB limit of a stored value, on a runtime whose agents have 8 MiB of
/// memory.
#[test]
fn the_probe_holds_what_an_earlier_module_left_to_its_bounds() {
    let dir = TempDir::new("probe-bounds");
    let rt = Runtime::open(&dir.0, Config { max_memory_bytes: 8 << 20, ..fast() }).unwrap();
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let probe = rt.add_module(&wasm("probe")).unwrap();
    let state = || match rt.call_method("~zod", "probe", "probe", "State", b"", Encoding::Protobuf).unwrap() {
        api::Called::Reply(body) => seen_of(&body),
        other => panic!("{other:?}"),
    };
    let cases: Vec<(&str, Vec<String>, String, Vec<String>)> = vec![
        ("65 short notes", (0..65).map(|n| format!("note {n}")).collect(), "a name".into(), (1..65).map(|n| format!("note {n}")).collect()),
        ("one 513-byte note", vec!["before".into(), "x".repeat(513), "after".into()], String::new(), vec!["before".into(), "after".into()]),
        ("a 65-byte name", vec!["kept".into()], "n".repeat(65), vec!["kept".into()]),
    ];
    for (what, notes, name, kept) in cases {
        let mut value = Vec::new();
        for note in &notes {
            string_field(1, note.as_bytes(), &mut value);
        }
        string_field(2, name.as_bytes(), &mut value);
        let writer = rt.add_module(&seen_writer(&value)).unwrap();
        rt.install("~zod", "probe", &writer, &providing(&["probe"])).unwrap();
        rt.deliver("~zod", "probe", b"").unwrap();
        rt.install("~zod", "probe", &probe, &providing(&["probe"])).unwrap();
        let held = if name.len() > 64 { String::new() } else { name.clone() };
        assert_eq!(state(), (kept.clone(), held), "{what}");
        let mut next = Vec::new();
        string_field(1, b"next", &mut next);
        assert!(matches!(rt.call_method("~zod", "probe", "probe", "Next", &next, Encoding::Protobuf).unwrap(), api::Called::Reply(_)), "{what}");
        assert_eq!(state(), (kept, "next".to_string()), "{what}");
    }
    // One-byte notes and the empty name written out: exactly the most the probe can write, then
    // one note more, then near the 1 MiB limit of one stored value.
    let exact = (33_026 - 2) / 3;
    assert_eq!(3 * exact + 2, 33_026);
    let near = ((1u32 << 20) - 2) / 3;
    assert!(3 * near + 2 <= 1 << 20 && 3 * (near + 1) + 2 > 1 << 20);
    for (what, count, kept) in [("exactly the bound", exact, 64), ("one note over the bound", exact + 1, 0), ("near the 1 MiB limit", near, 0)] {
        let filler = rt.add_module(&seen_filler(count)).unwrap();
        rt.install("~zod", "probe", &filler, &providing(&["probe"])).unwrap();
        rt.deliver("~zod", "probe", b"").unwrap();
        rt.install("~zod", "probe", &probe, &providing(&["probe"])).unwrap();
        assert_eq!(state(), (vec!["x".to_string(); kept], String::new()), "{what}");
        let mut next = Vec::new();
        string_field(1, b"next", &mut next);
        assert!(matches!(rt.call_method("~zod", "probe", "probe", "Next", &next, Encoding::Protobuf).unwrap(), api::Called::Reply(_)), "{what}");
        assert_eq!(state(), (vec!["x".to_string(); kept], "next".to_string()), "{what}");
    }
    // The near-1 MiB value written again, the probe put back over it, and the same ship's file
    // opened again with a fuel budget of 1,000,000 an event: the probe never loads the value (the
    // host answers with its length alone), so the budget is enough.
    let filler = rt.add_module(&seen_filler(near)).unwrap();
    rt.install("~zod", "probe", &filler, &providing(&["probe"])).unwrap();
    rt.deliver("~zod", "probe", b"").unwrap();
    rt.install("~zod", "probe", &probe, &providing(&["probe"])).unwrap();
    drop(rt);
    let rt = Runtime::open(&dir.0, Config { max_memory_bytes: 8 << 20, fuel_per_event: 1_000_000, ..fast() }).unwrap();
    let state = |ship: &str| match rt.call_method(ship, "probe", "probe", "State", b"", Encoding::Protobuf).unwrap() {
        api::Called::Reply(body) => seen_of(&body),
        other => panic!("{other:?}"),
    };
    let mut next = Vec::new();
    string_field(1, b"small", &mut next);
    let next = |ship: &str| rt.call_method(ship, "probe", "probe", "Next", &next, Encoding::Protobuf);
    // First, on a fresh ship at the same budget, an empty probe answers both: the budget itself is
    // enough.
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~nec", &kernel).unwrap();
    rt.install("~nec", "probe", &rt.add_module(&wasm("probe")).unwrap(), &providing(&["probe"])).unwrap();
    assert_eq!(state("~nec"), (vec![], String::new()));
    assert!(matches!(next("~nec"), Ok(api::Called::Reply(_))));
    assert_eq!(state("~nec"), (vec![], "small".to_string()));
    // Then the ship holding the near-1 MiB value: nothing kept, `Next` takes, and the new name.
    assert_eq!(state("~zod"), (vec![], String::new()));
    let nexted = next("~zod");
    assert!(matches!(nexted, Ok(api::Called::Reply(_))), "{nexted:?}");
    assert_eq!(state("~zod"), (vec![], "small".to_string()));
}

// The entries and checkpoint routes.

#[test]
fn a_log_in_json_holds_what_the_door_writes_and_what_does_not_decode() {
    let ship = Ship::new("entries", fast(), ServerConfig::default());
    // An empty log: no entries, the head at nothing, and no render asked.
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let from = ship.rt.inner.notes_len();
    assert_eq!(ship.json(ENTRIES), (200, serde_json::json!({"entries": [], "head": {"seq": "0", "hash": ""}})));
    assert_eq!(ship.renders(from), 0);
    let one = ship.sign("book", "one");
    ship.scribble("book", &[0xff, 0xff, 0xff]);
    ship.scribble("book", &signature_bytes("odd", 7));
    let two = ship.sign("book", "two");
    let (status, head, body) = ship.get(ENTRIES);
    assert_eq!(status, 200);
    assert!(head.contains("Content-Type: application/json") && head.contains("Content-Security-Policy: sandbox; default-src 'none'") && head.contains("X-Content-Type-Options: nosniff") && head.contains("Cache-Control: no-store"), "{head}");
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = answer["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    // Each value is what the door's Get writes of the same signature.
    assert_eq!(entries[0], serde_json::json!({"seq": "1", "value": ship.got(one)}));
    let undecoded = ship_proto::LogHead::decode(&[0xff, 0xff, 0xff][..]).unwrap_err().to_string();
    assert_eq!(entries[1], serde_json::json!({"seq": "2", "undecoded": "////", "why": undecoded}));
    assert_eq!((entries[2]["seq"].as_str(), entries[2]["undecoded"].as_str()), (Some("3"), Some(api::base64(&signature_bytes("odd", 7)).as_str())));
    assert!(entries[2]["why"].as_str().unwrap().starts_with("it decodes, and cannot be written as JSON: "), "{}", entries[2]);
    assert_eq!(entries[3], serde_json::json!({"seq": "4", "value": ship.got(two)}));
    let (seq, hash) = ship.rt.log_head("~zod", "book", "guestbook").unwrap().unwrap();
    assert_eq!(answer["head"], serde_json::json!({"seq": seq.to_string(), "hash": api::base64(&hash)}));
    // Three render calls for the four: one entry, then two, then the one left.
    assert_eq!(ship.renders(from), 3);
    // `after` and `max_bytes` choose the entries exactly as the protobuf route does.
    for query in ["?after=2", "?max_bytes=1", "?after=1&max_bytes=120", "?after=9", "?max_bytes=99999999999", "?other=1&after=1", "?after=%32", "?wait=0&after=3"] {
        let (_, _, raw) = ship.get(&format!("/logs/book/guestbook/entries{query}"));
        let listed = ship_proto::EntryList::decode(&*raw).unwrap();
        let seqs: Vec<String> = listed.entries.iter().map(|entry| ship_proto::EntryBody::decode(&*entry.body).unwrap().seq.to_string()).collect();
        let (status, json) = ship.json(&format!("{ENTRIES}{query}"));
        assert_eq!(status, 200, "{query}");
        let got: Vec<&str> = json["entries"].as_array().unwrap().iter().map(|entry| entry["seq"].as_str().unwrap()).collect();
        assert_eq!(got, seqs, "{query}");
    }
    // A parameter that is present and not a whole number is 400 on the JSON route, naming it; the
    // protobuf route reads the same queries as it always has (one not a number as left out).
    for (query, name) in [
        ("?after=abc", "after"),
        ("?after=", "after"),
        ("?after", "after"),
        ("?after=-1", "after"),
        ("?after=1.5", "after"),
        ("?after=%2B1", "after"),
        ("?after=18446744073709551616", "after"),
        ("?%61fter=x", "after"),
        ("?max_bytes=x", "max_bytes"),
        ("?max_bytes=99999999999999999999", "max_bytes"),
        ("?wait=soon", "wait"),
        ("?after=1&wait=1e3", "wait"),
    ] {
        let (status, head, words) = ship.get(&format!("{ENTRIES}{query}"));
        assert_eq!((status, String::from_utf8_lossy(&words).as_ref()), (400, format!("{name} is a whole number, written in decimal digits, of at most 64 bits").as_str()), "{query}");
        assert!(head.contains("Content-Type: text/plain") && head.contains("Content-Security-Policy: sandbox; default-src 'none'"), "{query}: {head}");
        assert_eq!(ship.get(&format!("/logs/book/guestbook/entries{query}")).0, 200, "{query}");
    }
    // Each key decoded once: a parameter given twice, under any spelling, is refused, and a key
    // that cannot be decoded too. An encoded name is that name.
    for (query, words) in [
        ("?after=1&after=x", "after is given more than once"),
        ("?after=1&after=1", "after is given more than once"),
        ("?after=1&%61fter=2", "after is given more than once"),
        ("?wait=1&wait=1", "wait is given more than once"),
        ("?%zz=1", "a name in the query cannot be decoded"),
    ] {
        let (status, _, said) = ship.get(&format!("{ENTRIES}{query}"));
        assert_eq!((status, String::from_utf8_lossy(&said).as_ref()), (400, words), "{query}");
    }
    let seqs = |path: &str| -> Vec<String> { ship.json(path).1["entries"].as_array().unwrap().iter().map(|entry| entry["seq"].as_str().unwrap().to_string()).collect() };
    assert_eq!(seqs(&format!("{ENTRIES}?%61fter=2")), seqs(&format!("{ENTRIES}?after=2")));
    // The protobuf route uses the first literal pair for each, and the default when its decoded
    // value does not parse: `after=1&after=x` and `after=%2B1` both read from after entry 1 there.
    let protobuf = |query: &str| -> Vec<u64> {
        let (_, _, raw) = ship.get(&format!("/logs/book/guestbook/entries{query}"));
        ship_proto::EntryList::decode(&*raw).unwrap().entries.iter().map(|entry| ship_proto::EntryBody::decode(&*entry.body).unwrap().seq).collect()
    };
    assert_eq!(protobuf("?after=1&after=x"), [2, 3, 4]);
    assert_eq!(protobuf("?after=%2B1"), [2, 3, 4]);
    assert_eq!(protobuf("?%61fter=2"), [1, 2, 3, 4]);
    // The visits: a history, rendered the same way.
    assert_eq!(ship.rt.call_method("~zod", "book", "visits", "Visit", br#"{"who": "~nec"}"#, Encoding::Json).map(|_| ()).ok(), Some(()));
    let (status, json) = ship.json("/agents/book/api/visits/log/entries");
    assert_eq!((status, &json["entries"][0]["value"]), (200, &serde_json::json!({"who": "~nec"})));
}

#[test]
fn each_refusal_of_the_log_routes_has_its_status() {
    let ship = Ship::new("refusals", fast(), ServerConfig::default());
    let addr = ship.server().addr();
    for path in ["/agents/nobody/api/guestbook/log/entries", "/agents/nobody/api/guestbook/log/checkpoint"] {
        assert_eq!(ship.json(path), (404, serde_json::json!("no such agent")), "{path}");
    }
    // An untyped agent, an interface not described, and one with no log.
    assert_eq!(ship.json("/agents/counter/api/counter/log/entries"), (404, serde_json::json!("this agent does not describe its interfaces")));
    assert_eq!(ship.json("/agents/book/api/nothing/log/entries"), (404, serde_json::json!("this agent describes no such interface")));
    assert_eq!(ship.json("/agents/kit/api/kit/log/entries"), (404, serde_json::json!("this interface has no log")));
    assert_eq!(ship.json("/agents/kit/api/kit/log/checkpoint"), (404, serde_json::json!("this interface has no log")));
    // A name that is not one.
    assert_eq!(ship.json("/agents/Book/api/guestbook/log/entries").0, 400);
    assert_eq!(ship.json("/agents/book/api/%2E%2E/log/entries").0, 400);
    // Not signed in, a ship that is not there, and a method the address does not take.
    assert_eq!(http(addr, "GET", &format!("/ships/zod{ENTRIES}"), &[], b"").0, 401);
    let auth = format!("Bearer {}", ship.token);
    assert_eq!(http(addr, "GET", &format!("/ships/nec{ENTRIES}"), &[("Authorization", &auth)], b"").0, 401);
    let (status, head, _) = http(addr, "POST", &format!("/ships/zod{ENTRIES}"), &[("Authorization", &auth)], b"");
    assert!(status == 405 && head.contains("Allow: GET"), "{head}");
    assert_eq!(http(addr, "DELETE", &format!("/ships/zod{CHECKPOINT}"), &[("Authorization", &auth)], b"").0, 405);
    // A cookie, which a GET may use as any route lets it.
    let cookie = format!("ship_token={}", ship.token);
    assert_eq!(http(addr, "GET", &format!("/ships/zod{ENTRIES}"), &[("Cookie", &cookie)], b"").0, 200);
    // No checkpoint yet: 404 in the protobuf route's words; a history never has one.
    let (status, head, body) = ship.get(CHECKPOINT);
    assert!(status == 200 && head.contains("Content-Type: application/json") && body == b"null", "{status} {head}");
    assert_eq!(ship.json("/agents/book/api/visits/log/checkpoint"), (200, serde_json::Value::Null));
}

/// A log trimmed past `after` is 410 with where it starts now, in JSON; its checkpoint is the
/// book, rendered; and reading on from its `seq` gives what comes after.
#[test]
fn a_trimmed_log_is_410_and_its_checkpoint_is_rendered() {
    let ship = Ship::new("trimmed", Config { checkpoint_min_bytes: 500, ..fast() }, ServerConfig::default());
    for n in 0..40 {
        ship.sign("book", &format!("visitor {n} with a name long enough to fill the log"));
    }
    let signed = ship.rt.log_checkpoint("~zod", "book", "guestbook").unwrap().expect("a checkpoint");
    let body = ship_proto::CheckpointBody::decode(&*signed.body).unwrap();
    let base = match ship.rt.log_entries("~zod", "book", "guestbook", 0, 1 << 20) {
        Err(crate::Error::LogTrimmed(base)) => base,
        other => panic!("not trimmed: {other:?}"),
    };
    let (status, head, raw) = ship.get(&format!("{ENTRIES}?after=0"));
    assert!(head.contains("Content-Type: application/json") && head.contains("Content-Security-Policy: sandbox; default-src 'none'"), "{head}");
    assert_eq!((status, serde_json::from_slice::<serde_json::Value>(&raw).unwrap()), (410, serde_json::json!({"base": base.to_string()})));
    let (status, checkpoint) = ship.json(CHECKPOINT);
    assert_eq!(status, 200);
    assert_eq!(checkpoint["seq"], body.seq.to_string());
    let signatures = checkpoint["state"]["signatures"].as_array().unwrap();
    assert_eq!(signatures.len() as u64, body.seq);
    assert_eq!(signatures[0]["name"], "visitor 0 with a name long enough to fill the log");
    let (status, after) = ship.json(&format!("{ENTRIES}?after={}", body.seq));
    assert_eq!(status, 200);
    assert_eq!(after["entries"][0]["seq"], (body.seq + 1).to_string());
}

/// The JSON of a batch past the agent's reply limit is rendered in halves; an entry whose JSON
/// alone is past it is given as not rendered within the agent's limits; and with no fuel at all
/// for any call, every entry is, in exactly 2n - 1 calls.
#[test]
fn renders_past_the_agents_limits_are_halved_and_counted() {
    let dir = TempDir::new("halving-dir");
    let open = |cfg: Config| Arc::new(Runtime::open(&dir.0, cfg).unwrap());
    let small = Config { max_reply_bytes: 4096, ..fast() };
    let rt = open(small.clone());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &book_manifest(None)).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
    let sign = |rt: &Runtime, name: &str| {
        let body = format!(r#"{{"signature": {{"name": "{name}"}}}}"#);
        assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(api::Called::Reply(_))));
    };
    // Twenty signatures of some 300 bytes of JSON each: past 4 KiB together, each well within.
    for n in 0..20 {
        sign(&rt, &format!("{n:02} {}", "x".repeat(150)));
    }
    // And one whose JSON alone is past it.
    sign(&rt, &"y".repeat(5000));
    rt.inner.recording.store(true, Ordering::SeqCst);
    let server = Server::start(rt.clone(), ServerConfig::default()).unwrap();
    let auth = format!("Bearer {token}");
    let from = rt.inner.notes_len();
    let (status, head, raw) = http(server.addr(), "GET", &format!("/ships/zod{ENTRIES}"), &[("Authorization", &auth)], b"");
    let json = value_of(&head, &raw);
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 21);
    for (n, entry) in entries.iter().take(20).enumerate() {
        assert_eq!(entry["value"]["name"], format!("{n:02} {}", "x".repeat(150)));
    }
    assert_eq!(entries[20]["why"], BEYOND_LIMITS);
    assert_eq!(entries[20]["seq"], "21");
    let calls = rt.inner.notes_of("render call", "book/guestbook", from).len();
    assert!(calls > 1 && calls <= 21 + 4, "{calls}");
    drop(server);
    drop(rt);
    // The same ship with too little fuel for any call: every entry is given as not rendered,
    // after exactly the whole tree of calls.
    let starved = open(Config { fuel_per_event: 1_000, ..small });
    starved.inner.recording.store(true, Ordering::SeqCst);
    let server = Server::start(starved.clone(), ServerConfig::default()).unwrap();
    let (status, head, raw) = http(server.addr(), "GET", &format!("/ships/zod{ENTRIES}?after=13"), &[("Authorization", &auth)], b"");
    let json = value_of(&head, &raw);
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 8);
    assert!(entries.iter().all(|entry| entry["why"] == BEYOND_LIMITS && entry["undecoded"].is_string()), "{json}");
    assert_eq!(starved.inner.notes_of("render call", "book/guestbook", 0).len(), 8);
}

/// What a module that cannot render, or renders wrongly, comes to: 501 for one built before
/// rendering; 502 for every answer that is not what was asked for, and for one that traps.
#[test]
fn a_render_that_is_not_what_was_asked_for_is_502_and_an_old_module_501() {
    let ship = Ship::new("canned", fast(), ServerConfig::default());
    let rt = &ship.rt;
    let real = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "old", &real, &book_manifest(None)).unwrap();
    ship.sign("old", "one");
    let body = |rendered: ship_proto::Rendered| CallReply { result: Some(call_reply::Result::Body(rendered.encode_to_vec())) }.encode_to_vec();
    let json = |text: &str| ship_proto::Piece { is: Some(ship_proto::piece::Is::Json(text.into())) };
    let why = |text: &str| ship_proto::Piece { is: Some(ship_proto::piece::Is::Why(text.into())) };
    let fault = |code: &str| CallReply { result: Some(call_reply::Result::Fault(Fault { code: code.into(), message: "m".into() })) }.encode_to_vec();
    let entries = "/agents/old/api/guestbook/log/entries";
    let cases: Vec<(&str, Option<Vec<u8>>, u16)> = vec![
        // A module built before rendering answers as for any method it does not have.
        ("old module", Some(fault("ship.no-such-method")), 501),
        ("another fault", Some(fault("ship.no-such-interface")), 502),
        ("two pieces for one entry", Some(body(ship_proto::Rendered { entries: vec![json("1"), json("2")], state: None })), 502),
        ("no piece", Some(body(ship_proto::Rendered::default())), 502),
        ("a piece that is neither", Some(body(ship_proto::Rendered { entries: vec![ship_proto::Piece::default()], state: None })), 502),
        ("a piece that is not JSON", Some(body(ship_proto::Rendered { entries: vec![json("{")], state: None })), 502),
        ("JSON and more", Some(body(ship_proto::Rendered { entries: vec![json("{} {}")], state: None })), 502),
        ("a state not asked for", Some(body(ship_proto::Rendered { entries: vec![json("{}")], state: Some(json("{}")) })), 502),
        ("a body that is not Rendered", Some(CallReply { result: Some(call_reply::Result::Body(vec![0xff])) }.encode_to_vec()), 502),
        ("a CallReply with neither", Some(CallReply::default().encode_to_vec()), 502),
        ("not a CallReply", Some(vec![0xff, 0xff]), 502),
    ];
    for (what, reply, status) in &cases {
        let hash = rt.add_module(&canned(reply.as_deref())).unwrap();
        rt.install("~zod", "old", &hash, &book_manifest(None)).unwrap();
        let (got, head, words) = ship.get(entries);
        assert_eq!(got, *status, "{what}: {}", String::from_utf8_lossy(&words));
        assert!(head.contains("Content-Type: text/plain") && head.contains("Content-Security-Policy: sandbox; default-src 'none'"), "{what}: {head}");
    }
    // A module that traps on every call: the entry is given as stored, with why, and the page
    // goes on.
    let hash = rt.add_module(&canned(None)).unwrap();
    rt.install("~zod", "old", &hash, &book_manifest(None)).unwrap();
    let (status, trapped) = ship.json(entries);
    assert_eq!((status, trapped["entries"][0]["seq"].as_str(), trapped["entries"][0]["why"].as_str()), (200, Some("1"), Some(api::TRAPPED)), "{trapped}");
    // Rendered right, by hand: placed as it came.
    let hash = rt.add_module(&canned(Some(&body(ship_proto::Rendered { entries: vec![json(" [1, \"\u{e9}\"] ")], state: None })))).unwrap();
    rt.install("~zod", "old", &hash, &book_manifest(None)).unwrap();
    assert_eq!(ship.json(entries).1["entries"][0], serde_json::json!({"seq": "1", "value": [1, "\u{e9}"]}));
    let hash = rt.add_module(&canned(Some(&body(ship_proto::Rendered { entries: vec![why("no")], state: None })))).unwrap();
    rt.install("~zod", "old", &hash, &book_manifest(None)).unwrap();
    assert_eq!(ship.json(entries).1["entries"][0]["why"], "no");

    // The checkpoint: one for the old agent, put in its place by a ship that ran the real module.
    let ship2 = Ship::new("canned-checkpoint", Config { checkpoint_min_bytes: 500, ..fast() }, ServerConfig::default());
    for n in 0..30 {
        ship2.sign("book", &format!("visitor {n} with a name long enough to fill the log"));
    }
    assert!(ship2.rt.log_checkpoint("~zod", "book", "guestbook").unwrap().is_some());
    let cases: Vec<(&str, Vec<u8>, u16)> = vec![
        ("old module", fault("ship.no-such-method"), 501),
        ("no state", body(ship_proto::Rendered::default()), 502),
        ("an entry not asked for", body(ship_proto::Rendered { entries: vec![json("{}")], state: Some(json("{}")) }), 502),
        ("a state that is not JSON", body(ship_proto::Rendered { entries: vec![], state: Some(json("nope")) }), 502),
    ];
    for (what, reply, status) in &cases {
        let hash = ship2.rt.add_module(&canned(Some(reply))).unwrap();
        ship2.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
        assert_eq!(ship2.json(CHECKPOINT).0, *status, "{what}");
    }
    // A state the agent says does not decode: given as it is stored, with why.
    let hash = ship2.rt.add_module(&canned(Some(&body(ship_proto::Rendered { entries: vec![], state: Some(why("not a book")) })))).unwrap();
    ship2.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    let signed = ship2.rt.log_checkpoint("~zod", "book", "guestbook").unwrap().unwrap();
    let stored = ship_proto::CheckpointBody::decode(&*signed.body).unwrap();
    assert_eq!(ship2.json(CHECKPOINT), (200, serde_json::json!({"seq": stored.seq.to_string(), "undecoded": api::base64(&stored.state), "why": "not a book"})));
}

// What each request holds, and when it gives it back.

/// A long poll on the JSON route waits as the protobuf route's does, by the same code and under
/// the same limit (half the workers, questions to other ships among them), is woken by an append,
/// and gives its place back when it ends.
#[test]
fn the_json_long_poll_shares_the_waiting_limit_and_is_woken_by_an_append() {
    let ship = Ship::new("long-poll", fast(), ServerConfig { workers: 4, ..ServerConfig::default() });
    ship.sign("book", "one");
    let addr = ship.server().addr();
    // Woken by an append, long before its wait is up.
    let began = Instant::now();
    let polling = begin(addr, &format!("/ships/zod{ENTRIES}?after=1&wait=20"), &ship.token);
    eventually("the poll waiting", Duration::from_secs(5), || ship.server().waiting() == 1);
    ship.sign("book", "two");
    let (status, head, body) = finish(polling);
    assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());
    let json = value_of(&head, &body);
    assert_eq!((status, json["entries"][0]["seq"].as_str(), json["entries"][0]["value"]["name"].as_str()), (200, Some("2"), Some("two")));
    eventually("its place given back", Duration::from_secs(5), || ship.server().waiting() == 0);
    // With four workers two may wait: one on the protobuf route and one on the JSON route fill
    // that, and a third long poll on either is answered at once with what there is.
    let protobuf = begin(addr, "/ships/zod/logs/book/guestbook/entries?after=2&wait=3", &ship.token);
    let json_poll = begin(addr, &format!("/ships/zod{ENTRIES}?after=2&wait=3"), &ship.token);
    eventually("both waiting", Duration::from_secs(5), || ship.server().waiting() == 2);
    let began = Instant::now();
    let (status, json) = ship.json(&format!("{ENTRIES}?after=2&wait=3"));
    assert!(status == 200 && began.elapsed() < Duration::from_secs(2), "{status} {:?}", began.elapsed());
    assert_eq!(json["entries"], serde_json::json!([]));
    assert_eq!(ship.server().waiting(), 2);
    // And a question to another ship, which waits counted with them, is refused as too many.
    let auth = format!("Bearer {}", ship.token);
    let (status, head, _) = http(addr, "POST", "/ships/zod/ask/nec/book/api/guestbook/Get", &[("Authorization", &auth), ("Content-Type", "application/json")], b"{}");
    assert!(status == 503 && head.contains("Retry-After: 1") && outcome(&head) == Some("too-many-waiting"), "{status} {head}");
    // The raw route, refused the same way, names nothing.
    let (status, head, _) = http(addr, "POST", "/ships/zod/ask/nec/book/guestbook", &[("Authorization", &auth)], b"x");
    assert!(status == 503 && outcome(&head).is_none(), "{status} {head}");
    let (first, second) = (finish(protobuf), finish(json_poll));
    assert_eq!((first.0, second.0), (200, 200));
    eventually("their places given back", Duration::from_secs(5), || ship.server().waiting() == 0);
}

/// A client that goes away while its JSON long poll waits: nothing notices it until the wait
/// ends, as on the protobuf route. Held at the start of its wait, the request keeps its place
/// among the requests waiting after the client has gone; let go, it gives the place back when the
/// wait ends, and its worker comes back too: with two workers, a long poll and a plain request
/// are then served at once.
#[test]
fn a_client_that_goes_away_holds_its_place_until_the_wait_ends() {
    let ship = Ship::new("gone", fast(), ServerConfig { workers: 2, ..ServerConfig::default() });
    ship.sign("book", "one");
    let addr = ship.server().addr();
    let (reached, let_go) = ship.rt.inner.gates.arm("long poll waiting");
    let polling = begin(addr, &format!("/ships/zod{ENTRIES}?after=1&wait=2"), &ship.token);
    reached.recv_timeout(Duration::from_secs(10)).expect("the poll to begin waiting");
    drop(polling);
    // Gone, and the place still held while the request is held.
    std::thread::yield_now();
    assert_eq!(ship.server().waiting(), 1, "the place was given back while the request was held");
    drop(let_go);
    let gone = Instant::now();
    eventually("its place given back", Duration::from_secs(10), || ship.server().waiting() == 0);
    assert!(gone.elapsed() < Duration::from_secs(5), "{:?}", gone.elapsed());
    // Both workers serve again: a long poll holds one, and a plain request is answered by the
    // other at once (were the first worker still held, it would wait for the poll).
    let second = begin(addr, &format!("/ships/zod{ENTRIES}?after=1&wait=3"), &ship.token);
    eventually("the second poll waiting", Duration::from_secs(5), || ship.server().waiting() == 1);
    let began = Instant::now();
    assert_eq!(ship.json(ENTRIES).0, 200);
    assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
    assert_eq!(finish(second).0, 200);
}

/// At an app's address a log's wait is followed by a second look at the page session: one ended
/// while the request waited is answered 401, and nothing is read; one still open is answered with
/// what is there. While it waits it holds no page.
#[test]
fn a_page_session_ended_during_a_wait_is_looked_at_again_after_it() {
    let ship = Ship::new("page-wait", fast(), ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() });
    let after = ship.sign("book", "one");
    let device = ship.rt.devices("~zod").unwrap()[0].id;
    let code = ship.rt.page_codes("~zod", device, &["book".to_string()]).unwrap().remove(0).unwrap();
    let pass = ship.rt.page_enter("~zod", "book", &code).unwrap().unwrap();
    let token = ship.rt.page_open("~zod", "book", &pass).unwrap().unwrap();
    let addr = ship.server().addr();
    let poll = || {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        write!(stream, "GET /_ship/api/guestbook/log/entries?after={after}&wait=1 HTTP/1.1\r\nHost: book-0-zod.localhost:{}\r\nCookie: ship_page={token}\r\n\r\n", addr.port()).unwrap();
        stream
    };
    assert_eq!(finish(poll()).0, 200);
    let (reached, let_go) = ship.rt.inner.gates.arm("long poll waiting");
    let polling = poll();
    reached.recv_timeout(Duration::from_secs(10)).expect("the poll to begin waiting");
    // While it waits it holds no page: the page read is held by the cache and by this test alone.
    let page = ship.rt.page("~zod", "book").unwrap().unwrap();
    assert_eq!(Arc::strong_count(&page), 2);
    drop(page);
    assert_eq!(ship.rt.page_end("~zod", "book").unwrap(), 1);
    drop(let_go);
    let (status, _, body) = finish(polling);
    assert_eq!((status, String::from_utf8_lossy(&body).into_owned()), (401, "not signed in".to_string()));
}

/// A server being stopped: a long poll on the JSON route stops waiting within a stretch of its
/// loop, and a request held just before it renders renders nothing once the server is stopping.
#[test]
fn a_server_being_stopped_ends_a_wait_and_renders_nothing_more() {
    let mut ship = Ship::new("stopping", fast(), ServerConfig::default());
    ship.sign("book", "one");
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let addr = ship.server().addr();
    // A long poll of thirty seconds, then the server dropped.
    let polling = begin(addr, &format!("/ships/zod{ENTRIES}?after=1&wait=30"), &ship.token);
    eventually("the poll waiting", Duration::from_secs(5), || ship.server().waiting() == 1);
    let began = Instant::now();
    drop(ship.server.take());
    assert!(began.elapsed() < Duration::from_secs(3), "stopping took {:?}", began.elapsed());
    drop(polling);
    // A request held after reading the entries and before rendering them: the server is stopped
    // meanwhile, and nothing is rendered.
    let server = Server::start(ship.rt.clone(), ServerConfig::default()).unwrap();
    let shared = server.shared.clone();
    let from = ship.rt.inner.notes_len();
    let (reached, let_go) = ship.rt.inner.gates.arm("log json read");
    let asking = {
        let (addr, token) = (server.addr(), ship.token.clone());
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            write!(stream, "GET /ships/zod{ENTRIES} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw);
            raw
        })
    };
    reached.recv_timeout(Duration::from_secs(10)).expect("the request to reach its render");
    let stopping = std::thread::spawn(move || drop(server));
    eventually("the server stopping", Duration::from_secs(5), || shared.stop.load(Ordering::SeqCst));
    drop(let_go);
    stopping.join().unwrap();
    let _ = asking.join().unwrap();
    assert_eq!(ship.renders(from), 0, "rendered for a server being stopped");
}

/// A ship that is asleep is woken for each route, as for the protobuf route; and for each render
/// call the ship's slot is taken and let go (the ship can be put to sleep between requests).
#[test]
fn a_ship_asleep_is_woken_to_render_its_log() {
    let ship = Ship::new("asleep", Config { checkpoint_min_bytes: 500, ..fast() }, ServerConfig::default());
    for n in 0..30 {
        ship.sign("book", &format!("visitor {n} with a name long enough to fill the log"));
    }
    for path in [ENTRIES.to_string(), format!("{ENTRIES}?after=29"), CHECKPOINT.to_string()] {
        ship.rt.sleep_idle(Duration::ZERO);
        assert_eq!(ship.rt.awake(), 0);
        let (status, json) = ship.json(&path);
        assert!(status == 200 || status == 410, "{path}: {status} {json}");
        assert_eq!(ship.rt.awake(), 1, "{path}");
    }
}

// A JSON question to another ship.

/// Two runtimes on this machine, each with its network, with the book on `~zod` and on `~nec`
/// each allowed to ask the other, a server in front of `~nec`, and a device signed in there.
struct Two {
    a: Arc<Runtime>,
    b: Arc<Runtime>,
    server: Server,
    auth: String,
    nets: (Network, Network),
    _dirs: (TempDir, TempDir),
}

fn two(label: &str, server: ServerConfig) -> Two {
    let dirs = (TempDir::new(&format!("{label}-a")), TempDir::new(&format!("{label}-b")));
    let directory = Directory::new();
    let make = |dir: &TempDir, ship: &str, other: &str| {
        let rt = Arc::new(Runtime::open(&dir.0, fast()).unwrap());
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        rt.create_ship(ship, &kernel).unwrap();
        rt.install(ship, "book", &book, &book_manifest(Some(other))).unwrap();
        rt
    };
    let a = make(&dirs.0, "~zod", "~nec");
    let a_net = Network::start(a.clone(), directory.clone(), NetConfig::default()).unwrap();
    directory.set("~zod", a.public_key("~zod").unwrap(), a_net.addr()).unwrap();
    let b = make(&dirs.1, "~nec", "~zod");
    let b_net = Network::start(b.clone(), directory.clone(), NetConfig::default()).unwrap();
    directory.set("~nec", b.public_key("~nec").unwrap(), b_net.addr()).unwrap();
    let code = b.new_signin_code("~nec", Duration::from_secs(60)).unwrap();
    let auth = format!("Bearer {}", b.sign_in_once("~nec", &code, "test").unwrap().0);
    let server = Server::start(b.clone(), server).unwrap();
    Two { a, b, server, auth, nets: (a_net, b_net), _dirs: dirs }
}

impl Two {
    /// A JSON question from ~nec's owner, through ~nec's server: the status, the head, and the
    /// answer, as JSON when it says so.
    fn ask(&self, path: &str, body: &str) -> (u16, String, serde_json::Value) {
        let (status, head, raw) = http(self.server.addr(), "POST", &format!("/ships/nec/ask/{path}"), &[("Authorization", &self.auth), ("Content-Type", "application/json")], body.as_bytes());
        let value = value_of(&head, &raw);
        (status, head, value)
    }

    fn signatures_on_zod(&self) -> serde_json::Value {
        match self.a.call_method("~zod", "book", "guestbook", "Lookup", b"{}", Encoding::Json).unwrap() {
            api::Called::Reply(body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("{other:?}"),
        }
    }
}

/// A JSON question reaches the other ship's agent, which reads the JSON itself: its reply, its
/// fault with the door's status by code, a command refused as the wrong kind and not run, and
/// what the other ship's own rules say.
#[test]
fn a_json_question_goes_to_the_other_ships_agent_and_its_reply_or_fault_comes_back() {
    let t = two("ask-json", ServerConfig::default());
    match t.a.call_method("~zod", "book", "guestbook", "Sign", br#"{"signature": {"name": "on zod", "mood": "MOOD_HAPPY"}}"#, Encoding::Json).unwrap() {
        api::Called::Reply(_) => {}
        other => panic!("{other:?}"),
    }
    // The reply, as the other agent wrote it.
    let (status, head, reply) = t.ask("zod/book/api/guestbook/Get?within=10", r#"{"number": "1"}"#);
    assert_eq!(status, 200, "{reply}");
    assert!(head.contains("Content-Type: application/json") && head.contains("Content-Security-Policy: sandbox; default-src 'none'") && head.contains("X-Content-Type-Options: nosniff"), "{head}");
    assert_eq!((reply["name"].as_str(), reply["mood"].as_str(), reply["number"].as_str()), (Some("on zod"), Some("MOOD_HAPPY"), Some("1")));
    // Faults, each with the door's status for its code, as JSON.
    let before = t.signatures_on_zod();
    for (path, body, status, code) in [
        ("zod/book/api/guestbook/Get", r#"{"number": "42"}"#, 422, "no-such-signature"),
        ("zod/book/api/guestbook/Lookup", r#"{"prefix": "ship.odd"}"#, 422, "app.ship.odd"),
        ("zod/book/api/guestbook/Get", r#"{"number": "not a number"}"#, 400, "ship.not-understood"),
        ("zod/book/api/guestbook/Nothing", "{}", 404, "ship.no-such-method"),
        ("zod/book/api/guestbook/ship.render", "{}", 404, "ship.no-such-method"),
        // A command reached as a question: refused, and not run.
        ("zod/book/api/guestbook/Sign", r#"{"signature": {"name": "from nec"}}"#, 409, "ship.wrong-kind"),
    ] {
        let (got, head, fault) = t.ask(path, body);
        assert_eq!((got, fault["code"].as_str()), (status, Some(code)), "{path}: {fault}");
        assert!(fault["message"].is_string() && head.contains("Content-Type: application/json"), "{path}: {head} {fault}");
        // A fault is the agent's answer, not an outcome of the route's: nothing is named.
        assert_eq!(outcome(&head), None, "{path}: {head}");
    }
    assert_eq!(outcome(&t.ask("zod/book/api/guestbook/Get", r#"{"number": "1"}"#).1), None, "a reply names nothing");
    assert_eq!(t.signatures_on_zod(), before, "a command reached as a question ran");
    // The other ship's own rules: the visits are not open to questions.
    let (status, head, words) = t.ask("zod/book/api/visits/Count", "{}");
    assert!(status == 403 && words.as_str().unwrap().starts_with("the other ship would not let it be asked: "), "{status} {words}");
    assert_eq!(outcome(&head), Some("denied"));
    // On the raw route the same refusal names nothing.
    let (status, head, _) = http(t.server.addr(), "POST", "/ships/nec/ask/zod/book/visits", &[("Authorization", &t.auth)], b"x");
    assert!(status == 403 && outcome(&head).is_none(), "{head}");
}

/// Each refusal of the JSON question route, and each outcome it keeps from `ask_route`.
#[test]
fn each_refusal_and_outcome_of_a_json_question_has_its_status() {
    let t = two("ask-json-refusals", ServerConfig::default());
    let addr = t.server.addr();
    // Only JSON.
    for kind in ["application/x-protobuf", "text/plain"] {
        let (status, head, _) = http(addr, "POST", "/ships/nec/ask/zod/book/api/guestbook/Get", &[("Authorization", &t.auth), ("Content-Type", kind)], b"{}");
        assert!(status == 415 && head.contains("Content-Security-Policy: sandbox; default-src 'none'") && outcome(&head) == Some("bad-request"), "{kind}: {head}");
    }
    assert_eq!(http(addr, "POST", "/ships/nec/ask/zod/book/api/guestbook/Get", &[("Authorization", &t.auth)], b"{}").0, 415);
    // Names, `within`, and this same ship: 400 before anything is asked.
    for path in ["nec/book/api/guestbook/Get", "zod/Book/api/guestbook/Get", "zod/book/api/%2E%2E/Get", "zod/book/api/guestbook/Get?within=0", "zod/book/api/guestbook/Get?within=61", "zod/book/api/guestbook/Get?within=1&within=2", "zod/book/api/guestbook/Get?within=x"] {
        let (status, head, _) = t.ask(path, "{}");
        assert_eq!((status, outcome(&head)), (400, Some("bad-request")), "{path}");
    }
    // The raw route, refused for the same names, names nothing.
    for path in ["nec/book/guestbook", "zod/Book/guestbook", "zod/book/guestbook?within=0"] {
        let (status, head, _) = http(addr, "POST", &format!("/ships/nec/ask/{path}"), &[("Authorization", &t.auth)], b"x");
        assert!(status == 400 && outcome(&head).is_none(), "{path}: {head}");
    }
    // Not signed in, and a method the address does not take: the server's own refusals, before the
    // route, which name nothing.
    let (status, head, _) = http(addr, "POST", "/ships/nec/ask/zod/book/api/guestbook/Get", &[("Content-Type", "application/json")], b"{}");
    assert!(status == 401 && outcome(&head).is_none(), "{head}");
    let (status, head, _) = http(addr, "GET", "/ships/nec/ask/zod/book/api/guestbook/Get", &[("Authorization", &t.auth)], b"");
    assert!(status == 405 && head.contains("Allow: POST") && outcome(&head).is_none(), "{head}");
    // The limit holds the wrapped payload: a body that fits by itself and not once wrapped is
    // 413; at the limit exactly it is asked.
    let most = t.b.inner.cfg.max_ask_bytes;
    let wrapped = |prefix: &str| Call { method: "Lookup".into(), body: format!(r#"{{"prefix": "{prefix}"}}"#).into_bytes(), json: true }.encoded_len();
    let mut fill = most - wrapped("");
    while wrapped(&"a".repeat(fill)) > most {
        fill -= 1;
    }
    assert_eq!(wrapped(&"a".repeat(fill)), most);
    let (status, _, reply) = t.ask("zod/book/api/guestbook/Lookup", &format!(r#"{{"prefix": "{}"}}"#, "a".repeat(fill)));
    assert_eq!(status, 200, "{reply}");
    let body = format!(r#"{{"prefix": "{}"}}"#, "a".repeat(fill + 1));
    assert!(body.len() <= most, "the body alone fits");
    let (status, head, _) = t.ask("zod/book/api/guestbook/Lookup", &body);
    assert_eq!((status, outcome(&head)), (413, Some("too-large")));
    let (status, head, _) = http(addr, "POST", "/ships/nec/ask/zod/book/guestbook", &[("Authorization", &t.auth)], &vec![b'a'; most + 1]);
    assert!(status == 413 && outcome(&head).is_none(), "{head}");
    // A ship the directory does not list: 503, with no Retry-After, named.
    let (status, head, words) = t.ask("bus/book/api/guestbook/Get?within=2", "{}");
    assert!(status == 503 && !head.contains("Retry-After") && words == "the other ship could not be reached" && outcome(&head) == Some("unreachable"), "{status} {head} {words}");
    let (status, head, _) = http(addr, "POST", "/ships/nec/ask/bus/book/guestbook?within=2", &[("Authorization", &t.auth)], b"x");
    assert!(status == 503 && outcome(&head).is_none(), "{head}");
    // No answer in time: 504.
    t.b.inner.recording.store(true, Ordering::SeqCst);
    let from = t.b.inner.notes_len();
    let (at_hook, let_go) = t.b.inner.gates.arm("ask hook");
    let asking = {
        let (addr, auth) = (addr, t.auth.clone());
        std::thread::spawn(move || http(addr, "POST", "/ships/nec/ask/zod/book/api/guestbook/Get?within=1", &[("Authorization", &auth), ("Content-Type", "application/json")], b"{\"number\": \"1\"}"))
    };
    at_hook.recv_timeout(Duration::from_secs(10)).expect("the question to reach the network");
    let deadline = t.b.inner.notes_of("ask deadline", "nec", from)[0].0;
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1));
    drop(let_go);
    let (status, head, words) = asking.join().unwrap();
    assert_eq!((status, String::from_utf8_lossy(&words).as_ref(), outcome(&head)), (504, "no answer came in time", Some("timed-out")));
    // An agent on the other ship whose reply is not what a JSON question answers: 502; one that
    // fails to answer: 502 in ask_route's words.
    let mut manifest = book_manifest(None);
    manifest.uses.clear();
    for (reply, words, word) in [
        (Some(CallReply { result: Some(call_reply::Result::Body(b"{".to_vec())) }.encode_to_vec()), "the other ship's answer is not what a JSON question answers", "bad-reply"),
        (Some(vec![0xff, 0xff]), "the other ship's answer is not what a JSON question answers", "bad-reply"),
        (Some(CallReply::default().encode_to_vec()), "the other ship's answer is not what a JSON question answers", "bad-reply"),
        (None, "the agent asked on the other ship failed to answer", "failed"),
    ] {
        let hash = t.a.add_module(&canned(reply.as_deref())).unwrap();
        t.a.install("~zod", "canned", &hash, &manifest).unwrap();
        let (status, head, said) = t.ask("zod/canned/api/guestbook/Get", "{}");
        assert_eq!((status, said.as_str(), outcome(&head)), (502, Some(words), Some(word)));
    }
    // An answer larger than the other ship gives: 502, `limit`.
    let most = t.a.inner.cfg.max_answer_bytes;
    let big = CallReply { result: Some(call_reply::Result::Body(vec![b'1'; most + 1])) }.encode_to_vec();
    let hash = t.a.add_module(&canned_at(Some(&big), 1 << 20)).unwrap();
    t.a.install("~zod", "canned", &hash, &manifest).unwrap();
    let (status, head, said) = t.ask("zod/canned/api/guestbook/Get", "{}");
    assert_eq!((status, said.as_str(), outcome(&head)), (502, Some("the question or its answer is larger than one of the two ships allows"), Some("limit")));
    let (status, head, _) = http(addr, "POST", "/ships/nec/ask/zod/canned/guestbook", &[("Authorization", &t.auth)], b"x");
    assert!(status == 502 && outcome(&head).is_none(), "{head}");
}

/// A JSON question from a runtime with no network: 503 with Retry-After: 5, ask_route's own.
#[test]
fn a_json_question_with_no_network_is_503_to_try_again() {
    let ship = Ship::new("ask-no-network", fast(), ServerConfig::default());
    let auth = format!("Bearer {}", ship.token);
    let (status, head, words) = http(ship.server().addr(), "POST", "/ships/zod/ask/nec/book/api/guestbook/Get", &[("Authorization", &auth), ("Content-Type", "application/json")], b"{}");
    assert!(status == 503 && head.contains("Retry-After: 5") && outcome(&head) == Some("no-network"), "{status} {head}");
    assert_eq!(String::from_utf8_lossy(&words), "this ship is not on the network just now");
    let (status, head, _) = http(ship.server().addr(), "POST", "/ships/zod/ask/nec/book/guestbook", &[("Authorization", &auth)], b"x");
    assert!(status == 503 && outcome(&head).is_none(), "{head}");
}

/// Another ship asking `ship.render`, as an owner's question or as one of its agents': answered
/// exactly as an unknown method is.
#[test]
fn another_ship_asking_to_render_is_answered_as_for_an_unknown_method() {
    let t = two("ask-render", ServerConfig::default());
    let reply = t.b.ask("~nec", None, "~zod", "book", "guestbook", &render_call(vec![signature_bytes("one", 1)], None), Duration::from_secs(10)).unwrap();
    let unknown = CallReply { result: Some(call_reply::Result::Fault(Fault { code: "ship.no-such-method".into(), message: "guestbook has no method \"ship.render\"".into() })) };
    assert_eq!(CallReply::decode(&*reply).unwrap(), unknown);
}

/// A question past `max_ask_bytes` once wrapped is refused before it takes a place among the
/// requests waiting, or makes its payload: with the one place two workers have held by a long
/// poll, it is 413, not "too many requests waiting".
#[test]
fn a_json_question_too_large_once_wrapped_is_refused_before_it_waits() {
    let t = two("ask-json-size-first", ServerConfig { workers: 2, ..ServerConfig::default() });
    let polling = begin(t.server.addr(), "/ships/nec/agents/book/api/guestbook/log/entries?after=0&wait=5", t.auth.trim_start_matches("Bearer "));
    eventually("the poll waiting", Duration::from_secs(5), || t.server.waiting() == 1);
    let most = t.b.inner.cfg.max_ask_bytes;
    let body = format!(r#"{{"prefix": "{}"}}"#, "a".repeat(most - 16));
    assert!(body.len() <= most && Call { method: "Lookup".into(), body: body.clone().into_bytes(), json: true }.encoded_len() > most);
    let (status, head, words) = t.ask("zod/book/api/guestbook/Lookup", &body);
    assert_eq!((status, words.as_str(), outcome(&head)), (413, Some("the question is larger than this ship asks"), Some("too-large")));
    // And one that fits is refused for the place, as any question is while the place is held.
    let (status, head, _) = t.ask("zod/book/api/guestbook/Lookup", "{}");
    assert_eq!((status, outcome(&head)), (503, Some("too-many-waiting")));
    assert_eq!(finish(polling).0, 200);
}


/// Rendering stops at the size budget, answering with the prefix placed: a module that turns each
/// tiny entry into as much JSON as one reply may hold, under the largest `max_bytes`, is answered
/// with at most `RENDER_SIZE_FACTOR` times `max_bytes` and one reply more; under a small one, with
/// one entry. The reader carries on from the last entry it was given.
#[test]
fn rendering_stops_at_its_size_budget_with_a_prefix() {
    let ship = Ship::new("size-budget", fast(), ServerConfig::default());
    for n in 0..20 {
        ship.sign("book", &format!("{n}"));
    }
    let most_reply = ship.rt.inner.cfg.max_reply_bytes;
    // The largest JSON that leaves one piece's reply within the agent's limit.
    let hash = ship.rt.add_module(&inflater(most_reply - 64, false)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let from = ship.rt.inner.notes_len();
    let max_bytes = 1 << 20;
    let (status, head, body) = ship.get(&format!("{ENTRIES}?max_bytes={max_bytes}"));
    assert_eq!(status, 200, "{head}");
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = answer["entries"].as_array().unwrap();
    // One entry (1 MiB), two (past the reply limit: halved, and never more than one after), then
    // one at a time: four entries fit within 4 MiB, and the fifth, rendered in the sixth call, would
    // take the answer past it, so it is not added.
    assert_eq!(entries.len(), 4, "{}", entries.len());
    assert!(entries.iter().enumerate().all(|(i, entry)| entry["seq"] == (i + 1).to_string() && entry["value"].as_str().is_some_and(|text| text.len() == most_reply - 64)));
    assert_eq!(ship.renders(from), 6);
    let bound = api::RENDER_SIZE_FACTOR * max_bytes + 256;
    assert!(body.len() <= bound, "{} bytes, past {bound}", body.len());
    assert_eq!(answer["head"]["seq"], "20");
    // A small max_bytes: the first call's one entry, and then the budget is spent.
    let (status, json) = ship.json(&format!("{ENTRIES}?max_bytes=1&after=5"));
    assert_eq!((status, json["entries"].as_array().unwrap().len(), json["entries"][0]["seq"].as_str()), (200, 1, Some("6")));
    // A modest size: one, then two, then of the next four the first would pass the budget of
    // 400,000 bytes.
    let hash = ship.rt.add_module(&inflater(100_000, false)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    let from = ship.rt.inner.notes_len();
    let (status, json) = ship.json(&format!("{ENTRIES}?max_bytes=100000&after=6"));
    let seqs: Vec<&str> = json["entries"].as_array().unwrap().iter().map(|entry| entry["seq"].as_str().unwrap()).collect();
    assert_eq!((status, seqs), (200, vec!["7", "8", "9"]));
    assert_eq!(ship.renders(from), 3);
}

/// Rendering stops at its time budget, answering with the prefix placed: a module that never
/// returns, with each call stopped at `max_event_millis`, is answered with fewer entries than were
/// chosen, each given as not rendered within the limits, long before every entry had its call.
#[test]
fn rendering_stops_at_its_time_budget_with_a_prefix() {
    let dir = TempDir::new("time-budget");
    let open = |cfg: Config| Arc::new(Runtime::open(&dir.0, cfg).unwrap());
    let rt = open(fast());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &book_manifest(None)).unwrap();
    for n in 0..10 {
        let body = format!(r#"{{"signature": {{"name": "{n}"}}}}"#);
        assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(api::Called::Reply(_))));
    }
    let spinner = rt.add_module(&inflater(1, true)).unwrap();
    rt.install("~zod", "book", &spinner, &book_manifest(None)).unwrap();
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
    drop(rt);
    // Fuel past what the calls can use, so each is stopped for its time, of 100 ms.
    let slow = open(Config { max_event_millis: 100, fuel_per_event: 1 << 50, ..fast() });
    let server = Server::start(slow.clone(), ServerConfig::default()).unwrap();
    let began = Instant::now();
    let (status, head, raw) = http(server.addr(), "GET", &format!("/ships/zod{ENTRIES}"), &[("Authorization", &format!("Bearer {token}"))], b"");
    let took = began.elapsed();
    let json = value_of(&head, &raw);
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert!(!entries.is_empty() && entries.len() < 10, "{} entries in {took:?}", entries.len());
    assert!(entries.iter().enumerate().all(|(i, entry)| entry["seq"] == (i + 1).to_string() && entry["why"] == BEYOND_LIMITS), "{json}");
    assert_eq!(json["head"]["seq"], "10");
}


/// The answer's size is bounded by what is written: with `max_bytes` of 1, a stored entry of
/// nearly the largest size an event may be still goes in alone (the store hands the first entry
/// whatever its size), as its base64 and a why of at most 200 bytes; a module that answers each
/// entry with a why of 900,000 NUL characters has it cut to 200 bytes with spaces for them. (The
/// store chooses one entry there; `an_entry_past_the_size_budget_is_not_placed` shows placement.)
#[test]
fn the_answer_is_bounded_by_what_is_written() {
    let ship = Ship::new("written", fast(), ServerConfig::default());
    let most = ship.rt.inner.cfg.max_event_bytes;
    let raw = vec![0xff; most - 64];
    let scribble = {
        let mut body = vec![0x0a];
        let mut n = raw.len();
        while n >= 0x80 {
            body.push((n as u8 & 0x7f) | 0x80);
            n >>= 7;
        }
        body.push(n as u8);
        body.extend_from_slice(&raw);
        body
    };
    assert!(matches!(ship.rt.call_method("~zod", "book", "guestbook", "Scribble", &scribble, Encoding::Protobuf), Ok(api::Called::Reply(_))));
    ship.sign("book", "after it");
    let (status, _, body) = ship.get(&format!("{ENTRIES}?max_bytes=1"));
    assert_eq!(status, 200);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let encoded = api::base64(&raw);
    assert_eq!(entries[0]["undecoded"].as_str(), Some(encoded.as_str()));
    let why = entries[0]["why"].as_str().unwrap();
    assert!(why.len() <= 200, "{why}");
    // The bound: the budget (4 bytes) and the one entry as written, its base64 and a why of at most
    // 200 bytes (at most 400 once escaped) and the fixed parts.
    let bound = api::RENDER_SIZE_FACTOR + encoded.len() + 400 + 256;
    assert!(body.len() <= bound, "{} bytes, past {bound}", body.len());
    assert_eq!(json["head"]["seq"], "2");

    let ship = Ship::new("written-whys", fast(), ServerConfig::default());
    ship.sign("book", "one");
    ship.sign("book", "two");
    let hash = ship.rt.add_module(&nul_whys(900_000)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    let (status, _, body) = ship.get(&format!("{ENTRIES}?max_bytes=1"));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["why"].as_str(), Some(" ".repeat(200).as_str()));
    assert!(body.len() <= 512, "{} bytes", body.len());
    // With room for both, both are written so.
    let (_, json) = ship.json(ENTRIES);
    assert_eq!(json["entries"].as_array().unwrap().len(), 2);
    assert!(json["entries"].as_array().unwrap().iter().all(|entry| entry["why"] == " ".repeat(200)));
}

/// A render call that traps is halved as one that hits a limit is: with one entry of seven
/// making every call that carries it trap, that entry alone is given as stored with why, and the
/// other six are rendered; and an entry that decodes to more than the agent's memory holds (a few
/// bytes a row on the wire) is given so in the real guestbook, the entries beside it rendered.
#[test]
fn a_render_call_that_traps_is_halved_and_the_entry_given_as_stored() {
    let ship = Ship::new("traps", fast(), ServerConfig::default());
    for n in 0..3 {
        ship.sign("book", &format!("{n}"));
    }
    ship.scribble("book", &[0xee, 1, 2]);
    for n in 3..6 {
        ship.sign("book", &format!("{n}"));
    }
    let hash = ship.rt.add_module(&inflater(10, false)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let from = ship.rt.inner.notes_len();
    let (status, json) = ship.json(ENTRIES);
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 7);
    for (i, entry) in entries.iter().enumerate() {
        if i == 3 {
            assert_eq!((entry["undecoded"].as_str(), entry["why"].as_str()), (Some(api::base64(&[0xee, 1, 2]).as_str()), Some(api::TRAPPED)), "{entry}");
        } else {
            assert_eq!(entry["value"], "a".repeat(10), "{entry}");
        }
    }
    assert!(ship.renders(from) <= 7 + 2, "{}", ship.renders(from));

    // The real guestbook, in a runtime whose instances may hold 16 MiB: a signature of 450,000
    // empty tags is two bytes a tag on the wire, and some 24 to 48 a tag decoded.
    let dir = TempDir::new("traps-memory");
    let rt = Arc::new(Runtime::open(&dir.0, fast()).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &book_manifest(None)).unwrap();
    let sign = |rt: &Runtime, name: &str| {
        let body = format!(r#"{{"signature": {{"name": "{name}"}}}}"#);
        assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(api::Called::Reply(_))));
    };
    sign(&rt, "before");
    let compact: Vec<u8> = [0x32u8, 0x00].repeat(450_000);
    let mut scribble = vec![0x0a];
    let mut n = compact.len();
    while n >= 0x80 {
        scribble.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    scribble.push(n as u8);
    scribble.extend_from_slice(&compact);
    assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Scribble", &scribble, Encoding::Protobuf), Ok(api::Called::Reply(_))));
    sign(&rt, "after");
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
    drop(rt);
    let small = Arc::new(Runtime::open(&dir.0, Config { max_memory_bytes: 16 << 20, ..fast() }).unwrap());
    let server = Server::start(small.clone(), ServerConfig::default()).unwrap();
    let (status, head, raw) = http(server.addr(), "GET", &format!("/ships/zod{ENTRIES}?max_bytes=1048576"), &[("Authorization", &format!("Bearer {token}"))], b"");
    let json = value_of(&head, &raw);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&raw[..raw.len().min(300)]));
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!((entries[0]["value"]["name"].as_str(), entries[2]["value"]["name"].as_str()), (Some("before"), Some("after")));
    assert_eq!(entries[1]["undecoded"].as_str(), Some(api::base64(&compact).as_str()));
    // The runtime reports an instance that asks for more memory than it may have as a limit.
    assert_eq!(entries[1]["why"].as_str(), Some(BEYOND_LIMITS), "{}", entries[1]["why"]);
}

/// A server being stopped while a checkpoint request is held between finding the checkpoint and
/// rendering it: nothing is rendered.
#[test]
fn a_checkpoint_renders_nothing_once_the_server_is_stopping() {
    let ship = Ship::new("checkpoint-stopping", Config { checkpoint_min_bytes: 500, ..fast() }, ServerConfig::default());
    for n in 0..30 {
        ship.sign("book", &format!("visitor {n} with a name long enough to fill the log"));
    }
    assert!(ship.rt.log_checkpoint("~zod", "book", "guestbook").unwrap().is_some());
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let server = Server::start(ship.rt.clone(), ServerConfig::default()).unwrap();
    let shared = server.shared.clone();
    let from = ship.rt.inner.notes_len();
    let (reached, let_go) = ship.rt.inner.gates.arm("checkpoint json read");
    let asking = {
        let (addr, token) = (server.addr(), ship.token.clone());
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            write!(stream, "GET /ships/zod{CHECKPOINT} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
            let mut raw = Vec::new();
            let _ = stream.read_to_end(&mut raw);
        })
    };
    reached.recv_timeout(Duration::from_secs(10)).expect("the request to reach its render");
    let stopping = std::thread::spawn(move || drop(server));
    eventually("the server stopping", Duration::from_secs(5), || shared.stop.load(Ordering::SeqCst));
    drop(let_go);
    stopping.join().unwrap();
    asking.join().unwrap();
    assert_eq!(ship.renders(from), 0, "rendered for a server being stopped");
}

/// A question this runtime has no place to send names it `busy`, the route's 503 with
/// `Retry-After: 1`; the raw route, refused the same way, names nothing.
#[test]
fn a_json_question_with_no_place_to_go_is_busy() {
    let t = two("ask-busy", ServerConfig::default());
    let held = t.nets.1.hold_every_request();
    let (status, head, words) = t.ask("zod/book/api/guestbook/Get", "{}");
    assert!(status == 503 && head.contains("Retry-After: 1") && outcome(&head) == Some("busy") && words == "too busy; try again shortly", "{status} {head} {words}");
    let (status, head, _) = http(t.server.addr(), "POST", "/ships/nec/ask/zod/book/guestbook", &[("Authorization", &t.auth)], b"x");
    assert!(status == 503 && outcome(&head).is_none(), "{head}");
    drop(held);
    assert_eq!(t.ask("zod/book/api/guestbook/Get", r#"{"number": "1"}"#).0, 422);
}

/// The pieces of a `Rendered`, counted from its top-level fields: entries and state, unknown
/// fields skipped exactly as prost skips them (a well-formed unknown group among them, which prost
/// decodes past), and anything a `Rendered` cannot be refused (a mismatched end tag among it,
/// which prost refuses too).
#[test]
fn the_pieces_of_a_render_are_counted_without_decoding_them() {
    let piece = |text: &str| ship_proto::Piece { is: Some(ship_proto::piece::Is::Json(text.into())) };
    let rendered = ship_proto::Rendered { entries: vec![piece("1"), piece("2"), ship_proto::Piece::default()], state: Some(piece("{}")) }.encode_to_vec();
    assert_eq!(api::count_pieces(&rendered), Some((3, 1)));
    assert_eq!(api::count_pieces(&[]), Some((0, 0)));
    // Unknown fields of every wire type are skipped.
    let mut unknown = rendered.clone();
    unknown.extend_from_slice(&[0x18, 0x05, 0x21, 1, 2, 3, 4, 5, 6, 7, 8, 0x2d, 1, 2, 3, 4, 0x32, 0x01, 0x00]);
    assert_eq!(api::count_pieces(&unknown), Some((3, 1)));
    // A matched unknown group, holding fields of its own (one numbered 1, which is not a piece
    // there), is skipped as prost skips it.
    let mut grouped = ship_proto::Rendered { entries: vec![piece("1")], state: None }.encode_to_vec();
    grouped.extend_from_slice(&[0x1b, 0x0a, 0x01, 0x00, 0x08, 0x07, 0x1c]);
    assert!(ship_proto::Rendered::decode(&*grouped).is_ok_and(|rendered| rendered.entries.len() == 1));
    assert_eq!(api::count_pieces(&grouped), Some((1, 0)));
    // A length past the end, a cut varint, a group whose end tag is not its own, an end tag with no
    // group, a piece that is not length-delimited (a varint of 0 among them, which read as a length
    // would be an empty piece): each also refused by prost.
    for bad in [&[0x0a, 0x05, 0x00][..], &[0x0a, 0x80][..], &[0x1b, 0x08, 0x01, 0x24][..], &[0x1c][..], &[0x08, 0x01][..], &[0x10, 0x01][..], &[0x08, 0x00][..], &[0x10, 0x00][..]] {
        assert_eq!(api::count_pieces(bad), None, "{bad:?}");
        assert!(ship_proto::Rendered::decode(bad).is_err(), "{bad:?}");
    }
    assert_eq!(api::count_pieces(&[0x0a, 0x00].repeat(400_000)), Some((400_000, 0)));
}

/// Once the bytes placed reach the size budget no further call is made: a first entry written as
/// 5 KiB of JSON under a budget of 4 KiB is the answer, with the head, after one call; the agent's
/// answer to a batch, a fault, is never asked for.
#[test]
fn no_call_is_made_once_the_size_budget_is_spent() {
    let ship = Ship::new("budget-spent", fast(), ServerConfig::default());
    for n in 0..3 {
        ship.sign("book", &format!("{n}"));
    }
    let other = CallReply { result: Some(call_reply::Result::Fault(Fault { code: "app.other".into(), message: "not a render".into() })) }.encode_to_vec();
    let hash = ship.rt.add_module(&split(5 * 1024, &other)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let from = ship.rt.inner.notes_len();
    let (status, json) = ship.json(&format!("{ENTRIES}?max_bytes=1024"));
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0]["seq"].as_str(), entries[0]["value"].as_str().map(str::len)), (Some("1"), Some(5 * 1024)));
    assert_eq!(json["head"]["seq"], "3");
    assert_eq!(ship.renders(from), 1);
    // Exactly at the budget: a first entry of 4,074 letters is 4,096 bytes as written with its
    // wrapper (`{"seq":"1","value":"` and `"}`), which reaches the budget of 4,096, so no further
    // call is made.
    let hash = ship.rt.add_module(&split(4074, &other)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    let from = ship.rt.inner.notes_len();
    let (status, json) = ship.json(&format!("{ENTRIES}?max_bytes=1024"));
    assert_eq!(status, 200, "{json}");
    let entries = json["entries"].as_array().unwrap();
    assert_eq!((entries.len(), entries[0]["seq"].as_str()), (1, Some("1")));
    assert_eq!(serde_json::to_string(&entries[0]).unwrap().len(), 4096);
    assert_eq!(json["head"]["seq"], "3");
    assert_eq!(ship.renders(from), 1);
}

/// Every piece of a batch that came back is checked before any of it is accepted: a batch whose
/// first piece would pass the size budget and whose second is neither JSON nor why, or JSON that is
/// not JSON, is 502, though placement would have stopped before the second.
#[test]
fn a_bad_piece_anywhere_in_a_batch_is_502() {
    let ship = Ship::new("bad-piece", fast(), ServerConfig::default());
    for n in 0..3 {
        ship.sign("book", &format!("{n}"));
    }
    let large = ship_proto::Piece { is: Some(ship_proto::piece::Is::Json(format!("\"{}\"", "a".repeat(5000)))) };
    for bad in [ship_proto::Piece::default(), ship_proto::Piece { is: Some(ship_proto::piece::Is::Json("not JSON".into())) }] {
        let batch = ship_proto::Rendered { entries: vec![large.clone(), bad], state: None }.encode_to_vec();
        let many = CallReply { result: Some(call_reply::Result::Body(batch)) }.encode_to_vec();
        let hash = ship.rt.add_module(&split(10, &many)).unwrap();
        ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
        ship.rt.inner.recording.store(true, Ordering::SeqCst);
        let from = ship.rt.inner.notes_len();
        let (status, _, body) = ship.get(&format!("{ENTRIES}?max_bytes=1024"));
        assert_eq!((status, String::from_utf8_lossy(&body).into_owned()), (502, "the agent's answer to rendering its log is not what was asked for".to_string()));
        assert_eq!(ship.renders(from), 2);
    }
}

/// A checkpoint whose render traps, or passes one of the agent's limits, is given as stored, with
/// the fixed words for each, after its one call.
#[test]
fn a_checkpoint_whose_render_falls_is_given_as_stored() {
    let ship = Ship::new("checkpoint-falls", Config { checkpoint_min_bytes: 500, ..fast() }, ServerConfig::default());
    for n in 0..30 {
        ship.sign("book", &format!("visitor {n} with a name long enough to fill the log"));
    }
    let signed = ship.rt.log_checkpoint("~zod", "book", "guestbook").unwrap().unwrap();
    let stored = ship_proto::CheckpointBody::decode(&*signed.body).unwrap();
    let past = vec![0u8; ship.rt.inner.cfg.max_reply_bytes + 1];
    for (module, why) in [(canned(None), "the agent failed while writing it as JSON"), (canned_at(Some(&past), 1 << 20), "could not be written as JSON within the agent's limits")] {
        let hash = ship.rt.add_module(&module).unwrap();
        ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
        ship.rt.inner.recording.store(true, Ordering::SeqCst);
        let from = ship.rt.inner.notes_len();
        let (status, json) = ship.json(CHECKPOINT);
        assert_eq!(status, 200, "{json}");
        assert_eq!(json["seq"], stored.seq.to_string());
        assert_eq!(json["undecoded"].as_str(), Some(api::base64(&stored.state).as_str()));
        assert_eq!(json["why"].as_str(), Some(why));
        assert!(json.get("state").is_none(), "{json}");
        assert_eq!(ship.renders(from), 1);
    }
}

/// Placement refuses an entry that would take the answer past the size budget: two stored entries
/// that both fit `max_bytes` (the store chooses both), each written with a why of 200 quotes (400
/// bytes escaped), under a budget that the first leaves room in and the two pass: the second,
/// rendered in a second call, is not added.
#[test]
fn an_entry_past_the_size_budget_is_not_placed() {
    let ship = Ship::new("not-placed", fast(), ServerConfig::default());
    ship.sign("book", "one");
    ship.sign("book", "two");
    let hash = ship.rt.add_module(&quote_whys(900_000)).unwrap();
    ship.rt.install("~zod", "book", &hash, &book_manifest(None)).unwrap();
    // Each entry as written, from the first alone.
    let (_, alone) = ship.json(&format!("{ENTRIES}?max_bytes=1"));
    let first = &alone["entries"][0];
    let written = format!("{{\"seq\":\"1\",\"undecoded\":\"{}\",\"why\":{}}}", first["undecoded"].as_str().unwrap(), serde_json::to_string(first["why"].as_str().unwrap()).unwrap()).len();
    assert_eq!(first["why"].as_str(), Some("\"".repeat(200).as_str()));
    let both: usize = ship.rt.log_entries("~zod", "book", "guestbook", 0, usize::MAX).unwrap().iter().map(|entry| entry.body.len()).sum();
    let max_bytes = both.max(written / api::RENDER_SIZE_FACTOR + 1);
    let budget = api::RENDER_SIZE_FACTOR * max_bytes;
    assert_eq!(ship.rt.log_entries("~zod", "book", "guestbook", 0, max_bytes).unwrap().len(), 2);
    assert!(written < budget && 2 * written + 1 > budget, "{written} {budget}");
    ship.rt.inner.recording.store(true, Ordering::SeqCst);
    let from = ship.rt.inner.notes_len();
    let (status, json) = ship.json(&format!("{ENTRIES}?max_bytes={max_bytes}"));
    assert_eq!(status, 200, "{json}");
    assert_eq!(json["entries"].as_array().unwrap().len(), 1, "{json}");
    assert_eq!(ship.renders(from), 2);
}

/// An agent whose `read` export is wired by hand to its interface's `Serve::read` (through the
/// SDK's `__read`, as a module built before `typed_agent!` wired rendering might be), built for
/// wasm32 in a directory of its own under `target/` (kept between runs, as the SDK's own compile
/// checks are, so that only the first build is slow): its interface `book` has a question and a
/// log that is a history.
fn hand_wired() -> Vec<u8> {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let dir = workspace.join("target").join("compile-checks").join("hand-wired");
    fs::create_dir_all(dir.join("src")).unwrap();
    let manifest = format!(
        "[package]\nname = \"hand-wired\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nship-sdk = {{ path = {sdk:?} }}\n\n[build-dependencies]\nship-sdk-build = {{ path = {build:?} }}\n\n[workspace]\n",
        sdk = workspace.join("sdk").display().to_string(),
        build = workspace.join("sdk-build").display().to_string(),
    );
    fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    fs::copy(workspace.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();
    fs::write(dir.join("api.proto"), "syntax = \"proto3\";\npackage hand;\nimport \"google/protobuf/empty.proto\";\nservice Book {\n  rpc Look(Thing) returns (Thing) { option idempotency_level = NO_SIDE_EFFECTS; }\n  rpc Log(google.protobuf.Empty) returns (stream Thing);\n}\nmessage Thing { string word = 1; }\n").unwrap();
    fs::write(dir.join("build.rs"), "fn main() -> std::io::Result<()> {\n    ship_sdk_build::Api::new().serve(\"api.proto\").compile()\n}\n").unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        r#"use ship_sdk::api::{Dispatch, Fault, Serve};
ship_sdk::include_api!();
use api::hand::_interfaces::book_api::{Handlers, Interface};
use api::hand::Thing;
struct H;
impl Handlers for H {
    fn look(request: Thing) -> Result<Thing, Fault> {
        Ok(request)
    }
}
ship_sdk::export_alloc!();
#[link_section = "ship.api.v1"]
#[used]
static API: [u8; api::DESCRIPTION.len()] = api::DESCRIPTION;
const SERVED: &[(&str, (Dispatch, Dispatch))] = &[(<Interface as Serve<H>>::INTERFACE, (<Interface as Serve<H>>::command as Dispatch, <Interface as Serve<H>>::read as Dispatch))];
#[export_name = "handle"]
pub unsafe extern "C" fn handle(ptr: *mut u8, len: u32) -> u64 {
    ship_sdk::__handle(ptr, len, |payload| ship_sdk::api::__command(payload, SERVED))
}
// Wired by hand: the interface's own `read`, with nothing between.
#[export_name = "read"]
pub unsafe extern "C" fn read(ptr: *mut u8, len: u32) -> u64 {
    ship_sdk::__handle(ptr, len, |payload| ship_sdk::api::__read(payload, SERVED))
}
"#,
    )
    .unwrap();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let built = std::process::Command::new(cargo)
        .current_dir(&dir)
        .args(["build", "--offline", "--release", "--target", "wasm32-unknown-unknown", "--target-dir"])
        .arg(workspace.join("target").join("compile-checks").join("target"))
        .output()
        .expect("run cargo");
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    fs::read(workspace.join("target/compile-checks/target/wasm32-unknown-unknown/release/hand_wired.wasm")).unwrap()
}

/// `Serve::read`, as generated and as any module may call it, never renders: an agent that wires
/// it by hand answers another agent's read of `ship.render`, and the owner's, exactly as an
/// unknown method is answered.
#[test]
fn a_read_export_wired_by_hand_never_renders() {
    let ship = Ship::new("hand-wired", fast(), ServerConfig::default());
    let rt = &ship.rt;
    let hand = rt.add_module(&hand_wired()).unwrap();
    rt.install("~zod", "hand", &hand, &providing(&["book"])).unwrap();
    let asked = render_call(vec![vec![0x0a, 3, b'o', b'n', b'e']], None);
    let unknown = CallReply { result: Some(call_reply::Result::Fault(Fault { code: "ship.no-such-method".into(), message: "book has no method \"ship.render\"".into() })) };
    // The question it has is answered as ever.
    let look = Call { method: "Look".into(), body: br#"{"word": "one"}"#.to_vec(), json: true }.encode_to_vec();
    assert_eq!(CallReply::decode(&*rt.read("~zod", "hand", "book", &look).unwrap()).unwrap().result, Some(call_reply::Result::Body(br#"{"word":"one"}"#.to_vec())));
    // Another agent, which may read the interface.
    let probe = rt.add_module(&prober("hand", "book", &asked)).unwrap();
    let uses = vec![Use { agent: "hand".into(), interface: "book".into(), read: true, send: false, ship: String::new(), ask: false }];
    rt.install("~zod", "probe", &probe, &Manifest { provides: providing(&["probe"]).provides, uses }).unwrap();
    assert_eq!(CallReply::decode(&*rt.deliver("~zod", "probe", b"").unwrap().reply).unwrap(), unknown);
    // The owner: nothing gained either.
    assert_eq!(CallReply::decode(&*rt.read("~zod", "hand", "book", &asked).unwrap()).unwrap(), unknown);
}
