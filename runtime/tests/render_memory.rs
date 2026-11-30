//! What the JSON route for a log holds. When a module answers a render with far more pieces than
//! it was asked for, the pieces are counted before anything of them is decoded, so a reply of
//! hundreds of thousands of empty pieces for one entry is refused (502) holding little more than
//! the reply itself. While a page is built and written, the request holds at most about three
//! times the answer as written, beside one copy of the largest stored entry and one of the
//! largest reply. Measured with a counting allocator, in a test binary of its own; the server runs in this
//! process, so what its worker holds is counted, and the test reads each answer without keeping
//! it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use runtime::api::{Called, Encoding};
use runtime::server::{Server, ServerConfig};
use runtime::{Config, Durability, Manifest, Provide, Runtime};
use ship_proto::{call_reply, CallReply, Message};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let held = HELD.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(held, Ordering::SeqCst);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        HELD.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The tests here measure the whole process, so they take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The most bytes held above what was held when `run` began, while it ran.
fn peak_while<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let start = HELD.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let value = run();
    (value, PEAK.load(Ordering::SeqCst).saturating_sub(start))
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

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

/// A module carrying the guestbook's description whose `read` answers every call with `reply`,
/// put at 1 MiB in its memory.
fn canned(reply: &[u8]) -> Vec<u8> {
    let at = 1 << 20;
    let data: String = reply.iter().map(|b| format!("\\{b:02x}")).collect();
    let pages = (at + reply.len()) / 65536 + 2;
    let wat = format!(
        "(module (memory (export \"memory\") {pages}) (data (i32.const {at}) \"{data}\") (func (export \"alloc\") (param i32) (result i32) (i32.const 4096)) (func (export \"handle\") (param i32 i32) (result i64) (i64.const 0)) (func (export \"read\") (param i32 i32) (result i64) (i64.or (i64.shl (i64.const {at}) (i64.const 32)) (i64.const {}))))",
        reply.len()
    );
    let description = ship_client_gen::description_of(&wasm("guestbook")).unwrap().to_vec();
    with_section(&wat::parse_str(wat).unwrap(), "ship.api.v1", &description)
}

/// A reply holding a `Rendered` of `count` empty pieces.
fn pieces(count: usize) -> Vec<u8> {
    let rendered = [0x0a, 0x00].repeat(count);
    CallReply { result: Some(call_reply::Result::Body(rendered)) }.encode_to_vec()
}

/// A module carrying the guestbook's description whose `read` answers a render of k entries with
/// k pieces, each the JSON string of `json` letters, whatever the entries are.
fn inflater(json: usize) -> Vec<u8> {
    let inner = json + 2;
    let wat = format!(
        r#"(module
          (memory (export "memory") 256)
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
          (func (export "read") (param i32 i32) (result i64) (local $end i32) (local $count i32) (local $tag i32) (local $p i32) (local $r i32) (local $n i32)
            ;; Past the Call's method (tag, length 11, "ship.render") to its body's tag.
            (global.set $pos (i32.add (local.get 0) (i32.const 14)))
            (local.set $end (call $varint))
            (local.set $end (i32.add (local.get $end) (global.get $pos)))
            (block $counted (loop $each
              (br_if $counted (i32.ge_u (global.get $pos) (local.get $end)))
              (local.set $tag (i32.load8_u (global.get $pos)))
              (global.set $pos (i32.add (global.get $pos) (i32.const 1)))
              (local.set $n (call $varint))
              (global.set $pos (i32.add (global.get $pos) (local.get $n)))
              (if (i32.eq (local.get $tag) (i32.const 10)) (then (local.set $count (i32.add (local.get $count) (i32.const 1)))))
              (br $each)))
            (local.set $p (i32.add (i32.add (i32.const 1) (call $width (i32.const {inner}))) (i32.const {inner})))
            (local.set $r (i32.mul (local.get $count) (i32.add (i32.add (i32.const 1) (call $width (local.get $p))) (local.get $p))))
            (global.set $out (i32.const 1048576))
            (call $byte (i32.const 10)) (call $put (local.get $r))
            (local.set $n (local.get $count))
            (block $written (loop $piece
              (br_if $written (i32.eqz (local.get $n)))
              (call $byte (i32.const 10)) (call $put (local.get $p))
              (call $byte (i32.const 10)) (call $put (i32.const {inner}))
              (call $byte (i32.const 34))
              (memory.fill (global.get $out) (i32.const 97) (i32.const {json}))
              (global.set $out (i32.add (global.get $out) (i32.const {json})))
              (call $byte (i32.const 34))
              (local.set $n (i32.sub (local.get $n) (i32.const 1)))
              (br $piece)))
            (i64.or (i64.shl (i64.const 1048576) (i64.const 32)) (i64.extend_i32_u (i32.sub (global.get $out) (i32.const 1048576))))))"#
    );
    let description = ship_client_gen::description_of(&wasm("guestbook")).unwrap().to_vec();
    with_section(&wat::parse_str(wat).unwrap(), "ship.api.v1", &description)
}

/// The status of a GET, and the length of its body, read in pieces and kept nowhere, so that what
/// this side holds is not counted as the server's.
fn get_counted(addr: std::net::SocketAddr, path: &str, token: &str) -> (u16, usize) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
    let mut buffer = [0u8; 16384];
    let mut head = [0u8; 1024];
    let (mut held, mut total) = (0usize, 0usize);
    loop {
        let n = stream.read(&mut buffer).unwrap_or(0);
        if n == 0 {
            break;
        }
        let keep = n.min(head.len() - held);
        head[held..held + keep].copy_from_slice(&buffer[..keep]);
        held += keep;
        total += n;
    }
    let text = std::str::from_utf8(&head[..held]).unwrap_or_default();
    let status = text.split(' ').nth(1).unwrap().parse().unwrap();
    let ends = text.find("\r\n\r\n").expect("the head of the answer") + 4;
    (status, total - ends)
}

fn get(addr: std::net::SocketAddr, path: &str, token: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    String::from_utf8_lossy(&raw).split(' ').nth(1).unwrap().parse().unwrap()
}

#[test]
fn a_render_with_far_too_many_pieces_is_refused_before_they_are_decoded() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("urbit-wasm-{}-render-memory", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let rt = Arc::new(Runtime::open(&dir, Config { durability: Durability::Normal, ..Config::default() }).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let manifest = Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: false, asked: false }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses: vec![],
    };
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &manifest).unwrap();
    assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", br#"{"signature": {"name": "one"}}"#, Encoding::Json), Ok(Called::Reply(_))));
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
    let server = Server::start(rt.clone(), ServerConfig::default()).unwrap();
    let path = "/ships/zod/agents/book/api/guestbook/log/entries";
    // A module that answers with one empty piece, as asked: 502 (a piece that is neither), after
    // decoding one piece. Asked twice, so that whatever is made once is made before measuring.
    let one = rt.add_module(&canned(&pieces(1))).unwrap();
    rt.install("~zod", "book", &one, &manifest).unwrap();
    assert_eq!(get(server.addr(), path, &token), 502);
    let (status, control) = peak_while(|| get(server.addr(), path, &token));
    assert_eq!(status, 502);
    // Four hundred thousand empty pieces for the one entry asked: some 800 KB of reply, which
    // would be some 12 MB of pieces decoded.
    let reply = pieces(400_000);
    assert!(reply.len() < 1 << 20);
    let many = rt.add_module(&canned(&reply)).unwrap();
    rt.install("~zod", "book", &many, &manifest).unwrap();
    assert_eq!(get(server.addr(), path, &token), 502);
    let (status, held) = peak_while(|| get(server.addr(), path, &token));
    assert_eq!(status, 502);
    eprintln!("one piece: {control} bytes held at most; 400,000 pieces: {held}");
    // The reply as the module wrote it, and the body taken out of the CallReply: two copies of
    // some 800 KB, and room to spare; not the decoded pieces.
    let bound = control + 3 * reply.len() + (1 << 20);
    assert!(held < bound, "held {held} bytes, past {bound}");
    assert!(held < control + 8 * (1 << 20), "held {held} bytes");
    drop(server);
    drop(rt);
    let _ = fs::remove_dir_all(&dir);
}

/// The large page and the oversized singleton: while each is built and written, the request holds
/// at most three times the answer as written, beside one copy of the largest stored entry (held
/// for the whole request), one of the largest reply (a render call's), and 64 KiB.
#[test]
fn a_page_holds_at_most_three_times_the_answer_as_written() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("urbit-wasm-{}-render-memory-page", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let config = Config { durability: Durability::Normal, ..Config::default() };
    let (most_event, most_reply) = (config.max_event_bytes, config.max_reply_bytes);
    let rt = Arc::new(Runtime::open(&dir, config).unwrap());
    let kernel = rt.add_module(&wasm("kernel")).unwrap();
    rt.create_ship("~zod", &kernel).unwrap();
    let manifest = Manifest {
        provides: vec![Provide { interface: "guestbook".into(), public: false, remote: false, asked: false }, Provide { interface: "visits".into(), public: false, remote: false, asked: false }],
        uses: vec![],
    };
    let book = rt.add_module(&wasm("guestbook")).unwrap();
    rt.install("~zod", "book", &book, &manifest).unwrap();
    // An entry of nearly the largest size an event may be, which the guestbook cannot decode,
    // then signatures.
    let raw = vec![0xffu8; most_event - 64];
    let mut scribble = vec![0x0a];
    let mut n = raw.len();
    while n >= 0x80 {
        scribble.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    scribble.push(n as u8);
    scribble.extend_from_slice(&raw);
    assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Scribble", &scribble, Encoding::Protobuf), Ok(Called::Reply(_))));
    for name in 0..20 {
        let body = format!(r#"{{"signature": {{"name": "{name}"}}}}"#);
        assert!(matches!(rt.call_method("~zod", "book", "guestbook", "Sign", body.as_bytes(), Encoding::Json), Ok(Called::Reply(_))));
    }
    let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
    let (token, _) = rt.sign_in_once("~zod", &code, "test").unwrap();
    let server = Server::start(rt.clone(), ServerConfig::default()).unwrap();
    let path = "/ships/zod/agents/book/api/guestbook/log/entries";

    // The oversized singleton, at max_bytes=1: its base64, about four thirds of the stored entry.
    let singleton = format!("{path}?max_bytes=1");
    assert_eq!(get_counted(server.addr(), &singleton, &token).0, 200);
    let ((status, written), held) = peak_while(|| get_counted(server.addr(), &singleton, &token));
    assert_eq!(status, 200);
    assert!(written > raw.len() * 4 / 3, "{written}");
    let beside = most_event + most_reply + (1 << 16);
    eprintln!("singleton: {written} bytes written, {held} held at most, bound {}", 3 * written + beside);
    assert!(held <= 3 * written + beside, "held {held} bytes for an answer of {written}");

    // The large page: each tiny signature turned into as much JSON as one reply may hold, at the
    // largest max_bytes, four entries of nearly 1 MiB each.
    let inflating = rt.add_module(&inflater(most_reply - 64)).unwrap();
    rt.install("~zod", "book", &inflating, &manifest).unwrap();
    let page = format!("{path}?after=1&max_bytes=1048576");
    assert_eq!(get_counted(server.addr(), &page, &token).0, 200);
    let ((status, written), held) = peak_while(|| get_counted(server.addr(), &page, &token));
    assert_eq!(status, 200);
    assert!(written > 3 * most_reply, "{written}");
    // The stored entries here are signatures of a few dozen bytes.
    let beside = most_reply + (1 << 16);
    eprintln!("page: {written} bytes written, {held} held at most, bound {}", 3 * written + beside);
    assert!(held <= 3 * written + beside, "held {held} bytes for an answer of {written}");
    drop(server);
    drop(rt);
    let _ = fs::remove_dir_all(&dir);
}
