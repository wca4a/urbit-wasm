//! How clients reach ships: a small HTTP server in front of a runtime.
//!
//! A phone app or a browser signs in to one ship with a sign-in code and is given a token of
//! its own. With that token it acts as the ship's owner: it reads the ship's logs, waits for
//! them to grow, and sends commands. Apps send the token in an `Authorization` header and get
//! Protocol Buffers back; a browser keeps it in a cookie and gets a sign-in page.
//!
//! The server reads HTTP itself, and does only what it needs: one request per connection, a
//! body only with a stated length, and a hard limit on every size and every wait. Anything
//! outside that is refused. It speaks plain HTTP and is meant to sit behind a proxy that
//! provides TLS, limits how fast one caller may ask, and may map a hostname to a ship (see
//! `ServerConfig::ship_host_suffix`). Every ship served on one origin trusts every page on that
//! origin, so nothing that is not the server's own should ever be served there.
//!
//! An app's own web page is never served on a ship's origin. With a host suffix, each agent
//! that carries a page has an address of its own, `<agent>-0-<ship><suffix>`, which a browser
//! keeps apart from the ship's and from every other app's. There the server serves that page's
//! files under a strict policy and a narrow door to that one agent, to a browser holding a
//! session made for that agent from a one-time code on the ship's own page, by way of the ship's
//! check page, which first finds out whether the browser holds a page to its connection
//! allowlist (see `app_route` and `enter`).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ship_proto::{
    ChunkRun, Device, DeviceList, EntryList, FileList, FinishRequest, KeptList, LogHead, Message, SaveList, SaveReply, SaveRequest, SignInReply,
    SignInRequest, Trimmed, UploadReply, UploadRequest,
};

use crate::api;
use crate::files::{self, FileError, CHUNK};
use crate::page;
use crate::kept::{Opened, SaveFailed};
use crate::remote::Failed;
use crate::{canonical_ship, check_agent_name, check_target, lock, AskError, Error, Position, Rejection, Runtime};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Where to listen, such as `127.0.0.1:8080`. Port 0 picks a free one.
    pub addr: String,
    /// With `Some(".example.net")`, a request for host `zod.example.net` is for ship `zod`, and
    /// paths start at the ship. Without it, or for any other host, the ship is named in the
    /// path: `/ships/zod/...`. It must start with a dot. A suffix of only letters, digits, dots
    /// and dashes also gives each app with a page an address of its own,
    /// `book-0-zod.example.net` for the agent `book` on `zod` (see `app_route`); without one there
    /// are no pages.
    pub ship_host_suffix: Option<String>,
    /// Threads handling requests. A request that waits for a log to grow holds one, so at most
    /// half of them may be waiting at once; the rest are answered straight away. Connections
    /// beyond what the threads can take queue up, a few per thread, and past that are dropped.
    pub workers: usize,
    /// Mark the sign-in cookie so browsers only send it over HTTPS. Turn this on whenever the
    /// server is reached through TLS.
    pub secure_cookies: bool,
    /// The longest a request may wait for new log entries.
    pub max_wait: Duration,
    /// The largest request body accepted.
    pub max_body_bytes: usize,
    /// How long a client has to send its whole request, and to take the whole answer. A client
    /// that is slower is cut off, so that slow or silent connections cannot hold the threads.
    /// A file's contents are sent a chunk at a time, and each chunk has this long.
    pub io_timeout: Duration,
    /// How many files' contents may be on their way to clients at once. Each holds a thread
    /// for as long as the client takes, a chunk at a time, so they have their own limit, apart
    /// from the requests waiting for logs. Whatever this says, downloads never take the threads
    /// kept for everything else: see `download_limit`. Past it a client is told to try again
    /// shortly.
    pub max_downloads: usize,
    /// What the check page does in a browser that does not pass its check (see `enter`): offer
    /// "Open anyway" (`Warn`, the default), or open the page only in a browser that passes
    /// (`Refuse`). Whether a browser passed is the browser's own word about itself, carried by the
    /// ship's own script: the server does not and cannot check it.
    pub unsealed_pages: Unsealed,
}

/// What the check page does in a browser that does not pass its check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Unsealed {
    /// Say so, and offer "Open anyway".
    #[default]
    Warn,
    /// Say so, and open the page only where the check was passed.
    Refuse,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            addr: "127.0.0.1:0".into(),
            ship_host_suffix: None,
            workers: 16,
            secure_cookies: false,
            max_wait: Duration::from_secs(30),
            max_body_bytes: 1 << 20,
            io_timeout: Duration::from_secs(10),
            max_downloads: 4,
            unsealed_pages: Unsealed::Warn,
        }
    }
}

/// The most a request's first line and headers may take.
const MAX_HEAD_BYTES: usize = 16 << 10;
const MAX_HEADERS: usize = 100;

/// A running server. Dropping it stops it, cutting off any connection still open.
pub struct Server {
    addr: SocketAddr,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

struct Shared {
    runtime: Arc<Runtime>,
    cfg: ServerConfig,
    stop: AtomicBool,
    /// Requests currently waiting for a log to grow.
    waiting: AtomicUsize,
    /// Files' contents currently being sent.
    downloading: AtomicUsize,
    /// Requests for files on other ships currently being answered: their contents, their
    /// chunks, or what they are. Each also holds a place among the downloads; this counts the
    /// share of those places other ships' files hold.
    fetching: AtomicUsize,
    /// The connections being handled, so that stopping the server can cut them off.
    open: Mutex<HashMap<usize, TcpStream>>,
    next: AtomicUsize,
}

impl Server {
    /// For tests: how many requests are waiting now (long polls, and questions to other ships).
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.shared.waiting.load(Ordering::SeqCst)
    }

    pub fn start(runtime: Arc<Runtime>, cfg: ServerConfig) -> io::Result<Server> {
        // Without the dot, `.net` style matching turns into `evilzod` matching `zod`.
        if cfg.ship_host_suffix.as_deref().is_some_and(|suffix| !suffix.starts_with('.') || suffix.len() < 2) {
            return Err(io::Error::other("ship_host_suffix must start with a dot, as in \".example.net\""));
        }
        let listener = TcpListener::bind(cfg.addr.as_str())?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let workers = cfg.workers.max(2);
        let shared = Arc::new(Shared {
            runtime,
            cfg,
            stop: AtomicBool::new(false),
            waiting: AtomicUsize::new(0),
            downloading: AtomicUsize::new(0),
            fetching: AtomicUsize::new(0),
            open: Mutex::new(HashMap::new()),
            next: AtomicUsize::new(0),
        });
        // Connections wait here for a free thread. When it is full, new ones are dropped.
        let (queue, waiting) = mpsc::sync_channel::<TcpStream>(workers * 4);
        let waiting = Arc::new(Mutex::new(waiting));

        let mut threads = Vec::with_capacity(workers + 1);
        let accepting = shared.clone();
        threads.push(std::thread::spawn(move || {
            while !accepting.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => drop(queue.try_send(stream)),
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        }));
        for _ in 0..workers {
            let (shared, waiting) = (shared.clone(), waiting.clone());
            threads.push(std::thread::spawn(move || {
                while !shared.stop.load(Ordering::Relaxed) {
                    let next = lock(&waiting).recv_timeout(Duration::from_millis(50));
                    match next {
                        Ok(stream) => serve(&shared, stream),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            }));
        }
        Ok(Server { addr, shared, threads })
    }

    /// The address the server is listening on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // The flag is set before the list of connections is looked at, and a connection joins
        // that list only while holding its lock and seeing the flag clear. So every connection
        // is either on the list here, and cut off, or never started.
        self.shared.stop.store(true, Ordering::SeqCst);
        // A thread stuck reading from or writing to a client is released by closing the
        // connection under it.
        for stream in lock(&self.shared.open).values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// A connection's place on the list of those being handled, given up however handling ends.
struct Listed<'a> {
    shared: &'a Shared,
    id: usize,
}

impl<'a> Listed<'a> {
    /// `None` if the server is stopping, or the connection cannot be put on the list.
    fn new(shared: &'a Shared, stream: &TcpStream) -> Option<Listed<'a>> {
        let copy = stream.try_clone().ok()?;
        let id = shared.next.fetch_add(1, Ordering::Relaxed);
        let mut open = lock(&shared.open);
        if shared.stop.load(Ordering::SeqCst) {
            return None;
        }
        open.insert(id, copy);
        Some(Listed { shared, id })
    }
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        lock(&self.shared.open).remove(&self.id);
    }
}

/// One request, read whole.
struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    /// The first header of this name, whatever its capitals.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    fn count(&self, name: &str) -> usize {
        self.headers.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name)).count()
    }
}

/// Pages tell the browser to say where a request came from only to the ship itself. Other
/// sites then never see the ship's addresses. It must not be `no-referrer`: with that, a
/// browser reports the origin of a form sent from the ship's own page as `null`, and the check
/// in `from_own_page` would refuse the ship's own buttons.
const REFERRER_POLICY: &str = "same-origin";

/// What goes back to the client.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn new(status: u16, kind: &str, body: Vec<u8>) -> Reply {
        // Replies turn shared caching off; each document's own policy says where it may be framed.
        let headers = vec![
            ("Content-Type", kind.to_string()),
            ("Cache-Control", "no-store".to_string()),
            ("X-Content-Type-Options", "nosniff".to_string()),
        ];
        Reply { status, headers, body }
    }

    fn text(status: u16, message: &str) -> Reply {
        Reply::new(status, "text/plain; charset=utf-8", message.as_bytes().to_vec())
    }

    fn proto(status: u16, message: &impl Message) -> Reply {
        Reply::new(status, "application/x-protobuf", message.encode_to_vec())
    }

    fn html(status: u16, page: String) -> Reply {
        Reply::html_forms(status, page, &[])
    }

    /// A page of the server's own whose forms may also be sent to these origins (each built
    /// from checked names, never from the request): the policy of `html`, with them after
    /// `'self'` in its `form-action`, and exactly that policy when there are none.
    fn html_forms(status: u16, page: String, origins: &[&str]) -> Reply {
        let forms: String = origins.iter().map(|origin| format!(" {origin}")).collect();
        Reply::new(status, "text/html; charset=utf-8", page.into_bytes())
            .with("Content-Security-Policy", format!("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'{forms}; frame-ancestors 'none'"))
            .with("Referrer-Policy", REFERRER_POLICY)
    }

    fn redirect(to: &str) -> Reply {
        Reply::text(303, "see other").with("Location", to).with("Referrer-Policy", REFERRER_POLICY)
    }

    fn with(mut self, name: &'static str, value: impl Into<String>) -> Reply {
        self.headers.push((name, value.into()));
        self
    }

    /// The answer as it goes down the wire. The connection always closes after it. An answer
    /// to a HEAD request carries no body, whatever the answer is.
    fn encode(&self, head_only: bool) -> Vec<u8> {
        // An answer that says there is no content does not also give a length for it.
        if self.status == 204 {
            return (self.head() + "Connection: close\r\n\r\n").into_bytes();
        }
        let out = self.head() + &format!("Content-Length: {}\r\nConnection: close\r\n\r\n", self.body.len());
        let body: &[u8] = if head_only { &[] } else { &self.body };
        [out.as_bytes(), body].concat()
    }

    /// The status line and headers, for an answer whose body of `length` bytes follows apart.
    fn encode_head(&self, length: u64) -> Vec<u8> {
        (self.head() + &format!("Content-Length: {length}\r\nConnection: close\r\n\r\n")).into_bytes()
    }

    fn head(&self) -> String {
        let reason = match self.status {
            200 => "OK",
            204 => "No Content",
            206 => "Partial Content",
            303 => "See Other",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            417 => "Expectation Failed",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            413 => "Content Too Large",
            416 => "Range Not Satisfiable",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            507 => "Insufficient Storage",
            _ => "Error",
        };
        let mut out = format!("HTTP/1.1 {} {reason}\r\n", self.status);
        for (name, value) in &self.headers {
            // A value can never start a new header line, whatever it was built from.
            if !value.contains(['\r', '\n']) {
                out += &format!("{name}: {value}\r\n");
            }
        }
        out
    }
}

/// What goes back: an answer held whole, or a file's contents, sent a chunk at a time; or an
/// answer held whole and then something to do with its body once the device has it (a piece of
/// another ship's file, kept after its answer).
enum Answer<'a> {
    Whole(Reply),
    Stream(Download<'a>),
    Then(Reply, After<'a>),
}

/// What to do with an answer's body once the answer has been sent, or failed to be, and the
/// connection is closed.
type After<'a> = Box<dyn FnOnce(Vec<u8>) + 'a>;

/// A file's contents on their way to a client: bytes `start` to `end` (not including `end`).
struct Download<'a> {
    reply: Reply,
    from: From<'a>,
    start: u64,
    end: u64,
    /// Its place among the downloads, given up however the download ends (before keeping the
    /// last piece of another ship's file).
    place: Option<Waiting<'a>>,
}

/// Where a file being sent comes from.
enum From<'a> {
    /// This ship: the file as its row was when the download began.
    Here { ship: String, agent: String, id: [u8; 32], file: crate::store::StoredFile },
    /// Another ship, with its length checked against the file's id, and its pieces read from
    /// what this ship keeps of it, where it does. Its place among other ships' share of the
    /// downloads is taken by its gate, at its first question to the other ship, if it asks one.
    Elsewhere { opened: Opened<'a> },
}

/// Handle one connection: read one request, answer it, close.
fn serve(shared: &Shared, mut stream: TcpStream) {
    // The listener does not block, and on some systems a connection it hands over inherits that.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Some(_listed) = Listed::new(shared, &stream) else { return };
    let deadline = Instant::now() + shared.cfg.io_timeout;
    let mut head_only = false;
    let (answer, refused) = match read_request(shared, &mut stream, deadline, &mut head_only) {
        Ok(mut request) => (Some(respond(shared, &mut request)), false),
        Err(reply) => (reply.map(Answer::Whole), true),
    };
    let (reply, after) = match answer {
        Some(Answer::Whole(reply)) => (Some(reply), None),
        Some(Answer::Then(reply, after)) => (Some(reply), Some(after)),
        Some(Answer::Stream(download)) => {
            send_file(shared, &mut stream, download);
            (None, None)
        }
        None => (None, None),
    };
    if let Some(mut reply) = reply {
        // The client gets as long again to take the whole answer as it had to send the request.
        let sent = write_by(&mut stream, &reply.encode(head_only), Instant::now() + shared.cfg.io_timeout);
        // A request refused part way may still be arriving. Closing on top of it can make the
        // client's system throw the answer away, so what is left is let through for a moment
        // and discarded: never kept, and only for a short, fixed time.
        if refused && sent.is_ok() && stream.shutdown(Shutdown::Write).is_ok() {
            let (until, mut scrap) = (Instant::now() + Duration::from_millis(500), [0u8; 16 << 10]);
            while read_some(&mut stream, &mut scrap, until).is_some() {}
        }
        // The device has its answer, or will not: the connection is closed first, and then the
        // body goes to whatever was to be done with it after.
        if let Some(after) = after {
            let _ = stream.shutdown(Shutdown::Both);
            after(std::mem::take(&mut reply.body));
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

/// Send all of `bytes` by `deadline`, however slowly the client takes them.
///
/// The connection is switched so that a write never waits: it takes what there is room for and
/// returns. Waiting for room is done here, against the clock. Letting the write itself wait
/// with a time limit would not do, because some systems start that limit afresh every time the
/// client takes a little, so a client that trickles could hold the thread far past the deadline.
fn write_by(stream: &mut TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let sent = send_by(stream, bytes, deadline);
    // Reading afterwards relies on waits with a time limit, which need the usual mode back.
    stream.set_nonblocking(false)?;
    sent
}

fn send_by(stream: &mut TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut sent = 0;
    while sent < bytes.len() {
        // Looked at before every attempt, not only when one has to wait: a client with room
        // to spare is held to the same deadline as one without.
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match stream.write(&bytes[sent..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(wrote) => sent += wrote,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_for_room(stream, deadline)?,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Wait until the client can be sent more, or the connection has failed, but not past `deadline`.
fn wait_for_room(stream: &TcpStream, deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut watched = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
    // Rounded up, so that a sliver of time left does not turn into a wait of no time at all.
    let millis = (left.as_millis() + 1).min(i32::MAX as u128) as libc::c_int;
    // SAFETY: `watched` is one valid pollfd, and it outlives the call.
    match unsafe { libc::poll(&mut watched, 1, millis) } {
        0 => Err(io::ErrorKind::TimedOut.into()),
        -1 if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted => Err(io::Error::last_os_error()),
        // Room, a failure the next write will report, or an interruption: look again.
        _ => Ok(()),
    }
}

/// Read from the client until `deadline`, however slowly it sends. `None` once time is up or
/// the client has gone.
fn read_some(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Option<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
        return None;
    }
    stream.read(buf).ok().filter(|read| *read > 0)
}

/// Read one whole request. `Err(Some(reply))` refuses it with a reason; `Err(None)` means the
/// client went away or took too long, and there is nobody to answer. `head_only` is set as
/// soon as the request is seen to be a HEAD, so that even a refusal goes back without a body.
fn read_request(shared: &Shared, stream: &mut TcpStream, deadline: Instant, head_only: &mut bool) -> Result<Request, Option<Reply>> {
    let refuse = |status: u16, why: &str| Err(Some(Reply::text(status, why)));
    let (mut raw, mut chunk, mut scanned) = (Vec::<u8>::new(), [0u8; 4096], 0usize);
    let head_end = loop {
        // Known from the first bytes, so that a refusal on anything after them, even one made
        // before the request can be read as text, still goes back without a body.
        *head_only = raw.starts_with(b"HEAD ");
        // Only what is new is searched, so a request sent a byte at a time costs no more to
        // read. The limit holds however the bytes arrive: in one piece, or a little at a time.
        let from = scanned.saturating_sub(3);
        let end = raw[from..].windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + from);
        scanned = raw.len();
        if end.unwrap_or(raw.len()) > MAX_HEAD_BYTES {
            return refuse(431, "the request's headers are too large");
        }
        if let Some(end) = end {
            break end;
        }
        let read = read_some(stream, &mut chunk, deadline).ok_or(None)?;
        raw.extend_from_slice(&chunk[..read]);
    };
    let Ok(head) = std::str::from_utf8(&raw[..head_end]) else { return refuse(400, "the request is not text") };
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(url), Some(version), None) = (first.next(), first.next(), first.next(), first.next()) else {
        return refuse(400, "not an HTTP request");
    };
    let plain = |text: &str| text.bytes().all(|b| (0x21..0x7f).contains(&b));
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || !url.starts_with('/') || !plain(url) || !plain(method) {
        return refuse(400, "not an HTTP request");
    }
    // Header names are plain words and values are plain text. Anything a stricter reader in
    // front of this one might see differently, such as a stray line break, a tab before the
    // colon, or a control character, is refused outright.
    let word = |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    let text = |value: &str| value.chars().all(|c| c == '\t' || !c.is_control());
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { return refuse(400, "a header is malformed") };
        if headers.len() >= MAX_HEADERS || !word(name) || !text(value) {
            return refuse(400, "a header is malformed");
        }
        headers.push((name.to_string(), value.trim_matches([' ', '\t']).to_string()));
    }
    let mut request = Request { method: method.to_string(), url: url.to_string(), headers, body: Vec::new() };
    // From here the host is known. A refusal of a request to an app's address carries the app's
    // headers, as every answer there does; refusals made before, because the head itself breaks
    // its limits (too large, too many fields, not text), are made before the host is looked at
    // and carry the server's fixed words alone. Where there are pages, one `Host` that is not a
    // host name with a good port is refused here, before any other refusal that depends on the
    // fields after it, before any `100 Continue` and before any body is waited for. Without pages
    // `place` never says `BadHost`, and the order below is the base's.
    let placed = if request.count("Host") == 1 { place(shared, request.header("Host"), "/") } else { None };
    if matches!(placed, Some(Place::BadHost)) {
        return refuse(400, BAD_HOST);
    }
    let at_app = matches!(placed, Some(Place::App(_)));
    let refuse = |status: u16, why: &str| {
        let reply = Reply::text(status, why);
        Err(Some(if at_app { with_page_headers(reply) } else { reply }))
    };

    // A body is taken only when the request says exactly how long it is, once. Anything else
    // leaves room for two readers to disagree about where the request ends.
    if request.count("Transfer-Encoding") > 0 {
        return refuse(501, "send the body with a Content-Length");
    }
    if request.count("Content-Length") > 1 || request.count("Host") > 1 {
        return refuse(400, "a header is given twice");
    }
    if version == "HTTP/1.1" && request.count("Host") == 0 {
        return refuse(400, "the request names no host");
    }
    let length = match request.header("Content-Length") {
        None => 0,
        // Digits only: no sign, no spaces, nothing a different reader might take another way.
        Some(stated) if !stated.is_empty() && stated.bytes().all(|b| b.is_ascii_digit()) => match stated.parse::<u64>() {
            Ok(length) => length,
            // Too many digits to hold is certainly too large.
            Err(_) => return refuse(413, "the request is too large"),
        },
        Some(_) => return refuse(400, "the Content-Length is not a number"),
    };
    let expects = request.header("Expect").map(|expect| expect.eq_ignore_ascii_case("100-continue"));
    if expects == Some(false) {
        return refuse(417, "that expectation is not supported");
    }
    // Refused on what it claims, before a byte of it is read or any room is made for it. A
    // PUT carries one chunk of a file: it may always be one chunk long, and never longer.
    let most = if method == "PUT" { CHUNK as usize } else { shared.cfg.max_body_bytes };
    if length > most as u64 {
        return refuse(413, "the request is too large");
    }
    let length = length as usize;
    let mut body = raw.split_off(head_end + 4);
    if body.len() > length {
        return refuse(400, "more was sent than the request said");
    }
    if body.len() < length && expects == Some(true) {
        write_by(stream, b"HTTP/1.1 100 Continue\r\n\r\n", deadline).map_err(|_| None)?;
    }
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        let read = read_some(stream, &mut chunk[..want], deadline).ok_or(None)?;
        body.extend_from_slice(&chunk[..read]);
    }
    request.body = body;
    Ok(request)
}

/// Turn `%41` and `+` back into the characters they stand for. `None` if it is not valid text,
/// or a `%` is not followed by two hexadecimal digits.
fn decode(text: &str, plus_is_space: bool) -> Option<String> {
    let (bytes, mut out, mut i) = (text.as_bytes(), Vec::with_capacity(text.len()), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let pair = text.get(i + 1..i + 3).filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()))?;
                out.push(u8::from_str_radix(pair, 16).ok()?);
                i += 2;
            }
            b'+' if plus_is_space => out.push(b' '),
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// The value of `name` in a query string or a submitted form.
fn field(pairs: &str, name: &str) -> Option<String> {
    pairs.split('&').filter_map(|pair| pair.split_once('=')).find(|(key, _)| *key == name).and_then(|(_, value)| decode(value, true))
}

/// The host a request was sent to, without its port, in lower case.
fn host_name(host: &str) -> String {
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(name, _)| name);
    name.to_ascii_lowercase()
}

/// Which ship a request is for. Returns its name, the path prefix that leads to it (empty when
/// the hostname names the ship), and the rest of the path.
fn locate(cfg: &ServerConfig, host: Option<&str>, path: &str) -> Option<(String, String, String)> {
    let by_host = host.zip(cfg.ship_host_suffix.as_deref()).and_then(|(host, suffix)| {
        let host = host_name(host);
        let name = host.strip_suffix(&suffix.to_ascii_lowercase())?;
        canonical_ship(name).ok()
    });
    if let Some(ship) = by_host {
        return Some((ship, String::new(), path.to_string()));
    }
    let after = path.strip_prefix("/ships/")?;
    let (segment, rest) = after.split_once('/').map_or((after, "/".to_string()), |(segment, rest)| (segment, format!("/{rest}")));
    // The prefix is rebuilt from the checked name, never echoed from the request.
    let ship = canonical_ship(&decode(segment, false)?).ok()?;
    let root = format!("/ships/{ship}");
    Some((ship, root, rest))
}

/// The words for a `Host` that is not a host name with a good port, where there are pages.
const BAD_HOST: &str = "the request's host is not a host name with a port of 1 to 65535";

/// Where a request is for: a ship (as `locate` finds it), an app's own address, an address that
/// looks like an app's and is none this server has, or (where there are pages) a `Host` whose
/// port is not one.
enum Place {
    Ship { ship: String, root: String, rest: String },
    App(App),
    Unknown,
    BadHost,
}

/// An app's own address, as the server read it: the agent and the ship, both checked names, and
/// the port the request named (a number, checked, never the text it came as).
struct App {
    agent: String,
    ship: String,
    port: Option<u16>,
    /// The host suffix, in lower case, as configured.
    suffix: String,
    /// `https` when the server is reached through TLS (`secure_cookies`), else `http`.
    scheme: &'static str,
}

impl App {
    /// The origin of the ship's own page, built the same way: `http://zod.localhost:8080`.
    fn ship_origin(&self) -> String {
        origin_of(self.scheme, &self.ship, &self.suffix, self.port)
    }

    /// The app's own origin, built from the checked parts: `http://book-0-zod.localhost:8080`.
    fn origin(&self) -> String {
        let label = page::app_label(&self.agent, &self.ship).expect("a checked app has a label");
        origin_of(self.scheme, &label, &self.suffix, self.port)
    }
}

/// An origin from a checked label, the configured suffix and a checked port.
fn origin_of(scheme: &str, label: &str, suffix: &str, port: Option<u16>) -> String {
    let port = port.map(|port| format!(":{port}")).unwrap_or_default();
    format!("{scheme}://{label}{suffix}{port}")
}

/// The host suffix in lower case when the server has apps' pages: a suffix is configured and is
/// only letters, digits, dots and dashes after its first dot, so that every origin built with it
/// is a plain host name. `None` otherwise, and then the server is as it was before pages.
fn page_suffix(cfg: &ServerConfig) -> Option<String> {
    let suffix = cfg.ship_host_suffix.as_deref()?;
    let plain = suffix.len() >= 2 && suffix.starts_with('.') && suffix.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    plain.then(|| suffix.to_ascii_lowercase())
}

/// A `Host` header split, strictly, into its name (in lower case) and its port, once: the port,
/// if there is one, is 1 to 5 digits making a number from 1 to 65535; an IPv6 address is in
/// brackets. `None` for anything else (an empty port, letters, too many digits, a stray bracket).
fn split_host(host: &str) -> Option<(String, Option<u16>)> {
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        (format!("[{inside}]"), port)
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) => (name.to_string(), Some(port)),
            None => (host.to_string(), None),
        }
    };
    if name.is_empty() || name.contains([':', '[', ']']) && !name.starts_with('[') {
        return None;
    }
    let port = match port {
        None => None,
        Some(digits) if (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) => Some(digits.parse::<u32>().ok().filter(|port| (1..=65535).contains(port))? as u16),
        Some(_) => return None,
    };
    Some((name.to_ascii_lowercase(), port))
}

/// The port a `Host` header names, as a number (`split_host`): `Some(None)` when it names none,
/// `None` when it is not a well-formed host.
fn port_of(host: &str) -> Option<Option<u16>> {
    split_host(host).map(|(_, port)| port)
}

/// Which ship, or which app, a request is for. Without pages (`page_suffix`), exactly `locate`,
/// as before pages. With them, the `Host` is first split strictly (`split_host`): one that is not
/// well formed is `BadHost`, refused, and never reaches the paths of a ship. Then a host whose label
/// (the name without the suffix) holds a digit is an app's address or nothing: it is `App` when
/// the label reads as an app's (`page::parse_app_label`: split at the last `-0-`) for a ship this
/// server holds, and `Unknown` (refused) otherwise. No ship's name holds a digit and every app's
/// label does, so the two kinds of address never meet. Every other host is `locate`'s.
fn place(shared: &Shared, host: Option<&str>, path: &str) -> Option<Place> {
    if let (Some(host), Some(suffix)) = (host, page_suffix(&shared.cfg)) {
        let Some((name, port)) = split_host(host) else { return Some(Place::BadHost) };
        if let Some(label) = name.strip_suffix(suffix.as_str()) {
            if label.bytes().any(|b| b.is_ascii_digit()) {
                return Some(app_of(shared, label, port, suffix).map_or(Place::Unknown, Place::App));
            }
        }
    }
    locate(&shared.cfg, host, path).map(|(ship, root, rest)| Place::Ship { ship, root, rest })
}

/// The app a label names, if it is one for a ship this server holds (see `place`).
fn app_of(shared: &Shared, label: &str, port: Option<u16>, suffix: String) -> Option<App> {
    let (agent, ship) = page::parse_app_label(label)?;
    if !page::app_host_fits(label, &suffix) || !shared.runtime.holds(ship) {
        return None;
    }
    let scheme = if shared.cfg.secure_cookies { "https" } else { "http" };
    Some(App { agent: agent.to_string(), ship: ship.to_string(), port, suffix, scheme })
}

/// One app with a page as the ship's own page lists it: its name, and how it is offered.
struct AppLink {
    agent: String,
    open: Offer,
}

/// What the ship's own page offers for an app it lists.
enum Offer {
    /// Its origin and a code that opens it once for the device the page is for.
    Open(String, String),
    /// No code could be made just now (its page cannot be read, the ship has no room for the
    /// code, or it is not listed as having a page any more): a sentence says so.
    NotNow,
    /// Its address's label would begin `xn--`, so it has none: a sentence says so, and no form.
    NoAddress,
}

/// The apps with pages on `ship`, for the ship's own page shown to `device` at the host the
/// request named, each with a fresh code made for it in one transaction, or why not. Nothing goes
/// wrong for the ship's page itself: an app whose code cannot be made is shown without its button,
/// and when the apps cannot be listed at all, none is shown and a sentence says so (the second
/// value).
fn app_links(shared: &Shared, ship: &str, suffix: &str, device: &Device, host: Option<&str>) -> (Vec<AppLink>, bool) {
    let Some(port) = host.and_then(port_of) else { return (Vec::new(), false) };
    let Ok(listed) = shared.runtime.page_listing_under(ship, suffix) else { return (Vec::new(), true) };
    let open: Vec<String> = listed.iter().filter(|(_, how)| *how == page::Listed::Open).map(|(agent, _)| agent.clone()).collect();
    let codes = shared.runtime.page_codes_under(ship, device.id, &open, suffix, std::time::Duration::from_millis(page::CODE_MILLIS)).unwrap_or_else(|_| vec![None; open.len()]);
    let mut issued: std::collections::HashMap<String, String> = open.into_iter().zip(codes).filter_map(|(agent, code)| code.map(|code| (agent, code))).collect();
    let scheme = if shared.cfg.secure_cookies { "https" } else { "http" };
    let links = listed
        .into_iter()
        .map(|(agent, how)| {
            let open = match how {
                page::Listed::NoAddress => Offer::NoAddress,
                _ => issued
                    .remove(&agent)
                    .and_then(|code| page::app_label_under(&agent, ship, suffix).map(|label| Offer::Open(origin_of(scheme, &label, suffix, port), code)))
                    .unwrap_or(Offer::NotNow),
            };
            AppLink { agent, open }
        })
        .collect();
    (links, false)
}

/// What an app's page is served under: scripts, styles, images, fonts, frames, fetches and forms
/// restricted by CSP source matching (on a page served over plain HTTP that matching also lets
/// through requests to the same host name over HTTPS); no script but its own files (and
/// WebAssembly compiled from them); no worker; never in a frame; and the browser asked to block
/// WebRTC. The policy alone leaves three ways out, all seen in Chrome 158 without
/// `PAGE_ALLOWLIST`: the page can send the browser itself to another address (by script, link,
/// refresh or a new window); it can use WebRTC, which can reach an address the page names, since
/// no browser enforces `webrtc 'block'`; and it can have the browser connect to, or look up the
/// name of, another host ahead of time (`preconnect`, `dns-prefetch`), which CSP does not cover.
/// Every answer with this policy also carries `PAGE_ALLOWLIST`, which closes all three where the
/// browser enforces it.
pub const PAGE_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; webrtc 'block'";

/// Sent as `Connection-Allowlist` with every answer at an app's address that does not carry a list
/// of its own (see `with_page_headers`): a browser that enforces it lets the page open connections
/// of any kind to its own address only, so that it cannot send the browser to another address (by
/// script, link, refresh or a new window), reach a STUN server or a peer address it names over
/// WebRTC, or have the browser connect to or look up another host ahead of time. Chrome 158
/// enforced it in every case tried, with no special settings; Firefox and Safari were not tried,
/// and by their own trackers do not have it. It is a draft standard (W3C, "Connection
/// Allowlists"), and it does not address timing or other side channels. Every document at an app's
/// address shares that address with the app's page, so every answer there carries a list, not
/// only those with the page policy: this one, or the refused page's (`refused_allowlist`) or the
/// check page's (`check_allowlist`).
pub const PAGE_ALLOWLIST: &str = "(response-origin)";

/// The refused page's allowlist: the one address it links to, the ship's own page. `ship_origin`
/// is built from checked parts (`App::ship_origin`), never from the request as it came.
fn refused_allowlist(ship_origin: &str) -> String {
    format!("(\"{ship_origin}/\")")
}

/// The check page's allowlist: the ship's fixed addresses under `/_ship/check/in/` at the app's own
/// address, and the ship's own page it links to. Not their twins under `/_ship/check/out/`, which
/// the check page's policy lets it reach (`check_policy`): only this list may tell the two apart.
/// Both origins are built from checked parts.
fn check_allowlist(app_origin: &str, ship_origin: &str) -> String {
    format!("(\"{app_origin}/_ship/check/in/*\" \"{ship_origin}/\")")
}

/// The check page's policy: its one script, the ship's own, from its fixed address; fetches and
/// frames of its own origin, so that the `out` addresses are let through by the policy as much as
/// the `in` ones are (if the policy itself refused them in the same way, the script could pass
/// without the allowlist being enforced); its inline style; its one form to its own origin; never
/// in a frame.
fn check_policy(app_origin: &str) -> String {
    format!("default-src 'none'; script-src {app_origin}/_ship/check/in/check.js; connect-src 'self'; frame-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}

/// The policy of the two documents the check page frames (`/_ship/check/in/frame` and
/// `/_ship/check/out/frame`): nothing to load or run, and framed only from the app's own address.
/// They are the only answers at an app's address that may be put in a frame.
const CHECK_FRAME_POLICY: &str = "default-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

/// The check page's script, served byte for byte at `/_ship/check/in/check.js`. An ES module: it
/// exports the verdict, a pure function of what the five steps saw, and runs the check only where
/// there is a `document`, so that a test under Node imports the very bytes served.
const CHECK_JS: &str = include_str!("page_check.js");

/// What the door's and the log routes' answers carry at an app's address: the file routes' policy
/// (nothing to run or show as a page), and never in a frame.
const APP_API_POLICY: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";

/// The policy of the server's own words at an app's address (the refused page, for a code or a
/// pass that did not open the page).
const APP_WORDS_POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

/// The cookie an app's page holds its session in, at the app's own address only; behind TLS
/// (`secure_cookies`) under a name a browser lets no other address set (`HOST_PAGE_COOKIE`).
const PAGE_COOKIE: &str = "ship_page";
const HOST_PAGE_COOKIE: &str = "__Host-ship_page";

/// How long a session's cookie, the ship's or a page's, is kept by the browser: a year. A page's
/// session ends with its device anyway.
const COOKIE_SECONDS: u64 = 365 * 24 * 60 * 60;

/// The name of a page's cookie: behind TLS the host-locked one, else the plain one.
fn page_cookie_name(shared: &Shared) -> &'static str {
    if shared.cfg.secure_cookies { HOST_PAGE_COOKIE } else { PAGE_COOKIE }
}

/// The values of the cookies named `name` a request offers, at most four, each costing a lookup:
/// in every `Cookie` field when `every_field` is set (host-locked cookies, so that a `__Host-`
/// cookie in a later field is not missed), and otherwise in the first field alone, exactly as at
/// the base.
fn cookies_named(request: &Request, name: &str, every_field: bool) -> Vec<String> {
    request
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("Cookie"))
        .take(if every_field { usize::MAX } else { 1 })
        .flat_map(|(_, cookies)| cookies.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(named, _)| *named == name)
        .map(|(_, token)| token.to_string())
        .take(4)
        .collect()
}

/// Every answer at an app's address: the page's policy unless the answer has its own, never in a
/// frame unless its policy says where from (only the check page's two frames do), a window of its
/// own (`Cross-Origin-Opener-Policy`), and no address passed on when it is left; and exactly one
/// connection allowlist: the one the answer set itself, where it knows its kind (the check page,
/// the refused page), and `PAGE_ALLOWLIST` on every other.
fn with_page_headers(mut reply: Reply) -> Reply {
    // Header names are compared without regard to case, as HTTP compares them.
    let named = |name: &str, wanted: &str| name.eq_ignore_ascii_case(wanted);
    if !reply.headers.iter().any(|(name, _)| named(name, "Content-Security-Policy")) {
        reply = reply.with("Content-Security-Policy", PAGE_POLICY);
    }
    // Whatever policy an answer carries, it is never put in a frame unless it says where from.
    for (name, value) in reply.headers.iter_mut() {
        if named(name, "Content-Security-Policy") && !value.contains("frame-ancestors") {
            value.push_str("; frame-ancestors 'none'");
        }
    }
    // The first list the answer set is kept, and only that one; an answer with none is given the
    // page's.
    let own = reply.headers.iter().find(|(name, _)| named(name, "Connection-Allowlist")).map(|(_, value)| value.clone());
    reply.headers.retain(|(name, _)| !named(name, "Referrer-Policy") && !named(name, "Connection-Allowlist"));
    reply = reply.with("Connection-Allowlist", own.unwrap_or_else(|| PAGE_ALLOWLIST.to_string()));
    reply.with("Cross-Origin-Opener-Policy", "same-origin").with("Referrer-Policy", "no-referrer")
}

/// The session tokens a request offers at an app's address: those in its page cookies, at most
/// four, as for the ship's own. Behind TLS only `__Host-ship_page` is read: there is no plain
/// name to fall back to, since page sessions are new.
fn page_tokens(shared: &Shared, request: &Request) -> Vec<String> {
    cookies_named(request, page_cookie_name(shared), shared.cfg.secure_cookies)
}

/// The page cookie holding `token`, or clearing it when `token` is empty: for the whole of the
/// app's address and nowhere else (no `Domain`), kept as long as the ship's own cookie.
fn page_cookie(shared: &Shared, token: &str) -> String {
    let secure = if shared.cfg.secure_cookies { "; Secure" } else { "" };
    let age = if token.is_empty() { 0 } else { COOKIE_SECONDS };
    format!("{}={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{secure}", page_cookie_name(shared))
}

/// The methods an address of an app's own takes, for those under `/_ship/`.
fn allowed_app(parts: &[&str]) -> Option<&'static str> {
    match parts {
        ["_ship", "enter"] | ["_ship", "leave"] | ["_ship", "check", "in", "open"] => Some("POST"),
        ["_ship", "check", "in", "check.js" | "fetch" | "frame"] | ["_ship", "check", "out", "fetch" | "frame"] => Some("GET"),
        ["_ship", "api", _, "log", "entries" | "checkpoint"] => Some("GET"),
        ["_ship", "api", _, _] => Some("POST"),
        _ => None,
    }
}

/// A request at an app's own address. Nothing else of the server is here: no sign-in, no
/// devices, no other agent, no raw command, no files, no questions, no description. What there
/// is, in order:
///
/// - An `Authorization` header is refused outright (401): a token is no credential here.
/// - Under `/_ship/` (its first part compared without regard to case): `POST /_ship/enter`,
///   `POST /_ship/leave`, `POST /_ship/check/in/open`, the check page's five `GET` addresses
///   (`check_answer`), `POST /_ship/api/<interface>/<method>` and `GET
///   /_ship/api/<interface>/log/entries` and `.../log/checkpoint`, each refused with 405 for
///   another method; any other address there is 404.
/// - `POST /_ship/enter` takes a code from the ship's own page (`enter`), and needs no session.
/// - The check page's five fixed answers need no session, and hold nothing of the ship.
/// - `POST /_ship/check/in/open` takes a pass from the check page (`open`), and needs no session;
///   with a `Sec-Fetch-Site` header it must say `same-origin`, and with none the pass is the proof.
/// - Everything else needs a session of this agent's page, from a `ship_page` cookie, for an
///   agent that still has a page: without one a `GET` of a page's address is sent to the ship's
///   own page to be opened from there (303), and anything else is 401. A request other than
///   `GET` must show it came from the app's own page (`from_own_page`), or it is 403.
/// - Then the door and the log routes for this agent alone, JSON only, by the same functions as
///   the ship's own routes; leaving; and the page's files for a `GET` of anything else.
fn app_route(shared: &Shared, request: &mut Request, app: &App, path: &str, query: &str) -> Reply {
    let runtime = &shared.runtime;
    let method = request.method.clone();
    let method = method.as_str();
    if request.count("Authorization") > 0 {
        return Reply::text(401, "not signed in: this address takes no token");
    }
    // No service worker: whatever is asked for, and whatever the policy lets a browser try.
    if request.count("Service-Worker") > 0 {
        return Reply::text(403, "an app's page may not have a service worker");
    }
    let Some(parts) = path.trim_start_matches('/').split('/').map(|part| decode(part, false)).collect::<Option<Vec<String>>>() else {
        return Reply::text(400, "the address is not valid text");
    };
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let reserved = parts.first().is_some_and(|first| first.eq_ignore_ascii_case(page::RESERVED));
    match allowed_app(&parts) {
        Some(allow) if !allow.split(", ").any(|takes| takes == method) => return Reply::text(405, "method not allowed").with("Allow", allow),
        None if reserved => return Reply::text(404, "not found"),
        _ => {}
    }
    if parts.as_slice() == ["_ship", "enter"] {
        return enter(shared, request, app);
    }
    // The check page's fixed answers, the same with a session or without, for any app's address.
    if let Some(fixed) = check_answer(&parts) {
        return fixed;
    }
    if parts.as_slice() == ["_ship", "check", "in", "open"] {
        return open(shared, request, app);
    }

    let browsing = method == "GET" && !reserved;
    let signed_out = || if browsing { Reply::text(303, "see other").with("Location", format!("{}/", app.ship_origin())) } else { Reply::text(401, "not signed in") };
    let Some(token) = (match page_session(shared, request, app) {
        Ok(token) => token,
        Err(error) => return failure(error),
    }) else {
        return signed_out();
    };
    // A session is good only while its agent has a page. The page is held only for a file's
    // answer: for anything else it is let go before the request goes on (a log's wait holds none).
    let files = match runtime.page(&app.ship, &app.agent) {
        Ok(Some(files)) => files,
        Ok(None) => return signed_out(),
        Err(error) => return failure(error),
    };
    if method == "GET" && !reserved {
        return page_file(&files, &parts);
    }
    drop(files);
    if method != "GET" && !from_app_page(request, app) {
        return Reply::text(403, "this request did not come from the app's own page");
    }

    let done = |result: Result<Reply, Error>| result.unwrap_or_else(failure);
    let (ship, agent) = (app.ship.as_str(), app.agent.as_str());
    match (method, parts.as_slice()) {
        ("POST", ["_ship", "leave"]) => done(runtime.page_leave(ship, agent, &token).map(|_| Reply::text(204, "").with("Set-Cookie", page_cookie(shared, "")))),
        // The door for this agent alone, JSON only.
        ("POST", ["_ship", "api", interface, method]) => {
            let kind = request.header("Content-Type");
            if api::encoding_of(kind) != Some(api::Encoding::Json) {
                return Reply::text(415, "send the body as application/json").with("Content-Security-Policy", APP_API_POLICY);
            }
            done(api::door_call(runtime, ship, agent, interface, method, kind, &request.body).map(door_reply)).with("Content-Security-Policy", APP_API_POLICY)
        }
        // A log, read again only while the session holds after any wait.
        ("GET", ["_ship", "api", interface, "log", "entries"]) => {
            let still = || matches!(runtime.page_session(ship, agent, &token), Ok(Some(_)));
            log_json_entries(shared, ship, agent, interface, query, Some(&still)).with("Content-Security-Policy", APP_API_POLICY)
        }
        ("GET", ["_ship", "api", interface, "log", "checkpoint"]) => {
            let stopping = || shared.stop.load(Ordering::Relaxed);
            let found = api::log_of(runtime, ship, agent, interface).map_or_else(api::Unanswered::answered, |()| api::door_log_checkpoint(runtime, ship, agent, interface, &stopping));
            done(found.map(door_reply)).with("Content-Security-Policy", APP_API_POLICY)
        }
        _ => Reply::text(405, "method not allowed").with("Allow", "GET"),
    }
}

/// The token of the page session a request at an app's address holds, if it holds one of this
/// agent's (its page cookies tried in turn, at most four).
fn page_session(shared: &Shared, request: &Request, app: &App) -> Result<Option<String>, Error> {
    for token in page_tokens(shared, request) {
        match shared.runtime.page_session(&app.ship, &app.agent, &token) {
            Ok(Some(_)) => return Ok(Some(token)),
            Ok(None) | Err(Error::NotSignedIn | Error::UnknownShip(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Whether a request at an app's address came from that app's own page: `Sec-Fetch-Site:
/// same-origin`, or, with none, an `Origin` that is the app's own origin: the same scheme (the
/// server's), the same host (built from checked parts) and the same effective port, an absent
/// port being the scheme's default (80 for `http`, 443 for `https`). The ship's own routes keep
/// `from_own_page`.
fn from_app_page(request: &Request, app: &App) -> bool {
    if let Some(site) = request.header("Sec-Fetch-Site") {
        return site.eq_ignore_ascii_case("same-origin");
    }
    let Some(origin) = request.header("Origin") else { return false };
    let Some((scheme, authority)) = origin.split_once("://") else { return false };
    if !scheme.eq_ignore_ascii_case(app.scheme) || authority.starts_with('[') {
        return false;
    }
    let Some((host, port)) = split_host(authority) else { return false };
    let label = page::app_label(&app.agent, &app.ship).expect("a checked app has a label");
    let default = if app.scheme == "https" { 443 } else { 80 };
    host == format!("{label}{}", app.suffix) && port.unwrap_or(default) == app.port.unwrap_or(default)
}

/// One of a page's files, for a `GET` of `parts`: the file at exactly that path, byte for byte,
/// with the media type from the fixed list and the page's policy; or, for a path that is no file
/// and whose last part holds no `.`, the page's `index.html` (so a page can route by path); else
/// 404. A part that held an encoded `/` is never part of a file's path.
fn page_file(files: &page::Files, parts: &[&str]) -> Reply {
    if parts.iter().any(|part| part.contains('/')) {
        return Reply::text(404, "not found");
    }
    let path = parts.join("/");
    let last = parts.last().copied().unwrap_or_default();
    let found = files.get(&path).or_else(|| if last.contains('.') { None } else { files.get(page::INDEX) });
    match found {
        Some((kind, body)) => Reply::new(200, kind, body.to_vec()).with("Content-Security-Policy", PAGE_POLICY),
        None => Reply::text(404, "not found"),
    }
}

/// `POST /_ship/enter` at an app's address: a code from the ship's own page, traded for a pass to
/// this agent's page, which `open` then trades for a session. The code is the proof: the ship put
/// it only into its own page, for a signed-in device, and it is 128 random bits, good once and for
/// two minutes. So nothing else is looked at: not `Sec-Fetch-Site`, `Origin` or `Referer` (to a
/// browser the ship's address and an app's are two sites under `.localhost` or a suffix on the
/// public suffix list, and a form from the ship's page then arrives as from another site), and no
/// cookie. It is the one full exception to the rule that a request at an app's address other than
/// `GET` must show it came from the app's own page (`open` is held to it wherever the browser says
/// where the request came from). Its body is a form holding the code and nothing else. The code must
/// be one the ship made for this agent, unused, in time, for a device still signed in
/// (`Runtime::page_enter`); anything else is the refused page (`refused_page`). A good code opens no
/// session yet: it is answered 200 with the check page (`check_page`), which holds a pass for the
/// same agent and device, and sets no cookie.
fn enter(shared: &Shared, request: &Request, app: &App) -> Reply {
    let body = std::str::from_utf8(&request.body).unwrap_or_default();
    let code = match body.split_once('=') {
        Some(("code", code)) if is_form(request) && !code.contains('&') => code,
        _ => return refused_page(app, "It was not opened with a form from the ship's own page."),
    };
    match shared.runtime.page_enter(&app.ship, &app.agent, code) {
        Ok(Some(pass)) => check_page(shared, app, &pass),
        Ok(None) => refused_page(app, "The code it was opened with does not open this page: it was used already, its two minutes are up, it is for another app, or the device it was made for has signed out."),
        Err(error) => failure(error),
    }
}

/// Whether a request's body is sent as a form.
fn is_form(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|kind| kind.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
}

/// The server's own words at an app's address when a page did not open (a refused code or pass):
/// 403, plain words, and a link back to the ship's own page, which is the one address its
/// allowlist names (`refused_allowlist`). No script.
fn refused_page(app: &App, why: &str) -> Reply {
    let ship_origin = app.ship_origin();
    let content = format!(
        "<h1>This page did not open</h1><p>{why}</p><p><a href=\"{origin}/\">Back to ~{ship}</a>, to open it from there.</p>",
        why = escape(why),
        origin = escape(&ship_origin),
        ship = escape(&app.ship),
    );
    Reply::new(403, "text/html; charset=utf-8", page("This page did not open", &content).into_bytes())
        .with("Content-Security-Policy", APP_WORDS_POLICY)
        .with("Connection-Allowlist", refused_allowlist(&ship_origin))
}

/// The check page, the ship's own, at the app's address, holding `pass`. Before the app's page runs,
/// it finds out whether this browser holds a page to the list of addresses in its
/// `Connection-Allowlist` (`check_allowlist`): its script, the ship's own (`CHECK_JS`), fetches and
/// frames one address the list names and one it does not, each at the app's own origin. Only when
/// every named one answers and every unnamed one is kept out does the script send the pass on by
/// itself, with `sealed=1`, and the page opens with no click. Otherwise the page stays and says so.
/// What shows when is `CHECK_STYLE`'s: the words are visible by themselves, and only hidden for a
/// while, with "Checking this browser." in their place. Under `Unsealed::Warn` it offers "Open
/// anyway" (the form, with `sealed=0`); under `Refuse` a sentence stands in its place. It links
/// back to the ship's own page. No cookie is set here.
fn check_page(shared: &Shared, app: &App, pass: &str) -> Reply {
    let (app_origin, ship_origin) = (app.origin(), app.ship_origin());
    let html = check_page_html(&app.agent, &app.ship, &ship_origin, pass, shared.cfg.unsealed_pages);
    Reply::new(200, "text/html; charset=utf-8", html.into_bytes())
        .with("Content-Security-Policy", check_policy(&app_origin))
        .with("Connection-Allowlist", check_allowlist(&app_origin, &ship_origin))
}

/// What the check page shows, and when. The words are visible by themselves; an animation hides
/// them for a while and then lets go, so with animations off they show at once. The line
/// "Checking this browser." is the mirror: hidden by itself, shown by the same while, in the place
/// of the words' first line. The while is one second, so that with script off the words show after
/// a second; a script that starts later than that may still pass after the words have shown. The
/// script marks the page as being checked (`checking`) when it starts, which gives both a fresh
/// animation, of another name, of 26 seconds from that moment: five steps of 5 seconds, and one
/// more, long enough for every verdict, and still an end the style alone reaches if the script
/// stops. (Changing only the duration would keep the first animation's start.) When it opens the
/// page by itself the script sets `sealed=1` and disables the button where there is one. An unnamed
/// address seen to answer shows the "does not" words at once, and they stay. Otherwise an unknown
/// verdict or a failed check shows the "could not check" words when the check ends. Either way the
/// script marks the page as checked (`checked`), and the words show at once.
const CHECK_STYLE: &str = ".check{position:relative}#checking{position:absolute;top:0;left:0;margin:0;visibility:hidden;animation:ship-check-showing 1s step-end}\
#words{animation:ship-check-hiding 1s step-end}.checking #checking{animation:ship-check-showing-while-checked 26s step-end}\
.checking #words{animation:ship-check-hiding-while-checked 26s step-end}.checked #checking,.checked #words{animation:none}\
@keyframes ship-check-hiding{from,to{visibility:hidden}}@keyframes ship-check-showing{from,to{visibility:visible}}\
@keyframes ship-check-hiding-while-checked{from,to{visibility:hidden}}@keyframes ship-check-showing-while-checked{from,to{visibility:visible}}";

fn check_page_html(agent: &str, ship: &str, ship_origin: &str, pass: &str, unsealed: Unsealed) -> String {
    let inputs = format!("<input type=\"hidden\" name=\"pass\" value=\"{}\"><input type=\"hidden\" name=\"sealed\" value=\"0\">", escape(pass));
    let choice = match unsealed {
        Unsealed::Warn => format!("<form id=\"open\" method=\"post\" action=\"/_ship/check/in/open\">{inputs}<button type=\"submit\">Open anyway</button></form>"),
        Unsealed::Refuse => format!("<form id=\"open\" method=\"post\" action=\"/_ship/check/in/open\">{inputs}</form><p>This ship opens a page only in a browser that passes this check.</p>"),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Opening {agent}</title><style>{STYLE}{CHECK_STYLE}</style><script type=\"module\" src=\"/_ship/check/in/check.js\"></script></head>\
         <body><h1>Opening {agent}</h1><div class=\"check\"><p id=\"checking\">Checking this browser.</p><div id=\"words\">\
         <p id=\"unknown\">Your ship could not check whether this browser stops this page from sending what you see here to other places.</p>\
         <p id=\"unsealed\" hidden>This browser does not stop this page from sending what you see here to other places.</p>\
         <p>Your ship asks every browser to do that, and recent versions of Chrome do. If you open the page here it can still use only this one app on your ship, but it could pass on what it learns.</p>\
         {choice}<p><a href=\"{origin}/\">Back to ~{ship}</a></p></div></div></body></html>",
        agent = escape(agent),
        ship = escape(ship),
        origin = escape(ship_origin),
    )
}

/// The check page's five fixed answers, for a `GET` of their addresses, at any app's address,
/// with a session or without: the same bytes every time, holding nothing of the ship (no slot, no
/// storage). Its script; `in` and `out` as plain text; and an empty document titled `in` or `out`,
/// which may be framed from the app's own address alone (`CHECK_FRAME_POLICY`).
fn check_answer(parts: &[&str]) -> Option<Reply> {
    let frame = |word: &str| {
        let body = format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{word}</title></head><body></body></html>");
        Reply::new(200, "text/html; charset=utf-8", body.into_bytes()).with("Content-Security-Policy", CHECK_FRAME_POLICY)
    };
    match parts {
        ["_ship", "check", "in", "check.js"] => Some(Reply::new(200, "text/javascript; charset=utf-8", CHECK_JS.as_bytes().to_vec()).with("Content-Security-Policy", APP_API_POLICY)),
        ["_ship", "check", side @ ("in" | "out"), "fetch"] => Some(Reply::text(200, side).with("Content-Security-Policy", APP_API_POLICY)),
        ["_ship", "check", side @ ("in" | "out"), "frame"] => Some(frame(side)),
        _ => None,
    }
}

/// `POST /_ship/check/in/open` at an app's address: the pass from the check page, traded for a
/// session of this agent's page. Every browser that says where a request came from is held to the
/// app's own page; a browser that does not say is not shut out, and there the pass is the proof, as
/// the code is at `enter`. So: a request with `Sec-Fetch-Site` must say `same-origin` in every such
/// field, or it is 403 and the pass is not looked at (it stays good); a request with none is taken on its pass
/// alone, and its `Origin`, `Referer` and cookies are not looked at (the check page says
/// `no-referrer`, so a form from it says `Origin: null` there, and `Origin` proves nothing either
/// way). The pass is 128 random bits the ship put only into its own check page, for one agent and
/// device, good once and for ten minutes. Its body is exactly `pass=<32 hexadecimal
/// digits>&sealed=<0|1>`, sent as a form; any other spelling is the refused page, and the pass is
/// not looked at. `sealed` is the browser's own word, carried by the ship's script: under
/// `Unsealed::Refuse`, `sealed=0` is the refused page before the pass is looked at, and makes no
/// session. Then the pass is used up by the exchange (`Runtime::page_open`), at this agent's address
/// or another's of the same ship, and opens the page only if the ship made it for this agent, it is
/// in time, and its device is still signed in. A good pass is answered 200 with a small page at the
/// app's own address that sets the session's cookie and goes on to `/` by itself (a refresh, and a
/// link): the request that follows starts from the app's own page, so the browser sends a
/// `SameSite=Strict` cookie with it. Anything else is the refused page.
fn open(shared: &Shared, request: &Request, app: &App) -> Reply {
    // Every `Sec-Fetch-Site` field is looked at: one that says anything but `same-origin` is enough.
    let elsewhere = request.headers.iter().any(|(name, site)| name.eq_ignore_ascii_case("Sec-Fetch-Site") && !site.eq_ignore_ascii_case("same-origin"));
    if elsewhere {
        return Reply::text(403, "this request did not come from the app's own page");
    }
    let body = std::str::from_utf8(&request.body).unwrap_or_default();
    let shaped = body.strip_prefix("pass=").and_then(|rest| rest.split_once("&sealed=")).filter(|(pass, sealed)| {
        pass.len() == 32 && pass.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && matches!(*sealed, "0" | "1")
    });
    let Some((pass, sealed)) = shaped.filter(|_| is_form(request)) else {
        return refused_page(app, "It was not opened with the form on the ship's check page.");
    };
    if sealed == "0" && shared.cfg.unsealed_pages == Unsealed::Refuse {
        return refused_page(app, "This ship opens a page only in a browser that passes its check.");
    }
    match shared.runtime.page_open(&app.ship, &app.agent, pass) {
        Ok(Some(token)) => Reply::new(200, "text/html; charset=utf-8", arrival_page(&app.agent).into_bytes()).with("Set-Cookie", page_cookie(shared, &token)),
        Ok(None) => refused_page(app, "The pass it was opened with does not open this page: it was used already, its ten minutes are up, it is for another app, or the device it was made for has signed out."),
        Err(error) => failure(error),
    }
}

/// The page a good pass is answered with, at the app's own address: no script, a refresh that
/// goes on to `/` at once, and a link to press if it does not.
fn arrival_page(agent: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"refresh\" content=\"0; url=/\"><title>Opening {agent}</title><style>{STYLE}</style></head>\
         <body><h1>Opening {agent}</h1><p><a href=\"/\">Open the page</a></p></body></html>",
        agent = escape(agent)
    )
}

/// How a request proved who it is.
#[derive(Clone, Copy, PartialEq)]
enum Via {
    Header,
    Cookie,
}

const COOKIE: &str = "ship_token";

/// The ship's own cookie behind TLS for a ship named by its host: a name a browser lets no other
/// address set, so that no app's page beside the ship can plant one (`__Host-`: `Secure`,
/// `Path=/`, no `Domain`).
const HOST_COOKIE: &str = "__Host-ship_token";

/// Whether the ship's own cookie is host-locked: behind TLS (`secure_cookies`) and for a ship named
/// by its host (`root` empty). For a ship named by path, or without TLS, it is `ship_token` as before.
fn host_locked(shared: &Shared, root: &str) -> bool {
    shared.cfg.secure_cookies && root.is_empty()
}

/// The tokens a request offers: the one in an `Authorization` header, or else those in its
/// cookies, with the name of the cookie they came in. A browser can hold several cookies of the
/// same name set for different paths or by a parent domain, and sends them all, so each is tried.
/// Only a few, since each costs a lookup. Where the cookie is host-locked (`host_locked`), a
/// `__Host-ship_token` offered is the only one looked at; only when none is offered is the plain
/// `ship_token` read, so that a browser signed in before keeps its sign-in.
fn credentials(shared: &Shared, request: &Request, root: &str) -> Option<(Vec<String>, Via, &'static str)> {
    if let Some(value) = request.header("Authorization") {
        let token = value.strip_prefix("Bearer ").unwrap_or_default().trim().to_string();
        return Some((vec![token], Via::Header, COOKIE));
    }
    // Every `Cookie` field only where the cookie is host-locked; elsewhere the first field
    // alone, as at the base.
    let locked_mode = host_locked(shared, root);
    if locked_mode {
        let locked = cookies_named(request, HOST_COOKIE, true);
        if !locked.is_empty() {
            return Some((locked, Via::Cookie, HOST_COOKIE));
        }
    }
    let tokens = cookies_named(request, COOKIE, locked_mode);
    (!tokens.is_empty()).then_some((tokens, Via::Cookie, COOKIE))
}

/// The ship's own cookie named `name`, holding `token` (kept a year) or clearing it.
fn cookie_named(shared: &Shared, name: &str, root: &str, token: &str, keep: bool) -> String {
    let path = if root.is_empty() { "/" } else { root };
    let age = if keep { COOKIE_SECONDS } else { 0 };
    let secure = if shared.cfg.secure_cookies { "; Secure" } else { "" };
    format!("{name}={token}; Path={path}; Max-Age={age}; HttpOnly; SameSite=Strict{secure}")
}

/// The ship's own cookie as sign-in sets it: host-locked where it can be.
fn cookie(shared: &Shared, root: &str, token: &str, keep: bool) -> String {
    let name = if host_locked(shared, root) { HOST_COOKIE } else { COOKIE };
    cookie_named(shared, name, root, token, keep)
}

/// Whether a request that came with a cookie was made by one of the ship's own pages. A
/// browser attaches cookies by itself, so without this check any other site the owner has
/// open could send commands to the ship. Browsers say where a request came from in two
/// headers that a page cannot set or change: `Sec-Fetch-Site`, and `Origin`. Either one saying
/// the request is the ship's own is enough; saying nothing is not.
fn from_own_page(request: &Request) -> bool {
    if let Some(site) = request.header("Sec-Fetch-Site") {
        return site.eq_ignore_ascii_case("same-origin");
    }
    let (Some(origin), Some(host)) = (request.header("Origin"), request.header("Host")) else { return false };
    origin.split_once("://").is_some_and(|(_, from)| from.eq_ignore_ascii_case(host))
}

/// What a failed call looks like to a client. Nothing internal is passed on.
fn failure(error: Error) -> Reply {
    match error {
        // A ship that does not exist answers as one the caller is not signed in to.
        Error::NotSignedIn | Error::UnknownShip(_) => Reply::text(401, "not signed in"),
        Error::SignInRefused => Reply::text(401, "that sign-in code is not accepted"),
        Error::SignInLocked(millis) => Reply::text(429, "too many wrong sign-in codes; try again later")
            .with("Retry-After", millis.div_ceil(1000).to_string()),
        Error::TooMany(what) => Reply::text(409, &format!("this ship already has as many {what} as it may")),
        Error::LogTrimmed(base) => Reply::proto(410, &Trimmed { base }),
        Error::InvalidName(_) => Reply::text(400, "not a valid name"),
        Error::UnknownAgent(_) => Reply::text(404, "no such agent"),
        Error::File(why) => {
            let status = match why {
                FileError::Off => 403,
                FileError::NotFound => 404,
                FileError::TooLarge => 413,
                FileError::NoRoom => 507,
                FileError::Malformed(_) => 400,
                FileError::Incomplete => 409,
                FileError::WrongId => 422,
                FileError::Damaged => 500,
                FileError::Unsettled => 503,
            };
            Reply::text(status, &why.to_string())
        }
        Error::Rejected(rejection) => {
            let why = match rejection {
                // A command its agent turned down on purpose: the agent's fault, encoded, which a
                // client tells from every other rejection by its content type (those are plain
                // text).
                Rejection::Refused(fault) => return Reply::proto(422, &fault),
                Rejection::OutOfFuel => "the command used up its compute budget".to_string(),
                Rejection::Timeout => "the command ran too long".to_string(),
                Rejection::Denied(why) => format!("not permitted: {why}"),
                Rejection::Limit(why) => format!("limit exceeded: {why}"),
                Rejection::Trap(_) => "the command failed".to_string(),
            };
            Reply::text(422, &why)
        }
        _ => Reply::text(500, "the ship could not answer"),
    }
}

fn respond<'a>(shared: &'a Shared, request: &mut Request) -> Answer<'a> {
    // A file's contents are the one answer sent a chunk at a time. That route is found, and
    // the request signed in, by the same code as every other.
    let (mut streamed, mut after) = (None, None);
    let reply = respond_whole(shared, request, &mut streamed, &mut after);
    match (streamed, after) {
        (Some(download), _) => Answer::Stream(download),
        (None, Some(after)) => Answer::Then(reply, after),
        (None, None) => Answer::Whole(reply),
    }
}

fn respond_whole<'a>(shared: &'a Shared, request: &mut Request, streamed: &mut Option<Download<'a>>, after: &mut Option<After<'a>>) -> Reply {
    let url = request.url.clone();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    // An app's address is told from a ship's first, by its host alone, and answered by its own
    // routes: nothing of the ship's own routes is ever reached from there, and nothing of an
    // app's from a ship's address.
    let (ship, root, rest) = match place(shared, request.header("Host"), path) {
        Some(Place::Ship { ship, root, rest }) => (ship, root, rest),
        Some(Place::App(app)) => return with_page_headers(app_route(shared, request, &app, path, query)),
        Some(Place::Unknown) | None => return Reply::text(404, "not found"),
        Some(Place::BadHost) => return Reply::text(400, BAD_HOST),
    };
    let method = request.method.as_str();
    let runtime = &shared.runtime;
    let pages = page_suffix(&shared.cfg).is_some();
    // Split first and decode after, so that a name holding an encoded slash stays one name.
    let Some(parts) = rest.trim_start_matches('/').split('/').map(|part| decode(part, false)).collect::<Option<Vec<String>>>() else {
        return Reply::text(400, "the address is not valid text");
    };
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    // A method this address does not take is refused, saying which it does take.
    if let Some(allow) = allowed(&parts, pages) {
        if !allow.split(", ").any(|takes| takes == method) {
            return Reply::text(405, "method not allowed").with("Allow", allow);
        }
    }

    // Signing in is the one thing a request can do without a token. The address is the one
    // just split and decoded, the same one the methods above were looked up for.
    if parts.as_slice() == ["signin"] {
        return match method {
            "GET" => match field(query, "code") {
                // A sign-in link: the code is in the address, so only a one-time code will do.
                Some(code) => sign_in(shared, &ship, &root, &code, &field(query, "label").unwrap_or_default(), true, false),
                None => Reply::html(200, signin_page(&ship, &root, None)),
            },
            "POST" if request.header("Content-Type").is_some_and(|kind| kind.starts_with("application/x-protobuf")) => {
                let Ok(asked) = SignInRequest::decode(&*request.body) else { return Reply::text(400, "not a sign-in request") };
                sign_in(shared, &ship, &root, &asked.code, &asked.label, false, true)
            }
            "POST" => {
                let form = String::from_utf8_lossy(&request.body);
                let code = field(&form, "code").unwrap_or_default();
                sign_in(shared, &ship, &root, &code, &field(&form, "label").unwrap_or_default(), true, true)
            }
            _ => Reply::text(405, "method not allowed").with("Allow", "GET, POST"),
        };
    }

    // Everything else is the owner's, so the request must come from a signed-in device.
    let browsing = method == "GET" && parts.as_slice() == [""];
    let signed_out = || if browsing { Reply::redirect(&format!("{root}/signin")) } else { Reply::text(401, "not signed in") };
    let Some((tokens, via, named)) = credentials(shared, request, &root) else { return signed_out() };
    let mut device = None;
    for token in &tokens {
        match runtime.authenticate(&ship, token) {
            Ok(found) => {
                device = Some(found);
                break;
            }
            Err(Error::NotSignedIn | Error::UnknownShip(_)) => {}
            Err(error) => return failure(error),
        }
    }
    let Some(device) = device else { return signed_out() };
    if via == Via::Cookie && method != "GET" && !from_own_page(request) {
        return Reply::text(403, "this request did not come from the ship's own page");
    }

    let done = |result: Result<Reply, Error>| result.unwrap_or_else(failure);
    match (method, parts.as_slice()) {
        ("GET", [""]) => done(home(shared, &ship, &root, &device, request.header("Host"), None)),
        // The owner ends every session of one app's page, from every device. A browser is answered
        // with the ship's page, saying so.
        ("POST", ["pages", agent, "end"]) if pages => {
            if check_agent_name(agent).is_err() {
                return Reply::text(400, "not a valid name");
            }
            done(runtime.page_end(&ship, agent).and_then(|_| match via {
                Via::Cookie => home(shared, &ship, &root, &device, request.header("Host"), Some(&format!("The sessions of {agent}'s page were ended, on every device."))),
                Via::Header => Ok(Reply::text(204, "")),
            }))
        }
        ("GET", ["devices"]) => {
            done(runtime.devices(&ship).map(|devices| Reply::proto(200, &DeviceList { devices, current: device.id })))
        }
        ("POST", ["signout"]) => {
            let gone = runtime.revoke_device(&ship, device.id);
            done(gone.map(|_| match via {
                // The cookie it came in is cleared; where the cookie is host-locked, the plain
                // name too, so that a cookie from before is not left to sign the browser in.
                Via::Cookie if host_locked(shared, &root) => Reply::redirect(&format!("{root}/signin"))
                    .with("Set-Cookie", cookie_named(shared, HOST_COOKIE, &root, "", false))
                    .with("Set-Cookie", cookie_named(shared, COOKIE, &root, "", false)),
                Via::Cookie => Reply::redirect(&format!("{root}/signin")).with("Set-Cookie", cookie_named(shared, named, &root, "", false)),
                Via::Header => Reply::text(204, ""),
            }))
        }
        ("POST", ["devices", id, "revoke"]) | ("DELETE", ["devices", id]) => {
            let Ok(id) = id.parse::<u64>() else { return Reply::text(400, "not a device number") };
            done(runtime.revoke_device(&ship, id).map(|gone| match (gone, via) {
                (false, _) => Reply::text(404, "no such device"),
                (true, Via::Cookie) => Reply::redirect(&format!("{root}/")),
                (true, Via::Header) => Reply::text(204, ""),
            }))
        }
        ("GET", ["key"]) => done(runtime.public_key(&ship).map(|key| Reply::new(200, "application/octet-stream", key.to_vec()))),
        ("GET", ["logs", agent, log, "head"]) => done(runtime.log_head(&ship, agent, log).map(|head| Reply::proto(200, &log_head(head)))),
        ("GET", ["logs", agent, log, "checkpoint"]) => done(runtime.log_checkpoint(&ship, agent, log).map(|found| match found {
            Some(checkpoint) => Reply::proto(200, &checkpoint),
            None => Reply::text(404, "this log has no checkpoint"),
        })),
        ("GET", ["logs", agent, log, "entries"]) => done(entries(shared, &ship, agent, log, query)),
        ("POST", ["agents", agent, "command"]) => {
            done(runtime.deliver(&ship, agent, &request.body).map(|outcome| Reply::new(200, "application/octet-stream", outcome.reply)))
        }
        // The JSON door: what the agent describes of its interfaces, and a method called with
        // JSON or protobuf, which the agent itself reads (see `api`). Its words are data, never a
        // page.
        ("GET", ["agents", agent, "api"]) => done(api::door_describe(runtime, &ship, agent).map(door_reply)).with("Content-Security-Policy", FILE_POLICY),
        ("POST", ["agents", agent, "api", interface, method]) => {
            let called = api::door_call(runtime, &ship, agent, interface, method, request.header("Content-Type"), &request.body);
            done(called.map(door_reply)).with("Content-Security-Policy", FILE_POLICY)
        }
        // A described interface's log in JSON, which the agent itself renders (see `api`):
        // beside the door, with its headers, and sharing the protobuf route's waiting.
        ("GET", ["agents", agent, "api", interface, "log", "entries"]) => log_json_entries(shared, &ship, agent, interface, query, None).with("Content-Security-Policy", FILE_POLICY),
        ("GET", ["agents", agent, "api", interface, "log", "checkpoint"]) => {
            let stopping = || shared.stop.load(Ordering::Relaxed);
            let found = api::log_of(runtime, &ship, agent, interface).map_or_else(api::Unanswered::answered, |()| api::door_log_checkpoint(runtime, &ship, agent, interface, &stopping));
            done(found.map(door_reply)).with("Content-Security-Policy", FILE_POLICY)
        }
        ("GET", ["files", "from", other, agent, id, rest @ ..]) => {
            match remote_route(shared, &ship, other, agent, id, rest, request.header("Range")) {
                Ok(Answer::Stream(download)) => {
                    *streamed = Some(download);
                    Reply::text(200, "")
                }
                Ok(Answer::Whole(reply)) => reply.with("Content-Security-Policy", FILE_POLICY),
                Ok(Answer::Then(reply, then)) => {
                    *after = Some(then);
                    reply.with("Content-Security-Policy", FILE_POLICY)
                }
                Err(reply) => reply.with("Content-Security-Policy", FILE_POLICY).with("Content-Disposition", "attachment"),
            }
        }
        ("GET", ["files", "kept"]) => {
            let after = match field(query, "after") {
                Some(after) => match files::parse_id(&after) {
                    Some(id) => Some(id),
                    None => return Reply::text(400, "not a file id").with("Content-Security-Policy", FILE_POLICY),
                },
                None => None,
            };
            let max = field(query, "max").and_then(|max| max.parse::<usize>().ok().filter(|_| max.bytes().all(|b| b.is_ascii_digit()))).unwrap_or(100);
            done(runtime.kept(&ship, after, max).map(|listed| Reply::proto(200, &KeptList { kept: listed.iter().map(kept_info).collect() })))
                .with("Content-Security-Policy", FILE_POLICY)
        }
        ("DELETE", ["files", "kept"]) => done(runtime.kept_clear_all(&ship).map(|cleared| Reply::proto(200, &cleared_reply(cleared)))).with("Content-Security-Policy", FILE_POLICY),
        ("DELETE", ["files", "kept", id]) => {
            let Some(id) = files::parse_id(id) else { return failure(Error::File(FileError::NotFound)).with("Content-Security-Policy", FILE_POLICY) };
            done(runtime.kept_clear(&ship, &id).map(|cleared| Reply::proto(200, &cleared_reply(cleared)))).with("Content-Security-Policy", FILE_POLICY)
        }
        ("POST", ["ask", other, agent, interface]) => ask_route(shared, &ship, other, agent, interface, query, &request.body).with("Content-Security-Policy", FILE_POLICY),
        ("POST", ["ask", other, agent, "api", interface, method]) => {
            let body = std::mem::take(&mut request.body);
            ask_json_route(shared, &ship, other, agent, interface, method, query, request.header("Content-Type"), body).with("Content-Security-Policy", FILE_POLICY)
        }
        ("POST", ["agents", agent, "files", "save"]) => save_route(shared, &ship, agent, &request.body).with("Content-Security-Policy", FILE_POLICY),
        ("GET", ["agents", agent, "files", "saves"]) => {
            let listed = runtime.saves(&ship, agent);
            done(listed.map(|saves| Reply::proto(200, &SaveList { saves: saves.iter().map(save_info).collect() }))).with("Content-Security-Policy", FILE_POLICY)
        }
        ("DELETE", ["agents", agent, "files", "saves", id]) => {
            let stopped = files::parse_id(id).ok_or(Error::File(FileError::NotFound)).and_then(|id| runtime.save_stop(&ship, agent, &id));
            done(stopped.map(|()| Reply::text(204, ""))).with("Content-Security-Policy", FILE_POLICY)
        }
        ("GET", ["agents", agent, "files", id, "content"]) => match file_content(shared, &ship, agent, id, request.header("Range")) {
            Ok(download) => {
                *streamed = Some(download);
                Reply::text(200, "")
            }
            Err(reply) => reply.with("Content-Security-Policy", FILE_POLICY),
        },
        (_, ["agents", agent, "files", rest @ ..]) => {
            let body = std::mem::take(&mut request.body);
            done(file_route(runtime, &ship, agent, method, rest, query, body)).with("Content-Security-Policy", FILE_POLICY)
        }
        _ => Reply::text(404, "not found"),
    }
}

/// An answer of the JSON door, as the server sends it.
fn door_reply(answer: api::Answer) -> Reply {
    Reply::new(answer.status, answer.kind, answer.body)
}

/// The threads always left for answering at once: a quarter of them, and at least one.
fn kept_for_others(workers: usize) -> usize {
    (workers / 4).max(1)
}

/// How many files' contents may be on their way at once with `workers` threads. Half the
/// threads may be waiting for logs (`entries`); of the other half, `kept_for_others` are never
/// taken by downloads, whatever `max_downloads` says. So with 16 threads: 8 may wait, 4
/// download (the default), and 4 are always left. With 4: 2, 1 and 1. With 2: 1, none, and 1,
/// and a file's contents are refused (its chunks can still be fetched one at a time).
fn download_limit(cfg: &ServerConfig) -> usize {
    let workers = cfg.workers.max(2);
    cfg.max_downloads.min((workers - workers / 2).saturating_sub(kept_for_others(workers)))
}

/// Every answer about a file says it is nothing for a browser to run or to show as a page.
const FILE_POLICY: &str = "sandbox; default-src 'none'";

/// The routes of an agent's files, but for a file's whole contents (`file_content`).
fn file_route(runtime: &Runtime, ship: &str, agent: &str, method: &str, rest: &[&str], query: &str, body: Vec<u8>) -> Result<Reply, Error> {
    let not_found = || Error::File(FileError::NotFound);
    let upload = |name: &str| files::parse_dir(name).ok_or_else(not_found);
    let file = |name: &str| files::parse_id(name).ok_or_else(not_found);
    let number = |text: &str| text.parse::<u64>().ok().filter(|_| text.bytes().all(|b| b.is_ascii_digit()));
    let chunk_number = |text: &str| number(text).ok_or(Error::File(FileError::Malformed("not a chunk number")));
    match (method, rest) {
        ("GET", []) => {
            let after = match field(query, "after") {
                Some(after) => Some(file(&after)?),
                None => None,
            };
            let max = field(query, "max").and_then(|max| number(&max)).unwrap_or(100) as usize;
            let listed = runtime.files(ship, agent, after, max)?;
            Ok(Reply::proto(200, &FileList { files: listed.iter().map(file_info).collect() }))
        }
        ("POST", ["uploads"]) => {
            let Ok(asked) = UploadRequest::decode(&*body) else { return Err(Error::File(FileError::Malformed("not an upload request"))) };
            let (name, chunks) = runtime.upload_start(ship, agent, asked.length, &asked.media_type)?;
            Ok(Reply::proto(200, &UploadReply { upload: crate::hex(&name), chunks }))
        }
        ("GET", ["uploads", name]) => {
            let from = field(query, "from").and_then(|from| number(&from)).unwrap_or(0);
            let state = runtime.upload_state(ship, agent, &upload(name)?, from)?;
            let held = state.held.iter().map(|&(first, count)| ChunkRun { first, count }).collect();
            let more = state.next.is_some();
            Ok(Reply::proto(200, &ship_proto::UploadState { length: state.length, chunks: state.chunks, media_type: state.media_type, held, more, next: state.next.unwrap_or(0) }))
        }
        ("DELETE", ["uploads", name]) => runtime.upload_abandon(ship, agent, &upload(name)?).map(|()| Reply::text(204, "")),
        ("POST", ["uploads", name, "finish"]) => {
            let Ok(asked) = FinishRequest::decode(&*body) else { return Err(Error::File(FileError::Malformed("not a finish request"))) };
            let stated = match asked.id.len() {
                0 => None,
                _ => Some(<[u8; 32]>::try_from(asked.id).map_err(|_| Error::File(FileError::Malformed("an id is 32 bytes")))?),
            };
            runtime.upload_finish(ship, agent, &upload(name)?, stated).map(|info| Reply::proto(200, &file_info(&info)))
        }
        ("PUT", ["uploads", name, n]) => runtime.upload_chunk(ship, agent, &upload(name)?, chunk_number(n)?, body).map(|()| Reply::text(204, "")),
        ("GET", [id]) => runtime.file_info(ship, agent, &file(id)?).map(|info| Reply::proto(200, &file_info(&info))),
        ("DELETE", [id]) => runtime.file_delete(ship, agent, &file(id)?).map(|()| Reply::text(204, "")),
        ("GET", [id, "chunks", n]) => {
            let chunk = runtime.file_chunk(ship, agent, &file(id)?, chunk_number(n)?)?;
            Ok(Reply::new(200, "application/octet-stream", chunk).with("Content-Disposition", "attachment"))
        }
        _ => Err(not_found()),
    }
}

fn kept_info(info: &crate::kept::KeptInfo) -> ship_proto::KeptInfo {
    ship_proto::KeptInfo { id: info.id.to_vec(), length: info.length, held: info.held, used_ms: info.used_ms, saving: info.saving }
}

fn save_info(info: &crate::kept::SaveInfo) -> ship_proto::SaveInfo {
    ship_proto::SaveInfo { id: info.id.to_vec(), length: info.length, held: info.held, chunks: info.chunks, touched_ms: info.touched_ms }
}

fn cleared_reply(cleared: crate::kept::Cleared) -> ship_proto::Cleared {
    ship_proto::Cleared { thrown_away: cleared.thrown_away, being_saved: cleared.being_saved }
}

fn file_info(info: &files::FileInfo) -> ship_proto::FileInfo {
    ship_proto::FileInfo { id: info.id.to_vec(), length: info.length, chunks: info.chunks, media_type: info.media_type.clone(), added_ms: info.added_ms, open: info.open }
}

/// What part of a file a `Range` header asks for. Only one range of bytes is understood:
/// `bytes=a-b`, `bytes=a-` or `bytes=-n`. Anything else is answered with the whole file.
#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    Whole,
    /// From the first byte to the last, both included.
    Part(u64, u64),
    Unsatisfiable,
}

fn wanted(header: Option<&str>, length: u64) -> Wanted {
    let Some(spec) = header.and_then(|value| value.strip_prefix("bytes=")) else { return Wanted::Whole };
    let Some((first, last)) = spec.split_once('-') else { return Wanted::Whole };
    let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    if !digits(first) || !digits(last) {
        return Wanted::Whole;
    }
    // Too many digits to hold is further than any file goes.
    let number = |text: &str| text.parse::<u64>().unwrap_or(u64::MAX);
    match (first.is_empty(), last.is_empty()) {
        (true, true) => Wanted::Whole,
        (true, false) => match number(last) {
            0 => Wanted::Unsatisfiable,
            _ if length == 0 => Wanted::Unsatisfiable,
            n => Wanted::Part(length.saturating_sub(n), length - 1),
        },
        (false, _) => {
            let start = number(first);
            let end = if last.is_empty() { u64::MAX } else { number(last) };
            if end < start {
                Wanted::Whole
            } else if start >= length {
                Wanted::Unsatisfiable
            } else {
                Wanted::Part(start, end.min(length - 1))
            }
        }
    }
}

/// A file's whole contents, or the part a `Range` header asks for, ready to send.
fn file_content<'a>(shared: &'a Shared, ship: &str, agent: &str, id: &str, range: Option<&str>) -> Result<Download<'a>, Reply> {
    let id = files::parse_id(id).ok_or_else(|| failure(Error::File(FileError::NotFound)))?;
    let file = shared.runtime.file_open(ship, agent, &id).map_err(failure)?;
    let (start, end, status) = match wanted(range, file.length) {
        Wanted::Whole => (0, file.length, 200),
        Wanted::Part(first, last) => (first, last + 1, 206),
        Wanted::Unsatisfiable => {
            return Err(Reply::text(416, "that range is not in the file").with("Content-Range", format!("bytes */{}", file.length)));
        }
    };
    // Its own limit, apart from requests waiting for logs, so downloads cannot take every thread.
    let place = download_place(shared)?;
    let reply = contents_head(status, &file.media_type, start, end, file.length);
    let from = From::Here { ship: ship.to_string(), agent: agent.to_string(), id, file };
    Ok(Download { reply, from, start, end, place: Some(place) })
}

/// The head of an answer carrying a file's contents, bytes `start` to `end` of `length`, here
/// or from another ship alike: nothing in it a browser may run or show as a page.
fn contents_head(status: u16, media_type: &str, start: u64, end: u64, length: u64) -> Reply {
    let disposition = if files::shown_inline(media_type) { "inline" } else { "attachment" };
    let mut reply = Reply::new(status, media_type, Vec::new())
        .with("Content-Security-Policy", FILE_POLICY)
        .with("Content-Disposition", disposition)
        .with("Accept-Ranges", "bytes");
    if status == 206 {
        reply = reply.with("Content-Range", format!("bytes {start}-{}/{length}", end - 1));
    }
    reply
}

/// A place among the downloads of contents, here or from another ship: `Err` with the
/// answer if there is none.
fn download_place(shared: &Shared) -> Result<Waiting<'_>, Reply> {
    let limit = download_limit(&shared.cfg);
    if limit == 0 {
        return Err(Reply::text(503, "this server has too few threads to send a file's contents; fetch its chunks one at a time"));
    }
    let place = Waiting(&shared.downloading);
    if shared.downloading.fetch_add(1, Ordering::SeqCst) >= limit {
        return Err(Reply::text(503, "too many downloads at once; try again shortly").with("Retry-After", "1"));
    }
    Ok(place)
}

/// How many requests for files on other ships may be answered at once: half the downloads'
/// places, and at least one. Each holds a thread while it waits on the other ship, and every
/// one also holds a place among the downloads, so long polls, downloads and waits on other
/// ships together never take the threads kept for everything else; and a slow ship far away
/// cannot take every download place, so the owner's own files can still be had. With no
/// download places at all (two workers), none is answered.
fn fetch_limit(cfg: &ServerConfig) -> usize {
    (download_limit(cfg) / 2).max(1)
}

/// The sentence every refusal from another ship is answered with: this ship's own words,
/// never the other ship's.
const NOT_SHARED_ELSEWHERE: &str = "the other ship does not share that file with this one";

/// A file on another ship: `/files/from/<ship>/<agent>/<id>` for what it is,
/// `.../chunks/<n>` for one chunk, `.../content` for the whole of it or one range. Nothing is
/// passed on that has not been checked against the id (see `crate::remote`).
fn remote_route<'a>(shared: &'a Shared, here: &str, other: &str, agent: &str, id: &str, rest: &[&str], range: Option<&str>) -> Result<Answer<'a>, Reply> {
    // Every name is checked before it is used, and none becomes a path: they only go into a
    // request to the other ship.
    let other = match canonical_ship(other) {
        Ok(other) if other != here => other,
        _ => return Err(Reply::text(400, "not a ship other than this one")),
    };
    if check_agent_name(agent).is_err() {
        return Err(Reply::text(400, "not a valid agent name"));
    }
    let Some(id) = files::parse_id(id) else { return Err(Reply::text(400, "not a file id")) };
    let chunk = match rest {
        [] | ["content"] => None,
        ["chunks", n] if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Some(n.parse::<u64>().map_err(|_| Reply::text(404, "no such chunk"))?),
        ["chunks", _] => return Err(Reply::text(400, "not a chunk number")),
        _ => return Err(Reply::text(404, "not found")),
    };
    let contents = rest == ["content"];
    // A file's contents are a download whatever comes of them: their place among the downloads
    // first, as for a file of this ship's. Nothing else is taken until a question is about to
    // go to the other ship: then the gate takes a place among other ships' share of the
    // downloads (and, for what a file is and for one chunk, a place among the downloads too),
    // held from then until the request is done with the other ship. What this ship keeps is
    // read under the ordinary places alone.
    let place = if contents { Some(download_place(shared)?) } else { None };
    let gate = Places { shared, download: !contents, held: None };
    let mut opened = shared.runtime.open_remote_gated(here, &other, agent, &id, Box::new(gate)).map_err(remote_failure)?;
    let length = opened.length();
    if let Some(n) = chunk {
        if files::chunk_len(length, n).is_none() {
            return Err(Reply::text(404, "no such chunk"));
        }
        let (data, fetched) = opened.piece(n).map_err(remote_failure)?;
        let reply = Reply::new(200, "application/octet-stream", data).with("Content-Disposition", "attachment");
        if !fetched {
            return Ok(Answer::Whole(reply));
        }
        // Given to the device first; then the places given back, and the piece kept if a place
        // for keeping after an answer can be had at once.
        return Ok(Answer::Then(
            reply,
            Box::new(move |data| {
                let _ = opened.keep_after(n, data);
            }),
        ));
    }
    if !contents {
        let info = ship_proto::FileInfo { id: id.to_vec(), length, chunks: files::chunk_count(length), media_type: opened.media_type().to_string(), added_ms: 0, open: false };
        return Ok(Answer::Whole(Reply::proto(200, &info).with("Content-Disposition", "attachment")));
    };
    let (start, end, status) = match wanted(range, length) {
        Wanted::Whole => (0, length, 200),
        Wanted::Part(first, last) => (first, last + 1, 206),
        Wanted::Unsatisfiable => return Err(Reply::text(416, "that range is not in the file").with("Content-Range", format!("bytes */{length}"))),
    };
    let reply = contents_head(status, opened.media_type(), start, end, length);
    Ok(Answer::Stream(Download { reply, from: From::Elsewhere { opened }, start, end, place }))
}

/// What a request for another ship's file waits on that ship with, taken at its first question
/// to it (`kept::Gate`): a place among other ships' share of the downloads, and, unless the
/// request holds a place among the downloads already (a contents answer does), one of those.
/// Given back when the request is done with the other ship, or when it ends.
struct Places<'a> {
    shared: &'a Shared,
    download: bool,
    held: Option<(Waiting<'a>, Option<Waiting<'a>>)>,
}

impl crate::kept::Gate for Places<'_> {
    fn take(&mut self) -> Result<(), Failed> {
        if self.held.is_some() {
            return Ok(());
        }
        if download_limit(&self.shared.cfg) == 0 {
            return Err(Failed::NoThreads);
        }
        let fetching = Waiting(&self.shared.fetching);
        if self.shared.fetching.fetch_add(1, Ordering::SeqCst) >= fetch_limit(&self.shared.cfg) {
            return Err(Failed::Busy);
        }
        let download = if self.download { Some(download_place(self.shared).map_err(|_| Failed::Busy)?) } else { None };
        self.held = Some((fetching, download));
        Ok(())
    }

    fn release(&mut self) {
        self.held = None;
    }
}

/// The places a request that may wait on another ship takes before it asks anything: one
/// among other ships' share of the download places, and one among the download places. With
/// no download places at all (two workers), none.
fn remote_places(shared: &Shared) -> Result<(Waiting<'_>, Waiting<'_>), Reply> {
    if download_limit(&shared.cfg) == 0 {
        return Err(Reply::text(503, "this server has too few threads to wait on another ship"));
    }
    let fetching = Waiting(&shared.fetching);
    if shared.fetching.fetch_add(1, Ordering::SeqCst) >= fetch_limit(&shared.cfg) {
        return Err(Reply::text(503, "too many requests for other ships' files at once; try again shortly").with("Retry-After", "1"));
    }
    let place = download_place(shared)?;
    Ok((fetching, place))
}

/// Save a copy, for `agent` here, of a file on another ship (`POST /agents/<a>/files/save`):
/// one call of a save, which fetches missing pieces for at most `save_slice_millis` and says
/// where it stands. It may wait on the other ship, so it takes the same places first as the
/// routes of other ships' files, and holds them for the whole call.
fn save_route(shared: &Shared, ship: &str, agent: &str, body: &[u8]) -> Reply {
    let Ok(asked) = SaveRequest::decode(body) else { return Reply::text(400, "not a save request") };
    // Every name checked before it is used; none becomes a path.
    match canonical_ship(&asked.ship) {
        Ok(other) if other != ship => {}
        _ => return Reply::text(400, "not a ship other than this one"),
    }
    if check_agent_name(&asked.agent).is_err() {
        return Reply::text(400, "not a valid agent name");
    }
    let Ok(id) = <[u8; 32]>::try_from(asked.id.as_slice()) else { return Reply::text(400, "not a file id") };
    let places = match remote_places(shared) {
        Ok(places) => places,
        Err(reply) => return reply,
    };
    let saved = shared.runtime.save_file(ship, agent, &asked.ship, &asked.agent, &id);
    drop(places);
    match saved {
        Ok(state) => Reply::proto(200, &SaveReply { done: state.done, held: state.held, chunks: state.chunks }),
        Err(SaveFailed::Here(error)) => failure(error),
        Err(SaveFailed::There(failed)) => remote_failure(failed),
    }
}

/// How long a question asked over HTTP waits for its answer when `within` is not given.
const DEFAULT_ASK_WITHIN: Duration = Duration::from_secs(10);

/// A question for an agent on another ship, from this ship's owner (`POST
/// /ask/<ship>/<agent>/<interface>`, the body its payload, `?within=<seconds>` how long to
/// wait). Every name is checked before it is used, and none becomes a path. It may wait on the
/// other ship, so it counts among the requests waiting (as a long poll does) while it waits.
/// The answer is the reply, as it came; anything else is this ship's own words, but for a
/// refusal, which carries the other ship's reason, cut short and with no control characters
/// (a plain text answer, never shown as a page).
fn ask_route(shared: &Shared, here: &str, other: &str, agent: &str, interface: &str, query: &str, body: &[u8]) -> Reply {
    // This route names no outcome: its answers are as they always were.
    let asking = match ask_checks(shared, here, other, agent, interface, query, body.len()) {
        Ok(asking) => asking,
        Err((reply, _)) => return reply,
    };
    match ask_waiting(shared, here, &asking, agent, interface, body) {
        Ok(reply) => Reply::new(200, "application/octet-stream", reply).with("Content-Disposition", "attachment"),
        Err((reply, _)) => reply,
    }
}

/// The header the JSON question route names what happened in, on every answer of its own that is
/// neither the reply nor a fault, with one of the words below. The raw route never carries it.
const OUTCOME: &str = "Ship-Outcome";

/// The words `OUTCOME` takes: one for each way a question over HTTP can end without a reply, and
/// for the route's own refusals.
mod outcome {
    /// The other ship would not let it be asked (403).
    pub const DENIED: &str = "denied";
    /// The agent asked on the other ship failed to answer (502).
    pub const FAILED: &str = "failed";
    /// The question or its answer is larger than one of the two ships allows (502).
    pub const LIMIT: &str = "limit";
    /// The other ship does not understand questions (501).
    pub const NOT_UNDERSTOOD: &str = "not-understood";
    /// The other ship is too busy; try again (503, `Retry-After: 1`).
    pub const BUSY: &str = "busy";
    /// The other ship could not be reached (503).
    pub const UNREACHABLE: &str = "unreachable";
    /// This ship is not on the network just now (503, `Retry-After: 5`).
    pub const NO_NETWORK: &str = "no-network";
    /// No answer came in time (504).
    pub const TIMED_OUT: &str = "timed-out";
    /// The question is larger than this ship asks (413).
    pub const TOO_LARGE: &str = "too-large";
    /// A name, `within`, this same ship, or a body not said to be JSON (400, 415).
    pub const BAD_REQUEST: &str = "bad-request";
    /// Too many requests waiting at once on this server; try again (503, `Retry-After: 1`).
    pub const TOO_MANY_WAITING: &str = "too-many-waiting";
    /// The other ship's answer is not what a JSON question answers (502).
    pub const BAD_REPLY: &str = "bad-reply";
}

/// A JSON question for a described interface of an agent on another ship (`POST
/// /ask/<ship>/<agent>/api/<interface>/<method>`, the body the method's input as JSON). The body
/// is wrapped, untouched, in a `Call` with `json` set, and asked through the same code as
/// `ask_route` (the names checked, `within` read, the size limit held to the wrapped payload, the
/// same waiting place); the `CallReply` that comes back is unwrapped (`api::ask_reply_json`).
/// This ship does not know the other agent's description: only a question can be asked this way,
/// since the other ship's generated dispatch refuses a command reached as a question
/// (`ship.wrong-kind`) without running it. Only JSON: 415 otherwise.
#[allow(clippy::too_many_arguments)]
fn ask_json_route(shared: &Shared, here: &str, other: &str, agent: &str, interface: &str, method: &str, query: &str, media_type: Option<&str>, body: Vec<u8>) -> Reply {
    if api::encoding_of(media_type) != Some(api::Encoding::Json) {
        return Reply::text(415, "send the body as application/json").with(OUTCOME, outcome::BAD_REQUEST);
    }
    let call = ship_proto::Call { method: method.to_string(), body, json: true };
    // Held to the limit before it is encoded, so a payload past it is never made.
    let asking = match ask_checks(shared, here, other, agent, interface, query, call.encoded_len()) {
        Ok(asking) => asking,
        Err((reply, word)) => return reply.with(OUTCOME, word),
    };
    let payload = call.encode_to_vec();
    drop(call);
    match ask_waiting(shared, here, &asking, agent, interface, &payload) {
        Ok(reply) => {
            drop(payload);
            match api::ask_reply_json(&reply) {
                (answer, None) => door_reply(answer),
                (answer, Some(_)) => door_reply(answer).with(OUTCOME, outcome::BAD_REPLY),
            }
        }
        Err((reply, word)) => reply.with(OUTCOME, word),
    }
}

/// What a question over HTTP is asked with, once its request is checked.
struct Asking {
    other: String,
    within: Duration,
}

/// The checks every question over HTTP has, before anything is asked or any place taken: the
/// ships and names, `within`, and a payload of `size` bytes against `max_ask_bytes`. A refusal
/// comes with the word the JSON route names it by (`outcome`).
#[allow(clippy::too_many_arguments)]
fn ask_checks(shared: &Shared, here: &str, other: &str, agent: &str, interface: &str, query: &str, size: usize) -> Result<Asking, (Reply, &'static str)> {
    let cfg = &shared.runtime.inner.cfg;
    let other = match canonical_ship(other) {
        Ok(other) if other != here => other,
        _ => return Err((Reply::text(400, "not a ship other than this one"), outcome::BAD_REQUEST)),
    };
    if check_agent_name(agent).is_err() || check_target(agent, interface).is_err() {
        return Err((Reply::text(400, "not a valid agent or interface name"), outcome::BAD_REQUEST));
    }
    let most = Duration::from_millis(cfg.max_ask_millis);
    // Read once: every occurrence of `within` (each key decoded as values are, so `%77ithin` is
    // `within` too), with its value if it has one. None: the default. Given once, as a whole
    // number of seconds in range: that. Anything else (given more than once, with no `=`, empty,
    // not decodable, not a whole number, out of range), or a key that cannot be decoded:
    // refused, and nothing is asked.
    let refused = || (Reply::text(400, &format!("within is a whole number of seconds, given once, more than nothing and at most {}", most.as_secs())), outcome::BAD_REQUEST);
    let mut given: Vec<Option<&str>> = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').map_or((pair, None), |(key, value)| (key, Some(value)));
        match decode(key, true) {
            Some(key) if key == "within" => given.push(value),
            Some(_) => {}
            None => return Err(refused()),
        }
    }
    let within = match given.as_slice() {
        [] => DEFAULT_ASK_WITHIN.min(most),
        [Some(value)] => match decode(value, true).filter(|seconds| !seconds.is_empty() && seconds.bytes().all(|b| b.is_ascii_digit())).and_then(|seconds| seconds.parse::<u64>().ok()).map(Duration::from_secs) {
            Some(within) if !within.is_zero() && within <= most => within,
            _ => return Err(refused()),
        },
        _ => return Err(refused()),
    };
    if size > cfg.max_ask_bytes {
        return Err((Reply::text(413, "the question is larger than this ship asks"), outcome::TOO_LARGE));
    }
    Ok(Asking { other, within })
}

/// Ask, holding a place among the requests waiting for as long as the question waits: the reply,
/// as it came, or every other outcome in this ship's words, with the word the JSON route names it
/// by (`outcome`).
fn ask_waiting(shared: &Shared, here: &str, asking: &Asking, agent: &str, interface: &str, payload: &[u8]) -> Result<Vec<u8>, (Reply, &'static str)> {
    // It waits holding a thread, as a long poll does: it counts among the requests waiting,
    // of which at most half the workers may be at once. (Unlike a download it sends nothing
    // large, so it takes no download place.)
    let waiting = Waiting(&shared.waiting);
    if shared.waiting.fetch_add(1, Ordering::SeqCst) >= shared.cfg.workers.max(2) / 2 {
        return Err((Reply::text(503, "too many requests waiting at once; try again shortly").with("Retry-After", "1"), outcome::TOO_MANY_WAITING));
    }
    let asked = shared.runtime.ask(here, None, &asking.other, agent, interface, payload, asking.within);
    drop(waiting);
    asked.map_err(|error| match error {
        AskError::Denied(why) => (Reply::text(403, &format!("the other ship would not let it be asked: {why}")), outcome::DENIED),
        AskError::Failed => (Reply::text(502, "the agent asked on the other ship failed to answer"), outcome::FAILED),
        AskError::Limit => (Reply::text(502, "the question or its answer is larger than one of the two ships allows"), outcome::LIMIT),
        AskError::NotUnderstood => (Reply::text(501, "the other ship does not understand questions"), outcome::NOT_UNDERSTOOD),
        AskError::Busy => (Reply::text(503, "too busy; try again shortly").with("Retry-After", "1"), outcome::BUSY),
        AskError::Unreachable => (Reply::text(503, "the other ship could not be reached"), outcome::UNREACHABLE),
        AskError::NoNetwork => (Reply::text(503, "this ship is not on the network just now").with("Retry-After", "5"), outcome::NO_NETWORK),
        AskError::NoAnswer => (Reply::text(504, "no answer came in time"), outcome::TIMED_OUT),
        AskError::TooLarge => (Reply::text(413, "the question is larger than this ship asks"), outcome::TOO_LARGE),
        AskError::BadWithin | AskError::BadName => (Reply::text(400, "not a question this ship can ask"), outcome::BAD_REQUEST),
    })
}

/// What a failure to have a file from another ship looks like to a client.
fn remote_failure(failed: Failed) -> Reply {
    match failed {
        // This ship's own words, the same for every refusal: nothing the other ship said.
        Failed::Refused => Reply::text(404, NOT_SHARED_ELSEWHERE),
        Failed::Wrong(why) => Reply::text(502, &format!("the other ship's answer is not right: {why}")),
        Failed::Unreachable => Reply::text(504, "the other ship could not be reached, or did not answer in time"),
        Failed::Busy => Reply::text(503, "too busy; try again shortly").with("Retry-After", "1"),
        Failed::NoNetwork => Reply::text(503, "this ship is not on the network just now").with("Retry-After", "5"),
        Failed::Unfit => Reply::text(503, "this runtime cannot carry files between ships: its max_message_bytes is too small"),
        Failed::NoThreads => Reply::text(503, "this server has too few threads to wait on another ship"),
    }
}

/// Send a file's contents, a chunk at a time. Each chunk is read and checked against its hash
/// outside the ship's slot, and the client has `io_timeout` to take each. A chunk that cannot
/// be read whole and matching, or a client that is too slow, ends the answer short: the client
/// sees fewer bytes than it was told, and never bytes that are not the file's.
fn send_file(shared: &Shared, stream: &mut TcpStream, download: Download) {
    let Download { reply, from, start, end, mut place } = download;
    if write_by(stream, &reply.encode_head(end - start), Instant::now() + shared.cfg.io_timeout).is_err() || start >= end {
        return;
    }
    let (first, last) = (start / CHUNK, (end - 1) / CHUNK);
    let (ship, agent, id, file) = match from {
        From::Here { ship, agent, id, file } => (ship, agent, id, file),
        From::Elsewhere { mut opened } => {
            // From another ship: each chunk read from what this ship keeps of it and checked,
            // or asked for within `file_timeout` and checked against its hash, before any of it
            // is written; the client has `io_timeout` to take each. A chunk fetched is written
            // first, then kept if it can be (best effort, changing nothing about the answer),
            // then the next is fetched; one whose write fails is not kept. The last one is kept
            // only after the answer is whole, the device let go and both places given back, if a
            // place for keeping after an answer can be had at once. Anything that goes wrong with
            // the answer ends it short.
            for n in first..=last {
                if shared.stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok((chunk, fetched)) = opened.piece(n) else { return };
                let from = if n == first { (start % CHUNK) as usize } else { 0 };
                let to = if n == last { ((end - 1) % CHUNK) as usize + 1 } else { chunk.len() };
                if write_by(stream, &chunk[from..to], Instant::now() + shared.cfg.io_timeout).is_err() {
                    return;
                }
                if fetched && n < last {
                    let _ = opened.keep(n, chunk);
                } else if fetched {
                    let _ = stream.shutdown(Shutdown::Both);
                    drop(place.take());
                    let _ = opened.keep_after(n, chunk);
                    return;
                }
            }
            return;
        }
    };
    let _place = place;
    let mut n = first;
    while n <= last {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        let count = files::LEAF_BATCH.min(last - n + 1);
        let Ok(rows) = shared.runtime.file_chunks(&ship, &agent, &id, &file.dir, n, count) else { return };
        for (hash, gen) in &rows {
            let len = files::chunk_len(file.length, n).expect("a chunk of the file");
            let Ok(chunk) = shared.runtime.read_chunk(&ship, &file.dir, n, gen, len, hash) else { return };
            let from = if n == first { (start % CHUNK) as usize } else { 0 };
            let to = if n == last { ((end - 1) % CHUNK) as usize + 1 } else { chunk.len() };
            if write_by(stream, &chunk[from..to], Instant::now() + shared.cfg.io_timeout).is_err() {
                return;
            }
            n += 1;
        }
    }
}


/// The methods an address takes, if it is one this server has. `pages`: whether the server has
/// apps' pages, and so the route that ends an app's sessions.
fn allowed(parts: &[&str], pages: bool) -> Option<&'static str> {
    match parts {
        ["pages", _, "end"] if pages => Some("POST"),
        ["signin"] => Some("GET, POST"),
        ["files", "kept"] => Some("GET, DELETE"),
        ["files", "kept", _] => Some("DELETE"),
        ["agents", _, "files", "save"] => Some("POST"),
        ["agents", _, "files", "saves"] => Some("GET"),
        ["agents", _, "files", "saves", _] => Some("DELETE"),
        [""] | ["devices"] | ["key"] | ["logs", _, _, "head" | "checkpoint" | "entries"] => Some("GET"),
        ["signout"] | ["devices", _, "revoke"] | ["agents", _, "command"] => Some("POST"),
        ["agents", _, "api"] => Some("GET"),
        ["agents", _, "api", _, _] => Some("POST"),
        ["agents", _, "api", _, "log", "entries" | "checkpoint"] => Some("GET"),
        ["devices", _] => Some("DELETE"),
        ["agents", _, "files"] | ["agents", _, "files", _, "chunks", _] | ["agents", _, "files", _, "content"] => Some("GET"),
        ["agents", _, "files", "uploads"] | ["agents", _, "files", "uploads", _, "finish"] => Some("POST"),
        ["agents", _, "files", "uploads", _] | ["agents", _, "files", _] => Some("GET, DELETE"),
        ["agents", _, "files", "uploads", _, _] => Some("PUT"),
        ["files", "from", _, _, _] | ["files", "from", _, _, _, "chunks", _] | ["files", "from", _, _, _, "content"] => Some("GET"),
        ["ask", _, _, _] | ["ask", _, _, "api", _, _] => Some("POST"),
        _ => None,
    }
}

fn log_head(head: Option<Position>) -> LogHead {
    head.map_or_else(LogHead::default, |(seq, hash)| LogHead { seq, hash: hash.to_vec() })
}

/// Counts a request among those waiting for a log to grow, for as long as it is held.
struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What `after`, `max_bytes` and `wait` ask of a log's entries, on the protobuf route and the JSON
/// one alike: read once, the same way for both.
struct LogQuery {
    after: u64,
    max_bytes: usize,
    wait: Duration,
}

impl LogQuery {
    fn read(shared: &Shared, query: &str) -> LogQuery {
        let number = |name: &str| field(query, name).and_then(|value| value.parse::<u64>().ok());
        let after = number("after").unwrap_or(0);
        let max_bytes = number("max_bytes").unwrap_or(256 << 10).min(1 << 20) as usize;
        let wait = Duration::from_secs(number("wait").unwrap_or(0).min(3600)).min(shared.cfg.max_wait);
        LogQuery { after, max_bytes, wait }
    }

    /// The same, for the JSON route, which is strict where the protobuf route is not. Each key is
    /// decoded once, as the ask routes decode theirs (so `%61fter` is `after`); a key that cannot
    /// be decoded is refused. Each of `after`, `max_bytes` and `wait` may be given at most once,
    /// and when given must be a whole number of decimal digits that fits in 64 bits; anything
    /// else is 400 naming it. The values are taken from those same decoded pairs, and mean what
    /// `read` makes of a valid value: `max_bytes` 256 KiB by default and at most 1 MiB, `wait`
    /// at most an hour and at most `max_wait`. `read`, the protobuf route's parser, is untouched.
    fn strict(shared: &Shared, query: &str) -> Result<LogQuery, Reply> {
        let mut given: [Option<u64>; 3] = [None; 3];
        const NAMES: [&str; 3] = ["after", "max_bytes", "wait"];
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').map_or((pair, None), |(key, value)| (key, Some(value)));
            let Some(key) = decode(key, true) else {
                return Err(Reply::text(400, "a name in the query cannot be decoded"));
            };
            let Some(at) = NAMES.iter().position(|name| *name == key) else { continue };
            let name = NAMES[at];
            if given[at].is_some() {
                return Err(Reply::text(400, &format!("{name} is given more than once")));
            }
            let number = value.and_then(|value| decode(value, true)).filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())).and_then(|value| value.parse::<u64>().ok());
            match number {
                Some(number) => given[at] = Some(number),
                None => return Err(Reply::text(400, &format!("{name} is a whole number, written in decimal digits, of at most 64 bits"))),
            }
        }
        let [after, max_bytes, wait] = given;
        Ok(LogQuery {
            after: after.unwrap_or(0),
            max_bytes: max_bytes.unwrap_or(256 << 10).min(1 << 20) as usize,
            wait: Duration::from_secs(wait.unwrap_or(0).min(3600)).min(shared.cfg.max_wait),
        })
    }
}

/// Wait up to `wait` for a log to grow past `after`: the one waiting loop, for the protobuf route
/// and the JSON one. Each waiting request holds a thread, so only so many may wait, together with
/// questions to other ships; the rest are answered with what there is, and the client asks again.
/// Its place among the requests waiting is held from before the first look to the end of the
/// wait, and given back however the wait ends (grown, out of time, the server being stopped, or
/// an error).
fn wait_for_entries(shared: &Shared, ship: &str, agent: &str, log: &str, after: u64, wait: Duration) -> Result<(), Error> {
    if wait.is_zero() {
        return Ok(());
    }
    let limit = shared.cfg.workers.max(2) / 2;
    let _slot = Waiting(&shared.waiting);
    if shared.waiting.fetch_add(1, Ordering::SeqCst) < limit {
        #[cfg(test)]
        shared.runtime.inner.gates.pass("long poll waiting");
        // In short stretches, so that a server being stopped is not kept waiting.
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || shared.stop.load(Ordering::Relaxed) {
                break;
            }
            let head = shared.runtime.wait_log(ship, agent, log, after, left.min(Duration::from_millis(250)))?;
            if head.is_some_and(|(seq, _)| seq > after) {
                break;
            }
        }
    }
    Ok(())
}

/// Entries of a log after a given number, optionally waiting a while for there to be some.
fn entries(shared: &Shared, ship: &str, agent: &str, log: &str, query: &str) -> Result<Reply, Error> {
    let asked = LogQuery::read(shared, query);
    wait_for_entries(shared, ship, agent, log, asked.after, asked.wait)?;
    let entries = shared.runtime.log_entries(ship, agent, log, asked.after, asked.max_bytes)?;
    // Read after the entries, so it is never older than they are. If it is newer, the reader
    // sees it has not caught up and asks again.
    let head = shared.runtime.log_head(ship, agent, log)?;
    Ok(Reply::proto(200, &EntryList { entries, head: Some(log_head(head)) }))
}

/// A described interface's log in JSON (`GET /agents/<agent>/api/<interface>/log/entries`):
/// `after`, `max_bytes` and `wait` are checked first (400 for one present and not a whole number,
/// `LogQuery::strict`), then the interface is looked up (404 for no such agent, description,
/// interface or log), then they are waited on exactly as on the protobuf route, by the same code
/// and under the same limit; then the entries are read and rendered by the agent
/// (`api::door_log_entries`). The worker checks shutdown before submitting each render. A
/// submitted render can wait for the ship's slot and run during shutdown. `still`, at an app's
/// address: whether its session still holds, asked after the wait and before the entries are read.
fn log_json_entries(shared: &Shared, ship: &str, agent: &str, interface: &str, query: &str, still: Option<&dyn Fn() -> bool>) -> Reply {
    let runtime = &shared.runtime;
    let asked = match LogQuery::strict(shared, query) {
        Ok(asked) => asked,
        Err(reply) => return reply,
    };
    if let Err(unanswered) = api::log_of(runtime, ship, agent, interface) {
        return unanswered.answered().map_or_else(failure, door_reply);
    }
    if let Err(error) = wait_for_entries(shared, ship, agent, interface, asked.after, asked.wait) {
        return failure(error);
    }
    // At an app's address, the session is looked up again after the wait, before anything is read.
    if still.is_some_and(|still| !still()) {
        return Reply::text(401, "not signed in");
    }
    let stopping = || shared.stop.load(Ordering::Relaxed);
    api::door_log_entries(runtime, ship, agent, interface, asked.after, asked.max_bytes, &stopping).map_or_else(failure, door_reply)
}

/// Trade a sign-in code for a token. `access_code_ok` says whether the ship's reusable access
/// code will do, or only a one-time code.
fn sign_in(shared: &Shared, ship: &str, root: &str, code: &str, label: &str, browser: bool, access_code_ok: bool) -> Reply {
    let label = if label.trim().is_empty() && browser { "Browser" } else { label };
    let runtime = &shared.runtime;
    let attempt = if access_code_ok { runtime.sign_in(ship, code, label) } else { runtime.sign_in_once(ship, code, label) };
    // A ship that does not exist refuses a code as one that does. This keeps a stray guess
    // from learning anything; it does not hide a ship from someone determined, since a ship
    // that exists locks after enough wrong codes and one that does not never will.
    let signed_in = attempt.map_err(|error| match error {
        Error::UnknownShip(_) => Error::SignInRefused,
        other => other,
    });
    match signed_in {
        // Straight on to the ship's page, so the code does not stay in the address bar.
        // Where the cookie is host-locked, a plain one from before is expired at the same time.
        Ok((token, _)) if browser && host_locked(shared, root) => {
            Reply::redirect(&format!("{root}/")).with("Set-Cookie", cookie(shared, root, &token, true)).with("Set-Cookie", cookie_named(shared, COOKIE, root, "", false))
        }
        Ok((token, _)) if browser => Reply::redirect(&format!("{root}/")).with("Set-Cookie", cookie(shared, root, &token, true)),
        Ok((token, device)) => Reply::proto(200, &SignInReply { token, device: Some(device) }),
        Err(error) if browser => {
            let reply = failure(error);
            let message = String::from_utf8_lossy(&reply.body).into_owned();
            let mut page = Reply::html(reply.status, signin_page(ship, root, Some(&message)));
            page.headers.extend(reply.headers.into_iter().filter(|(name, _)| *name == "Retry-After"));
            page
        }
        Err(error) => failure(error),
    }
}

/// Make text safe to put inside a page.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#222}\
input,button{font:inherit;padding:.4rem .6rem}label{display:block;margin:.8rem 0 .2rem}input{width:100%;box-sizing:border-box}\
button{margin-top:1rem}li{margin:.4rem 0}form.inline{display:inline}.error{color:#a00}.muted{color:#666}";

fn page(title: &str, content: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{STYLE}</style></head><body>{content}</body></html>",
        escape(title)
    )
}

fn signin_page(ship: &str, root: &str, problem: Option<&str>) -> String {
    let problem = problem.map(|why| format!("<p class=\"error\">{}</p>", escape(why))).unwrap_or_default();
    let content = format!(
        "<h1>Sign in to ~{ship}</h1>{problem}\
         <form method=\"post\" action=\"{root}/signin\">\
         <label for=\"code\">Access code</label><input id=\"code\" name=\"code\" type=\"password\" autocomplete=\"current-password\" required autofocus>\
         <label for=\"label\">Name for this browser</label><input id=\"label\" name=\"label\" value=\"Browser\" maxlength=\"64\">\
         <button type=\"submit\">Sign in</button></form>\
         <p class=\"muted\">Use the ship's access code, or a one-time sign-in code.</p>",
        ship = escape(ship),
        root = escape(root),
    );
    page(&format!("Sign in to ~{ship}"), &content)
}

/// The ship's own page for `device`, with `said` (a sentence of the server's own) at its top if
/// given. Apps with pages are listed only where there are pages, and only on the ship's own
/// address by host name. Its forms may go to exactly the apps' origins it shows buttons for.
fn home(shared: &Shared, ship: &str, root: &str, device: &Device, host: Option<&str>, said: Option<&str>) -> Result<Reply, Error> {
    let devices = shared.runtime.devices(ship)?;
    let (apps, unlisted) = match page_suffix(&shared.cfg) {
        Some(suffix) if root.is_empty() => app_links(shared, ship, &suffix, device, host),
        _ => (Vec::new(), false),
    };
    let origins: Vec<&str> = apps
        .iter()
        .filter_map(|app| match &app.open {
            Offer::Open(origin, _) => Some(origin.as_str()),
            _ => None,
        })
        .collect();
    Ok(Reply::html_forms(200, home_page(ship, root, device, &devices, &apps, unlisted, said), &origins))
}

fn home_page(ship: &str, root: &str, current: &Device, devices: &[Device], apps: &[AppLink], unlisted: bool, said: Option<&str>) -> String {
    let rows: String = devices
        .iter()
        .map(|device| {
            let this = if device.id == current.id { " <span class=\"muted\">(this one)</span>" } else { "" };
            format!(
                "<li>{label}{this} <form class=\"inline\" method=\"post\" action=\"{root}/devices/{id}/revoke\">\
                 <button type=\"submit\">Sign out</button></form></li>",
                label = escape(&device.label),
                root = escape(root),
                id = device.id,
            )
        })
        .collect();
    // The apps with pages, each opened by a form sent to the app's own address with a one-time
    // code made for it and this device; none listed, and nothing of this, where there are none.
    let apps: String = if unlisted {
        "<h2>Apps</h2><p class=\"error\">The apps cannot be listed just now.</p>".to_string()
    } else if apps.is_empty() {
        String::new()
    } else {
        let items: String = apps
            .iter()
            .map(|app| {
                let agent = escape(&app.agent);
                let end = format!(
                    "<form class=\"inline\" method=\"post\" action=\"{root}/pages/{agent}/end\"><button type=\"submit\">End its sessions</button></form>",
                    root = escape(root),
                );
                match &app.open {
                    Offer::Open(origin, code) => format!(
                        "<li>{agent} <form class=\"inline\" method=\"post\" action=\"{origin}/_ship/enter\">\
                         <input type=\"hidden\" name=\"code\" value=\"{code}\"><button type=\"submit\">Open</button></form> {end}</li>",
                        origin = escape(origin),
                        code = escape(code),
                    ),
                    Offer::NotNow => format!("<li>{agent} <span class=\"error\">Its page cannot be opened just now.</span> {end}</li>"),
                    // An app with no address gets no form of any kind: its name and why, alone.
                    Offer::NoAddress => format!("<li>{agent} <span class=\"error\">Its address would begin with xn--, which a host name keeps for other uses, so its page has no address of its own.</span></li>"),
                }
            })
            .collect();
        format!("<h2>Apps</h2><ul>{items}</ul>")
    };
    let said = said.map(|said| format!("<p>{}</p>", escape(said))).unwrap_or_default();
    let content = format!(
        "<h1>~{ship}</h1>{said}<p>You are signed in as <strong>{label}</strong>.</p>{apps}\
         <h2>Signed-in devices</h2><ul>{rows}</ul>\
         <form method=\"post\" action=\"{root}/signout\"><button type=\"submit\">Sign out of this browser</button></form>",
        ship = escape(ship),
        label = escape(&current.label),
        root = escape(root),
    );
    page(&format!("~{ship}"), &content)
}

/// A described interface's log in JSON, and a JSON question to another ship.
#[cfg(test)]
#[path = "log_json_tests.rs"]
mod log_json_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// At an app's address every policy an answer carries forbids frames, whatever it said, and an
    /// answer with none is given the page policy; the referrer and window headers go on too.
    #[test]
    fn every_policy_at_an_app_address_forbids_frames() {
        let policies = |reply: &Reply| reply.headers.iter().filter(|(name, _)| *name == "Content-Security-Policy").map(|(_, value)| value.clone()).collect::<Vec<_>>();
        let dressed = with_page_headers(Reply::text(200, "x").with("Content-Security-Policy", "default-src 'none'"));
        assert_eq!(policies(&dressed), ["default-src 'none'; frame-ancestors 'none'"]);
        let kept = with_page_headers(Reply::text(200, "x").with("Content-Security-Policy", APP_API_POLICY));
        assert_eq!(policies(&kept), [APP_API_POLICY]);
        let bare = with_page_headers(Reply::text(200, "x"));
        assert_eq!(policies(&bare), [PAGE_POLICY]);
        for reply in [&dressed, &kept, &bare] {
            assert!(reply.headers.iter().any(|(name, value)| *name == "Cross-Origin-Opener-Policy" && value == "same-origin"));
            assert_eq!(reply.headers.iter().filter(|(name, _)| *name == "Referrer-Policy").map(|(_, value)| value.as_str()).collect::<Vec<_>>(), ["no-referrer"]);
        }
    }

    /// The `Connection-Allowlist` values a reply carries.
    fn allowlists(reply: &Reply) -> Vec<&str> {
        reply.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Connection-Allowlist")).map(|(_, value)| value.as_str()).collect()
    }

    fn policies(reply: &Reply) -> Vec<&str> {
        reply.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Content-Security-Policy")).map(|(_, value)| value.as_str()).collect()
    }

    /// Exactly one allowlist on every answer at an app's address: the one the answer set itself,
    /// where it set one (the first, if it set more), and the page's on every other, whatever its
    /// policy; names in any case.
    #[test]
    fn every_answer_at_an_app_address_leaves_with_exactly_one_allowlist() {
        let set = with_page_headers(Reply::text(200, "x").with("Content-Security-Policy", PAGE_POLICY));
        let added = with_page_headers(Reply::text(200, "x"));
        for reply in [&set, &added] {
            assert_eq!(policies(reply), [PAGE_POLICY]);
            assert_eq!(allowlists(reply), [PAGE_ALLOWLIST]);
        }
        for policy in [APP_API_POLICY, APP_WORDS_POLICY, CHECK_FRAME_POLICY, "default-src 'none'"] {
            let bare = with_page_headers(Reply::text(200, "x").with("Content-Security-Policy", policy));
            assert_eq!(allowlists(&bare), [PAGE_ALLOWLIST], "{policy}");
            let own = with_page_headers(Reply::text(200, "x").with("Content-Security-Policy", policy).with("Connection-Allowlist", "(\"http://zod.localhost/\")"));
            assert_eq!(allowlists(&own), ["(\"http://zod.localhost/\")"], "{policy}");
            let lower = with_page_headers(Reply::text(200, "x").with("CONTENT-SECURITY-POLICY", policy).with("connection-ALLOWLIST", "(\"a\")").with("Connection-Allowlist", "(\"b\")"));
            assert_eq!(allowlists(&lower), ["(\"a\")"], "{policy}");
        }
        assert_eq!(PAGE_ALLOWLIST, "(response-origin)");
    }

    /// A server's shared state, not listening, for `rt` under `cfg`.
    fn shared_of(rt: Arc<Runtime>, cfg: ServerConfig) -> Shared {
        Shared {
            runtime: rt,
            cfg,
            stop: AtomicBool::new(false),
            waiting: AtomicUsize::new(0),
            downloading: AtomicUsize::new(0),
            fetching: AtomicUsize::new(0),
            open: Mutex::new(HashMap::new()),
            next: AtomicUsize::new(0),
        }
    }

    /// A server's shared state, not listening, before a runtime holding `~zod` with the guestbook
    /// as `book` (a page) and the counter as `counter` (none), pages under `.localhost`; and a
    /// device's token and a session of `book`'s page.
    fn paged(dir: &std::path::Path) -> (Shared, String, String, u64) {
        use ship_proto::{Manifest, Provide};
        let rt = Arc::new(Runtime::open(dir, crate::Config { durability: crate::Durability::Normal, ..crate::Config::default() }).unwrap());
        let wasm = crate::net::router_tests::wasm;
        let kernel = rt.add_module(&wasm("kernel")).unwrap();
        let book = rt.add_module(&wasm("guestbook")).unwrap();
        let counter = rt.add_module(&wasm("counter")).unwrap();
        rt.create_ship("~zod", &kernel).unwrap();
        let private = |interface: &str| Provide { interface: interface.into(), public: false, remote: false, asked: false };
        rt.install("~zod", "book", &book, &Manifest { provides: vec![private("guestbook"), private("visits")], uses: vec![] }).unwrap();
        rt.install("~zod", "counter", &counter, &Manifest { provides: vec![private("counter")], uses: vec![] }).unwrap();
        let code = rt.new_signin_code("~zod", Duration::from_secs(60)).unwrap();
        let (token, device) = rt.sign_in_once("~zod", &code, "a browser").unwrap();
        let codes = rt.page_codes("~zod", device.id, &["book".to_string()]).unwrap();
        let pass = rt.page_enter("~zod", "book", codes[0].as_deref().unwrap()).unwrap().unwrap();
        let session = rt.page_open("~zod", "book", &pass).unwrap().unwrap();
        let cfg = ServerConfig { ship_host_suffix: Some(".localhost".into()), ..ServerConfig::default() };
        (shared_of(rt, cfg), token, session, device.id)
    }

    /// A refusal `read_request` makes of `raw`, sent whole on a connection of its own.
    fn refused_before_routing(shared: &Shared, raw: &[u8]) -> Reply {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server_side, _) = listener.accept().unwrap();
        client.write_all(raw).unwrap();
        let mut head_only = false;
        match read_request(shared, &mut server_side, Instant::now() + Duration::from_secs(5), &mut head_only) {
            Err(Some(reply)) => reply,
            Err(None) => panic!("no answer"),
            Ok(_) => panic!("taken"),
        }
    }

    /// Rule U of the browser check, over every kind of answer at an app's address (a page's files,
    /// the arrival page, the check page, its five fixed answers, the door, the log routes, each
    /// refusal, 401, 403, 404, 405, and refusals made before routing that are given the app's
    /// headers): exactly one allowlist, with the value for its kind (the check page's own, the
    /// refused page's own, and `(response-origin)` on every other), beside the policy for its kind.
    /// None at a ship's own address, nor at a host that is no app's.
    #[test]
    fn every_answer_at_an_app_address_carries_exactly_one_allowlist_for_its_kind() {
        /// A directory removed however the test ends.
        struct Gone(std::path::PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Gone(std::env::temp_dir().join(format!("urbit-wasm-{}-server-unit-allowlist", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let (shared, token, session, device) = paged(&dir.0);
        let refusing = shared_of(shared.runtime.clone(), ServerConfig { unsealed_pages: Unsealed::Refuse, ..shared.cfg.clone() });
        let send_to = |shared: &Shared, host: &str, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]| -> Reply {
            let mut all = vec![("Host".to_string(), host.to_string())];
            all.extend(headers.iter().map(|(name, value)| (name.to_string(), value.to_string())));
            let mut request = Request { method: method.into(), url: url.into(), headers: all, body: body.to_vec() };
            let (mut streamed, mut after) = (None, None);
            respond_whole(shared, &mut request, &mut streamed, &mut after)
        };
        let send = |host: &str, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]| send_to(&shared, host, method, url, headers, body);
        let app = "book-0-zod.localhost:8080";
        let cookie = format!("ship_page={session}");
        let own = [("Cookie", cookie.as_str()), ("Sec-Fetch-Site", "same-origin"), ("Content-Type", "application/json")];
        let form = [("Content-Type", "application/x-www-form-urlencoded"), ("Sec-Fetch-Site", "cross-site")];
        let from_check = [("Content-Type", "application/x-www-form-urlencoded"), ("Sec-Fetch-Site", "same-origin")];
        let code = || shared.runtime.page_codes("~zod", device, &["book".to_string()]).unwrap()[0].clone().unwrap();
        let pass = || shared.runtime.page_enter("~zod", "book", &code()).unwrap().unwrap();
        let (app_origin, ship_origin) = ("http://book-0-zod.localhost:8080", "http://zod.localhost:8080");
        let check_policy = check_policy(app_origin);
        let check_list = check_allowlist(app_origin, ship_origin);
        let refused_list = refused_allowlist(ship_origin);
        assert_eq!(check_list, "(\"http://book-0-zod.localhost:8080/_ship/check/in/*\" \"http://zod.localhost:8080/\")");
        assert_eq!(refused_list, "(\"http://zod.localhost:8080/\")");
        let early = |raw: &str| refused_before_routing(&shared, raw.as_bytes());
        // Each reply with the status, the exact policy and the exact allowlist it must have.
        let at_app: Vec<(&str, Reply, u16, &str, &str)> = vec![
            ("a page file", send(app, "GET", "/index.html", &[("Cookie", &cookie)], b""), 200, PAGE_POLICY, PAGE_ALLOWLIST),
            ("the index for a route", send(app, "GET", "/a/route", &[("Cookie", &cookie)], b""), 200, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a file that is not there", send(app, "GET", "/missing.png", &[("Cookie", &cookie)], b""), 404, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a page with no session", send(app, "GET", "/", &[], b""), 303, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a page of an app with no page", send("counter-0-zod.localhost:8080", "GET", "/", &[("Cookie", &cookie)], b""), 303, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a page of an agent not installed", send("nothing-0-zod.localhost:8080", "GET", "/", &[], b""), 303, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a call with no session", send(app, "POST", "/_ship/api/guestbook/Lookup", &[("Content-Type", "application/json")], b"{}"), 401, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a token", send(app, "GET", "/", &[("Authorization", &format!("Bearer {token}"))], b""), 401, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a service worker", send(app, "GET", "/sw.js", &[("Cookie", &cookie), ("Service-Worker", "script")], b""), 403, PAGE_POLICY, PAGE_ALLOWLIST),
            ("an address that is not text", send(app, "GET", "/%ff", &[("Cookie", &cookie)], b""), 400, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a method not taken", send(app, "GET", "/_ship/enter", &[], b""), 405, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a method not taken by open", send(app, "GET", "/_ship/check/in/open", &[], b""), 405, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a method not taken by a fixed answer", send(app, "POST", "/_ship/check/out/fetch", &[], b""), 405, PAGE_POLICY, PAGE_ALLOWLIST),
            ("no route under _ship", send(app, "GET", "/_ship/nothing", &[("Cookie", &cookie)], b""), 404, PAGE_POLICY, PAGE_ALLOWLIST),
            ("no route under _ship/check", send(app, "GET", "/_ship/check/out/check.js", &[], b""), 404, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a call from elsewhere", send(app, "POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Sec-Fetch-Site", "cross-site"), ("Content-Type", "application/json")], b"{}"), 403, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a call", send(app, "POST", "/_ship/api/guestbook/Lookup", &own, b"{}"), 200, APP_API_POLICY, PAGE_ALLOWLIST),
            ("a call that fails", send(app, "POST", "/_ship/api/guestbook/Nothing", &own, b"{}"), 404, APP_API_POLICY, PAGE_ALLOWLIST),
            ("a call that is not JSON", send(app, "POST", "/_ship/api/guestbook/Lookup", &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin")], b"{}"), 415, APP_API_POLICY, PAGE_ALLOWLIST),
            ("a log's entries", send(app, "GET", "/_ship/api/guestbook/log/entries?after=0", &[("Cookie", &cookie)], b""), 200, APP_API_POLICY, PAGE_ALLOWLIST),
            ("a log's checkpoint", send(app, "GET", "/_ship/api/guestbook/log/checkpoint", &[("Cookie", &cookie)], b""), 204, APP_API_POLICY, PAGE_ALLOWLIST),
            ("a good code: the check page", send(app, "POST", "/_ship/enter", &form, format!("code={}", code()).as_bytes()), 200, &check_policy, &check_list),
            ("a code not good", send(app, "POST", "/_ship/enter", &form, b"code=0123"), 403, APP_WORDS_POLICY, &refused_list),
            ("a code not in a form", send(app, "POST", "/_ship/enter", &[], format!("code={}", code()).as_bytes()), 403, APP_WORDS_POLICY, &refused_list),
            ("the script", send(app, "GET", "/_ship/check/in/check.js", &[], b""), 200, APP_API_POLICY, PAGE_ALLOWLIST),
            ("in as text", send(app, "GET", "/_ship/check/in/fetch?v=unknown", &[], b""), 200, APP_API_POLICY, PAGE_ALLOWLIST),
            ("out as text", send(app, "GET", "/_ship/check/out/fetch", &[("Cookie", &cookie)], b""), 200, APP_API_POLICY, PAGE_ALLOWLIST),
            ("the in frame", send(app, "GET", "/_ship/check/in/frame", &[], b""), 200, CHECK_FRAME_POLICY, PAGE_ALLOWLIST),
            ("the out frame", send(app, "GET", "/_ship/check/out/frame", &[], b""), 200, CHECK_FRAME_POLICY, PAGE_ALLOWLIST),
            ("a good pass: the arrival page", send(app, "POST", "/_ship/check/in/open", &from_check, format!("pass={}&sealed=1", pass()).as_bytes()), 200, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a pass not good", send(app, "POST", "/_ship/check/in/open", &from_check, format!("pass={}&sealed=1", "0".repeat(32)).as_bytes()), 403, APP_WORDS_POLICY, &refused_list),
            ("a pass in another spelling", send(app, "POST", "/_ship/check/in/open", &from_check, format!("sealed=1&pass={}", pass()).as_bytes()), 403, APP_WORDS_POLICY, &refused_list),
            ("a pass from elsewhere", send(app, "POST", "/_ship/check/in/open", &form, format!("pass={}&sealed=1", pass()).as_bytes()), 403, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a pass not checked, refused", send_to(&refusing, app, "POST", "/_ship/check/in/open", &from_check, format!("pass={}&sealed=0", pass()).as_bytes()), 403, APP_WORDS_POLICY, &refused_list),
            ("leaving", send(app, "POST", "/_ship/leave", &[("Cookie", &cookie), ("Sec-Fetch-Site", "same-origin")], b""), 204, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a body sent without a length, before routing", early("POST /_ship/api/guestbook/Lookup HTTP/1.1\r\nHost: book-0-zod.localhost:8080\r\nTransfer-Encoding: chunked\r\n\r\n"), 501, PAGE_POLICY, PAGE_ALLOWLIST),
            ("two lengths, before routing", early("POST /_ship/check/in/open HTTP/1.1\r\nHost: book-0-zod.localhost:8080\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"), 400, PAGE_POLICY, PAGE_ALLOWLIST),
            ("a body too large, before routing", early("POST /_ship/enter HTTP/1.1\r\nHost: book-0-zod.localhost:8080\r\nContent-Length: 99999999999\r\n\r\n"), 413, PAGE_POLICY, PAGE_ALLOWLIST),
        ];
        for (what, reply, status, policy, allowlist) in &at_app {
            let checkpoint = *what == "a log's checkpoint";
            assert!(reply.status == *status || checkpoint && reply.status == 200, "{what}: {}", reply.status);
            assert_eq!(policies(reply), [*policy], "{what}");
            assert_eq!(allowlists(reply), [*allowlist], "{what}");
        }
        // The refused page links back to the ship's own page, the address its list names, and has
        // no script; so does the check page, whose only script is the ship's own at its fixed address.
        for (what, reply, ..) in at_app.iter().filter(|(_, reply, _, policy, _)| *policy == APP_WORDS_POLICY || reply.headers.iter().any(|(_, value)| *value == check_policy)) {
            let words = String::from_utf8_lossy(&reply.body);
            assert!(words.contains("<a href=\"http://zod.localhost:8080/\">Back to ~zod</a>"), "{what}");
            let scripts = words.matches("<script").count();
            let expected = usize::from(*policy_of(reply) == check_policy);
            assert_eq!(scripts, expected, "{what}");
        }
        // The ship's own address, and hosts that are no app's (a ship this server does not hold, a
        // port that is not a number): never an allowlist.
        let ship_cookie = format!("ship_token={token}");
        let elsewhere = [
            send("zod.localhost:8080", "GET", "/", &[("Cookie", &ship_cookie)], b""),
            send("zod.localhost:8080", "GET", "/signin", &[], b""),
            send("zod.localhost:8080", "GET", "/", &[], b""),
            send("zod.localhost:8080", "GET", "/nothing/here", &[("Cookie", &ship_cookie)], b""),
            send("zod.localhost:8080", "GET", "/_ship/check/in/check.js", &[("Cookie", &ship_cookie)], b""),
            send("zod.localhost:8080", "POST", "/agents/book/api/guestbook/Lookup", &[("Authorization", &format!("Bearer {token}")), ("Content-Type", "application/json")], b"{}"),
            send("zod.localhost:8080", "POST", "/pages/book/end", &[("Cookie", &ship_cookie), ("Sec-Fetch-Site", "same-origin")], b""),
            send("127.0.0.1:8080", "GET", "/ships/zod/", &[("Cookie", &ship_cookie)], b""),
            send("book-0-nec.localhost:8080", "GET", "/_ship/check/in/check.js", &[], b""),
            send("book-0-zod.localhost:x", "GET", "/", &[], b""),
            early("POST /agents/book/api/guestbook/Lookup HTTP/1.1\r\nHost: zod.localhost:8080\r\nTransfer-Encoding: chunked\r\n\r\n"),
        ];
        for reply in &elsewhere {
            assert!(allowlists(reply).is_empty(), "{} at a ship's own address or no app's", reply.status);
            assert_ne!(policies(reply), [PAGE_POLICY]);
        }
        drop(refusing);
        drop(shared);
    }

    /// The check page as the server writes it: the words are visible by themselves (the rule that
    /// styles them hides nothing, and only an animation hides them for a while), "Checking this
    /// browser." is hidden by itself and shown by the same while, in the words' place; the script
    /// lengthens the while and can end it; both forms of the words, the form and the link are there.
    #[test]
    fn the_check_pages_words_show_by_themselves_and_are_only_hidden_for_a_while() {
        /// The declarations of the first rule whose selector is exactly `selector`.
        fn rule<'a>(style: &'a str, selector: &str) -> &'a str {
            let at = style.find(&format!("}}{selector}{{")).map(|at| at + 1).or_else(|| style.starts_with(&format!("{selector}{{")).then_some(0)).unwrap_or_else(|| panic!("no rule {selector}"));
            let open = at + selector.len() + 1;
            &style[open..open + style[open..].find('}').unwrap()]
        }
        for unsealed in [Unsealed::Warn, Unsealed::Refuse] {
            let html = check_page_html("book", "zod", "http://zod.localhost:8080", &"a".repeat(32), unsealed);
            let style = html.split("<style>").nth(1).unwrap().split("</style>").next().unwrap();
            assert!(style.ends_with(CHECK_STYLE), "{style}");
            let words = rule(CHECK_STYLE, "#words");
            assert!(!words.contains("visibility:hidden") && !words.contains("display:none") && !words.contains("forwards") && !words.contains("backwards") && !words.contains("both"), "{words}");
            assert_eq!(words, "animation:ship-check-hiding 1s step-end");
            assert!(CHECK_STYLE.contains("@keyframes ship-check-hiding{from,to{visibility:hidden}}"));
            let checking = rule(CHECK_STYLE, "#checking");
            assert!(checking.contains("visibility:hidden") && checking.contains("animation:ship-check-showing 1s step-end") && checking.contains("position:absolute;top:0"), "{checking}");
            assert!(CHECK_STYLE.contains("@keyframes ship-check-showing{from,to{visibility:visible}}"));
            // Being checked gives each a fresh animation of 26 seconds, of a name other than the first
            // second's, so that it starts when the page is marked.
            assert_eq!(rule(CHECK_STYLE, ".checking #checking"), "animation:ship-check-showing-while-checked 26s step-end");
            assert_eq!(rule(CHECK_STYLE, ".checking #words"), "animation:ship-check-hiding-while-checked 26s step-end");
            assert!(CHECK_STYLE.contains("@keyframes ship-check-hiding-while-checked{from,to{visibility:hidden}}"));
            assert!(CHECK_STYLE.contains("@keyframes ship-check-showing-while-checked{from,to{visibility:visible}}"));
            for (first, checked) in [(rule(CHECK_STYLE, "#words"), rule(CHECK_STYLE, ".checking #words")), (checking, rule(CHECK_STYLE, ".checking #checking"))] {
                let name = |rule: &str| rule.split("animation:").nth(1).and_then(|rest| rest.split(' ').next()).unwrap_or_default().to_string();
                assert_ne!(name(first), name(checked), "the page being checked keeps the first second's animation");
            }
            assert_eq!(rule(CHECK_STYLE, ".checked #checking,.checked #words"), "animation:none");
            for part in [
                "<h1>Opening book</h1><div class=\"check\"><p id=\"checking\">Checking this browser.</p><div id=\"words\">",
                "<p id=\"unknown\">Your ship could not check whether this browser stops this page from sending what you see here to other places.</p>",
                "<p id=\"unsealed\" hidden>This browser does not stop this page from sending what you see here to other places.</p>",
                "<form id=\"open\" method=\"post\" action=\"/_ship/check/in/open\">",
                "<p><a href=\"http://zod.localhost:8080/\">Back to ~zod</a></p></div></div></body></html>",
            ] {
                assert!(html.contains(part), "{part}");
            }
            assert_eq!(html.contains("<button type=\"submit\">Open anyway</button>"), unsealed == Unsealed::Warn);
        }
    }

    /// The one policy a reply carries.
    fn policy_of(reply: &Reply) -> &String {
        &reply.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("Content-Security-Policy")).expect("a policy").1
    }

    /// Rule U builds every origin in a list from checked parts. Over every label the server takes
    /// for an app (agent names of up to three characters from `a`, `9`, `0` and `-`, and a sample of
    /// longer ones, on six ships' names), every ship's own, suffixes as given (capitals included,
    /// which the server takes in lower case) and ports (none, 1, 80, 65535), with either scheme: each
    /// origin is made only of `a-z`, `0-9`, `.`, `-`, `:` and `/`, so no name can put a pattern
    /// character (`*`, a quote, a space, a parenthesis) into a list. A suffix holding any other
    /// character gives no pages at all.
    #[test]
    fn an_origin_in_a_list_is_made_only_of_plain_characters() {
        let plain = |origin: &str| origin.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-:/".contains(&b));
        let mut agents: Vec<String> = vec!["a".into(), "b".into()];
        let mut last = agents.clone();
        for _ in 1..3 {
            last = last.iter().flat_map(|name| ["a", "9", "0", "-"].map(|c| format!("{name}{c}"))).collect();
            agents.extend(last.iter().cloned());
        }
        agents.extend(["book", "a-0-b", "a--b", "xn", "x".repeat(40).as_str()].map(String::from));
        let ships = ["zod", "nec", "sampel-palnet", "sampel--palnet", "dozzod-dozzod--sampel-palnet", "a"];
        let mut seen = 0;
        for given in [".localhost", ".Example.NET", ".a-b.c0", ".x"] {
            let cfg = ServerConfig { ship_host_suffix: Some(given.into()), ..ServerConfig::default() };
            let suffix = page_suffix(&cfg).expect("a plain suffix gives pages");
            for scheme in ["http", "https"] {
                for port in [None, Some(1), Some(80), Some(65535)] {
                    for ship in ships {
                        assert!(plain(&origin_of(scheme, ship, &suffix, port)), "{ship}{suffix}");
                        for agent in &agents {
                            let Some(label) = page::app_label_under(agent, ship, &suffix) else { continue };
                            // The label as the server reads it back from a host, and so as `App` holds it.
                            let Some((read_agent, read_ship)) = page::parse_app_label(&label) else { continue };
                            let app = App { agent: read_agent.into(), ship: read_ship.into(), port, suffix: suffix.clone(), scheme: if scheme == "https" { "https" } else { "http" } };
                            assert!(plain(&app.origin()) && plain(&app.ship_origin()), "{label}{suffix}");
                            let list = check_allowlist(&app.origin(), &app.ship_origin());
                            assert_eq!(list, format!("(\"{}/_ship/check/in/*\" \"{}/\")", app.origin(), app.ship_origin()));
                            assert_eq!(refused_allowlist(&app.ship_origin()), format!("(\"{}/\")", app.ship_origin()));
                            seen += 1;
                        }
                    }
                }
            }
        }
        assert!(seen > 5_000, "{seen}");
        for odd in [".local_host", ".a b", ".a\"b", ".a*b", ".(x)", ".a/b", ".é"] {
            assert_eq!(page_suffix(&ServerConfig { ship_host_suffix: Some(odd.into()), ..ServerConfig::default() }), None, "{odd}");
        }
    }

    /// Once the time is up nothing more is sent, even to a client with room to take it.
    #[test]
    fn nothing_is_sent_once_the_time_is_up() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server_side, _) = listener.accept().unwrap();
        assert!(write_by(&mut server_side, b"on time", Instant::now() + Duration::from_secs(5)).is_ok());
        let late = write_by(&mut server_side, b"too late", Instant::now());
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(server_side);
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"on time");
    }

    /// A client that takes an answer a little at a time is cut off when the time for the whole
    /// answer is up, however steadily it keeps taking.
    #[test]
    fn an_answer_has_one_deadline_however_slowly_it_is_taken() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server_side, _) = listener.accept().unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let reading = finished.clone();
        std::thread::spawn(move || {
            // Slow, but never silent for long, and taking far less each time than one write
            // offers. A time limit on each write alone would never trip, and on some systems
            // neither would one on a write of any size.
            let mut buf = [0u8; 2 << 10];
            while !reading.load(Ordering::Relaxed) && matches!(client.read(&mut buf), Ok(1..)) {
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        // The write runs on a thread of its own, so that if it never gave up this test would
        // fail instead of hanging.
        let (report, outcome) = mpsc::channel();
        std::thread::spawn(move || {
            let answer = vec![7u8; 64 << 20];
            let started = Instant::now();
            let sent = write_by(&mut server_side, &answer, Instant::now() + Duration::from_millis(600));
            // The connection is left in its usual mode for whatever reads come next: a read
            // with a time limit waits that long, where one that never waits would return at once.
            server_side.set_read_timeout(Some(Duration::from_millis(60))).unwrap();
            let waited = Instant::now();
            let usual_mode = server_side.read(&mut [0u8; 1]).is_err() && waited.elapsed() >= Duration::from_millis(50);
            let _ = report.send((sent.is_err(), started.elapsed(), usual_mode));
        });
        let (gave_up, took, usual_mode) = outcome.recv_timeout(Duration::from_secs(10)).expect("the write never gave up");
        finished.store(true, Ordering::Relaxed);
        assert!(gave_up, "the whole answer was taken");
        assert!(took >= Duration::from_millis(550) && took < Duration::from_millis(1500), "took {took:?}");
        assert!(usual_mode);
    }
}
