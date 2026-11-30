//! Descriptions of agents' interfaces, and typed calls through them.
//!
//! An agent built with `ship-sdk-build` carries the description of the interfaces it serves in
//! its own module: a `FileDescriptorSet` in a custom section named `ship.api.v1`. Nothing on the
//! event path reads it. A typed call is an ordinary payload (a `Call`, answered by a
//! `CallReply`), and the runtime runs it as it runs any other.
//!
//! The runtime reads no message types. Of a description it reads only the services and their
//! methods, to learn each interface's name and each method's kind, with a plain decode of the
//! descriptor messages and a walk over them: no types are resolved, and nothing is built from
//! them. Bodies, in protobuf or in proto3 JSON, are read and written by the code generated into
//! the agent. Message bodies are decoded and encoded inside the agent's event limits. Native code
//! extracts the section during compilation and decodes its services during installation and on
//! a description-cache miss.
//!
//! Two things here read descriptions. Installing an agent checks the one its module carries
//! against the rules and the manifest. And the HTTP server's JSON door uses the method's kind to
//! run a call as a command or as a question, and hands the description to whoever asks.

use std::collections::BTreeMap;
use std::sync::Arc;

use ship_proto::call_reply::Result as Replied;
use ship_proto::describe::{self as rules, Kind, SectionError};
use ship_proto::{Call, CallReply, Fault, Manifest, Message};

use crate::{check_agent_name, check_target, lock, Error, Runtime};

/// The custom section a module carries its description in (`ship_proto::describe::SECTION`).
pub const SECTION: &str = rules::SECTION;

/// The most `Config::max_api_bytes` may be: a larger setting is held to this when the runtime
/// opens. A description is the text of a few proto files compiled; this is far beyond any. The
/// same number is the most the client generator reads (`ship_proto::describe::MOST_API_BYTES`).
pub const MOST_API_BYTES: usize = rules::MOST_API_BYTES;

/// How many descriptions are kept, one for each module, the least recently used let go first.
pub const CACHE_ENTRIES: usize = 32;

/// What a method is, by how it is declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodKind {
    /// Unary, no option: run with `KIND_COMMAND`, through the `handle` export.
    Command,
    /// Unary, `idempotency_level = NO_SIDE_EFFECTS`: run with `KIND_READ`, through `read`.
    Question,
    /// Server-streaming: the interface's log, not a method to call.
    Log,
}

/// One described interface: a `service` of the description, its methods by name with their
/// kinds. The package is kept once for its file and shared by its services, and the service's
/// full name is made only when asked for, so that what is kept grows with the section and not
/// with the package's length times the number of services.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    package: Arc<str>,
    local: String,
    pub methods: BTreeMap<String, MethodKind>,
}

impl Interface {
    /// The service's full name, with its package, made now.
    pub fn service(&self) -> String {
        qualified(&self.package, &self.local)
    }

    /// The package of the service's file, shared with every other service of that file.
    pub fn package(&self) -> &Arc<str> {
        &self.package
    }
}

/// A name with its package in front, if it has one.
fn qualified(package: &str, name: &str) -> String {
    rules::qualified(package, name)
}

/// A module's description, as the runtime reads it: the bytes as the module carries them, and
/// each interface.
#[derive(Debug)]
pub struct Description {
    bytes: Vec<u8>,
    interfaces: BTreeMap<String, Interface>,
}

impl Description {
    /// The `FileDescriptorSet`, byte for byte as the module carries it.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.values()
    }

    pub fn interface(&self, name: &str) -> Option<&Interface> {
        self.interfaces.get(name)
    }

    /// The bytes of the names it keeps: each package once, however many services share it, and
    /// each interface's name (in the map's key and in the interface), service and method name.
    pub fn kept_name_bytes(&self) -> usize {
        let mut packages: std::collections::HashSet<*const u8> = std::collections::HashSet::new();
        let mut total = 0;
        for (key, interface) in &self.interfaces {
            if packages.insert(interface.package.as_ptr()) {
                total += interface.package.len();
            }
            total += key.len() + interface.name.len() + interface.local.len() + interface.methods.keys().map(String::len).sum::<usize>();
        }
        total
    }
}

/// The bytes of a module's `ship.api.v1` section: `None` if it has none, and an error if it
/// has more than one, if the section is larger than `limit`, or if the module cannot be read.
/// The reading is `ship_proto::describe::section`, shared with the client generator; the words
/// are the runtime's.
pub fn section(module: &[u8], limit: usize) -> Result<Option<&[u8]>, String> {
    rules::section(module, limit).map_err(|error| match error {
        SectionError::Unreadable(e) => format!("the module cannot be read: {e}"),
        SectionError::MoreThanOne => format!("the module has more than one {SECTION} section"),
        SectionError::TooLarge { bytes, limit } => format!("its description is {bytes} bytes, and this runtime takes at most {limit} (max_api_bytes)"),
    })
}

/// Read a description's services and check them against the rules: it decodes as a
/// `FileDescriptorSet` (prost's own decoder, with its limit on nesting); every service's name
/// turns into an interface name; no method streams from its caller; a service has at most one
/// streaming method (its log); and no two services are the same interface. Nothing else in it is
/// looked at: whether its types resolve, its messages, options and extensions. The checks are
/// `ship_proto::describe`, shared with the client generator. It is one pass over the section,
/// each service kept as soon as it passes, with a sorted insert per service and method; the
/// check that no two services are one interface looks in what is kept.
pub fn describe(bytes: &[u8]) -> Result<Description, String> {
    let set = rules::decode(bytes).map_err(|e| e.sentence())?;
    let mut kept = Kept { interfaces: BTreeMap::new(), package: None };
    rules::services(&set, &mut kept).map_err(|e| e.sentence())?;
    Ok(Description { bytes: bytes.to_vec(), interfaces: kept.interfaces })
}

/// What `describe` keeps as the shared walk hands it each service: the interfaces, and the
/// package of the file being walked, made once for the file and shared by its services.
struct Kept {
    interfaces: BTreeMap<String, Interface>,
    package: Option<(usize, Arc<str>)>,
}

impl<'a> rules::Sink<'a> for Kept {
    fn earlier(&self, interface: &str) -> Option<String> {
        self.interfaces.get(interface).map(Interface::service)
    }

    fn keep(&mut self, found: rules::Service<'a>) {
        let mut methods = BTreeMap::new();
        for method in &found.service.method {
            let kind = match rules::kind(method) {
                Kind::Command => MethodKind::Command,
                Kind::Question => MethodKind::Question,
                Kind::Log => MethodKind::Log,
            };
            methods.insert(method.name().to_string(), kind);
        }
        let package = match &self.package {
            Some((file, package)) if *file == found.file_index => package.clone(),
            _ => {
                let package: Arc<str> = Arc::from(found.file.package());
                self.package = Some((found.file_index, package.clone()));
                package
            }
        };
        self.interfaces.insert(found.interface.clone(), Interface { name: found.interface, package, local: found.service.name().to_string(), methods });
    }
}

/// The check made when an agent is installed: a module with no description is untyped and
/// passes; one with a description must follow the rules (`section`, `describe`), and every
/// interface it describes must be one the manifest provides. Describing fewer is fine: the rest
/// are untyped. This is a check that the two agree, not a permission: the owner may call any
/// interface of an installed agent.
///
/// `found` is what `section` found in the module's verified bytes when it was compiled (see
/// `AgentModule::api`), so that installing a module already compiled reads nothing more.
pub(crate) fn check_install(found: &Result<Option<Vec<u8>>, String>, manifest: &Manifest) -> Result<(), Error> {
    let refused = |why: String| Error::BadModule(format!("{SECTION}: {why}"));
    let bytes = match found {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(()),
        Err(why) => return Err(refused(why.clone())),
    };
    let description = describe(bytes).map_err(refused)?;
    // The names the manifest provides, looked up once each.
    let provided: std::collections::HashSet<&str> = manifest.provides.iter().map(|provide| provide.interface.as_str()).collect();
    for interface in description.interfaces() {
        if !provided.contains(interface.name.as_str()) {
            return Err(refused(format!("it describes the interface {:?} (service {}), which the manifest does not provide", interface.name, interface.service())));
        }
    }
    Ok(())
}

/// Descriptions read, by the content hash of the module they came from, and the modules found
/// to have none (or none that can be used). Bounded: past `CACHE_ENTRIES` the least recently
/// used is let go. A module's content fixes its description, so an entry never goes stale: an
/// agent given a new module has a new hash. Only what was learnt from the module's bytes is
/// kept; a failure to read the bytes is not.
#[derive(Default)]
pub(crate) struct Cache {
    entries: std::collections::HashMap<String, (Option<Arc<Description>>, u64)>,
    clock: u64,
    /// How many descriptions have been read from modules' bytes and finished (built, or found
    /// unusable), for the tests: completed builds, not attempts.
    pub(crate) builds: u64,
}

impl Cache {
    fn get(&mut self, hash: &str) -> Option<Option<Arc<Description>>> {
        self.clock += 1;
        let clock = self.clock;
        self.entries.get_mut(hash).map(|(found, used)| {
            *used = clock;
            found.clone()
        })
    }

    fn put(&mut self, hash: &str, found: Option<Arc<Description>>) {
        self.clock += 1;
        self.entries.insert(hash.to_string(), (found, self.clock));
        while self.entries.len() > CACHE_ENTRIES {
            let oldest = self.entries.iter().min_by_key(|(_, (_, used))| *used).map(|(hash, _)| hash.clone());
            match oldest {
                Some(oldest) => self.entries.remove(&oldest),
                None => break,
            };
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl crate::Inner {
    /// The description of the module with this hash, read once and then kept (see `Cache`).
    /// `None` for a module with no description, or with one that does not follow the rules: a
    /// module that never passed the install check is answered this way. An error, and nothing
    /// kept, when the module's bytes cannot be read.
    pub(crate) fn described(&self, hash: &str) -> Result<Option<Arc<Description>>, Error> {
        if let Some(found) = lock(&self.described).get(hash) {
            return Ok(found);
        }
        // Read with the cache let go: two callers may read the same one at once, and the second
        // to finish replaces the first's, which is the same.
        let module = self.read_blob(hash)?;
        let built = match section(&module, self.cfg.max_api_bytes) {
            Ok(Some(bytes)) => describe(bytes).ok().map(Arc::new),
            _ => None,
        };
        let mut cache = lock(&self.described);
        cache.builds += 1;
        cache.put(hash, built.clone());
        Ok(built)
    }
}

/// How a body, and the reply, are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Proto3 JSON, read and written by the agent.
    Json,
    /// The method's message, encoded.
    Protobuf,
}

impl Encoding {
    /// The media type it goes under.
    pub fn media_type(self) -> &'static str {
        match self {
            Encoding::Json => "application/json",
            Encoding::Protobuf => "application/x-protobuf",
        }
    }
}

/// What a typed call came to: the reply's body as the agent wrote it, or a fault.
#[derive(Debug, PartialEq, Eq)]
pub enum Called {
    Reply(Vec<u8>),
    /// A question's fault, from its reply, or a command's, which the command refused with:
    /// nothing the command did was kept. Its code and message.
    Fault(Fault),
}

/// Why a typed call has no result.
#[derive(Debug)]
pub enum CallError {
    /// The ship has no agent of that name.
    NoSuchAgent,
    /// The agent's module carries no description, or none that follows the rules.
    NoDescription,
    /// The description has no interface of that name.
    NoSuchInterface(String),
    /// The interface has no method of that name to call (its log is not one).
    NoSuchMethod(String),
    /// What the agent answered is not a `CallReply`, has neither a body nor a fault, is a fault
    /// a command answered with instead of refusing (it may have committed), or, asked for JSON,
    /// is not JSON.
    BadReply(String),
    /// Whatever `Runtime::deliver_on` or `Runtime::read` returned, and a ship that does not
    /// exist, a name that is not valid, or a module whose bytes cannot be read.
    Runtime(Error),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::NoSuchAgent => write!(f, "no such agent"),
            CallError::NoDescription => write!(f, "the agent does not describe its interfaces"),
            CallError::NoSuchInterface(name) => write!(f, "the agent describes no interface {name:?}"),
            CallError::NoSuchMethod(name) => write!(f, "the interface has no method {name:?}"),
            CallError::BadReply(why) => write!(f, "the agent's reply is not what a typed call answers: {why}"),
            CallError::Runtime(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<Error> for CallError {
    fn from(error: Error) -> Self {
        match error {
            Error::UnknownAgent(_) => CallError::NoSuchAgent,
            other => CallError::Runtime(other),
        }
    }
}

/// Whether bytes are UTF-8 text that is JSON. Valid UTF-8 is checked first, over the whole
/// body, since skipping a value does not look inside its strings.
fn is_json(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok())
}

impl Runtime {
    /// The description an agent's module carries (kept: see `Cache`). `Ok(None)` for an agent
    /// whose module has none, or none that follows the rules. `Error::UnknownAgent` for an agent
    /// that is not installed. The agent's module is the one the kernel names when it routes an
    /// owner's command to it, in a transaction that is rolled back; getting the ship can wait for
    /// its lock, wake it, run its usual upkeep on waking, and compile a module not yet compiled.
    pub fn description(&self, ship: &str, agent: &str) -> Result<Option<Arc<Description>>, Error> {
        check_agent_name(agent)?;
        let hash = self.inner.with_ship(ship, |ship| ship.module_of(&self.inner, agent))?;
        let Some(hash) = hash else { return Err(Error::UnknownAgent(agent.to_string())) };
        self.inner.described(&hash)
    }

    /// Call one method of an agent's described interface as the ship's owner. The body goes to
    /// the agent untouched, in a `Call` saying whether it is proto3 JSON; the agent's generated
    /// code reads it and writes the reply in the same form. The method's kind, from the
    /// description, says how it runs: a command as an owner command under the interface
    /// (`deliver_on`), with what is queued after it; a question as an owner read (`read`), which
    /// keeps nothing.
    ///
    /// The kind is read from the module the agent has when the call is looked up. If the agent's
    /// module is replaced before the call runs, the new module's generated dispatch decides: a
    /// method of another kind there is refused (`ship.wrong-kind`), and one it lacks too.
    ///
    /// A question's fault comes back from its reply. A command produces `Called::Fault` when
    /// `deliver_on` returns `Rejection::Refused`: nothing the command did is kept. An invalid
    /// refusal code produces `CallError::Runtime`. A command that answers with a fault in its
    /// `CallReply` without refusing (no generated code does) is `CallError::BadReply`, since it
    /// may already have committed.
    pub fn call_method(&self, ship: &str, agent: &str, interface: &str, method: &str, body: &[u8], encoding: Encoding) -> Result<Called, CallError> {
        check_target(agent, interface).map_err(CallError::Runtime)?;
        let description = self.description(ship, agent)?.ok_or(CallError::NoDescription)?;
        let described = description.interface(interface).ok_or_else(|| CallError::NoSuchInterface(interface.to_string()))?;
        let kind = described.methods.get(method).copied().filter(|kind| *kind != MethodKind::Log).ok_or_else(|| CallError::NoSuchMethod(method.to_string()))?;
        #[cfg(test)]
        self.inner.gates.pass("typed call looked up");
        let call = Call { method: method.to_string(), body: body.to_vec(), json: encoding == Encoding::Json }.encode_to_vec();
        let reply = match kind {
            MethodKind::Command => match self.deliver_on(ship, agent, interface, &call) {
                Ok(outcome) => outcome.reply,
                Err(Error::Rejected(crate::Rejection::Refused(fault))) => return Ok(Called::Fault(fault)),
                Err(error) => return Err(error.into()),
            },
            _ => self.read(ship, agent, interface, &call)?,
        };
        let reply = CallReply::decode(&*reply).map_err(|e| CallError::BadReply(format!("it is not a CallReply: {e}")))?;
        match reply.result {
            Some(Replied::Body(body)) if encoding == Encoding::Json && !is_json(&body) => Err(CallError::BadReply("JSON was asked for, and the reply's body is not JSON".into())),
            Some(Replied::Body(body)) => Ok(Called::Reply(body)),
            Some(Replied::Fault(fault)) if kind == MethodKind::Command => Err(CallError::BadReply(format!("a command answered with a fault ({}), after it may have committed", fault.code))),
            Some(Replied::Fault(fault)) => Ok(Called::Fault(fault)),
            None => Err(CallError::BadReply("it is a CallReply with neither a body nor a fault".into())),
        }
    }

    /// How many modules' descriptions (or lack of one) are kept now.
    pub fn described_modules(&self) -> usize {
        lock(&self.inner.described).len()
    }
}

/// An answer at the JSON door, before the server dresses it.
pub(crate) struct Answer {
    pub status: u16,
    pub kind: &'static str,
    pub body: Vec<u8>,
}

impl Answer {
    fn text(status: u16, words: &str) -> Answer {
        Answer { status, kind: "text/plain; charset=utf-8", body: words.as_bytes().to_vec() }
    }
}

/// The encoding a request's media type names, ignoring its parameters and capitals.
pub(crate) fn encoding_of(media_type: Option<&str>) -> Option<Encoding> {
    let named = media_type?.split(';').next()?.trim();
    if named.eq_ignore_ascii_case("application/json") {
        Some(Encoding::Json)
    } else if named.eq_ignore_ascii_case("application/x-protobuf") {
        Some(Encoding::Protobuf)
    } else {
        None
    }
}

/// The status a fault is answered with at the door. The door selects the HTTP status from the
/// fault code for both questions and refused commands.
pub(crate) fn fault_status(code: &str) -> u16 {
    match code {
        "ship.not-understood" => 400,
        "ship.no-such-interface" | "ship.no-such-method" => 404,
        // The method's kind was read from one module and the call ran on another (see
        // `Runtime::call_method`), or the description disagrees with the code it came with.
        "ship.wrong-kind" => 409,
        _ => 422,
    }
}

/// What a typed call's failure looks like at the door. `Err` for what `deliver` and `read`
/// return, which the server answers as it answers its command route.
fn door_failure(failed: CallError) -> Result<Answer, Error> {
    Ok(match failed {
        CallError::NoSuchAgent => Answer::text(404, "no such agent"),
        CallError::NoDescription => Answer::text(404, "this agent does not describe its interfaces"),
        CallError::NoSuchInterface(_) => Answer::text(404, "this agent describes no such interface"),
        CallError::NoSuchMethod(_) => Answer::text(404, "this interface has no such method"),
        CallError::BadReply(_) => Answer::text(502, "the agent's reply is not what a typed call answers"),
        CallError::Runtime(error) => return Err(error),
    })
}

/// `GET /agents/<agent>/api`: the description, byte for byte.
pub(crate) fn door_describe(runtime: &Runtime, ship: &str, agent: &str) -> Result<Answer, Error> {
    match runtime.description(ship, agent) {
        Ok(Some(description)) => Ok(Answer { status: 200, kind: "application/x-protobuf", body: description.bytes().to_vec() }),
        Ok(None) => door_failure(CallError::NoDescription),
        Err(error) => door_failure(error.into()),
    }
}

/// `POST /agents/<agent>/api/<interface>/<method>`: the method called as the owner. The body is
/// passed on untouched; the agent's own decoder is the only judge of it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn door_call(runtime: &Runtime, ship: &str, agent: &str, interface: &str, method: &str, media_type: Option<&str>, body: &[u8]) -> Result<Answer, Error> {
    let Some(encoding) = encoding_of(media_type) else {
        return Ok(Answer::text(415, "send the body as application/json or application/x-protobuf"));
    };
    match runtime.call_method(ship, agent, interface, method, body, encoding) {
        Ok(Called::Reply(body)) => Ok(Answer { status: 200, kind: encoding.media_type(), body }),
        Ok(Called::Fault(fault)) => {
            let body = match encoding {
                Encoding::Json => serde_json::to_vec(&serde_json::json!({ "code": fault.code, "message": fault.message })).unwrap_or_default(),
                Encoding::Protobuf => fault.encode_to_vec(),
            };
            Ok(Answer { status: fault_status(&fault.code), kind: encoding.media_type(), body })
        }
        Err(failed) => door_failure(failed),
    }
}

// A log in JSON. The runtime reads no message types, so only the agent can write a log's entries
// as JSON: the routes ask its `read` export, as the owner and under the log's interface, to
// render them (`RENDER`, in the existing `Call` envelope), and place what it answers beside what
// they hold themselves. Nothing here waits, and nothing here is kept.

/// The method generated dispatch renders a log's entries and a checkpoint's state through
/// (`ship_sdk::api::RENDER`). A proto method name cannot hold a `.`, so no method is named so.
pub const RENDER: &str = "ship.render";

/// What an entry is given as why, when it could not be rendered alone within the agent's limits.
pub const BEYOND_LIMITS: &str = "could not be written as JSON within the agent's limits";

/// What a route for a log answers when it cannot answer: a status and words of its own, or what
/// the runtime said, which the server answers as its other routes do.
pub(crate) enum Unanswered {
    Answer(Answer),
    Runtime(Error),
}

impl From<Error> for Unanswered {
    fn from(error: Error) -> Self {
        Unanswered::Runtime(error)
    }
}

impl Unanswered {
    fn text(status: u16, words: &str) -> Unanswered {
        Unanswered::Answer(Answer::text(status, words))
    }

    /// The answer, or the runtime's error for the server to answer.
    pub(crate) fn answered(self) -> Result<Answer, Error> {
        match self {
            Unanswered::Answer(answer) => Ok(answer),
            Unanswered::Runtime(error) => Err(error),
        }
    }
}

/// The words of a 502 for a render answer that is not what was asked for.
const NOT_RENDERED: &str = "the agent's answer to rendering its log is not what was asked for";

/// Whether the agent describes the interface named and it has a log. 404 for no such agent, no
/// description, no such interface, or an interface with no log; and the runtime's own errors (a
/// name that is not valid among them).
pub(crate) fn log_of(runtime: &Runtime, ship: &str, agent: &str, interface: &str) -> Result<(), Unanswered> {
    check_target(agent, interface)?;
    let description = match runtime.description(ship, agent) {
        Ok(Some(description)) => description,
        Ok(None) => return Err(Unanswered::text(404, "this agent does not describe its interfaces")),
        Err(Error::UnknownAgent(_)) => return Err(Unanswered::text(404, "no such agent")),
        Err(error) => return Err(error.into()),
    };
    let described = description.interface(interface).ok_or_else(|| Unanswered::text(404, "this agent describes no such interface"))?;
    if !described.methods.values().any(|kind| *kind == MethodKind::Log) {
        return Err(Unanswered::text(404, "this interface has no log"));
    }
    Ok(())
}

/// Why a render call gave no pieces, though the module answered as a renderer would: it failed
/// on one of the agent's limits (the request or the reply too large, its fuel or its time used
/// up), or it trapped (a decoded entry too large for its memory, among other things). Either way
/// the batch is halved, and a single entry is given as `undecoded` with the words for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fell {
    Limit,
    Trap,
}

impl Fell {
    /// What an entry that fell this way alone is given as why.
    pub(crate) fn why(self) -> &'static str {
        match self {
            Fell::Limit => BEYOND_LIMITS,
            Fell::Trap => TRAPPED,
        }
    }
}

/// What an entry is given as why, when its render call trapped with it alone.
pub const TRAPPED: &str = "the agent failed while writing it as JSON";

/// How many pieces a `Rendered` holds, entries and state, read from its top-level fields without
/// decoding them or allocating anything for a well-formed reply; `None` when its fields are not
/// ones a `Rendered` can hold (a piece that is not length-delimited, a length past the end, a
/// malformed field). Unknown fields are skipped exactly as prost skips them, groups included,
/// with prost's own depth-bounded skipping (`skip_field`).
pub(crate) fn count_pieces(mut bytes: &[u8]) -> Option<(usize, usize)> {
    use ship_proto::prost::encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType};
    let (mut entries, mut states) = (0usize, 0usize);
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).ok()?;
        match tag {
            1 | 2 => {
                if wire != WireType::LengthDelimited {
                    return None;
                }
                let length = usize::try_from(decode_varint(&mut bytes).ok()?).ok()?;
                bytes = bytes.get(length..)?;
                if tag == 1 {
                    entries += 1;
                } else {
                    states += 1;
                }
            }
            _ => skip_field(wire, tag, &mut bytes, DecodeContext::default()).ok()?,
        }
    }
    Some((entries, states))
}

/// A piece of a render, checked: the agent's JSON, checked to be UTF-8 JSON, or its words why not.
pub(crate) enum Written {
    Json(String),
    Why(String),
}

/// A piece as the agent gave it, checked: `None` for one that is neither, or whose JSON is not
/// UTF-8 JSON.
fn checked(piece: ship_proto::Piece) -> Option<Written> {
    use ship_proto::piece::Is;
    match piece.is {
        Some(Is::Json(json)) if is_json(json.as_bytes()) => Some(Written::Json(json)),
        Some(Is::Why(why)) => Some(Written::Why(why)),
        _ => None,
    }
}

/// What one render call came to: the pieces, one for each entry asked and one for the state if
/// it was asked (counted before they are decoded), every one of them checked before any is
/// handed on, or why the module gave none (`Fell`), for the caller to halve. 501 for a module
/// built before rendering; 502 for an answer that is not what was asked (a piece anywhere in it
/// that is neither, or whose JSON is not JSON, among it); any other runtime error as it is.
fn render_call(runtime: &Runtime, ship: &str, agent: &str, interface: &str, entries: &[&[u8]], state: Option<&[u8]>) -> Result<Result<(Vec<Written>, Option<Written>), Fell>, Unanswered> {
    #[cfg(test)]
    runtime.inner.note("render call", &format!("{agent}/{interface}"));
    // The `Render` is encoded, and the copies of the payloads it was made of let go, before the
    // `Call` around it is encoded.
    let body = ship_proto::Render { entries: entries.iter().map(|entry| entry.to_vec()).collect(), state: state.map(<[u8]>::to_vec) }.encode_to_vec();
    let call = Call { method: RENDER.into(), body, json: false }.encode_to_vec();
    let reply = match runtime.read(ship, agent, interface, &call) {
        Ok(reply) => reply,
        Err(Error::Rejected(crate::Rejection::Limit(_) | crate::Rejection::OutOfFuel | crate::Rejection::Timeout)) => return Ok(Err(Fell::Limit)),
        Err(Error::Rejected(crate::Rejection::Trap(_))) => return Ok(Err(Fell::Trap)),
        Err(error) => return Err(error.into()),
    };
    drop(call);
    let rendered = match CallReply::decode(&*reply).map(|reply| reply.result) {
        Ok(Some(Replied::Body(body))) => {
            // Never trusted for a count, and counted before anything of it is decoded: exactly one
            // piece for each entry asked, and a state exactly when one was asked.
            if count_pieces(&body) != Some((entries.len(), usize::from(state.is_some()))) {
                return Err(Unanswered::text(502, NOT_RENDERED));
            }
            ship_proto::Rendered::decode(&*body).map_err(|_| Unanswered::text(502, NOT_RENDERED))?
        }
        // A module built before rendering answers as it answers any method it does not have.
        Ok(Some(Replied::Fault(fault))) if fault.code == "ship.no-such-method" => {
            return Err(Unanswered::text(501, "This agent's read export does not handle `ship.render` for this log."));
        }
        _ => return Err(Unanswered::text(502, NOT_RENDERED)),
    };
    // Every piece that came back is checked before any of them is accepted.
    let pieces: Option<Vec<Written>> = rendered.entries.into_iter().map(checked).collect();
    let state = match rendered.state {
        None => Some(None),
        Some(piece) => checked(piece).map(Some),
    };
    let (Some(pieces), Some(state)) = (pieces, state) else {
        return Err(Unanswered::text(502, NOT_RENDERED));
    };
    Ok(Ok((pieces, state)))
}

/// Rendering stops, with the entries placed so far, once it has taken longer than this many
/// times `max_event_millis` of wall clock, looked at before each render call but the first.
pub const RENDER_TIME_FACTOR: u32 = 2;

/// Whether rendering may make another call, `elapsed` after it began: until it has taken longer
/// than `RENDER_TIME_FACTOR` times `max_event_millis`.
pub(crate) fn time_left(elapsed: std::time::Duration, max_event_millis: u64) -> bool {
    elapsed <= std::time::Duration::from_millis(max_event_millis.saturating_mul(u64::from(RENDER_TIME_FACTOR)))
}

/// An entry is not added to an answer that already holds one when its text as written would take
/// the entries' text past this many times the request's `max_bytes`; rendering stops there.
pub const RENDER_SIZE_FACTOR: usize = 4;

/// Render `count` entries in batches, in order, handing each entry's piece, or why its call fell
/// when it was alone, to `place`, which adds the entry and says so, or says it did not fit, and
/// then rendering stops there. The first call carries one entry; while calls succeed the next
/// carries twice the last; a call that falls (`Err`: a limit, or a trap) is tried again with half
/// as many, and no later batch is larger than that half; a single entry whose call falls is placed
/// with why it fell. Before every call but the first, `more()` is asked, and rendering stops when
/// it says no. Returns how many entries were placed: a prefix, never empty when there were
/// entries and `place` takes the first.
///
/// The bound on calls: each call that succeeds, or falls with one entry, places at least one
/// entry (or is the last), so there are at most `count` of those; each that falls with more than
/// one at least halves the largest batch from then on, so there are at most `floor(log2(count))` of
/// those. So at most `count + floor(log2(count))` calls, and `ceil(log2(count + 1))` when every call
/// fits.
pub(crate) fn render_batches<P, W: Copy, E>(
    count: usize,
    mut call: impl FnMut(std::ops::Range<usize>) -> Result<Result<Vec<P>, W>, E>,
    mut place: impl FnMut(usize, Result<P, W>) -> Result<bool, E>,
    mut more: impl FnMut() -> bool,
) -> Result<usize, E> {
    let (mut next, mut batch, mut largest) = (0, 1, count.max(1));
    while next < count {
        if next > 0 && !more() {
            break;
        }
        let size = batch.min(largest).min(count - next);
        match call(next..next + size)? {
            Ok(pieces) => {
                for piece in pieces {
                    if !place(next, Ok(piece))? {
                        return Ok(next);
                    }
                    next += 1;
                }
                batch = size.saturating_mul(2);
            }
            Err(why) if size == 1 => {
                if !place(next, Err(why))? {
                    return Ok(next);
                }
                next += 1;
                batch = 1;
            }
            Err(_) => {
                largest = size / 2;
                batch = largest;
            }
        }
    }
    Ok(next)
}

/// Bytes as base64 with padding, the standard alphabet, as proto3 JSON writes `bytes`.
pub(crate) fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(base64_len(bytes.len()));
    base64_into(&mut out, bytes);
    out
}

/// How many characters `base64` writes for `n` bytes.
fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// `base64`, written straight onto the end of `out`.
fn base64_into(out: &mut String, bytes: &[u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[n as usize & 63] as char } else { '=' });
    }
}

/// A JSON string holding `text`, written by `serde_json`.
fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

/// One entry or the state, ready to be written: the agent's JSON (checked already), or why the
/// stored bytes are not that, as a JSON string, the words cut to at most 200 bytes at a character
/// boundary with control characters made spaces (`store::fault_message`, the rule a fault's message
/// has) before they are written. An `Err` is an entry whose render call fell with it alone.
enum Ready {
    Json(String),
    Undecoded(String),
}

fn ready(piece: Result<Written, Fell>) -> Ready {
    match piece {
        Ok(Written::Json(json)) => Ready::Json(json),
        Ok(Written::Why(why)) => Ready::Undecoded(json_string(&crate::store::fault_message(&why))),
        Err(fell) => Ready::Undecoded(json_string(fell.why())),
    }
}

/// How many bytes `place` writes for an entry, worked out before anything of it is written.
fn placed_len(seq: u64, name: &str, bytes: &[u8], piece: &Ready) -> usize {
    let fixed = "{\"seq\":\"".len() + seq.to_string().len() + "\"".len() + "}".len();
    fixed
        + match piece {
            Ready::Json(json) => ",\"".len() + name.len() + "\":".len() + json.len(),
            Ready::Undecoded(why) => ",\"undecoded\":\"".len() + base64_len(bytes.len()) + "\",\"why\":".len() + why.len(),
        }
}

/// One entry or the state, as the route writes it: `"seq":"N"`, then `"value":` (or `"state":`)
/// and the agent's JSON; or the stored bytes as base64, written straight onto `out`, and why they
/// are not that. The route writes `seq`, `undecoded` and the wrapper itself from what it holds;
/// from the agent it takes only the piece's JSON or words.
fn place(out: &mut String, seq: u64, name: &str, bytes: &[u8], piece: &Ready) {
    out.push_str("{\"seq\":\"");
    out.push_str(&seq.to_string());
    out.push('"');
    match piece {
        Ready::Json(json) => {
            out.push_str(",\"");
            out.push_str(name);
            out.push_str("\":");
            out.push_str(json);
        }
        Ready::Undecoded(why) => {
            out.push_str(",\"undecoded\":\"");
            base64_into(out, bytes);
            out.push_str("\",\"why\":");
            out.push_str(why);
        }
    }
    out.push('}');
}

/// The JSON answer a route for a log gives, from what it wrote.
fn json_answer(status: u16, body: String) -> Answer {
    Answer { status, kind: "application/json", body: body.into_bytes() }
}

/// What a trimmed log is answered with: 410, and the entry the log now starts after.
fn trimmed(base: u64) -> Answer {
    json_answer(410, format!("{{\"base\":\"{base}\"}}"))
}

/// `GET /agents/<agent>/api/<interface>/log/entries`, once any wait is over: the entries after
/// `after`, chosen by `max_bytes` exactly as `GET /logs/<agent>/<log>/entries` chooses them,
/// rendered by the agent in growing batches (`render_batches`) until all are placed or the time
/// or size budget is spent (then the prefix placed), and the head read after them. `stopping` is
/// the shutdown check: the worker checks shutdown before submitting each render. A submitted
/// render can wait for the ship's slot and run during shutdown.
#[allow(clippy::too_many_arguments)]
pub(crate) fn door_log_entries(runtime: &Runtime, ship: &str, agent: &str, interface: &str, after: u64, max_bytes: usize, stopping: &dyn Fn() -> bool) -> Result<Answer, Error> {
    log_entries_json(runtime, ship, agent, interface, after, max_bytes, stopping).or_else(Unanswered::answered)
}

fn log_entries_json(runtime: &Runtime, ship: &str, agent: &str, interface: &str, after: u64, max_bytes: usize, stopping: &dyn Fn() -> bool) -> Result<Answer, Unanswered> {
    let signed = match runtime.log_entries(ship, agent, interface, after, max_bytes) {
        Ok(signed) => signed,
        Err(Error::LogTrimmed(base)) => return Ok(trimmed(base)),
        Err(error) => return Err(error.into()),
    };
    // Read after the entries, so it is never older than they are.
    let head = runtime.log_head(ship, agent, interface)?;
    let mut entries = Vec::with_capacity(signed.len());
    for entry in signed {
        let body = ship_proto::EntryBody::decode(&*entry.body).map_err(|_| Error::BadShipFile("a log entry does not decode".into()))?;
        entries.push((body.seq, body.payload));
    }
    #[cfg(test)]
    runtime.inner.gates.pass("log json read");
    let max_event_millis = runtime.inner.cfg.max_event_millis;
    let size_budget = max_bytes.saturating_mul(RENDER_SIZE_FACTOR);
    let started = std::time::Instant::now();
    // Each entry as it will go out, staged on its own until the page is made, once, at its size.
    let mut staged: Vec<String> = Vec::new();
    // The bytes the entries' text takes, commas included.
    let written = std::cell::Cell::new(0usize);
    render_batches(
        entries.len(),
        |range| {
            if stopping() {
                return Err(Unanswered::text(503, "this server is stopping"));
            }
            let asked: Vec<&[u8]> = entries[range].iter().map(|(_, payload)| payload.as_slice()).collect();
            Ok(render_call(runtime, ship, agent, interface, &asked, None)?.map(|(pieces, _)| pieces))
        },
        |i, piece| {
            // The entry measured as it will go out before anything of it is written: once the
            // answer holds one, an entry that would take it past the size budget is not added.
            let (seq, payload) = &entries[i];
            let piece = ready(piece);
            let length = usize::from(i > 0) + placed_len(*seq, "value", payload, &piece);
            if i > 0 && written.get().saturating_add(length) > size_budget {
                return Ok(false);
            }
            let mut text = String::with_capacity(length);
            if i > 0 {
                text.push(',');
            }
            place(&mut text, *seq, "value", payload, &piece);
            debug_assert_eq!(text.len(), length);
            written.set(written.get() + length);
            staged.push(text);
            Ok(true)
        },
        // No further call once the time budget, or the size budget, is spent.
        || time_left(started.elapsed(), max_event_millis) && written.get() < size_budget,
    )?;
    let (seq, hash) = head.map_or((0, Vec::new()), |(seq, hash)| (seq, hash.to_vec()));
    let close = format!("],\"head\":{{\"seq\":\"{seq}\",\"hash\":\"{}\"}}}}", base64(&hash));
    let open = "{\"entries\":[";
    let mut out = String::with_capacity(open.len() + written.get() + close.len());
    out.push_str(open);
    for text in staged {
        out.push_str(&text);
    }
    out.push_str(&close);
    Ok(json_answer(200, out))
}

/// `GET /agents/<agent>/api/<interface>/log/checkpoint`: the log's newest checkpoint, its state
/// rendered by the agent in one call, or 200 with the JSON value `null` when there is none.
/// `stopping` is the shutdown check: the worker checks shutdown before submitting each render. A
/// submitted render can wait for the ship's slot and run during shutdown.
pub(crate) fn door_log_checkpoint(runtime: &Runtime, ship: &str, agent: &str, interface: &str, stopping: &dyn Fn() -> bool) -> Result<Answer, Error> {
    log_checkpoint_json(runtime, ship, agent, interface, stopping).or_else(Unanswered::answered)
}

fn log_checkpoint_json(runtime: &Runtime, ship: &str, agent: &str, interface: &str, stopping: &dyn Fn() -> bool) -> Result<Answer, Unanswered> {
    let Some(signed) = runtime.log_checkpoint(ship, agent, interface)? else { return Ok(json_answer(200, "null".into())) };
    let body = ship_proto::CheckpointBody::decode(&*signed.body).map_err(|_| Error::BadShipFile("a checkpoint does not decode".into()))?;
    #[cfg(test)]
    runtime.inner.gates.pass("checkpoint json read");
    if stopping() {
        return Err(Unanswered::text(503, "this server is stopping"));
    }
    let piece = match render_call(runtime, ship, agent, interface, &[], Some(&body.state))? {
        Ok((_, Some(state))) => Ok(state),
        // Counted already: a state was asked, so one came.
        Ok((_, None)) => return Err(Unanswered::text(502, NOT_RENDERED)),
        Err(fell) => Err(fell),
    };
    let piece = ready(piece);
    let mut out = String::with_capacity(placed_len(body.seq, "state", &body.state, &piece));
    place(&mut out, body.seq, "state", &body.state, &piece);
    Ok(json_answer(200, out))
}

/// A JSON question's reply from another ship, unwrapped: the `CallReply`'s body, checked to be
/// UTF-8 JSON, is 200; its fault is `{"code","message"}` with the door's status for its code;
/// anything else (not a `CallReply`, neither, or a body that is not JSON) is 502, said to be so
/// (`Some(())`), so that the route can name it.
pub(crate) fn ask_reply_json(reply: &[u8]) -> (Answer, Option<()>) {
    match CallReply::decode(reply).map(|reply| reply.result) {
        Ok(Some(Replied::Body(body))) if is_json(&body) => (Answer { status: 200, kind: "application/json", body }, None),
        Ok(Some(Replied::Fault(fault))) => {
            let body = serde_json::to_vec(&serde_json::json!({ "code": fault.code, "message": fault.message })).unwrap_or_default();
            (Answer { status: fault_status(&fault.code), kind: "application/json", body }, None)
        }
        _ => (Answer::text(502, "the other ship's answer is not what a JSON question answers"), Some(())),
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
