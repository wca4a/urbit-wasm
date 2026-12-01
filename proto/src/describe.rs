//! The rules an agent's description of its interfaces must follow. The description is a
//! `FileDescriptorSet` that a typed agent's module carries in its custom section `ship.api.v1`.
//!
//! Two programs read descriptions and must agree on what one may be: the runtime, which checks
//! the description when an agent is installed, and the client generator (`ship-client-gen`),
//! which checks the same before it writes any code from one. Both call the functions here, so
//! the checks are one piece of code, not two copies. Only the services and the kinds of their
//! methods are looked at: whether the types resolve, the messages, options and extensions are
//! not (the generator makes checks of its own on those, for what it writes).
//!
//! Built only with the `describe` feature, so the kernel and the agents, which never read a
//! description, do not bring in the descriptor types or a WASM parser.

use std::fmt;

use prost::Message;
use prost_types::method_options::IdempotencyLevel;
use prost_types::{FileDescriptorProto, FileDescriptorSet, MethodDescriptorProto, ServiceDescriptorProto};
use wasmparser::{Parser, Payload};

use crate::interface_of_service;

/// The custom section a module carries its description in.
pub const SECTION: &str = "ship.api.v1";

/// The largest description anything here reads: the most a runtime's `max_api_bytes` may be,
/// and what the client generator takes. A description is the text of a few proto files
/// compiled; this is far beyond any.
pub const MOST_API_BYTES: usize = 1 << 20;

/// What a method is, by how it is declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Unary, no option (or one other than `NO_SIDE_EFFECTS`): a command.
    Command,
    /// Unary, `idempotency_level = NO_SIDE_EFFECTS`: a question.
    Question,
    /// Server-streaming: the interface's log, not a method to call.
    Log,
}

/// Why a module's `ship.api.v1` section cannot be used. Each reader says it in its own words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionError {
    /// The module is not WebAssembly that can be parsed: the parser's words.
    Unreadable(String),
    /// The module has the section twice or more.
    MoreThanOne,
    /// The section is larger than the reader takes.
    TooLarge { bytes: usize, limit: usize },
}

/// The bytes of a module's `ship.api.v1` section: `None` if it has none, and an error if it has
/// more than one, if the section is larger than `limit`, or if the module cannot be read.
pub fn section(module: &[u8], limit: usize) -> Result<Option<&[u8]>, SectionError> {
    custom_section(module, SECTION, limit)
}

/// The bytes of a module's custom section named `name`, read the same way as `section`: `None`
/// if it has none, and an error if it has more than one, if the section is larger than `limit`,
/// or if the module cannot be read. The runtime reads an app's page (`ship.page.v1`) with it.
pub fn custom_section<'a>(module: &'a [u8], name: &str, limit: usize) -> Result<Option<&'a [u8]>, SectionError> {
    let mut found = None;
    for payload in Parser::new(0).parse_all(module) {
        let payload = payload.map_err(|e| SectionError::Unreadable(e.to_string()))?;
        if let Payload::CustomSection(reader) = payload {
            if reader.name() != name {
                continue;
            }
            if found.is_some() {
                return Err(SectionError::MoreThanOne);
            }
            if reader.data().len() > limit {
                return Err(SectionError::TooLarge { bytes: reader.data().len(), limit });
            }
            found = Some(reader.data());
        }
    }
    Ok(found)
}

/// A service's full name, borrowed from the description: its package and its own name, written
/// together only when a sentence is made, so that saying what broke a rule copies nothing first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named<'a> {
    pub package: &'a str,
    pub name: &'a str,
}

impl fmt::Display for Named<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.package.is_empty() { f.write_str(self.name) } else { write!(f, "{}.{}", self.package, self.name) }
    }
}

/// How a description breaks the rules. Its `Display` is the sentence both readers use. Bad-name
/// and streaming refusals borrow their names. A duplicate interface keeps one copy of the earlier
/// service's qualified name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broken<'a> {
    /// It does not decode as a `FileDescriptorSet`: the decoder's words.
    NotASet(String),
    /// A service's name does not turn into an interface name (`interface_of_service`).
    BadName(Named<'a>),
    /// A method streams from its caller: the service and the method.
    ClientStreaming(Named<'a>, &'a str),
    /// A service has two streaming methods: the service and both methods.
    TwoLogs(Named<'a>, &'a str, &'a str),
    /// Two services are the same interface: the earlier one's full name (as the reader made it),
    /// the later one, and the interface.
    SameInterface(String, Named<'a>, String),
}

impl Broken<'_> {
    /// About how many bytes the sentence takes, from the lengths of what it names, for a reader
    /// that charges what it builds before building it.
    pub fn sentence_len(&self) -> usize {
        let named = |n: &Named<'_>| n.package.len() + n.name.len() + 1;
        128 + match self {
            Broken::NotASet(why) => why.len(),
            Broken::BadName(service) => named(service),
            Broken::ClientStreaming(service, method) => named(service) + method.len(),
            Broken::TwoLogs(service, first, second) => named(service) + first.len() + second.len(),
            Broken::SameInterface(other, service, interface) => other.len() + named(service) + interface.len() * 2,
        }
    }
}

impl Broken<'_> {
    /// The sentence, made once in a buffer of the size it needs, so that writing a long name into
    /// it never grows it (and holds the old buffer and the new at once).
    pub fn sentence(&self) -> String {
        use std::fmt::Write as _;
        let mut sentence = String::with_capacity(self.sentence_len());
        let _ = write!(sentence, "{self}");
        sentence
    }
}

impl fmt::Display for Broken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Broken::NotASet(why) => write!(f, "the description is not a FileDescriptorSet: {why}"),
            Broken::BadName(service) => write!(f, "service {service} does not turn into a valid interface name"),
            Broken::ClientStreaming(service, method) => write!(f, "method {service}.{method} streams from its caller"),
            Broken::TwoLogs(service, first, second) => write!(f, "service {service} has two streaming methods, {first} and {second}: an interface has at most one log"),
            Broken::SameInterface(other, service, name) => write!(f, "services {other} and {service} are both the interface {name:?}"),
        }
    }
}

impl std::error::Error for Broken<'_> {}

/// Decode a description as a `FileDescriptorSet`, with prost's own decoder and its limit on
/// nesting.
pub fn decode(bytes: &[u8]) -> Result<FileDescriptorSet, Broken<'static>> {
    FileDescriptorSet::decode(bytes).map_err(|e| Broken::NotASet(e.to_string()))
}

/// A name with its package in front, if it has one.
pub fn qualified(package: &str, name: &str) -> String {
    if package.is_empty() { name.to_string() } else { format!("{package}.{name}") }
}

/// What a method is, by how it is declared: a server-streaming method is the log, a unary
/// method marked `NO_SIDE_EFFECTS` a question, and any other a command. Whether the method
/// follows the rules (no client streaming, one log) is `services`'s business.
pub fn kind(method: &MethodDescriptorProto) -> Kind {
    if method.server_streaming() {
        Kind::Log
    } else if method.options.as_ref().is_some_and(|options| options.idempotency_level() == IdempotencyLevel::NoSideEffects) {
        Kind::Question
    } else {
        Kind::Command
    }
}

/// One service that follows the rules, as `services` hands it over. Each method's kind is
/// `kind(method)`.
pub struct Service<'a> {
    /// Where its file is in the set, and the file.
    pub file_index: usize,
    pub file: &'a FileDescriptorProto,
    /// Where the service is in its file, and the service.
    pub service_index: usize,
    pub service: &'a ServiceDescriptorProto,
    /// The interface it stands for.
    pub interface: String,
}

/// What a reader of a description keeps as `services` walks it. The walk keeps nothing of its
/// own: whether an earlier service was the same interface is asked of what the reader has
/// kept, so that checking a description costs no more than keeping what is read from it.
pub trait Sink<'a> {
    /// The full name (package and name) of the service already kept as `interface`, if one
    /// was. Called once for each service, before `keep`.
    fn earlier(&self, interface: &str) -> Option<String>;
    /// A service that follows the rules, handed over as soon as it is checked.
    fn keep(&mut self, service: Service<'a>);
}

/// Walk every service of a description, in order, and check it against the rules: every
/// service's name turns into an interface name; no method streams from its caller; a service
/// has at most one streaming method (its log); and no two services are the same interface. Each
/// service that passes is handed to `sink` as soon as it is checked, so a reader builds what it
/// keeps in the same pass. The first service that breaks a rule stops the walk with why. For one
/// service the order is: its name, then its methods in order, then whether an earlier service
/// was the same interface. `Broken` borrows the names, and the reader makes the one sentence. A
/// duplicate interface names the earlier service as the reader kept it, with one copy of its
/// qualified name.
pub fn services<'a>(set: &'a FileDescriptorSet, sink: &mut impl Sink<'a>) -> Result<(), Broken<'a>> {
    for (file_index, file) in set.file.iter().enumerate() {
        for (service_index, service) in file.service.iter().enumerate() {
            let named = Named { package: file.package(), name: service.name() };
            let Some(interface) = interface_of_service(service.name()) else {
                return Err(Broken::BadName(named));
            };
            let mut log: Option<&str> = None;
            for method in &service.method {
                if method.client_streaming() {
                    return Err(Broken::ClientStreaming(named, method.name()));
                }
                if kind(method) == Kind::Log {
                    if let Some(first) = log {
                        return Err(Broken::TwoLogs(named, first, method.name()));
                    }
                    log = Some(method.name());
                }
            }
            if let Some(other) = sink.earlier(&interface) {
                return Err(Broken::SameInterface(other, named, interface));
            }
            sink.keep(Service { file_index, file, service_index, service, interface });
        }
    }
    Ok(())
}
