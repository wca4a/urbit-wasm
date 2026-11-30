//! Writes a TypeScript client for an agent from the description its module carries.
//!
//! A typed agent's module carries the description of the interfaces it serves: a
//! `FileDescriptorSet` in its custom section `ship.api.v1` (see `ship_proto::describe`). The
//! ship serves the same bytes at `GET /agents/<agent>/api`. From it this writes one
//! self-contained TypeScript file for the agent: a type for every message the interfaces reach,
//! and for every interface a function that makes an object with one function per command and
//! question, each a `POST` to the JSON door. The file imports nothing. It is handed the runtime
//! half (`clients/ts/ship.ts`, `RUNTIME_HALF` here) as a parameter, described by an interface it
//! declares itself.
//!
//! The description may come from a ship one does not trust, so nothing in it is trusted beyond
//! what is checked here. It first passes the checks the runtime makes at install, by the same
//! code (`ship_proto::describe`). Then every type a served interface reaches must resolve, every
//! name that becomes a TypeScript name must be a plain identifier that is not a reserved word
//! and does not collide with another, and nesting is bounded. Every other string from it (field
//! names, JSON names, enum names, method names, comments) is written only inside a string
//! literal, escaped, or inside a comment with anything that could end the comment or be a tag a
//! tool acts on changed.
//!
//! The work is bounded as well as the input. Everything built from the description whose size
//! depends on it (a name, a comment, a type, a doc line, an entry in a map or a list, a refusal's
//! words, the file itself) is charged to one budget (`MOST_TEXT_BYTES`) before it is built, at
//! the length it will have once escaped, on the way to a client and on the way to a refusal
//! alike. A qualified name for a refusal is made only when the refusal is returned. The index of
//! declarations borrows every name from the description. What breaks a rule is refused with a
//! message naming it. The same bytes in give the same bytes out.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Write as _};

use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::source_code_info::Location;
use prost_types::{DescriptorProto, EnumDescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MethodDescriptorProto};
use ship_proto::describe::{self as rules, Kind, SectionError};

/// The runtime half, written beside every generated file, so that the generator and the runtime
/// half it writes cannot be of different versions.
pub const RUNTIME_HALF: &str = include_str!("../../clients/ts/ship.ts");

/// The name the runtime half is written under, beside the generated file.
pub const RUNTIME_HALF_FILE: &str = "ship.ts";

/// The largest description read: the same bound the runtime holds `max_api_bytes` to.
pub const MOST_DESCRIPTION_BYTES: usize = rules::MOST_API_BYTES;

/// The largest module read whole to find its description in.
pub const MOST_MODULE_BYTES: usize = 64 << 20;

/// How deeply messages may be declared inside one another.
pub const MOST_NESTING: usize = 32;

/// The budget for everything the generator builds from a description: names, comments, types,
/// entries in its maps and lists, a refusal's words, and the file it writes, each charged before
/// it is built. The guestbook's client takes well under a tenth of it.
pub const MOST_TEXT_BYTES: usize = 8 << 20;

/// What every WebAssembly module starts with.
const WASM_MAGIC: &[u8] = b"\0asm";

/// What one entry of a map or a list the generator keeps is charged, beside the text it holds.
const ENTRY: usize = 64;

/// What one method or field is charged, beside the text it holds: the structure it is kept in.
const ITEM: usize = 256;

/// What a sentence of the generator's own is charged, beside the description's text in it.
const WORDS: usize = 256;

/// How much longer than its source text from the description can be once escaped, at most: a
/// control character becomes `\u000a`.
const ESCAPE: usize = 6;

/// Why a description was not made into a client: one sentence naming what breaks the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn refuse<T>(why: String) -> Result<T, Refused> {
    Err(Refused(why))
}

/// The description in what was read: a module's `ship.api.v1` section, when the input starts
/// with the WebAssembly magic, and otherwise the input itself, taken as the description's bytes.
pub fn description_of(input: &[u8]) -> Result<&[u8], Refused> {
    if !input.starts_with(WASM_MAGIC) {
        if input.len() > MOST_DESCRIPTION_BYTES {
            return refuse(format!("the description is {} bytes, and the generator reads at most {MOST_DESCRIPTION_BYTES}", input.len()));
        }
        return Ok(input);
    }
    if input.len() > MOST_MODULE_BYTES {
        return refuse(format!("the module is {} bytes, and the generator reads at most {MOST_MODULE_BYTES}", input.len()));
    }
    match rules::section(input, MOST_DESCRIPTION_BYTES) {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => refuse(format!("the module has no {} section: its agent does not describe its interfaces", rules::SECTION)),
        Err(SectionError::Unreadable(why)) => refuse(format!("the module cannot be read: {why}")),
        Err(SectionError::MoreThanOne) => refuse(format!("the module has more than one {} section", rules::SECTION)),
        Err(SectionError::TooLarge { bytes, limit }) => refuse(format!("its description is {bytes} bytes, and the generator reads at most {limit}")),
    }
}

/// An agent's name as the runtime takes it (`ship_proto::is_agent_name`, the one rule both
/// use): 1 to 64 bytes of small letters, digits and `-`, starting with a letter. It names the
/// file written and is the default agent called.
pub fn check_agent_name(name: &str) -> Result<(), Refused> {
    if ship_proto::is_agent_name(name) {
        Ok(())
    } else {
        refuse(format!("{name:?} is not an agent's name: 1 to 64 lower-case letters, digits and '-', starting with a letter"))
    }
}

/// The TypeScript for an agent, from its description: the whole file, as text. `agent` is the
/// agent's name, which the file is named after and which its functions call by default.
pub fn generate(description: &[u8], agent: &str) -> Result<String, Refused> {
    generate_within(description, agent, MOST_TEXT_BYTES)
}

/// `generate`, with a budget of `budget` bytes in place of `MOST_TEXT_BYTES` (for the tests).
pub fn generate_within(description: &[u8], agent: &str, budget: usize) -> Result<String, Refused> {
    check_agent_name(agent)?;
    if description.len() > MOST_DESCRIPTION_BYTES {
        return refuse(format!("the description is {} bytes, and the generator reads at most {MOST_DESCRIPTION_BYTES}", description.len()));
    }
    let mut budget = Budget { left: budget, limit: budget };
    let set = rules::decode(description).map_err(|e| Refused(e.sentence()))?;
    let mut found = Found { list: Vec::new(), by_interface: BTreeMap::new(), budget: &mut budget, over: None };
    let walked = rules::services(&set, &mut found);
    if let Some(over) = found.over.take() {
        return Err(over);
    }
    let list = std::mem::take(&mut found.list);
    if let Err(broken) = walked {
        budget.spend(broken.sentence_len())?;
        return Err(Refused(broken.sentence()));
    }
    if list.is_empty() {
        return refuse("the description serves no interface".into());
    }
    check_syntax(&set, &mut budget)?;
    let index = Index::new(&set, &mut budget)?;
    let comments = Comments::new(&set, &mut budget)?;
    let mut writer = Writer { index: &index, reached: BTreeSet::new(), queue: Vec::new(), map_values: HashMap::new(), comments, budget };

    // The interfaces, and what each method and log reaches.
    let mut interfaces = Vec::new();
    for service in &list {
        interfaces.push(writer.interface(service)?);
    }
    // Everything the interfaces reach, and everything that reaches.
    let mut fields: HashMap<usize, Vec<FieldOut>> = HashMap::new();
    while let Some(at) = writer.queue.pop() {
        let found = writer.message_fields(at)?;
        writer.budget.spend(ENTRY)?;
        fields.insert(at, found);
    }
    writer.finish(agent, interfaces, &fields)
}

/// The services the shared walk hands over, in order, and which interface each stands for. Each
/// is charged before it is kept; past the budget, nothing more is kept and the walk's end says so.
struct Found<'a, 'b> {
    list: Vec<rules::Service<'a>>,
    by_interface: BTreeMap<String, usize>,
    budget: &'b mut Budget,
    over: Option<Refused>,
}

impl<'a> rules::Sink<'a> for Found<'a, '_> {
    fn earlier(&self, interface: &str) -> Option<String> {
        self.by_interface.get(interface).map(|&at| rules::qualified(self.list[at].file.package(), self.list[at].service.name()))
    }

    fn keep(&mut self, service: rules::Service<'a>) {
        if self.over.is_some() {
            return;
        }
        if let Err(over) = self.budget.spend(ITEM + service.interface.len() * 2) {
            self.over = Some(over);
            return;
        }
        self.by_interface.insert(service.interface.clone(), self.list.len());
        self.list.push(service);
    }
}

/// Everything the generator builds from a description is charged here before it is built.
struct Budget {
    left: usize,
    limit: usize,
}

impl Budget {
    fn spend(&mut self, bytes: usize) -> Result<(), Refused> {
        match self.left.checked_sub(bytes) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => refuse(format!("writing this client would take more than {} bytes of text, the generator's budget", self.limit)),
        }
    }

    /// A refusal naming description text of `bytes` bytes in all: its words are charged first,
    /// at the most they can take once escaped, and made only then.
    fn refuse<T>(&mut self, bytes: usize, make: impl FnOnce() -> String) -> Result<T, Refused> {
        // Twice the escaped length: a name may be made, then made printable, before it is used.
        self.spend(bytes.saturating_mul(2 * ESCAPE).saturating_add(WORDS))?;
        Err(Refused(make()))
    }
}

/// Every application file must be proto3, as `ship-sdk-build` requires: the JSON the agent
/// reads and writes follows proto3's rules of presence.
fn check_syntax(set: &FileDescriptorSet, budget: &mut Budget) -> Result<(), Refused> {
    for file in &set.file {
        if !is_well_known_file(file) && file.syntax() != "proto3" {
            let syntax = if file.syntax().is_empty() { "proto2" } else { file.syntax() };
            return budget.refuse(file.name().len() + syntax.len(), || format!("file {} is {}: every application file must be syntax = \"proto3\"", ts_string(file.name()), printable(syntax)));
        }
    }
    Ok(())
}

fn is_well_known_file(file: &FileDescriptorProto) -> bool {
    file.package() == "google.protobuf" || file.package().starts_with("google.protobuf.")
}

/// A message or an enum, declared somewhere in the description. Its name is borrowed from the
/// description; its package and the messages it is declared in are found through `parent`, so
/// nothing is copied for it.
struct Decl<'a> {
    file: usize,
    /// The message it is declared in, if any.
    parent: Option<usize>,
    /// Where it is in its parent (or its file): the field of the parent's descriptor that holds
    /// it, and its place there. With the parents', where its comments are.
    slot: [i32; 2],
    name: &'a str,
    what: What<'a>,
}

#[derive(Clone, Copy)]
enum What<'a> {
    Message(&'a DescriptorProto),
    Enum(&'a EnumDescriptorProto),
}

/// Every message and enum of the description, in the order declared, and the tree of names
/// (package parts, then messages) a type name is resolved through. Each node of the tree is a
/// name borrowed from the description; a declaration is a node with a `Decl`. Every node and
/// every declaration is charged to the budget before it is added.
struct Index<'a> {
    /// Each file's package, borrowed.
    packages: Vec<&'a str>,
    decls: Vec<Decl<'a>>,
    /// For each node: the declaration it is, if it is one. Node 0 is the root.
    nodes: Vec<Option<usize>>,
    children: HashMap<(usize, &'a str), usize>,
}

impl<'a> Index<'a> {
    fn new(set: &'a FileDescriptorSet, budget: &mut Budget) -> Result<Index<'a>, Refused> {
        budget.spend(ENTRY * (set.file.len() + 1))?;
        let mut index = Index { packages: set.file.iter().map(|file| file.package()).collect(), decls: Vec::new(), nodes: vec![None], children: HashMap::new() };
        for (file_at, file) in set.file.iter().enumerate() {
            let mut node = 0;
            if !file.package().is_empty() {
                // Walking the package through the tree is work too, charged before the walk.
                budget.spend(file.package().len())?;
                for part in file.package().split('.') {
                    node = index.child(node, part, budget)?;
                }
            }
            for (i, message) in file.message_type.iter().enumerate() {
                index.message(file_at, node, None, [4, i as i32], message, 1, budget)?;
            }
            for (i, item) in file.enum_type.iter().enumerate() {
                index.add(file_at, node, None, [5, i as i32], item.name(), What::Enum(item), budget)?;
            }
        }
        Ok(index)
    }

    /// The node for `name` under `parent`, made (and charged) if it is not there.
    fn child(&mut self, parent: usize, name: &'a str, budget: &mut Budget) -> Result<usize, Refused> {
        if let Some(&node) = self.children.get(&(parent, name)) {
            return Ok(node);
        }
        budget.spend(ENTRY)?;
        let node = self.nodes.len();
        self.children.insert((parent, name), node);
        self.nodes.push(None);
        Ok(node)
    }

    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, file: usize, under: usize, parent: Option<usize>, slot: [i32; 2], name: &'a str, what: What<'a>, budget: &mut Budget) -> Result<usize, Refused> {
        let node = self.child(under, name, budget)?;
        budget.spend(ENTRY)?;
        let at = self.decls.len();
        self.decls.push(Decl { file, parent, slot, name, what });
        if self.nodes[node].replace(at).is_some() {
            return budget.refuse(self.full_len(at), || format!("the type {} is declared twice", printable(&self.full_name(at))));
        }
        Ok(node)
    }

    #[allow(clippy::too_many_arguments)]
    fn message(&mut self, file: usize, under: usize, parent: Option<usize>, slot: [i32; 2], message: &'a DescriptorProto, depth: usize, budget: &mut Budget) -> Result<(), Refused> {
        let node = self.add(file, under, parent, slot, message.name(), What::Message(message), budget)?;
        let at = self.decls.len() - 1;
        if depth > MOST_NESTING {
            return budget.refuse(self.full_len(at), || format!("the message {} is declared more than {MOST_NESTING} levels deep", printable(&self.full_name(at))));
        }
        for (i, nested) in message.nested_type.iter().enumerate() {
            self.message(file, node, Some(at), [3, i as i32], nested, depth + 1, budget)?;
        }
        for (i, item) in message.enum_type.iter().enumerate() {
            self.add(file, node, Some(at), [4, i as i32], item.name(), What::Enum(item), budget)?;
        }
        Ok(())
    }

    /// The declaration a type name (`.package.Outer.Inner`) names, if any.
    fn resolve(&self, type_name: &str) -> Option<usize> {
        let mut node = 0;
        for part in type_name.strip_prefix('.')?.split('.') {
            node = *self.children.get(&(node, part))?;
        }
        self.nodes[node]
    }

    /// The declarations from the outermost message to this one: at most `MOST_NESTING` + 1.
    fn chain(&self, at: usize) -> Vec<usize> {
        let mut chain = vec![at];
        while let Some(parent) = self.decls[*chain.last().expect("never empty")].parent {
            chain.push(parent);
        }
        chain.reverse();
        chain
    }

    /// Its names from the outermost message to its own (at most `MOST_NESTING` + 1, borrowed).
    fn names(&self, at: usize) -> Vec<&'a str> {
        self.chain(at).iter().map(|&decl| self.decls[decl].name).collect()
    }

    /// How long its full name is, worked out without making it.
    fn full_len(&self, at: usize) -> usize {
        self.packages[self.decls[at].file].len() + self.names(at).iter().map(|name| name.len() + 1).sum::<usize>()
    }

    /// Its full name, without the leading dot, made now: callers charge `full_len` first.
    fn full_name(&self, at: usize) -> String {
        let package = self.packages[self.decls[at].file];
        let mut full = String::with_capacity(self.full_len(at));
        full.push_str(package);
        for name in self.names(at) {
            if !full.is_empty() {
                full.push('.');
            }
            full.push_str(name);
        }
        full
    }

    /// Where its comments are, in its file's source code info (at most 2 × (`MOST_NESTING` + 1)).
    fn path(&self, at: usize) -> Vec<i32> {
        self.chain(at).iter().flat_map(|&decl| self.decls[decl].slot).collect()
    }
}

/// The comments of the description's files, by where they are. Each place is charged before it
/// is kept.
struct Comments<'a> {
    at: HashMap<(usize, &'a [i32]), &'a Location>,
}

impl<'a> Comments<'a> {
    fn new(set: &'a FileDescriptorSet, budget: &mut Budget) -> Result<Comments<'a>, Refused> {
        let mut at = HashMap::new();
        for (file, descriptor) in set.file.iter().enumerate() {
            for location in descriptor.source_code_info.iter().flat_map(|info| &info.location) {
                // The first location for a path is protoc's; a later one is not looked at.
                if let std::collections::hash_map::Entry::Vacant(entry) = at.entry((file, location.path.as_slice())) {
                    budget.spend(ENTRY)?;
                    entry.insert(location);
                }
            }
        }
        Ok(Comments { at })
    }
}

/// How a type is written: what the ship writes, and what it reads. A scalar's and a well-known
/// type's are borrowed text, so making one costs nothing; a message's or an enum's holds its
/// name, charged when it is made.
#[derive(Clone)]
struct Shape {
    output: Cow<'static, str>,
    input: Cow<'static, str>,
    /// Whether a field of this type has presence: a message is written only when set.
    message: bool,
    /// What to say of a field of this type.
    note: Option<&'static str>,
    /// A singular field of it is read with `null` as the field left out (google.protobuf.Value),
    /// so its input there leaves `null` out.
    field_input: Option<&'static str>,
    /// What to say of a value that is, or may hold, an ordinary JavaScript object read from outside.
    object: Object,
}

/// Whether a type's values are ordinary JavaScript objects, so that a key from outside the program
/// should be looked up with `Object.hasOwn`, and so what its doc says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Object {
    /// Not an object (or one with fixed fields): nothing to say.
    No,
    /// Always an object with keys of the description's or the ship's choosing: a map, or a
    /// google.protobuf.Struct.
    Dictionary,
    /// A JSON value (google.protobuf.Value or ListValue), which may hold objects.
    Json,
}

impl Object {
    /// The paragraph its doc says, for a value of it, or for each element of a list of it.
    fn note(self, each: bool) -> Option<&'static str> {
        match (self, each) {
            (Object::No, _) => None,
            (Object::Dictionary, false) => Some(OBJECT_NOTE),
            (Object::Dictionary, true) => Some(EACH_OBJECT_NOTE),
            (Object::Json, _) => Some(JSON_OBJECT_NOTE),
        }
    }
}

impl Shape {
    const fn fixed(output: &'static str, input: &'static str, message: bool, note: Option<&'static str>) -> Shape {
        Shape { output: Cow::Borrowed(output), input: Cow::Borrowed(input), message, note, field_input: None, object: Object::No }
    }

    const fn same(ty: &'static str, message: bool) -> Shape {
        Shape::fixed(ty, ty, message, None)
    }

    fn len(&self) -> usize {
        self.output.len() + self.input.len()
    }
}

const FLOAT_INPUT: &str = "number | \"NaN\" | \"Infinity\" | \"-Infinity\"";
const FLOAT_OUTPUT: &str = "number | null";
const FLOAT_NOTE: &str = "a number, which the ship writes as null for NaN and the infinities, and reads as \"NaN\", \"Infinity\" and \"-Infinity\" for them.";
const LONG_INPUT: &str = "string | bigint";
const LONG_NOTE: &str = "a 64-bit integer. The ship writes a 64-bit integer as a decimal string. The TypeScript client takes a decimal string or a bigint and sends a JSON string.";
const BYTES_NOTE: &str = "bytes, as base64 with padding (`bytesToBase64` and `base64ToBytes` in ship.ts).";
const KEYS_NOTE: &str = "The keys are numbers written as decimal strings (or `true` and `false`). Two spellings of one number, such as `1` and `01`, are one key to the ship, and one of the two values is lost.";
const NULL_PRESENCE_NOTE: &str = "The ship reads null as this field left out, so it cannot be set through JSON.";
const OBJECT_NOTE: &str = "This is an ordinary JavaScript object. When a key comes from outside the program, look it up with `Object.hasOwn`, because a name every object inherits, such as `toString`, otherwise reads as a function.";
const EACH_OBJECT_NOTE: &str = "Each is an ordinary JavaScript object. When a key comes from outside the program, look it up with `Object.hasOwn`, because a name every object inherits, such as `toString`, otherwise reads as a function.";
const JSON_OBJECT_NOTE: &str = "When a JSON value is an object, use `Object.hasOwn` before reading a key supplied from outside the program.";
const VALUE_NOTE: &str = "a google.protobuf.Value: a JSON value. As a field of its own the ship reads null as the field left out, so null is not taken there. For a `Value`, the SDK refuses integer literals outside the JavaScript safe-integer range when its JSON reader parses them as integers.";
/// A JSON value other than `null`: what a singular google.protobuf.Value field takes, since the
/// ship reads `null` there as the field left out.
const VALUE_FIELD_INPUT: &str = "boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue }";

/// The well-known types the SDK supplies, as the SDK's JSON code reads and writes them
/// (`pbjson-types` 0.9: a test checks each against it, and the kit's `WellKnown` through a
/// running agent). Any other type in `google.protobuf` is refused.
fn well_known(name: &str) -> Option<Shape> {
    let float = Shape::fixed(FLOAT_OUTPUT, FLOAT_INPUT, true, Some(FLOAT_NOTE));
    let long = Shape::fixed("string", LONG_INPUT, true, Some(LONG_NOTE));
    Some(match name {
        "Empty" => Shape::same("Record<string, never>", true),
        "Timestamp" => Shape::fixed("string", "string", true, Some("a google.protobuf.Timestamp: a date and time as RFC 3339 text, which the ship writes in UTC with the offset \"+00:00\".")),
        "Duration" => Shape::fixed("string", "string", true, Some("a google.protobuf.Duration: seconds as text ending in \"s\", such as \"1.500s\".")),
        "FieldMask" => Shape::fixed("{ paths?: readonly string[] }", "{ paths?: readonly string[] }", true, Some("a google.protobuf.FieldMask: an object whose `paths` the ship leaves out when there are none.")),
        "Any" => Shape::fixed("{ typeUrl?: string; value?: string }", "{ typeUrl?: string; value?: string }", true, Some("a google.protobuf.Any: its type URL and its bytes as base64, each left out when empty.")),
        "Struct" => Shape { object: Object::Dictionary, ..Shape::same("{ readonly [key: string]: JsonValue }", true) },
        "Value" => Shape { field_input: Some(VALUE_FIELD_INPUT), object: Object::Json, ..Shape::fixed("JsonValue", "JsonValue", true, Some(VALUE_NOTE)) },
        "ListValue" => Shape { object: Object::Json, ..Shape::same("readonly JsonValue[]", true) },
        "DoubleValue" | "FloatValue" => float,
        "Int64Value" | "UInt64Value" => long,
        "Int32Value" | "UInt32Value" => Shape::same("number", true),
        "BoolValue" => Shape::same("boolean", true),
        "StringValue" => Shape::same("string", true),
        "BytesValue" => Shape::fixed("string", "string", true, Some(BYTES_NOTE)),
        _ => return None,
    })
}

const WELL_KNOWN: &str = ".google.protobuf.";

/// One field of a message as written in TypeScript.
struct FieldOut {
    json: String,
    output: String,
    input: String,
    optional: bool,
    docs: Vec<String>,
}

struct Method {
    name: String,
    function: String,
    /// Why its function was given a trailing `_`, if it was (see `unimplicit`).
    renamed: Option<Rename>,
    kind: Kind,
    input: Shape,
    output: Shape,
    /// Whether its input is google.protobuf.Empty, so its function takes none.
    empty: bool,
    docs: Vec<String>,
}

struct Log {
    method: String,
    entry: Shape,
    state: Option<Shape>,
    docs: Vec<String>,
}

struct Interface {
    name: String,
    service: String,
    factory: String,
    renamed: Option<Rename>,
    /// The function for the interface's questions on another ship (`<interface>On`).
    asker: String,
    pascal: String,
    methods: Vec<Method>,
    log: Option<Log>,
    docs: Vec<String>,
}

/// Where a refusal about a method is: its service and its name, borrowed, written out only when
/// the refusal is made.
#[derive(Clone, Copy)]
struct Place<'a> {
    package: &'a str,
    service: &'a str,
    method: &'a str,
}

impl Place<'_> {
    fn len(&self) -> usize {
        self.package.len() + self.service.len() + self.method.len() + 2
    }

    fn words(&self) -> String {
        format!("method {}.{}", printable(&rules::qualified(self.package, self.service)), printable(self.method))
    }
}

struct Writer<'a> {
    index: &'a Index<'a>,
    /// The declarations reached, by their place in the index, so they are written in the order
    /// declared.
    reached: BTreeSet<usize>,
    /// Messages reached whose fields are still to be looked at.
    queue: Vec<usize>,
    /// The kind of each map's key and the shape of its value, by the place of its entry message:
    /// worked out once for the entry, however many fields use it (charged when kept).
    map_values: HashMap<usize, (Type, Shape)>,
    comments: Comments<'a>,
    budget: Budget,
}

impl<'a> Writer<'a> {
    /// The leading and trailing comments at a place, as lines, charged before they are copied (the
    /// text, and an entry for each line).
    fn comments_of(&mut self, file: usize, path: &[i32]) -> Result<Vec<String>, Refused> {
        let Some(location) = self.comments.at.get(&(file, path)).copied() else { return Ok(Vec::new()) };
        let (leading, trailing) = (location.leading_comments(), location.trailing_comments());
        let lines = leading.matches('\n').count() + trailing.matches('\n').count() + 3;
        self.budget.spend(leading.len() + trailing.len() + lines * ENTRY)?;
        let mut out = Vec::new();
        for text in [leading, trailing] {
            let text = text.trim_end();
            if text.trim().is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push(String::new());
            }
            for line in text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                out.push(line.strip_prefix(' ').unwrap_or(line).trim_end().to_string());
            }
        }
        Ok(out)
    }

    /// A line of the generator's own words for a doc comment, holding description text that takes
    /// `escaped` bytes as it is written there (`printable_len`); charged before it is made.
    fn line(&mut self, escaped: usize, make: impl FnOnce() -> String) -> Result<String, Refused> {
        // Twice: the line, and the copy a paragraph keeps of it.
        self.budget.spend(escaped.saturating_mul(2) + 2 * WORDS)?;
        Ok(make())
    }

    /// One interface: its methods and log, and what each reaches.
    fn interface(&mut self, service: &rules::Service<'a>) -> Result<Interface, Refused> {
        let (file_index, service_index) = (service.file_index, service.service_index);
        let (package, local) = (service.file.package(), service.service.name());
        self.budget.spend(package.len() + local.len() + 1 + service.interface.len() * 6 + ITEM)?;
        let full = rules::qualified(package, local);
        let mut methods = Vec::new();
        let mut log = None;
        let mut functions: BTreeMap<String, &str> = BTreeMap::new();
        let mut names: BTreeSet<&str> = BTreeSet::new();
        for (method_index, method) in service.service.method.iter().enumerate() {
            let name = method.name();
            self.budget.spend(ENTRY)?;
            if !names.insert(name) {
                return self.budget.refuse(full.len() + name.len(), || format!("service {} has two methods named {}", printable(&full), ts_string(name)));
            }
            let place = Place { package, service: local, method: name };
            let input = self.reach(place, "takes", method.input_type())?;
            let output = self.reach(place, "answers with", method.output_type())?;
            let docs = self.comments_of(file_index, &[6, service_index as i32, 2, method_index as i32])?;
            match rules::kind(method) {
                Kind::Log => {
                    self.budget.spend(name.len() + ITEM)?;
                    let state = (method.input_type() != ".google.protobuf.Empty").then_some(input);
                    log = Some(Log { method: name.to_string(), entry: output, state, docs });
                }
                kind => {
                    self.budget.spend(name.len() * 3 + 2 + ITEM + ENTRY)?;
                    let (function, renamed) = unimplicit(lower_first(name));
                    if let Some(other) = functions.insert(function.clone(), name) {
                        return self.budget.refuse(other.len() + name.len() + full.len() + function.len(), || {
                            format!("methods {} and {} of service {} both make the function {}: rename one", printable(other), printable(name), printable(&full), ts_string(&function))
                        });
                    }
                    methods.push(self.method(method, name, function, renamed, kind, input, output, docs));
                }
            }
        }
        // The object the interface's function gives holds the log's functions under `log`, so no
        // method's function may be named so beside a log.
        if let (Some(_), Some(method)) = (&log, functions.get("log")) {
            return self.budget.refuse(method.len() + full.len() + 3, || {
                format!("method {} of service {} makes the function \"log\", which is where the interface's log is read: rename it", printable(method), printable(&full))
            });
        }
        let (factory, renamed) = unimplicit(camel(&service.interface));
        self.budget.spend(service.interface.len() + 2 + ENTRY)?;
        let asker = camel(&service.interface) + "On";
        let docs = self.comments_of(file_index, &[6, service_index as i32])?;
        Ok(Interface { name: service.interface.clone(), service: full, factory, renamed, asker, pascal: pascal(&service.interface), methods, log, docs })
    }

    #[allow(clippy::too_many_arguments)]
    fn method(&self, method: &MethodDescriptorProto, name: &str, function: String, renamed: Option<Rename>, kind: Kind, input: Shape, output: Shape, docs: Vec<String>) -> Method {
        let empty = method.input_type() == ".google.protobuf.Empty";
        Method { name: name.to_string(), function, renamed, kind, input, output, empty, docs }
    }

    /// A message's or enum's TypeScript name, and why it was renamed if it was; charged before it
    /// is made. Its full name is made only for a refusal.
    fn name_of(&mut self, at: usize) -> Result<(String, Option<Rename>), Refused> {
        let names = self.index.names(at);
        let bytes: usize = names.iter().map(|name| name.len() + 1).sum();
        self.budget.spend(bytes + 1)?;
        let index = self.index;
        ts_name(&names, || index.full_name(at), &mut self.budget, index.full_len(at))
    }

    /// The declaration a type name names, if any. Walking the name through the index is work
    /// too, so its length is charged before the walk.
    fn resolve(&mut self, type_name: &str) -> Result<Option<usize>, Refused> {
        self.budget.spend(type_name.len())?;
        Ok(self.index.resolve(type_name))
    }

    /// The shape of a type named by a method, reaching it.
    fn reach(&mut self, place: Place<'_>, how: &str, type_name: &str) -> Result<Shape, Refused> {
        if let Some(name) = type_name.strip_prefix(WELL_KNOWN) {
            return match well_known(name) {
                Some(shape) => Ok(shape),
                None => self.budget.refuse(place.len() + type_name.len(), || format!("{} {how} {}, a well-known type the SDK does not supply", place.words(), printable(&type_name[1..]))),
            };
        }
        let Some(at) = self.resolve(type_name)? else {
            return self.budget.refuse(place.len() + type_name.len(), || format!("{} {how} {}, which the description does not declare", place.words(), printable(type_name.strip_prefix('.').unwrap_or(type_name))));
        };
        match self.index.decls[at].what {
            What::Message(message) if message.options.as_ref().and_then(|o| o.map_entry).unwrap_or(false) => {
                self.budget.refuse(place.len() + type_name.len(), || format!("{} {how} {}, which is the entry of a map", place.words(), printable(&type_name[1..])))
            }
            What::Message(_) => self.message_shape(at),
            What::Enum(_) => self.budget.refuse(place.len() + type_name.len(), || format!("{} {how} {}, which is an enum, not a message", place.words(), printable(&type_name[1..]))),
        }
    }

    fn message_shape(&mut self, at: usize) -> Result<Shape, Refused> {
        let (name, _) = self.name_of(at)?;
        if !self.reached.contains(&at) {
            self.budget.spend(ENTRY * 2)?;
            self.reached.insert(at);
            self.queue.push(at);
        }
        self.budget.spend(name.len() + 5)?;
        let input = format!("{name}Input");
        Ok(Shape { output: Cow::Owned(name), input: Cow::Owned(input), message: true, note: None, field_input: None, object: Object::No })
    }

    fn enum_shape(&mut self, at: usize) -> Result<Shape, Refused> {
        let (name, _) = self.name_of(at)?;
        if !self.reached.contains(&at) {
            self.budget.spend(ENTRY)?;
            self.reached.insert(at);
        }
        self.budget.spend(name.len() + 9)?;
        let input = format!("{name} | number");
        Ok(Shape { output: Cow::Owned(name), input: Cow::Owned(input), message: false, note: None, field_input: None, object: Object::No })
    }

    /// The shape of a field's type, reaching what it names, and for a map the kind of its key.
    /// `owner` is the message (or map entry) the field is in, named only in a refusal.
    fn field_shape(&mut self, owner: usize, field: &FieldDescriptorProto) -> Result<(Shape, Option<(Type, Shape)>), Refused> {
        let index = self.index;
        let what_len = index.full_len(owner) + field.name().len() + 1;
        let what = || format!("field {}.{}", printable(&index.full_name(owner)), printable(field.name()));
        let Ok(ty) = Type::try_from(field.r#type.unwrap_or_default()) else {
            return self.budget.refuse(what_len, || format!("{} has no type the generator knows", what()));
        };
        let shape = match ty {
            Type::Double | Type::Float => Shape::fixed(FLOAT_OUTPUT, FLOAT_INPUT, false, Some(FLOAT_NOTE)),
            Type::Int64 | Type::Sint64 | Type::Sfixed64 | Type::Uint64 | Type::Fixed64 => Shape::fixed("string", LONG_INPUT, false, Some(LONG_NOTE)),
            Type::Int32 | Type::Sint32 | Type::Sfixed32 | Type::Uint32 | Type::Fixed32 => Shape::same("number", false),
            Type::Bool => Shape::same("boolean", false),
            Type::String => Shape::same("string", false),
            Type::Bytes => Shape::fixed("string", "string", false, Some(BYTES_NOTE)),
            Type::Group => return self.budget.refuse(what_len, || format!("{} is a group, which proto3 does not have", what())),
            Type::Message | Type::Enum => {
                let type_name = field.type_name();
                let how_len = what_len + type_name.len();
                if type_name == ".google.protobuf.NullValue" && ty == Type::Enum {
                    return Ok((Shape::fixed("null", "null", false, Some("a google.protobuf.NullValue, which is always null.")), None));
                }
                if let Some(name) = type_name.strip_prefix(WELL_KNOWN) {
                    return match (ty, well_known(name)) {
                        (Type::Message, Some(shape)) => Ok((shape, None)),
                        _ => self.budget.refuse(how_len, || format!("{} is of type {}, a well-known type the SDK does not supply as a {}", what(), printable(&type_name[1..]), if ty == Type::Enum { "enum" } else { "message" })),
                    };
                }
                let Some(at) = self.resolve(type_name)? else {
                    return self.budget.refuse(how_len, || format!("{} is of type {}, which the description does not declare", what(), printable(type_name.strip_prefix('.').unwrap_or(type_name))));
                };
                match (ty, index.decls[at].what) {
                    (Type::Message, What::Message(entry)) if entry.options.as_ref().and_then(|o| o.map_entry).unwrap_or(false) => {
                        if field.label() != Label::Repeated {
                            return self.budget.refuse(how_len, || format!("{} is of type {}, the entry of a map, without being repeated", what(), printable(&type_name[1..])));
                        }
                        // Each field using the entry takes a copy of its value's shape, charged first.
                        if let Some(kept) = self.map_values.get(&at) {
                            self.budget.spend(kept.1.len() + ENTRY)?;
                            return Ok((Shape::same("", false), Some(kept.clone())));
                        }
                        let value = self.map_value(owner, field, at, entry)?;
                        self.budget.spend(value.1.len() * 2 + ENTRY * 2)?;
                        self.map_values.insert(at, value.clone());
                        return Ok((Shape::same("", false), Some(value)));
                    }
                    (Type::Message, What::Message(_)) => self.message_shape(at)?,
                    (Type::Enum, What::Enum(_)) => self.enum_shape(at)?,
                    _ => return self.budget.refuse(how_len, || format!("{} says it is {} and names {}, which is not", what(), if ty == Type::Enum { "an enum" } else { "a message" }, printable(&type_name[1..]))),
                }
            }
        };
        Ok((shape, None))
    }

    /// The kind of a map's key and the shape of its value, from its entry message `entry_at`: a
    /// key of a type a map can have, and a value that is not repeated (and so not itself a map).
    fn map_value(&mut self, owner: usize, field: &FieldDescriptorProto, entry_at: usize, entry: &DescriptorProto) -> Result<(Type, Shape), Refused> {
        let index = self.index;
        let what_len = index.full_len(owner) + field.name().len() + index.full_len(entry_at);
        let what = || format!("field {}.{}", printable(&index.full_name(owner)), printable(field.name()));
        let key = entry.field.iter().find(|field| field.number() == 1);
        let value = entry.field.iter().find(|field| field.number() == 2);
        let (Some(key), Some(value), 2) = (key, value, entry.field.len()) else {
            return self.budget.refuse(what_len, || format!("{} is a map whose entry {} does not have exactly a key (1) and a value (2)", what(), printable(&index.full_name(entry_at))));
        };
        let key_type = key.r#type.and_then(|t| Type::try_from(t).ok());
        let key_ok = matches!(
            key_type,
            Some(Type::Int64 | Type::Sint64 | Type::Sfixed64 | Type::Uint64 | Type::Fixed64 | Type::Int32 | Type::Sint32 | Type::Sfixed32 | Type::Uint32 | Type::Fixed32 | Type::Bool | Type::String)
        );
        if !key_ok || key.label() == Label::Repeated {
            return self.budget.refuse(what_len, || format!("{} is a map whose key is not an integer, a bool or a string", what()));
        }
        if value.label() == Label::Repeated {
            return self.budget.refuse(what_len, || format!("{} is a map whose value is repeated", what()));
        }
        // The value is not repeated, so it cannot itself be a map: a map's field is repeated.
        let (shape, _) = self.field_shape(entry_at, value)?;
        Ok((key_type.expect("the key's type was looked at"), shape))
    }

    /// Every field of a message reached, as written in TypeScript, reaching the types they name.
    fn message_fields(&mut self, at: usize) -> Result<Vec<FieldOut>, Refused> {
        let index = self.index;
        let What::Message(message) = index.decls[at].what else { unreachable!("only messages are queued") };
        let file = index.decls[at].file;
        let path = index.path(at);
        let name_len = index.full_len(at);
        let name = || printable(&index.full_name(at));
        let mut out = Vec::new();
        // Every spelling the agent reads a field under (its JSON name and its name as written),
        // with the place of the field it belongs to: a spelling is one field's only.
        let mut spellings: BTreeMap<String, usize> = BTreeMap::new();
        for (i, field) in message.field.iter().enumerate() {
            if field.name.is_none() {
                return self.budget.refuse(name_len, || format!("a field of message {} has no name", name()));
            }
            let what_len = name_len + field.name().len() + 1;
            let what = || format!("field {}.{}", name(), printable(field.name()));
            self.budget.spend(ITEM + field.name().len() * 2 + field.json_name().len() * 2 + ENTRY * 2)?;
            if field.label() == Label::Required {
                return self.budget.refuse(what_len, || format!("{} is required, which proto3 does not have", what()));
            }
            // The name the agent's JSON code reads and writes: the declared JSON name, or the one
            // pbjson-build makes when there is none.
            let json = match &field.json_name {
                Some(json) => json.clone(),
                None => heck::ToLowerCamelCase::to_lower_camel_case(field.name()),
            };
            for spelling in [json.as_str(), field.name()] {
                match spellings.get(spelling) {
                    Some(&other) if other != i => {
                        let other = message.field[other].name();
                        return self.budget.refuse(name_len * 2 + other.len() + field.name().len() + spelling.len(), || {
                            format!("fields {}.{} and {}.{} are both read under the name {}", name(), printable(other), name(), printable(field.name()), ts_string(spelling))
                        });
                    }
                    Some(_) => {}
                    None => {
                        spellings.insert(spelling.to_string(), i);
                    }
                }
            }
            if json == "__proto__" {
                return self.budget.refuse(what_len, || format!("{} is written in JSON as \"__proto__\", which would set an object's prototype instead of a field", what()));
            }
            self.budget.spend((path.len() + 2) * 4)?;
            let mut docs = self.comments_of(file, &[path.as_slice(), &[2, i as i32]].concat())?;
            let synthetic = field.proto3_optional();
            let oneof = match field.oneof_index {
                Some(group) if !synthetic => match message.oneof_decl.get(group as usize) {
                    Some(decl) => Some(decl.name()),
                    None => return self.budget.refuse(what_len, || format!("{} is in oneof {group}, which the message does not declare", what())),
                },
                _ => None,
            };
            let (shape, map) = self.field_shape(at, field)?;
            let repeated = field.label() == Label::Repeated;
            let optional = map.is_none() && !repeated && (synthetic || oneof.is_some() || shape.message);
            if optional && (CALLED_BY_ITSELF.contains(&json.as_str()) || INHERITED.contains(&json.as_str())) {
                return self.budget.refuse(what_len + json.len(), || {
                    format!("{} has presence and is written in JSON as {}, a property every object has, so a reply without it would seem to hold one", what(), printable(&json))
                });
            }
            let element_len = |ty: &str| if is_identifier(ty) { ty.len() } else { ty.len() + 2 };
            let (output, input, note, object) = match &map {
                Some((key, value)) => {
                    self.budget.spend(value.len() + 96)?;
                    let keys = if *key == Type::Bool { "\"true\" | \"false\"" } else { "string" };
                    let wrap = |ty: &str| if *key == Type::Bool { format!("Partial<Record<{keys}, {ty}>>") } else { format!("Record<{keys}, {ty}>") };
                    (wrap(&value.output), wrap(&value.input), value.note.map(|note| (Cow::Owned(format!("Each value is {note}")))), Object::Dictionary.note(false))
                }
                None if repeated => {
                    self.budget.spend(element_len(&shape.output) + element_len(&shape.input) + 32)?;
                    let note = shape.note.map(|note| Cow::Owned(format!("Each is {note}")));
                    (format!("readonly {}[]", element(&shape.output)), format!("readonly {}[]", element(&shape.input)), note, shape.object.note(true))
                }
                None => {
                    self.budget.spend(shape.len())?;
                    let input = shape.field_input.map_or_else(|| shape.input.to_string(), str::to_string);
                    (shape.output.to_string(), input, shape.note.map(|note| Cow::Owned(capitalized(note))), shape.object.note(false))
                }
            };
            self.budget.spend(512 + ENTRY * 6)?;
            let keyed = matches!(&map, Some((key, _)) if *key != Type::String);
            if let Some(note) = note {
                push_paragraph(&mut docs, &note);
            }
            if keyed {
                push_paragraph(&mut docs, KEYS_NOTE);
            }
            if let Some(object) = object {
                push_paragraph(&mut docs, object);
            }
            if let Some(group) = oneof {
                let line = self.line(printable_len(group), || format!("One of the group `{}`: at most one of its fields is set.", comment_name(group)))?;
                push_paragraph(&mut docs, &line);
            }
            if optional && shape.output == "null" {
                push_paragraph(&mut docs, NULL_PRESENCE_NOTE);
            }
            out.push(FieldOut { json, output, input, optional, docs });
        }
        Ok(out)
    }

    /// Text into the file, each part charged before it is added.
    fn put(&mut self, out: &mut String, parts: &[&str]) -> Result<(), Refused> {
        self.budget.spend(parts.iter().map(|part| part.len()).sum())?;
        for part in parts {
            out.push_str(part);
        }
        Ok(())
    }

    /// A string literal of description text, charged at its escaped length before it is made.
    fn literal(&mut self, text: &str) -> Result<String, Refused> {
        self.budget.spend(ts_string_len(text))?;
        Ok(ts_string(text))
    }

    /// A property's name: as it is when it is a plain identifier, or else a literal; charged.
    fn property(&mut self, name: &str) -> Result<String, Refused> {
        if is_identifier(name) {
            self.budget.spend(name.len())?;
            Ok(name.to_string())
        } else {
            self.literal(name)
        }
    }

    /// Doc lines into the file as a comment, charged at the length the comment will have.
    fn docs(&mut self, out: &mut String, depth: usize, lines: &[String]) -> Result<(), Refused> {
        // Twice: each line made safe, and the comment written from it.
        self.budget.spend(docs_len(depth, lines).saturating_mul(2))?;
        write_docs(out, depth, lines);
        Ok(())
    }

    /// The log's functions, under `log` on the object an interface's function gives: `entries`,
    /// `checkpoint` (not for a history) and `follow`, each one call of the runtime half.
    fn log_functions(&mut self, out: &mut String, interface: &Interface, stateful: bool, iface_literal: &str) -> Result<(), Refused> {
        let pascal = &interface.pascal;
        let line = self.line(interface.name.len(), || format!("The log of interface `{}` in JSON, rendered by the agent itself. Entries carry no signatures: a reader that checks them uses the protobuf routes.", interface.name))?;
        self.docs(out, 2, &[line])?;
        self.put(out, &["    log: {\n"])?;
        let trimmed = if stateful { LOG_TRIMMED_DOC } else { HISTORY_TRIMMED_DOC };
        self.budget.spend(LOG_ENTRIES_DOC.len() + trimmed.len() + 1)?;
        self.docs(out, 3, &[format!("{LOG_ENTRIES_DOC} {trimmed}")])?;
        self.put(out, &["      entries(options?: ShipLogOptions): Promise<ShipLogPage<", pascal, "Entry> | ShipTrimmed> {\n        return ship.logEntries(agent, ", iface_literal, ", options) as Promise<ShipLogPage<", pascal, "Entry> | ShipTrimmed>;\n      },\n"])?;
        if stateful {
            self.budget.spend(LOG_CHECKPOINT_DOC.len())?;
            self.docs(out, 3, &[LOG_CHECKPOINT_DOC.to_string()])?;
            self.put(out, &["      checkpoint(options?: CallOptions): Promise<ShipLogCheckpoint<", pascal, "State> | undefined> {\n        return ship.logCheckpoint(agent, ", iface_literal, ", options) as Promise<ShipLogCheckpoint<", pascal, "State> | undefined>;\n      },\n"])?;
        }
        let follow = if stateful { LOG_FOLLOW_DOC } else { HISTORY_FOLLOW_DOC };
        self.budget.spend(follow.len())?;
        self.docs(out, 3, &[follow.to_string()])?;
        self.put(out, &["      follow(options?: ShipFollowOptions): AsyncIterable<ShipLogStep<", pascal, "Entry, ", pascal, "State>> {\n        return ship.logFollow(agent, ", iface_literal, ", options) as AsyncIterable<ShipLogStep<", pascal, "Entry, ", pascal, "State>>;\n      },\n"])?;
        self.put(out, &["    },\n"])
    }

    /// The function for an interface's questions on another ship (`<interface>On`), holding only
    /// its questions, so that a command to another ship from a device does not type-check.
    fn asker_function(&mut self, out: &mut String, interface: &Interface, agent_literal: &str, iface_literal: &str) -> Result<(), Refused> {
        let line = self.line(interface.name.len() + printable_len(&interface.service), || {
            format!("The questions of interface `{}` (service `{}`), put to the agent on another ship as this ship's owner, through what `ship.at(otherShip)` gives. `agent` is the name the agent is installed under there.", interface.name, printable(&interface.service))
        })?;
        self.put(out, &["\n"])?;
        self.budget.spend(ASKER_DOC.len() + ENTRY)?;
        self.docs(out, 0, &[line, String::new(), ASKER_DOC.to_string()])?;
        self.put(out, &["export function ", &interface.asker, "(asker: ShipAsker, agent: string = ", agent_literal, ") {\n  return {\n"])?;
        for method in &interface.methods {
            if method.kind != Kind::Question {
                continue;
            }
            let line = self.line(printable_len(&method.name), || format!("A question (`{}`), put to the agent on the other ship: it only reads, and keeps nothing there. The client never sends it again by itself.", comment_name(&method.name)))?;
            let mut docs = vec![line];
            if let Some(why) = method.renamed {
                let line = self.line(method.function.len() * 3, || why.note(&method.function))?;
                docs.push(line);
            }
            self.budget.spend(3 * WORDS + 128)?;
            if method.empty {
                docs.push("Its input is google.protobuf.Empty, so it takes none, and `{}` is sent.".to_string());
            } else if let Some(note) = method.input.note {
                docs.push(format!("Its input is {note}"));
            }
            if let Some(note) = method.output.note {
                docs.push(format!("Its reply is {note}"));
            }
            if let Some(object) = method.output.object.note(false) {
                docs.push(object.to_string());
            }
            self.docs(out, 2, &docs)?;
            let property = self.property(&method.function)?;
            let method_literal = self.literal(&method.name)?;
            let output = &method.output.output;
            if method.empty {
                self.put(out, &["    ", &property, "(options?: ShipAskOptions): Promise<", output, "> {\n      return asker.ask(agent, ", iface_literal, ", ", &method_literal, ", {}, options) as Promise<", output, ">;\n    },\n"])?;
            } else {
                self.put(out, &["    ", &property, "(input: ", &method.input.input, ", options?: ShipAskOptions): Promise<", output, "> {\n      return asker.ask(agent, ", iface_literal, ", ", &method_literal, ", input, options) as Promise<", output, ">;\n    },\n"])?;
            }
        }
        self.put(out, &["  };\n}\n"])
    }

    /// The file, from what was gathered.
    fn finish(&mut self, agent: &str, mut interfaces: Vec<Interface>, fields: &HashMap<usize, Vec<FieldOut>>) -> Result<String, Refused> {
        // The names the file declares, each once.
        let mut types: BTreeMap<String, String> = BTreeMap::new();
        fn claim(types: &mut BTreeMap<String, String>, budget: &mut Budget, name: String, by: String) -> Result<(), Refused> {
            budget.spend(ENTRY)?;
            match types.get(&name) {
                Some(other) => budget.refuse(other.len() + by.len() + name.len(), || format!("{other} and {by} both make the TypeScript name {name}: rename one")),
                None => {
                    types.insert(name, by);
                    Ok(())
                }
            }
        }
        for own in OWN_TYPES {
            claim(&mut types, &mut self.budget, own.to_string(), format!("the generated {own}"))?;
        }
        // The list of what was reached is charged before it is made.
        self.budget.spend(self.reached.len() * ENTRY)?;
        let reached: Vec<usize> = self.reached.iter().copied().collect();
        let mut names: HashMap<usize, (String, Option<Rename>, String)> = HashMap::new();
        for &at in &reached {
            let (name, renamed) = self.name_of(at)?;
            let index = self.index;
            self.budget.spend(index.full_len(at) + printable_len_bound(index.full_len(at)) * 4 + name.len() * 3 + ENTRY * 3 + 64)?;
            let full = printable(&index.full_name(at));
            let message = matches!(index.decls[at].what, What::Message(_));
            let by = format!("{} {full}", if message { "message" } else { "enum" });
            claim(&mut types, &mut self.budget, name.clone(), by.clone())?;
            if message {
                claim(&mut types, &mut self.budget, format!("{name}Input"), format!("the input of {by}"))?;
            }
            names.insert(at, (name, renamed, full));
        }
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        values.insert(OWN_CONSTANT.into(), format!("the generated {OWN_CONSTANT}"));
        for interface in &interfaces {
            self.budget.spend(interface.name.len() * 6 + interface.pascal.len() * 2 + ENTRY * 3 + 64)?;
            if interface.log.is_some() {
                claim(&mut types, &mut self.budget, format!("{}Entry", interface.pascal), format!("the log of interface {}", interface.name))?;
                claim(&mut types, &mut self.budget, format!("{}State", interface.pascal), format!("the log of interface {}", interface.name))?;
            }
            if RESERVED.contains(&interface.factory.as_str()) || VALUE_RESERVED.contains(&interface.factory.as_str()) {
                return self.budget.refuse(interface.name.len() * 2, || format!("interface {} makes the function name {}, a reserved word in TypeScript", interface.name, interface.factory));
            }
            if let Some(other) = values.insert(interface.factory.clone(), format!("interface {}", interface.name)) {
                return self.budget.refuse(other.len() + interface.name.len() * 2, || format!("{other} and interface {} both make the function {}: rename one", interface.name, interface.factory));
            }
            // The function for its questions on another ship joins the names a file declares.
            if let Some(other) = values.insert(interface.asker.clone(), format!("the questions of interface {}", interface.name)) {
                return self.budget.refuse(other.len() + interface.name.len() * 2 + 32, || format!("{other} and the questions of interface {} both make the function {}: rename one", interface.name, interface.asker));
            }
        }

        let mut out = String::new();
        self.put(&mut out, &["// Generated by ship-client-gen from the description the agent's module carries (ship.api.v1),\n"])?;
        self.put(&mut out, &["// for the agent \"", agent, "\". Do not edit it: run the generator again. It imports nothing.\n"])?;
        self.put(&mut out, &["// Pass a `Ship` to a local interface factory and `ship.at(otherShip)` to its remote question\n// factory. The CLI copies ship.ts beside this file unless --no-runtime is set.\n\n"])?;
        self.put(&mut out, &[PREAMBLE])?;
        for &at in &reached {
            let (name, renamed, full) = names.remove(&at).expect("named above");
            let decl = &self.index.decls[at];
            let (file, what) = (decl.file, decl.what);
            let path = self.index.path(at);
            let mut docs = self.comments_of(file, &path)?;
            if let Some(Rename::Global) = renamed {
                let bare = &name[..name.len() - 1];
                let line = self.line(bare.len() * 3, || format!("Named `{name}`, not `{bare}`, since the file uses `{bare}` for the global of that name."))?;
                push_paragraph(&mut docs, &line);
            }
            self.put(&mut out, &["\n"])?;
            match what {
                What::Enum(item) => {
                    let line = self.line(full.len(), || format!("The enum `{full}`, by the name of each value. A field of it also takes the number."))?;
                    push_paragraph(&mut docs, &line);
                    self.docs(&mut out, 0, &docs)?;
                    // An alias is written by the first name declared for its number, and only that
                    // name is read.
                    let mut numbers = BTreeSet::new();
                    self.put(&mut out, &["export type ", &name, " = "])?;
                    let mut first = true;
                    for value in item.value.iter() {
                        self.budget.spend(ENTRY)?;
                        if !numbers.insert(value.number()) {
                            continue;
                        }
                        let literal = self.literal(value.name())?;
                        self.put(&mut out, &[if first { "" } else { " | " }, &literal])?;
                        first = false;
                    }
                    self.put(&mut out, &[if first { "never;\n" } else { ";\n" }])?;
                }
                What::Message(_) => {
                    let line = self.line(full.len(), || format!("The message `{full}`, as the ship writes it: a field without presence is always there, and one with presence only when it is set."))?;
                    push_paragraph(&mut docs, &line);
                    self.docs(&mut out, 0, &docs)?;
                    let fields = &fields[&at];
                    self.put(&mut out, &["export interface ", &name, " {\n"])?;
                    for field in fields {
                        self.docs(&mut out, 1, &field.docs)?;
                        let property = self.property(&field.json)?;
                        self.put(&mut out, &["  ", &property, if field.optional { "?" } else { "" }, ": ", &field.output, ";\n"])?;
                    }
                    self.put(&mut out, &["}\n\n"])?;
                    let line = self.line(full.len(), || format!("The message `{full}`, as the ship reads it: every field may be left out."))?;
                    self.docs(&mut out, 0, &[line])?;
                    self.put(&mut out, &["export interface ", &name, "Input {\n"])?;
                    for field in fields {
                        self.docs(&mut out, 1, &field.docs)?;
                        let property = self.property(&field.json)?;
                        self.put(&mut out, &["  ", &property, "?: ", &field.input, ";\n"])?;
                    }
                    self.put(&mut out, &["}\n"])?;
                }
            }
        }

        for interface in &mut interfaces {
            self.put(&mut out, &["\n"])?;
            if let Some(log) = &mut interface.log {
                // Each doc is taken, not copied: it is written once.
                let mut docs = std::mem::take(&mut log.docs);
                let line = self.line(interface.name.len() + printable_len(&log.method), || {
                    format!("The type of every entry in the log of interface `{}` (`{}`), whose functions are under `log` on the object the interface's function gives.", interface.name, comment_name(&log.method))
                })?;
                push_paragraph(&mut docs, &line);
                if let Some(object) = log.entry.object.note(false) {
                    self.budget.spend(WORDS)?;
                    push_paragraph(&mut docs, object);
                }
                self.docs(&mut out, 0, &docs)?;
                self.put(&mut out, &["export type ", &interface.pascal, "Entry = ", &log.entry.output, ";\n\n"])?;
                match &log.state {
                    Some(state) => {
                        let line = self.line(interface.name.len(), || format!("The state a checkpoint of the log of interface `{}` carries.", interface.name))?;
                        let mut docs = vec![line];
                        if let Some(object) = state.object.note(false) {
                            self.budget.spend(WORDS)?;
                            push_paragraph(&mut docs, object);
                        }
                        self.docs(&mut out, 0, &docs)?;
                        self.put(&mut out, &["export type ", &interface.pascal, "State = ", &state.output, ";\n"])?;
                    }
                    None => {
                        let line = self.line(0, || "This history declares no checkpoint state type. A checkpoint saved before conversion can remain.".to_string())?;
                        self.docs(&mut out, 0, &[line])?;
                        self.put(&mut out, &["export type ", &interface.pascal, "State = never;\n"])?;
                    }
                }
                self.put(&mut out, &["\n"])?;
            }
            let mut docs = std::mem::take(&mut interface.docs);
            let line = self.line(interface.name.len() + printable_len(&interface.service), || {
                format!("The interface `{}` (service `{}`), called as the ship's owner through the JSON door. `agent` is the name the agent is installed under.", interface.name, printable(&interface.service))
            })?;
            push_paragraph(&mut docs, &line);
            if let Some(why) = interface.renamed {
                let line = self.line(interface.factory.len() * 3, || why.note(&interface.factory))?;
                push_paragraph(&mut docs, &line);
            }
            self.docs(&mut out, 0, &docs)?;
            let agent_literal = self.literal(agent)?;
            let reader = if interface.log.is_some() { "ShipCaller & ShipLogReader" } else { "ShipCaller" };
            self.put(&mut out, &["export function ", &interface.factory, "(ship: ", reader, ", agent: string = ", &agent_literal, ") {\n  return {\n"])?;
            let iface_literal = self.literal(&interface.name)?;
            for method in &mut interface.methods {
                let mut docs = std::mem::take(&mut method.docs);
                let line = self.line(printable_len(&method.name), || match method.kind {
                    Kind::Command => format!("A command (`{}`): it may change the ship's state. Sent from a device it is not exactly-once: if the answer is lost on the way back, it may or may not have run. {NEVER_AGAIN}", comment_name(&method.name)),
                    _ => format!("A question (`{}`): it only reads, and keeps nothing.", comment_name(&method.name)),
                })?;
                push_paragraph(&mut docs, &line);
                if let Some(why) = method.renamed {
                    let line = self.line(method.function.len() * 3, || why.note(&method.function))?;
                    docs.push(line);
                }
                // Up to three lines of the generator's own: the input's, the reply's and the
                // reply's object note, the longest of each together under this.
                self.budget.spend(3 * WORDS + 128)?;
                if method.empty {
                    docs.push("Its input is google.protobuf.Empty, so it takes none, and `{}` is sent.".to_string());
                } else if let Some(note) = method.input.note {
                    docs.push(format!("Its input is {note}"));
                }
                if let Some(note) = method.output.note {
                    docs.push(format!("Its reply is {note}"));
                }
                if let Some(object) = method.output.object.note(false) {
                    docs.push(object.to_string());
                }
                self.docs(&mut out, 2, &docs)?;
                let property = self.property(&method.function)?;
                let method_literal = self.literal(&method.name)?;
                let output = &method.output.output;
                if method.empty {
                    self.put(&mut out, &["    ", &property, "(options?: CallOptions): Promise<", output, "> {\n      return ship.call(agent, ", &iface_literal, ", ", &method_literal, ", {}, options) as Promise<", output, ">;\n    },\n"])?;
                } else {
                    self.put(&mut out, &["    ", &property, "(input: ", &method.input.input, ", options?: CallOptions): Promise<", output, "> {\n      return ship.call(agent, ", &iface_literal, ", ", &method_literal, ", input, options) as Promise<", output, ">;\n    },\n"])?;
                }
            }
            if let Some(log) = &interface.log {
                self.log_functions(&mut out, interface, log.state.is_some(), &iface_literal)?;
            }
            self.put(&mut out, &["  };\n}\n"])?;
            self.asker_function(&mut out, interface, &agent_literal, &iface_literal)?;
        }

        self.put(&mut out, &["\n"])?;
        self.docs(&mut out, 0, &["The interfaces this file was made for, by name: each one's service, its methods with their kinds, and its log (null when it has none). For tools. Every key is written as a computed name, so that each is a property of its own whatever it is.".to_string()])?;
        self.put(&mut out, &["export const ", OWN_CONSTANT, " = {\n"])?;
        for interface in &interfaces {
            let name = self.literal(&interface.name)?;
            let service = self.literal(&interface.service)?;
            self.put(&mut out, &["  [", &name, "]: {\n    service: ", &service, ",\n    methods: {\n"])?;
            for method in &interface.methods {
                let literal = self.literal(&method.name)?;
                self.put(&mut out, &["      [", &literal, "]: ", if method.kind == Kind::Command { "\"command\"" } else { "\"question\"" }, ",\n"])?;
            }
            let log = match &interface.log {
                Some(log) => self.literal(&log.method)?,
                None => "null".to_string(),
            };
            self.put(&mut out, &["    },\n    log: ", &log, ",\n  },\n"])?;
        }
        self.put(&mut out, &["} as const;\n"])?;
        Ok(out)
    }
}

/// What a command's doc says of sending it again.
const NEVER_AGAIN: &str = "The client never sends a call again by itself. The `fetch` underneath may, in the cases its standard allows (an answer of 421 from something in front of the ship, for one); a ship itself never gives such an answer.";

/// The names the generated file declares for itself, apart from the messages'.
const OWN_TYPES: [&str; 13] = [
    "ShipCaller",
    "CallOptions",
    "JsonValue",
    "ShipLogReader",
    "ShipAsker",
    "ShipLogOptions",
    "ShipFollowOptions",
    "ShipAskOptions",
    "ShipLogEntry",
    "ShipLogPage",
    "ShipTrimmed",
    "ShipLogCheckpoint",
    "ShipLogStep",
];

/// The global type names the generated file uses. A message or enum named as one of them is
/// written with a trailing `_`, so that it does not hide the global.
const GLOBALS: [&str; 5] = ["Promise", "Record", "Partial", "AbortSignal", "AsyncIterable"];

/// What a log's `entries` says of itself.
const LOG_ENTRIES_DOC: &str = "The entries after `after` (from the first, by default), as many as `maxBytes` of them take on the ship (256 KiB by default, at most 1 MiB, and always at least one when there is one), waiting up to `waitSeconds` for there to be some (no wait by default). The requested growth wait is capped at one hour and at `max_wait`, which defaults to 30 seconds. Each is its value, rendered by the agent, or, when the agent could not render it, the bytes as stored, in base64, and why. The ship may give fewer, a prefix of those, when rendering them takes longer or comes to more JSON than it allows; ask again from the last `seq`. The ship samples the head after selecting the entries and before rendering them. More entries can arrive before the response.";

/// What a log's `entries` says of a trim, for a log with a checkpoint and for a history.
const LOG_TRIMMED_DOC: &str = "Resolves to `{ trimmed }` when the entries asked for are gone: read `checkpoint` and carry on from its `seq`.";
const HISTORY_TRIMMED_DOC: &str = "Resolves to `{ trimmed }` when the entries asked for are gone. A log maintained as a history from its creation has no checkpoint. Earlier trims and checkpoints can remain after an interface changes to a history. This generated history interface exposes no checkpoint function.";

/// What a log's `checkpoint` says of itself.
const LOG_CHECKPOINT_DOC: &str = "The log's newest checkpoint: the state as of entry `seq`, rendered by the agent (or the bytes as stored, in base64, and why, when it could not), or undefined when there is none.";

/// What a log's `follow` says of itself.
const LOG_FOLLOW_DOC: &str = "Every entry after `after`, as it comes: one step for each answer that holds entries, and `{ checkpoint }` when the entries asked for are gone (replace what you hold with its state and carry on from its `seq`). It asks again by itself, waiting up to `waitSeconds` (25 by default) each time; after no answer, or the log route's own 503, it waits 1 second, doubling to 30, or what Retry-After says, and asks again; after an empty answer that came back in less than a second it waits out the rest of a second, doubling while such answers keep coming. It never gives an entry twice and never skips one. It throws if a head goes back (the log went back to an earlier state), and if the reported checkpoint precedes a head this follower already saw. This can happen after compaction or after restoring a copy. Start again from a fresh checkpoint. It ends when its signal aborts, and throws on anything else.";

/// The same, for a history. Following a history can yield a checkpoint saved before conversion.
const HISTORY_FOLLOW_DOC: &str = "Following yields pages of entries. If the requested entries were trimmed before this log became a history, it can yield `{ checkpoint }` with the saved `seq`, `undecoded`, and `why`, then continue after that sequence. It asks again by itself, waiting up to `waitSeconds` (25 by default) each time; after no answer, or the log route's own 503, it waits 1 second, doubling to 30, or what Retry-After says, and asks again; after an empty answer that came back in less than a second it waits out the rest of a second, doubling while such answers keep coming. It never gives an entry twice and never skips one, and throws if the log went back to an earlier state (the ship was restored): start again from nothing then. It ends when its signal aborts, and throws on anything else. This interface exposes no checkpoint function.";

/// What the function for an interface's questions on another ship says of itself.
const ASKER_DOC: &str = "Only questions are here: from a device a command reaches another ship only through an agent on this ship. The other ship's agent reads the JSON itself; this ship does not know its description.";

/// The constant naming the interfaces. It starts with a capital, so no interface's function
/// (which starts with a small letter) can be it.
const OWN_CONSTANT: &str = "INTERFACES";

/// What comes before the messages in every generated file.
const PREAMBLE: &str = r#"/** What the generated functions need of the runtime half: a `Ship` from ship.ts has it. */
export interface ShipCaller {
  call(agent: string, iface: string, method: string, body: unknown, options?: CallOptions): Promise<unknown>;
}

/** What a call may be given beside its input: a signal that abandons it. There is no time limit of the client's own: pass a signal to give up. */
export interface CallOptions {
  readonly signal?: AbortSignal;
}

/**
 * A JSON value, as google.protobuf.Value, Struct and ListValue are written.
 *
 * When a JSON value is an object, use `Object.hasOwn` before reading a key supplied from outside the program.
 */
export type JsonValue = null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/** What the generated log functions need of the runtime half: a `Ship` from ship.ts has it. */
export interface ShipLogReader {
  logEntries(agent: string, iface: string, options?: ShipLogOptions): Promise<unknown>;
  logCheckpoint(agent: string, iface: string, options?: CallOptions): Promise<unknown>;
  logFollow(agent: string, iface: string, options?: ShipFollowOptions): AsyncIterable<unknown>;
}

/** What the generated functions for an agent on another ship need of the runtime half: what `ship.at(otherShip)` gives has it. */
export interface ShipAsker {
  ask(agent: string, iface: string, method: string, body: unknown, options?: ShipAskOptions): Promise<unknown>;
}

/** What a log's entries are read with. `after` is an entry's number, a decimal string or a bigint. */
export interface ShipLogOptions {
  readonly after?: string | bigint;
  readonly maxBytes?: number;
  readonly waitSeconds?: number;
  readonly signal?: AbortSignal;
}

/** What a log is followed with. `after` is an entry's number, a decimal string or a bigint. */
export interface ShipFollowOptions {
  readonly after?: string | bigint;
  readonly waitSeconds?: number;
  readonly signal?: AbortSignal;
}

/** What a question to another ship may be given beside its input: how long, in whole seconds, it is given (10 by default), and a signal that abandons it. */
export interface ShipAskOptions {
  readonly withinSeconds?: number;
  readonly signal?: AbortSignal;
}

/** One entry of a log: its value, rendered by the agent, or the bytes as stored, in base64, and why the agent could not render them. `seq` is the entry's number, a decimal string. */
export type ShipLogEntry<E> = { readonly seq: string; readonly value: E } | { readonly seq: string; readonly undecoded: string; readonly why: string };

/** Entries of a log. The ship samples the head after selecting the entries and before rendering them. More entries can arrive before the response. `hash` is base64 and `seq` is `"0"` for an empty log. */
export interface ShipLogPage<E> {
  readonly entries: readonly ShipLogEntry<E>[];
  readonly head: { readonly seq: string; readonly hash: string };
}

/** The entries asked for are gone: the log now starts after entry `trimmed`. */
export interface ShipTrimmed {
  readonly trimmed: string;
}

/** A checkpoint: the state as of entry `seq`, rendered by the agent, or the bytes as stored, in base64, and why the agent could not render them. */
export type ShipLogCheckpoint<S> = { readonly seq: string; readonly state: S } | { readonly seq: string; readonly undecoded: string; readonly why: string };

/** What following a log gives: entries, or the checkpoint to carry on from when the entries asked for are gone. */
export type ShipLogStep<E, S> = ShipLogPage<E> | { readonly checkpoint: ShipLogCheckpoint<S> };
"#;

/// Names JavaScript calls by itself on an object it is handed: `then` when it is awaited,
/// `toJSON` when it is written as JSON, `toString`, `toLocaleString` and `valueOf` when it is
/// made a string or a number. A generated function so named would be called without anyone
/// calling it, so it is given a trailing `_`.
const CALLED_BY_ITSELF: [&str; 5] = ["then", "toJSON", "toString", "toLocaleString", "valueOf"];

/// Names every object inherits. A generated function so named would hide the inherited one, so
/// it is given a trailing `_` too.
const INHERITED: [&str; 9] = ["constructor", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "__proto__", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"];

/// Why a name was given a trailing `_`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rename {
    /// JavaScript calls a function of that name by itself.
    CalledByItself,
    /// Every object inherits a property of that name.
    Inherited,
    /// It is a global type the file uses.
    Global,
}

impl Rename {
    /// The doc line saying why `name` (with its `_`) is not the bare name.
    fn note(self, name: &str) -> String {
        let bare = &name[..name.len() - 1];
        match self {
            Rename::CalledByItself => format!("Named `{name}`, not `{bare}`, since JavaScript calls a function named `{bare}` by itself."),
            Rename::Inherited => format!("Named `{name}`, not `{bare}`, since every object inherits a property named `{bare}`."),
            Rename::Global => format!("Named `{name}`, not `{bare}`, since the file uses `{bare}` for the global of that name."),
        }
    }
}

/// A function's name with a trailing `_` when JavaScript would call it by itself or every
/// object has it, and why.
fn unimplicit(name: String) -> (String, Option<Rename>) {
    if CALLED_BY_ITSELF.contains(&name.as_str()) {
        (name + "_", Some(Rename::CalledByItself))
    } else if INHERITED.contains(&name.as_str()) {
        (name + "_", Some(Rename::Inherited))
    } else {
        (name, None)
    }
}

/// Words that cannot name a type or a function: JavaScript's reserved words, those of strict
/// mode, and TypeScript's own type names and contextual words.
const RESERVED: &[&str] = &[
    "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for", "function", "if", "import", "in", "instanceof", "new", "null", "return", "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void", "while", "with", "implements", "interface", "let", "package", "private", "protected", "public", "static", "yield", "await", "any", "unknown", "never", "number", "string", "boolean", "symbol", "bigint", "object", "undefined", "as", "asserts", "async", "declare", "get", "set", "infer", "intrinsic", "is", "keyof", "module", "namespace", "out", "readonly", "require", "type", "unique", "from", "global", "of", "satisfies", "accessor", "using", "abstract", "constructor", "override",
];

/// Names a function in a module may not take, or should not shadow.
const VALUE_RESERVED: &[&str] = &["arguments", "eval", "NaN", "Infinity", "globalThis"];

/// Whether a name is a plain identifier: an ASCII letter or `_`, then letters, digits and `_`.
fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_') && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The TypeScript name of a message or enum: its name, after the names of the messages it is
/// declared in, joined by `_` (`Outer_Inner`), with a trailing `_` when that is a global the
/// file uses (and so `Rename::Global`). Each part must be a plain identifier, and the whole not
/// a reserved word. Its full name (`full_len` bytes) is made only for a refusal.
fn ts_name(names: &[&str], full: impl FnOnce() -> String, budget: &mut Budget, full_len: usize) -> Result<(String, Option<Rename>), Refused> {
    if let Some(bad) = names.iter().find(|part| !is_identifier(part)) {
        return budget.refuse(full_len + bad.len(), || format!("the type {} has the name {}, which is not a plain identifier", printable(&full()), ts_string(bad)));
    }
    let name = names.join("_");
    if RESERVED.contains(&name.as_str()) {
        return budget.refuse(full_len + name.len(), || format!("the type {} makes the TypeScript name {name}, a reserved word", printable(&full())));
    }
    Ok(if GLOBALS.contains(&name.as_str()) { (name + "_", Some(Rename::Global)) } else { (name, None) })
}

/// A method's name with its first letter made small (`Sign` is `sign`).
fn lower_first(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// An interface's name in lowerCamelCase: `group-chat` is `groupChat`.
fn camel(interface: &str) -> String {
    let mut out = String::new();
    for (i, word) in interface.split('-').enumerate() {
        if i == 0 {
            out.push_str(word);
        } else {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                out.push_str(chars.as_str());
            }
        }
    }
    out
}

/// An interface's name in UpperCamelCase: `group-chat` is `GroupChat`.
fn pascal(interface: &str) -> String {
    capitalized(&camel(interface))
}

/// Text with its first letter made a capital.
fn capitalized(note: &str) -> String {
    let mut chars = note.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// An array's element type, in parentheses unless it is a plain name, so that `[]` after it
/// applies to the whole (`readonly (readonly JsonValue[])[]`, `readonly (number | null)[]`).
fn element(ty: &str) -> String {
    if is_identifier(ty) { ty.to_string() } else { format!("({ty})") }
}

/// A TypeScript string literal holding `text` exactly, in double quotes, written in printable
/// ASCII: a quote and a backslash escaped, and every other character outside printable ASCII
/// as `\uXXXX` (two for a character past `￿`). So nothing in it can end the literal, start
/// a template, or be shown other than it is.
pub fn ts_string(text: &str) -> String {
    let mut out = String::with_capacity(ts_string_len(text));
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

/// How long `ts_string(text)` is, worked out without making it.
fn ts_string_len(text: &str) -> usize {
    2 + text.chars().map(|c| match c {
        '"' | '\\' => 2,
        ' '..='~' => 1,
        _ => 6 * c.len_utf16(),
    }).sum::<usize>()
}

/// How many hexadecimal digits `{:x}` writes for a number.
fn hex_digits(n: u32) -> usize {
    (((32 - n.leading_zeros()) as usize).div_ceil(4)).max(1)
}

/// How long `printable(text)` is, worked out without making it.
fn printable_len(text: &str) -> usize {
    text.chars().map(|c| if (' '..='~').contains(&c) { 1 } else { 4 + hex_digits(c as u32) }).sum()
}

/// The most `printable` can make of `bytes` bytes: a one-byte character that is not printable
/// becomes `\u{N}` or `\u{NN}`, at most six bytes, and a longer character no more for each of its bytes.
fn printable_len_bound(bytes: usize) -> usize {
    bytes.saturating_mul(ESCAPE)
}

/// Text from the description, made safe to show in a message or a comment: printable ASCII
/// kept, and every other character written as `\u{...}`.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        }
    }
    out
}

/// A name for a comment, inside backticks: printable, with no backtick in it.
fn comment_name(name: &str) -> String {
    printable(name).replace('`', "'")
}

/// Add a paragraph to doc lines, after a blank line when there are lines already.
fn push_paragraph(docs: &mut Vec<String>, paragraph: &str) {
    if !docs.is_empty() {
        docs.push(String::new());
    }
    docs.push(paragraph.to_string());
}

/// Characters that are never written into a comment as they are: control characters, and
/// those that change how text around them is shown or that end a line in JavaScript.
fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// One line of a comment, made safe: no `*/` (written `*\/`); no tag a compiler or its tools act
/// on (every `@` not already followed by white space or the end of the line is written `@ `,
/// whatever follows it, so `@internal`, `@ts-expect-error`, `@deprecated`, `@\u0064eprecated` and
/// `a@b.example` hold no tag); and each hidden character written as `\u{...}`.
fn comment_line(line: &str) -> String {
    let mut out = String::with_capacity(comment_line_len(line));
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if hidden(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
            continue;
        }
        out.push(c);
        if c == '@' && spaced_after_at(chars.peek()) {
            out.push(' ');
        }
        if c == '*' && chars.peek() == Some(&'/') {
            out.push('\\');
        }
    }
    out
}

/// Whether an `@` followed by `next` (`None` at the end of the line) is written with a space after
/// it: always, unless white space already follows it. A hidden character is written as an escape,
/// not as itself, so it is not white space here.
fn spaced_after_at(next: Option<&char>) -> bool {
    next.is_some_and(|&next| !next.is_whitespace() || hidden(next))
}

/// How long `comment_line(line)` is, worked out without making it.
fn comment_line_len(line: &str) -> usize {
    let mut len = 0;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if hidden(c) {
            len += 4 + hex_digits(c as u32);
            continue;
        }
        len += c.len_utf8();
        if (c == '@' && spaced_after_at(chars.peek())) || (c == '*' && chars.peek() == Some(&'/')) {
            len += 1;
        }
    }
    len
}

/// How long `write_docs(depth, lines)` is, worked out without making it.
fn docs_len(depth: usize, lines: &[String]) -> usize {
    let indent = 2 * depth;
    match lines {
        [] => 0,
        [line] => indent + 4 + comment_line_len(line) + 4,
        lines => indent + 4 + lines.iter().map(|line| indent + 2 + if line.is_empty() { 1 } else { 1 + comment_line_len(line) + 1 }).sum::<usize>() + indent + 4,
    }
}

/// Doc lines as a `/** ... */` comment, at an indent of two spaces a level.
fn write_docs(out: &mut String, depth: usize, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let indent = "  ".repeat(depth);
    if lines.len() == 1 {
        let _ = writeln!(out, "{indent}/** {} */", comment_line(&lines[0]));
        return;
    }
    let _ = writeln!(out, "{indent}/**");
    for line in lines {
        let line = comment_line(line);
        if line.is_empty() {
            let _ = writeln!(out, "{indent} *");
        } else {
            let _ = writeln!(out, "{indent} * {line}");
        }
    }
    let _ = writeln!(out, "{indent} */");
}

#[cfg(test)]
mod tests;
