//! The generator over descriptions made by hand: what it writes for each kind of field, and
//! every refusal, with its message. The real agents' descriptions are in `tests/examples.rs`.

use prost::Message as _;
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::source_code_info::Location;
use prost_types::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions, MethodDescriptorProto, MethodOptions, OneofDescriptorProto,
    ServiceDescriptorProto, SourceCodeInfo,
};

use super::*;

fn field(name: &str, number: i32, ty: Type, type_name: Option<&str>) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(Label::Optional as i32),
        r#type: Some(ty as i32),
        type_name: type_name.map(str::to_string),
        json_name: Some(heck::ToLowerCamelCase::to_lower_camel_case(name)),
        ..Default::default()
    }
}

fn repeated(mut field: FieldDescriptorProto) -> FieldDescriptorProto {
    field.label = Some(Label::Repeated as i32);
    field
}

fn message(name: &str, fields: Vec<FieldDescriptorProto>) -> DescriptorProto {
    DescriptorProto { name: Some(name.into()), field: fields, ..Default::default() }
}

fn map_entry(name: &str, key: Type, value: FieldDescriptorProto) -> DescriptorProto {
    DescriptorProto { options: Some(MessageOptions { map_entry: Some(true), ..Default::default() }), ..message(name, vec![field("key", 1, key, None), value]) }
}

fn method(name: &str, input: &str, output: &str) -> MethodDescriptorProto {
    MethodDescriptorProto { name: Some(name.into()), input_type: Some(input.into()), output_type: Some(output.into()), ..Default::default() }
}

fn question(name: &str, input: &str, output: &str) -> MethodDescriptorProto {
    MethodDescriptorProto { options: Some(MethodOptions { idempotency_level: Some(prost_types::method_options::IdempotencyLevel::NoSideEffects as i32), ..Default::default() }), ..method(name, input, output) }
}

fn log(name: &str, state: &str, entry: &str) -> MethodDescriptorProto {
    MethodDescriptorProto { server_streaming: Some(true), ..method(name, state, entry) }
}

fn service(name: &str, methods: Vec<MethodDescriptorProto>) -> ServiceDescriptorProto {
    ServiceDescriptorProto { name: Some(name.into()), method: methods, ..Default::default() }
}

fn file(name: &str, package: &str, messages: Vec<DescriptorProto>, services: Vec<ServiceDescriptorProto>) -> FileDescriptorProto {
    FileDescriptorProto { name: Some(name.into()), package: Some(package.into()), syntax: Some("proto3".into()), message_type: messages, service: services, ..Default::default() }
}

fn bytes(files: Vec<FileDescriptorProto>) -> Vec<u8> {
    FileDescriptorSet { file: files }.encode_to_vec()
}

/// A description that works: `Demo` with a command `Do(Req) returns (Rep)`, plus the messages
/// given.
fn demo(mut messages: Vec<DescriptorProto>, methods: Vec<MethodDescriptorProto>) -> Vec<u8> {
    messages.insert(0, message("Req", vec![field("name", 1, Type::String, None)]));
    messages.insert(1, message("Rep", vec![field("n", 1, Type::Uint64, None)]));
    let mut all = vec![method("Do", ".demo.Req", ".demo.Rep")];
    all.extend(methods);
    bytes(vec![file("demo.proto", "demo", messages, vec![service("Demo", all)])])
}

/// The message a description is refused with.
fn refused(description: &[u8]) -> String {
    match generate(description, "demo") {
        Err(Refused(why)) => why,
        Ok(text) => panic!("expected a refusal, got:\n{text}"),
    }
}

fn generated(description: &[u8]) -> String {
    generate(description, "demo").unwrap_or_else(|Refused(why)| panic!("refused: {why}"))
}

#[test]
fn a_simple_description_makes_types_and_a_function_for_each_method() {
    let text = generated(&demo(vec![], vec![question("Look", ".demo.Req", ".demo.Req")]));
    assert!(text.contains("export interface Req {\n  name: string;\n}"), "{text}");
    assert!(text.contains("export interface ReqInput {\n  name?: string;\n}"), "{text}");
    assert!(text.contains("export interface Rep {\n"), "{text}");
    assert!(text.contains("  n: string;\n"), "{text}");
    assert!(text.contains("  n?: string | bigint;\n"), "{text}");
    assert!(text.contains("export function demo(ship: ShipCaller, agent: string = \"demo\") {"), "{text}");
    assert!(text.contains("    do(input: ReqInput, options?: CallOptions): Promise<Rep> {\n      return ship.call(agent, \"demo\", \"Do\", input, options) as Promise<Rep>;"), "{text}");
    assert!(text.contains("    look(input: ReqInput, options?: CallOptions): Promise<Req> {"), "{text}");
    assert!(text.contains("[\"Do\"]: \"command\",") && text.contains("[\"Look\"]: \"question\","), "{text}");
    assert!(text.contains("A command (`Do`)") && text.contains("not exactly-once"), "{text}");
    assert!(text.is_ascii());
}

#[test]
fn every_kind_of_field_is_written_as_the_json_mapping_has_it() {
    let mut oneof_a = field("a", 9, Type::String, None);
    oneof_a.oneof_index = Some(0);
    let mut oneof_b = field("b", 10, Type::Int32, None);
    oneof_b.oneof_index = Some(0);
    let mut optional = field("maybe", 11, Type::Int32, None);
    optional.proto3_optional = Some(true);
    optional.oneof_index = Some(1);
    let mut declared = field("odd", 12, Type::String, None);
    declared.json_name = Some("::pbjson::alias".into());
    let mut no_json = field("snake_case_name", 13, Type::Bool, None);
    no_json.json_name = None;
    let all = DescriptorProto {
        name: Some("All".into()),
        field: vec![
            field("d", 1, Type::Double, None),
            field("f", 2, Type::Float, None),
            field("s64", 3, Type::Sint64, None),
            field("u32", 4, Type::Fixed32, None),
            field("by", 5, Type::Bytes, None),
            field("e", 6, Type::Enum, Some(".demo.Color")),
            repeated(field("m", 7, Type::Message, Some(".demo.All.MEntry"))),
            repeated(field("list", 8, Type::Double, None)),
            oneof_a,
            oneof_b,
            optional,
            declared,
            no_json,
            field("at", 14, Type::Message, Some(".google.protobuf.Timestamp")),
            field("nothing", 15, Type::Enum, Some(".google.protobuf.NullValue")),
            field("child", 16, Type::Message, Some(".demo.All")),
        ],
        nested_type: vec![map_entry("MEntry", Type::String, field("value", 2, Type::Enum, Some(".demo.Color")))],
        oneof_decl: vec![OneofDescriptorProto { name: Some("pick".into()), ..Default::default() }, OneofDescriptorProto { name: Some("_maybe".into()), ..Default::default() }],
        ..Default::default()
    };
    let color = EnumDescriptorProto {
        name: Some("Color".into()),
        value: vec![
            EnumValueDescriptorProto { name: Some("RED".into()), number: Some(0), ..Default::default() },
            EnumValueDescriptorProto { name: Some("CRIMSON".into()), number: Some(0), ..Default::default() },
            EnumValueDescriptorProto { name: Some("BLUE".into()), number: Some(1), ..Default::default() },
        ],
        ..Default::default()
    };
    let mut demo_file = file("demo.proto", "demo", vec![message("Req", vec![]), all], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.All")])]);
    demo_file.enum_type.push(color);
    let text = generated(&bytes(vec![demo_file]));
    let output = text.split("export interface All {").nth(1).unwrap().split("\n}").next().unwrap();
    let input = text.split("export interface AllInput {").nth(1).unwrap().split("\n}").next().unwrap();
    for (line, out, inp) in [
        ("d", "number | null", "number | \"NaN\" | \"Infinity\" | \"-Infinity\""),
        ("f", "number | null", "number | \"NaN\" | \"Infinity\" | \"-Infinity\""),
        ("s64", "string", "string | bigint"),
        ("u32", "number", "number"),
        ("by", "string", "string"),
        ("e", "Color", "Color | number"),
        ("m", "Record<string, Color>", "Record<string, Color | number>"),
        ("list", "readonly (number | null)[]", "readonly (number | \"NaN\" | \"Infinity\" | \"-Infinity\")[]"),
        ("\"::pbjson::alias\"", "string", "string"),
        ("snakeCaseName", "boolean", "boolean"),
        ("nothing", "null", "null"),
    ] {
        assert!(output.contains(&format!("\n  {line}: {out};")), "{line} in {output}");
        assert!(input.contains(&format!("\n  {line}?: {inp};")), "{line} in {input}");
    }
    // Fields with presence are optional on the way out too.
    for (line, out) in [("a", "string"), ("b", "number"), ("maybe", "number"), ("at", "string"), ("child", "All")] {
        assert!(output.contains(&format!("\n  {line}?: {out};")), "{line} in {output}");
    }
    assert!(input.contains("\n  child?: AllInput;"), "{input}");
    assert!(output.contains("One of the group `pick`"), "{output}");
    assert!(!output.contains("group `_maybe`"), "{output}");
    // The first name declared for a number, and only that one.
    assert!(text.contains("export type Color = \"RED\" | \"BLUE\";"), "{text}");
    // A map's entry is not a type of its own.
    assert!(!text.contains("MEntry"), "{text}");
}

#[test]
fn well_known_types_are_written_as_the_sdk_writes_them() {
    let names = ["Empty", "Timestamp", "Duration", "FieldMask", "Any", "Struct", "Value", "ListValue", "DoubleValue", "FloatValue", "Int64Value", "UInt64Value", "Int32Value", "UInt32Value", "BoolValue", "StringValue", "BytesValue"];
    let fields: Vec<FieldDescriptorProto> = names.iter().enumerate().map(|(i, name)| field(&name.to_lowercase(), i as i32 + 1, Type::Message, Some(&format!(".google.protobuf.{name}")))).collect();
    let text = generated(&demo(vec![message("Wk", fields)], vec![method("Wk", ".google.protobuf.Timestamp", ".demo.Wk"), method("Flag", ".google.protobuf.BoolValue", ".google.protobuf.Empty")]));
    let output = text.split("export interface Wk {").nth(1).unwrap().split("\n}").next().unwrap();
    for (name, out) in [
        ("empty", "Record<string, never>"),
        ("timestamp", "string"),
        ("duration", "string"),
        ("fieldmask", "{ paths?: readonly string[] }"),
        ("any", "{ typeUrl?: string; value?: string }"),
        ("struct", "{ readonly [key: string]: JsonValue }"),
        ("value", "JsonValue"),
        ("listvalue", "readonly JsonValue[]"),
        ("doublevalue", "number | null"),
        ("floatvalue", "number | null"),
        ("int64value", "string"),
        ("uint64value", "string"),
        ("int32value", "number"),
        ("uint32value", "number"),
        ("boolvalue", "boolean"),
        ("stringvalue", "string"),
        ("bytesvalue", "string"),
    ] {
        assert!(output.contains(&format!("\n  {name}?: {out};")), "{name} in {output}");
    }
    assert!(text.contains("    wk(input: string, options?: CallOptions): Promise<Wk> {"), "{text}");
    assert!(text.contains("    flag(input: boolean, options?: CallOptions): Promise<Record<string, never>> {"), "{text}");
}

#[test]
fn a_log_gives_its_entry_and_state_types_and_its_functions_under_log() {
    let methods = vec![log("Things", ".demo.Req", ".demo.Rep")];
    let text = generated(&demo(vec![], methods));
    assert!(text.contains("export type DemoEntry = Rep;"), "{text}");
    assert!(text.contains("export type DemoState = Req;"), "{text}");
    assert!(!text.contains("things("), "{text}");
    assert!(text.contains("log: \"Things\","), "{text}");
    // The log's functions, one call of the runtime half each, under `log` on the object the
    // interface's function gives, which takes a log reader beside the caller.
    assert!(text.contains("export function demo(ship: ShipCaller & ShipLogReader, agent: string = \"demo\") {"), "{text}");
    for wanted in [
        "    log: {\n",
        "      entries(options?: ShipLogOptions): Promise<ShipLogPage<DemoEntry> | ShipTrimmed> {\n        return ship.logEntries(agent, \"demo\", options) as Promise<ShipLogPage<DemoEntry> | ShipTrimmed>;\n      },\n",
        "      checkpoint(options?: CallOptions): Promise<ShipLogCheckpoint<DemoState> | undefined> {\n        return ship.logCheckpoint(agent, \"demo\", options) as Promise<ShipLogCheckpoint<DemoState> | undefined>;\n      },\n",
        "      follow(options?: ShipFollowOptions): AsyncIterable<ShipLogStep<DemoEntry, DemoState>> {\n        return ship.logFollow(agent, \"demo\", options) as AsyncIterable<ShipLogStep<DemoEntry, DemoState>>;\n      },\n",
    ] {
        assert!(text.contains(wanted), "{wanted:?} not in {text}");
    }
    // A history has no checkpoint function.
    let history = generated(&demo(vec![], vec![log("Things", ".google.protobuf.Empty", ".demo.Rep")]));
    assert!(history.contains("export type DemoState = never;"), "{history}");
    assert!(history.contains("      entries(") && history.contains("      follow(") && !history.contains("      checkpoint("), "{history}");
    // Its docs say so, and send the reader to no checkpoint; a log with a state's do.
    assert_eq!(history.matches("exposes no checkpoint function.").count(), 2, "{history}");
    assert!(history.contains("A log maintained as a history from its creation has no checkpoint. Earlier trims and checkpoints can remain after an interface changes to a history."), "{history}");
    assert!(!history.contains("read `checkpoint`"), "{history}");
    assert!(text.contains("read `checkpoint` and carry on") && !text.contains("exposes no checkpoint function."), "{text}");
    // With no log, no reader is asked for and there is no `log`.
    let plain = generated(&demo(vec![], vec![]));
    assert!(plain.contains("export function demo(ship: ShipCaller, agent: string = \"demo\") {") && !plain.contains("    log: {"), "{plain}");
    // A method whose function would be `log`, beside a log, is refused; with no log it is a method.
    assert_eq!(refused(&demo(vec![], vec![method("Log", ".demo.Req", ".demo.Rep"), log("Things", ".demo.Req", ".demo.Rep")])), "method Log of service demo.Demo makes the function \"log\", which is where the interface's log is read: rename it");
    assert!(generated(&demo(vec![], vec![method("Log", ".demo.Req", ".demo.Rep")])).contains("    log(input: ReqInput, options?: CallOptions): Promise<Rep> {"));
}

#[test]
fn an_interfaces_questions_for_another_ship_are_all_its_function_on_there_holds() {
    let methods = vec![question("Look", ".demo.Req", ".demo.Rep"), question("Count", ".google.protobuf.Empty", ".demo.Rep"), question("Then", ".demo.Req", ".demo.Rep"), log("Things", ".demo.Req", ".demo.Rep")];
    let text = generated(&demo(vec![], methods));
    let at = text.find("export function demoOn(asker: ShipAsker, agent: string = \"demo\") {\n  return {\n").unwrap_or_else(|| panic!("{text}"));
    let on = &text[at..at + text[at..].find("\n}\n").unwrap()];
    assert!(on.contains("    look(input: ReqInput, options?: ShipAskOptions): Promise<Rep> {\n      return asker.ask(agent, \"demo\", \"Look\", input, options) as Promise<Rep>;\n    },\n"), "{on}");
    assert!(on.contains("    count(options?: ShipAskOptions): Promise<Rep> {\n      return asker.ask(agent, \"demo\", \"Count\", {}, options) as Promise<Rep>;\n    },\n"), "{on}");
    assert!(on.contains("    then_(input: ReqInput, options?: ShipAskOptions): Promise<Rep> {") && on.contains("Named `then_`, not `then`, since JavaScript calls a function named `then` by itself."), "{on}");
    // No command, and no log: a command to another ship from a device does not type-check.
    assert!(!on.contains("\"Do\"") && !on.contains("    do(") && !on.contains("log"), "{on}");
    // An interface whose name would make another's function for its questions is refused.
    let clash = bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Req")]), service("DemoOn", vec![method("Do", ".demo.Req", ".demo.Req")])])]);
    assert_eq!(refused(&clash), "the questions of interface demo and interface demo-on both make the function demoOn: rename one");
}

#[test]
fn the_names_the_log_and_asker_types_take_are_the_files_own() {
    for own in ["ShipLogReader", "ShipAsker", "ShipLogOptions", "ShipFollowOptions", "ShipAskOptions", "ShipLogEntry", "ShipLogPage", "ShipTrimmed", "ShipLogCheckpoint", "ShipLogStep"] {
        let description = demo(vec![message(own, vec![])], vec![method("Own", ".demo.Req", &format!(".demo.{own}"))]);
        assert_eq!(refused(&description), format!("the generated {own} and message demo.{own} both make the TypeScript name {own}: rename one"));
    }
    // `AsyncIterable` is a global the file uses now: a message so named is written with a `_`.
    let text = generated(&demo(vec![message("AsyncIterable", vec![])], vec![method("Own", ".demo.Req", ".demo.AsyncIterable")]));
    assert!(text.contains("export interface AsyncIterable_ {") && text.contains("Promise<AsyncIterable_>"), "{text}");
}

#[test]
fn only_what_a_served_interface_reaches_is_written_and_cycles_end() {
    let node = message("Node", vec![repeated(field("children", 1, Type::Message, Some(".demo.Node"))), field("leaf", 2, Type::Message, Some(".demo.Leaf"))]);
    let text = generated(&demo(vec![node, message("Leaf", vec![]), message("Unused", vec![])], vec![method("Tree", ".demo.Node", ".demo.Node")]));
    assert!(text.contains("export interface Node {\n  children: readonly Node[];\n  leaf?: Leaf;\n}"), "{text}");
    assert!(text.contains("export interface Leaf {"), "{text}");
    assert!(!text.contains("Unused"), "{text}");
}

#[test]
fn nested_types_are_named_after_the_messages_they_are_in() {
    let outer = DescriptorProto { nested_type: vec![message("Inner", vec![field("x", 1, Type::Int32, None)])], ..message("Outer", vec![field("inner", 1, Type::Message, Some(".demo.Outer.Inner"))]) };
    let text = generated(&demo(vec![outer], vec![method("Nest", ".demo.Outer", ".demo.Outer")]));
    assert!(text.contains("export interface Outer_Inner {"), "{text}");
    assert!(text.contains("  inner?: Outer_Inner;"), "{text}");
}

/// A description whose strings hold everything that could break out of where they are written.
fn untrusted() -> Vec<u8> {
    let evil = "q\"b\\c\n*/ ${x} `t` \u{202e}\u{2028}é\u{1F600}";
    let mut odd = field("odd", 1, Type::String, None);
    odd.json_name = Some(evil.into());
    let mut item = EnumDescriptorProto { name: Some("E".into()), ..Default::default() };
    item.value.push(EnumValueDescriptorProto { name: Some(evil.into()), number: Some(0), ..Default::default() });
    let mut demo_file = file("demo.proto", "demo", vec![message("Req", vec![odd, field("e", 2, Type::Enum, Some(".demo.E"))])], vec![service("Demo", vec![method(evil, ".demo.Req", ".demo.Req")])]);
    demo_file.enum_type.push(item);
    let comment = |path: Vec<i32>| Location { path, leading_comments: Some(format!(" ends */ here ${{x}} `t` \"q\" \u{202e}\r\n second\u{2028}line */")), ..Default::default() };
    demo_file.source_code_info = Some(SourceCodeInfo { location: vec![comment(vec![4, 0]), comment(vec![4, 0, 2, 0]), comment(vec![6, 0]), comment(vec![6, 0, 2, 0]), comment(vec![5, 0])] });
    bytes(vec![demo_file])
}

#[test]
fn strings_from_the_description_never_land_in_code_unescaped() {
    let text = generated(&untrusted());
    assert!(text.is_ascii(), "everything outside printable ASCII is escaped");
    let quoted = "\"q\\\"b\\\\c\\u000a*/ ${x} `t` \\u202e\\u2028\\u00e9\\ud83d\\ude00\"";
    assert!(text.contains(&format!("  {quoted}: string;")), "{text}");
    assert!(text.contains(&format!("export type E = {quoted};")), "{text}");
    assert!(text.contains(&format!("      [{quoted}]: \"command\",")), "{text}");
    assert!(text.contains(&format!("ship.call(agent, \"demo\", {quoted}, input, options)")), "{text}");
    // Comments: no `*/` from the description, and nothing that ends a line or turns text around.
    for line in text.lines() {
        let code = line.trim_start();
        if code.starts_with("* ") || code.starts_with("/**") {
            let body = code.trim_start_matches("/**").trim_end_matches("*/");
            assert!(!body.contains("*/"), "a comment ends early: {line}");
        }
    }
    assert!(text.contains("ends *\\/ here ${x} `t` \"q\" \\u{202e}"), "{text}");
    assert!(text.contains("second\\u{2028}line *\\/"), "{text}");
}

#[test]
fn the_same_description_gives_the_same_bytes() {
    let one = generated(&untrusted());
    for _ in 0..3 {
        assert_eq!(generated(&untrusted()), one);
    }
}

#[test]
fn the_agent_name_is_held_to_the_runtime_rule() {
    for name in ["", "Book", "9lives", "a/b", "../x", "a.b", &"a".repeat(65)] {
        assert_eq!(check_agent_name(name), Err(Refused(format!("{name:?} is not an agent's name: 1 to 64 lower-case letters, digits and '-', starting with a letter"))), "{name}");
        assert!(generate(&demo(vec![], vec![]), name).is_err());
    }
    check_agent_name(&"a".repeat(64)).unwrap();
    check_agent_name("my-book-2").unwrap();
}

#[test]
fn what_is_read_is_bounded_and_a_module_must_carry_one_section() {
    let big = vec![b' '; MOST_DESCRIPTION_BYTES + 1];
    assert_eq!(description_of(&big), Err(Refused(format!("the description is {} bytes, and the generator reads at most {MOST_DESCRIPTION_BYTES}", big.len()))));
    assert_eq!(generate(&big, "demo"), Err(Refused(format!("the description is {} bytes, and the generator reads at most {MOST_DESCRIPTION_BYTES}", big.len()))));
    assert_eq!(description_of(b"plain bytes"), Ok(&b"plain bytes"[..]));
    let mut module = WASM_MAGIC.to_vec();
    module.resize(MOST_MODULE_BYTES + 1, 0);
    assert_eq!(description_of(&module), Err(Refused(format!("the module is {} bytes, and the generator reads at most {MOST_MODULE_BYTES}", MOST_MODULE_BYTES + 1))));
    // A module: the magic, version 1, then custom sections.
    let custom = |name: &str, data: &[u8]| {
        let mut body = vec![name.len() as u8];
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);
        let mut section = vec![0u8];
        let mut size = body.len();
        loop {
            let byte = (size & 0x7f) as u8;
            size >>= 7;
            section.push(if size == 0 { byte } else { byte | 0x80 });
            if size == 0 {
                break;
            }
        }
        section.extend(body);
        section
    };
    let header = [WASM_MAGIC, &[1, 0, 0, 0]].concat();
    let description = demo(vec![], vec![]);
    let one = [header.clone(), custom("ship.api.v1", &description)].concat();
    assert_eq!(description_of(&one), Ok(description.as_slice()));
    assert_eq!(description_of(&header), Err(Refused("the module has no ship.api.v1 section: its agent does not describe its interfaces".into())));
    let two = [one.clone(), custom("ship.api.v1", &description)].concat();
    assert_eq!(description_of(&two), Err(Refused("the module has more than one ship.api.v1 section".into())));
    let large = [header.clone(), custom("ship.api.v1", &vec![0; MOST_DESCRIPTION_BYTES + 1])].concat();
    assert_eq!(description_of(&large), Err(Refused(format!("its description is {} bytes, and the generator reads at most {MOST_DESCRIPTION_BYTES}", MOST_DESCRIPTION_BYTES + 1))));
    let broken = [header, vec![0, 0x7f]].concat();
    assert!(description_of(&broken).unwrap_err().0.starts_with("the module cannot be read: "), "{:?}", description_of(&broken));
}

#[test]
fn the_install_checks_are_the_runtimes_own() {
    assert!(refused(b"\xff\xff\xff").starts_with("the description is not a FileDescriptorSet: "));
    let one = |services: Vec<ServiceDescriptorProto>| bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![])], services)]);
    assert_eq!(refused(&one(vec![service("_Bad", vec![])])), "service demo._Bad does not turn into a valid interface name");
    let both = MethodDescriptorProto { client_streaming: Some(true), ..method("Up", ".demo.Req", ".demo.Req") };
    assert_eq!(refused(&one(vec![service("Demo", vec![both])])), "method demo.Demo.Up streams from its caller");
    assert_eq!(
        refused(&one(vec![service("Demo", vec![log("A", ".demo.Req", ".demo.Req"), log("B", ".demo.Req", ".demo.Req")])])),
        "service demo.Demo has two streaming methods, A and B: an interface has at most one log"
    );
    assert_eq!(refused(&one(vec![service("FooBar", vec![]), service("foo_bar", vec![])])), "services demo.FooBar and demo.foo_bar are both the interface \"foo-bar\"");
    assert_eq!(refused(&one(vec![])), "the description serves no interface");
}

#[test]
fn every_application_file_must_be_proto3() {
    let mut old = file("demo.proto", "demo", vec![message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Req")])]);
    old.syntax = None;
    assert_eq!(refused(&bytes(vec![old.clone()])), "file \"demo.proto\" is proto2: every application file must be syntax = \"proto3\"");
    old.syntax = Some("editions".into());
    assert_eq!(refused(&bytes(vec![old])), "file \"demo.proto\" is editions: every application file must be syntax = \"proto3\"");
}

#[test]
fn types_must_resolve_be_declared_once_and_be_nested_only_so_deep() {
    let twice = bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![]), message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Req")])])]);
    assert_eq!(refused(&twice), "the type demo.Req is declared twice");
    let mut deep = message("Level33", vec![]);
    for level in (1..=32).rev() {
        deep = DescriptorProto { nested_type: vec![deep], ..message(&format!("Level{level}"), vec![]) };
    }
    assert_eq!(refused(&demo(vec![deep], vec![])), format!("the message demo.{}.Level33 is declared more than 32 levels deep", (1..=32).map(|l| format!("Level{l}")).collect::<Vec<_>>().join(".")));
    assert_eq!(refused(&demo(vec![], vec![method("Gone", ".demo.Nowhere", ".demo.Rep")])), "method demo.Demo.Gone takes demo.Nowhere, which the description does not declare");
    assert_eq!(refused(&demo(vec![], vec![method("Gone", ".demo.Req", ".demo.Nowhere")])), "method demo.Demo.Gone answers with demo.Nowhere, which the description does not declare");
    assert_eq!(refused(&demo(vec![], vec![method("Api", ".google.protobuf.Api", ".demo.Rep")])), "method demo.Demo.Api takes google.protobuf.Api, a well-known type the SDK does not supply");
    let holder = DescriptorProto { nested_type: vec![map_entry("EEntry", Type::String, field("value", 2, Type::String, None))], ..message("Holder", vec![]) };
    assert_eq!(refused(&demo(vec![holder], vec![method("Entry", ".demo.Holder.EEntry", ".demo.Rep")])), "method demo.Demo.Entry takes demo.Holder.EEntry, which is the entry of a map");
    let mut with_enum = file("demo.proto", "demo", vec![message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Color", ".demo.Req")])]);
    with_enum.enum_type.push(EnumDescriptorProto { name: Some("Color".into()), ..Default::default() });
    assert_eq!(refused(&bytes(vec![with_enum])), "method demo.Demo.Do takes demo.Color, which is an enum, not a message");
}

#[test]
fn method_names_must_make_distinct_functions() {
    assert_eq!(refused(&demo(vec![], vec![method("Do", ".demo.Req", ".demo.Rep")])), "service demo.Demo has two methods named \"Do\"");
    assert_eq!(refused(&demo(vec![], vec![method("do", ".demo.Req", ".demo.Rep")])), "methods Do and do of service demo.Demo both make the function \"do\": rename one");
}

/// A description whose one message holds this field (and the messages given).
fn holding(field: FieldDescriptorProto, mut messages: Vec<DescriptorProto>) -> Vec<u8> {
    messages.insert(0, message("Holder", vec![field]));
    demo(messages, vec![method("Hold", ".demo.Holder", ".demo.Rep")])
}

#[test]
fn every_field_must_have_a_type_that_resolves_as_what_it_says() {
    let mut untyped = field("x", 1, Type::String, None);
    untyped.r#type = Some(99);
    assert_eq!(refused(&holding(untyped, vec![])), "field demo.Holder.x has no type the generator knows");
    assert_eq!(refused(&holding(field("g", 1, Type::Group, Some(".demo.Req")), vec![])), "field demo.Holder.g is a group, which proto3 does not have");
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".demo.Nowhere")), vec![])), "field demo.Holder.x is of type demo.Nowhere, which the description does not declare");
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".google.protobuf.Api")), vec![])), "field demo.Holder.x is of type google.protobuf.Api, a well-known type the SDK does not supply as a message");
    assert_eq!(refused(&holding(field("x", 1, Type::Enum, Some(".google.protobuf.Timestamp")), vec![])), "field demo.Holder.x is of type google.protobuf.Timestamp, a well-known type the SDK does not supply as a enum");
    assert_eq!(refused(&holding(field("x", 1, Type::Enum, Some(".demo.Req")), vec![])), "field demo.Holder.x says it is an enum and names demo.Req, which is not");
    let mut nameless = field("x", 1, Type::String, None);
    nameless.name = None;
    assert_eq!(refused(&holding(nameless, vec![])), "a field of message demo.Holder has no name");
    let mut required = field("x", 1, Type::String, None);
    required.label = Some(Label::Required as i32);
    assert_eq!(refused(&holding(required, vec![])), "field demo.Holder.x is required, which proto3 does not have");
    let mut lost = field("x", 1, Type::String, None);
    lost.oneof_index = Some(3);
    assert_eq!(refused(&holding(lost, vec![])), "field demo.Holder.x is in oneof 3, which the message does not declare");
}

#[test]
fn a_map_must_be_a_map() {
    let entry = |key: Type, value: FieldDescriptorProto| vec![map_entry("Entry", key, value)];
    let map = || repeated(field("m", 1, Type::Message, Some(".demo.Entry")));
    let single = field("m", 1, Type::Message, Some(".demo.Entry"));
    assert_eq!(refused(&holding(single, entry(Type::String, field("value", 2, Type::String, None)))), "field demo.Holder.m is of type demo.Entry, the entry of a map, without being repeated");
    let mut lopsided = map_entry("Entry", Type::String, field("value", 2, Type::String, None));
    lopsided.field.push(field("extra", 3, Type::String, None));
    assert_eq!(refused(&holding(map(), vec![lopsided])), "field demo.Holder.m is a map whose entry demo.Entry does not have exactly a key (1) and a value (2)");
    assert_eq!(refused(&holding(map(), entry(Type::Double, field("value", 2, Type::String, None)))), "field demo.Holder.m is a map whose key is not an integer, a bool or a string");
    assert_eq!(refused(&holding(map(), entry(Type::String, repeated(field("value", 2, Type::String, None))))), "field demo.Holder.m is a map whose value is repeated");
    let inner = map_entry("Inner", Type::String, field("value", 2, Type::String, None));
    let mut nested = map_entry("Entry", Type::String, field("value", 2, Type::Message, Some(".demo.Inner")));
    nested.field[1].label = Some(Label::Optional as i32);
    assert_eq!(refused(&holding(map(), vec![nested, inner])), "field demo.Entry.value is of type demo.Inner, the entry of a map, without being repeated");
}

#[test]
fn json_names_must_differ_within_a_message() {
    let mut a = field("first", 1, Type::String, None);
    a.json_name = Some("same".into());
    let mut b = field("second", 2, Type::String, None);
    b.json_name = Some("same".into());
    let both = demo(vec![message("Holder", vec![a, b])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    assert_eq!(refused(&both), "fields demo.Holder.first and demo.Holder.second are both read under the name \"same\"");
}

#[test]
fn typescript_names_must_be_identifiers_not_reserved_and_distinct() {
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".demo.a b")), vec![message("a b", vec![])])), "the type demo.a b has the name \"a b\", which is not a plain identifier");
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".demo.string")), vec![message("string", vec![])])), "the type demo.string makes the TypeScript name string, a reserved word");
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".demo.HolderInput")), vec![message("HolderInput", vec![])])), "the input of message demo.Holder and message demo.HolderInput both make the TypeScript name HolderInput: rename one");
    assert_eq!(refused(&holding(field("x", 1, Type::Message, Some(".demo.ShipCaller")), vec![message("ShipCaller", vec![])])), "the generated ShipCaller and message demo.ShipCaller both make the TypeScript name ShipCaller: rename one");
    let other = file("other.proto", "other", vec![message("Req", vec![])], vec![]);
    let mut clash = file("demo.proto", "demo", vec![message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".other.Req")])]);
    clash.dependency.push("other.proto".into());
    assert_eq!(refused(&bytes(vec![other, clash])), "message other.Req and message demo.Req both make the TypeScript name Req: rename one");
    let nested = DescriptorProto { nested_type: vec![message("B", vec![])], ..message("A", vec![]) };
    let flat = message("A_B", vec![]);
    let both = demo(vec![nested, flat, message("Holder", vec![field("x", 1, Type::Message, Some(".demo.A.B")), field("y", 2, Type::Message, Some(".demo.A_B"))])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    assert_eq!(refused(&both), "message demo.A.B and message demo.A_B both make the TypeScript name A_B: rename one");
    let entry_clash = demo(vec![message("DemoEntry", vec![])], vec![log("Log", ".demo.Req", ".demo.DemoEntry")]);
    assert_eq!(refused(&entry_clash), "message demo.DemoEntry and the log of interface demo both make the TypeScript name DemoEntry: rename one");
}

#[test]
fn interface_functions_must_not_be_reserved_words_or_the_same() {
    let one = |services: Vec<ServiceDescriptorProto>| bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![])], services)]);
    assert_eq!(refused(&one(vec![service("Delete", vec![])])), "interface delete makes the function name delete, a reserved word in TypeScript");
    assert_eq!(refused(&one(vec![service("Arguments", vec![])])), "interface arguments makes the function name arguments, a reserved word in TypeScript");
    assert_eq!(refused(&one(vec![service("foo_2bar", vec![]), service("Foo2bar", vec![])])), "interface foo-2bar and interface foo2bar both make the function foo2bar: rename one");
}

#[test]
fn ts_string_escapes_everything_that_could_break_out() {
    assert_eq!(ts_string("plain"), "\"plain\"");
    assert_eq!(ts_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
    assert_eq!(ts_string("\n\r\t\u{0}\u{7f}"), "\"\\u000a\\u000d\\u0009\\u0000\\u007f\"");
    assert_eq!(ts_string("${x}`"), "\"${x}`\"");
    assert_eq!(ts_string("\u{2028}\u{1F600}"), "\"\\u2028\\ud83d\\ude00\"");
}

/// Whether a JSON value is one of the TypeScript types the generator writes for the well-known
/// types (only those).
fn is_of(ty: &str, value: &serde_json::Value) -> bool {
    use serde_json::Value as V;
    let only = |value: &V, keys: &[(&str, fn(&V) -> bool)]| value.as_object().is_some_and(|object| object.iter().all(|(key, v)| keys.iter().any(|(k, ok)| k == key && ok(v))));
    match ty {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "number | null" => value.is_number() || value.is_null(),
        "Record<string, never>" => value.as_object().is_some_and(|object| object.is_empty()),
        "{ paths?: readonly string[] }" => only(value, &[("paths", |v| v.as_array().is_some_and(|items| items.iter().all(V::is_string)))]),
        "{ typeUrl?: string; value?: string }" => only(value, &[("typeUrl", V::is_string), ("value", V::is_string)]),
        "{ readonly [key: string]: JsonValue }" => value.is_object(),
        "readonly JsonValue[]" => value.is_array(),
        "JsonValue" => true,
        other => panic!("no check for {other}"),
    }
}

#[test]
fn the_well_known_types_given_are_what_the_sdk_writes_and_reads() {
    use pbjson_types as wk;
    let json = |value: serde_json::Result<String>| -> serde_json::Value { serde_json::from_str(&value.unwrap()).unwrap() };
    // Each well-known type, as the SDK's JSON code (the crate the agents link) writes it, in its
    // awkward cases, and what it reads.
    let written: Vec<(&str, Vec<serde_json::Value>)> = vec![
        ("Empty", vec![json(serde_json::to_string(&wk::Empty {}))]),
        ("Timestamp", vec![json(serde_json::to_string(&wk::Timestamp { seconds: 0, nanos: 5 }))]),
        ("Duration", vec![json(serde_json::to_string(&wk::Duration { seconds: -1, nanos: -500 }))]),
        ("FieldMask", vec![json(serde_json::to_string(&wk::FieldMask { paths: vec!["a.b".into()] })), json(serde_json::to_string(&wk::FieldMask::default()))]),
        ("Any", vec![json(serde_json::to_string(&wk::Any { type_url: "t".into(), value: vec![1].into() })), json(serde_json::to_string(&wk::Any::default()))]),
        ("Struct", vec![json(serde_json::to_string(&serde_json::from_str::<wk::Struct>(r#"{"a": [1, null]}"#).unwrap()))]),
        ("Value", vec![json(serde_json::to_string(&serde_json::from_str::<wk::Value>("null").unwrap()))]),
        ("ListValue", vec![json(serde_json::to_string(&wk::ListValue::default()))]),
        ("DoubleValue", vec![json(serde_json::to_string(&wk::DoubleValue { value: f64::NAN })), json(serde_json::to_string(&wk::DoubleValue { value: 1.5 }))]),
        ("FloatValue", vec![json(serde_json::to_string(&wk::FloatValue { value: f32::INFINITY })), json(serde_json::to_string(&wk::FloatValue { value: 2.0 }))]),
        ("Int64Value", vec![json(serde_json::to_string(&wk::Int64Value { value: i64::MIN }))]),
        ("UInt64Value", vec![json(serde_json::to_string(&wk::UInt64Value { value: u64::MAX }))]),
        ("Int32Value", vec![json(serde_json::to_string(&wk::Int32Value { value: -1 }))]),
        ("UInt32Value", vec![json(serde_json::to_string(&wk::UInt32Value { value: 1 }))]),
        ("BoolValue", vec![json(serde_json::to_string(&wk::BoolValue { value: true }))]),
        ("StringValue", vec![json(serde_json::to_string(&wk::StringValue { value: "s".into() }))]),
        ("BytesValue", vec![json(serde_json::to_string(&wk::BytesValue { value: vec![255].into() }))]),
    ];
    for (name, values) in &written {
        let shape = well_known(name).unwrap();
        for value in values {
            assert!(is_of(&shape.output, value), "{name}: {value} is not {}", shape.output);
        }
    }
    assert_eq!(written.len(), 17, "every message the SDK supplies, NullValue apart");
    // The input forms that differ from the output: floats' words, 64-bit integers as numbers.
    for word in ["\"NaN\"", "\"Infinity\"", "\"-Infinity\"", "1.5"] {
        serde_json::from_str::<wk::DoubleValue>(word).unwrap();
    }
    assert_eq!(well_known("DoubleValue").unwrap().input, FLOAT_INPUT);
    assert_eq!(serde_json::from_str::<wk::Int64Value>("-5").unwrap().value, -5);
    assert_eq!(serde_json::from_str::<wk::Int64Value>("\"-5\"").unwrap().value, -5);
    assert_eq!(well_known("Int64Value").unwrap().input, LONG_INPUT);
    // What the plan once said and the SDK does not do: a FieldMask is not a string, and an Any
    // has no "@type".
    assert!(serde_json::from_str::<wk::FieldMask>("\"a.b\"").is_err());
    assert!(serde_json::from_str::<wk::Any>(r#"{"@type": "t"}"#).is_err());
    // NullValue is null, as a field of it is.
    assert_eq!(serde_json::to_string(&wk::NullValue::NullValue).unwrap(), "null");
    // Nothing else in google.protobuf is given.
    for name in ["Api", "Type", "Option", "Method", "NullValue", "SourceContext"] {
        assert!(well_known(name).is_none(), "{name}");
    }
}

#[test]
fn the_work_is_bounded_by_a_budget_charged_before_it_is_built() {
    // A long oneof name copied into the doc of each of many members, twice each.
    let group = "g".repeat(5_000);
    let members: Vec<FieldDescriptorProto> = (0..200)
        .map(|i| {
            let mut member = field(&format!("m{i}"), i + 1, Type::String, None);
            member.oneof_index = Some(0);
            member
        })
        .collect();
    let wide = DescriptorProto { oneof_decl: vec![OneofDescriptorProto { name: Some(group), ..Default::default() }], ..message("Wide", members) };
    let description = demo(vec![wide], vec![method("Wide", ".demo.Wide", ".demo.Rep")]);
    assert!(description.len() < 32 << 10);
    let text = generate(&description, "demo").unwrap();
    assert!(text.len() > 2_000_000, "the client is {} bytes", text.len());
    assert_eq!(generate_within(&description, "demo", 1 << 20), Err(Refused("writing this client would take more than 1048576 bytes of text, the generator's budget".into())));
    // A description that reaches little costs little, however much it declares: each declaration
    // costs its entry in the index (a node and a declaration), and nothing more.
    let unreached: Vec<DescriptorProto> = (0..2_000).map(|i| message(&format!("Unused{i}"), vec![field("x", 1, Type::String, None)])).collect();
    let small = demo(unreached, vec![]);
    generate_within(&small, "demo", 2_000 * 2 * ENTRY + (64 << 10)).unwrap();
    assert!(generate_within(&small, "demo", 2_000 * ENTRY + (32 << 10)).is_err());
}

#[test]
fn a_function_javascript_would_call_by_itself_gets_a_trailing_underscore() {
    let methods = vec![method("ToJSON", ".google.protobuf.StringValue", ".demo.Rep"), method("Then", ".demo.Req", ".demo.Rep"), method("ValueOf", ".demo.Req", ".demo.Rep"), method("__proto__", ".demo.Req", ".demo.Rep")];
    let text = generated(&demo(vec![], methods));
    for (function, bare) in [("toJSON_", "toJSON"), ("then_", "then"), ("valueOf_", "valueOf")] {
        assert!(text.contains(&format!("    {function}(input:")), "{function}: {text}");
        assert!(text.contains(&format!("Named `{function}`, not `{bare}`, since JavaScript calls a function named `{bare}` by itself.")), "{text}");
    }
    // A name every object inherits: renamed the same way, for its own reason.
    assert!(text.contains("    __proto___(input:"), "{text}");
    assert!(text.contains("Named `__proto___`, not `__proto__`, since every object inherits a property named `__proto__`."), "{text}");
    let one = |services: Vec<ServiceDescriptorProto>| bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![])], services)]);
    let text = generated(&one(vec![service("Then", vec![method("Do", ".demo.Req", ".demo.Req")]), service("ToString", vec![])]));
    assert!(text.contains("export function then_(ship: ShipCaller"), "{text}");
    assert!(text.contains("export function toString_(ship: ShipCaller"), "{text}");
    // A clash after the underscore is refused, naming both.
    assert_eq!(refused(&demo(vec![], vec![method("Then", ".demo.Req", ".demo.Rep"), method("Then_", ".demo.Req", ".demo.Rep")])), "methods Then and Then_ of service demo.Demo both make the function \"then_\": rename one");
}

#[test]
fn a_type_named_as_a_global_the_file_uses_gets_a_trailing_underscore() {
    let holder = message("Holder", ["Promise", "Record", "Partial", "AbortSignal"].iter().enumerate().map(|(i, name)| field(&name.to_lowercase(), i as i32 + 1, Type::Message, Some(&format!(".demo.{name}")))).collect());
    let globals: Vec<DescriptorProto> = ["Promise", "Record", "Partial", "AbortSignal"].iter().map(|name| message(name, vec![])).collect();
    let text = generated(&demo([vec![holder], globals].concat(), vec![method("Hold", ".demo.Holder", ".demo.Promise")]));
    for name in ["Promise", "Record", "Partial", "AbortSignal"] {
        assert!(text.contains(&format!("export interface {name}_ {{")), "{name}: {text}");
        assert!(text.contains(&format!("export interface {name}_Input {{")), "{name}: {text}");
        assert!(text.contains(&format!("Named `{name}_`, not `{name}`, since the file uses `{name}` for the global of that name.")), "{text}");
    }
    assert!(text.contains("Promise<Promise_>"), "{text}");
    let clash = demo(vec![message("Promise", vec![]), message("Promise_", vec![]), message("Holder", vec![field("a", 1, Type::Message, Some(".demo.Promise")), field("b", 2, Type::Message, Some(".demo.Promise_"))])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    assert_eq!(refused(&clash), "message demo.Promise and message demo.Promise_ both make the TypeScript name Promise_: rename one");
}

#[test]
fn an_element_type_that_is_not_a_plain_name_is_parenthesized() {
    let rows = DescriptorProto {
        nested_type: vec![map_entry("ByNameEntry", Type::String, field("value", 2, Type::Message, Some(".google.protobuf.ListValue")))],
        ..message(
            "Rows",
            vec![
                repeated(field("rows", 1, Type::Message, Some(".google.protobuf.ListValue"))),
                repeated(field("values", 2, Type::Message, Some(".google.protobuf.Value"))),
                repeated(field("masks", 3, Type::Message, Some(".google.protobuf.FieldMask"))),
                repeated(field("by_name", 4, Type::Message, Some(".demo.Rows.ByNameEntry"))),
                repeated(field("leaves", 5, Type::Message, Some(".demo.Req"))),
            ],
        )
    };
    let text = generated(&demo(vec![rows], vec![method("Rows", ".demo.Rows", ".demo.Rows")]));
    for line in [
        "  rows: readonly (readonly JsonValue[])[];",
        "  values: readonly JsonValue[];",
        "  masks: readonly ({ paths?: readonly string[] })[];",
        "  byName: Record<string, readonly JsonValue[]>;",
        "  leaves: readonly Req[];",
        "  rows?: readonly (readonly JsonValue[])[];",
        "  leaves?: readonly ReqInput[];",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

#[test]
fn no_spelling_the_agent_reads_may_belong_to_two_fields() {
    let mut first = field("snake_field", 1, Type::String, None);
    first.json_name = Some("snakeField".into());
    let mut second = field("other", 2, Type::String, None);
    second.json_name = Some("snake_field".into());
    let both = demo(vec![message("Holder", vec![first, second])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    assert_eq!(refused(&both), "fields demo.Holder.snake_field and demo.Holder.other are both read under the name \"snake_field\"");
    // A field whose JSON name is its own name is fine.
    let mut plain = field("plain", 1, Type::String, None);
    plain.json_name = Some("plain".into());
    generated(&demo(vec![message("Holder", vec![plain])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]));
}

#[test]
fn a_map_keyed_by_numbers_or_bools_says_how_its_keys_are_read() {
    let holder = DescriptorProto {
        nested_type: vec![
            map_entry("ByIntEntry", Type::Int32, field("value", 2, Type::String, None)),
            map_entry("ByBoolEntry", Type::Bool, field("value", 2, Type::Uint64, None)),
            map_entry("ByNameEntry", Type::String, field("value", 2, Type::String, None)),
        ],
        ..message(
            "Holder",
            vec![
                repeated(field("by_int", 1, Type::Message, Some(".demo.Holder.ByIntEntry"))),
                repeated(field("by_bool", 2, Type::Message, Some(".demo.Holder.ByBoolEntry"))),
                repeated(field("by_name", 3, Type::Message, Some(".demo.Holder.ByNameEntry"))),
            ],
        )
    };
    let text = generated(&demo(vec![holder], vec![method("Hold", ".demo.Holder", ".demo.Holder")]));
    assert!(text.contains("  byInt: Record<string, string>;"), "{text}");
    assert!(text.contains("  byBool: Partial<Record<\"true\" | \"false\", string>>;"), "{text}");
    assert!(text.contains("  byBool?: Partial<Record<\"true\" | \"false\", string | bigint>>;"), "{text}");
    assert_eq!(text.matches("Two spellings of one number, such as `1` and `01`, are one key to the ship, and one of the two values is lost.").count(), 4, "{text}");
}

#[test]
fn null_is_not_offered_where_the_ship_reads_it_as_the_field_left_out() {
    let mut maybe = field("maybe", 3, Type::Enum, Some(".google.protobuf.NullValue"));
    maybe.proto3_optional = Some(true);
    maybe.oneof_index = Some(0);
    let holder = DescriptorProto {
        oneof_decl: vec![OneofDescriptorProto { name: Some("_maybe".into()), ..Default::default() }],
        ..message("Holder", vec![field("value", 1, Type::Message, Some(".google.protobuf.Value")), repeated(field("values", 2, Type::Message, Some(".google.protobuf.Value"))), maybe])
    };
    let text = generated(&demo(vec![holder], vec![method("Hold", ".demo.Holder", ".demo.Holder"), method("Raw", ".google.protobuf.Value", ".demo.Rep")]));
    assert!(text.contains("  value?: boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue };"), "{text}");
    assert!(text.contains("  value?: JsonValue;"), "{text}");
    assert!(text.contains("  values?: readonly JsonValue[];"), "{text}");
    assert!(text.contains("The ship reads null as this field left out, so it cannot be set through JSON."), "{text}");
    // A Value that is the whole input takes null.
    assert!(text.contains("    raw(input: JsonValue, options?: CallOptions)"), "{text}");
}

#[test]
fn a_name_that_would_be_no_property_of_its_own_is_refused_or_written_so_it_is() {
    let mut proto = field("proto", 1, Type::String, None);
    proto.json_name = Some("__proto__".into());
    assert_eq!(refused(&holding(proto, vec![])), "field demo.Holder.proto is written in JSON as \"__proto__\", which would set an object's prototype instead of a field");
    let mut inherited = field("to_string", 1, Type::Message, Some(".demo.Req"));
    inherited.json_name = Some("toString".into());
    assert_eq!(refused(&holding(inherited, vec![])), "field demo.Holder.to_string has presence and is written in JSON as toString, a property every object has, so a reply without it would seem to hold one");
    // Without presence the field is always there, so it is taken.
    let mut always = field("to_string", 1, Type::String, None);
    always.json_name = Some("toString".into());
    generated(&holding(always, vec![]));
    // The metadata's keys are computed, so that `__proto__` is a key of its own.
    let text = generated(&demo(vec![], vec![method("__proto__", ".demo.Req", ".demo.Rep")]));
    assert!(text.contains("      [\"__proto__\"]: \"command\","), "{text}");
}

#[test]
fn a_comment_cannot_speak_to_the_compiler() {
    assert_eq!(comment_line("@ts-expect-error"), "@ ts-expect-error");
    assert_eq!(comment_line("see @TS-ignore and @ts-nocheck"), "see @ TS-ignore and @ ts-nocheck");
    assert_eq!(comment_line("mail @tsx or @ t or a@b"), "mail @ tsx or @ t or a@ b");
    for (tag, made) in [("@internal", "@ internal"), ("@deprecated use other", "@ deprecated use other"), ("@type {X}", "@ type {X}"), ("@ts-expect-error", "@ ts-expect-error"), ("a@1 and @@x", "a@ 1 and @ @ x"), ("@\\u0064eprecated", "@ \\u0064eprecated"), ("a@b.example", "a@ b.example"), ("@_x @$y @-z @[w]", "@ _x @ $y @ -z @ [w]"), ("ends @", "ends @"), ("@ spaced and @\u{a0}too", "@ spaced and @\u{a0}too"), ("@\u{200b}deprecated", "@ \\u{200b}deprecated"), ("@\u{2028}x", "@ \\u{2028}x")] {
        assert_eq!(comment_line(tag), made);
        assert_eq!(comment_line_len(tag), made.len(), "{tag}");
    }
    let mut quiet = file("demo.proto", "demo", vec![message("Req", vec![field("name", 1, Type::String, None)]), message("Rep", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Rep")])]);
    quiet.source_code_info = Some(SourceCodeInfo { location: vec![Location { path: vec![4, 0, 2, 0], leading_comments: Some(" @ts-expect-error".into()), ..Default::default() }] });
    let text = generated(&bytes(vec![quiet]));
    assert!(text.contains("/** @ ts-expect-error */"), "{text}");
    assert!(!text.contains("@ts-"), "{text}");
}

#[test]
fn a_method_taking_empty_takes_no_input_and_sends_an_empty_object() {
    let text = generated(&demo(vec![], vec![question("Count", ".google.protobuf.Empty", ".demo.Rep")]));
    assert!(text.contains("    count(options?: CallOptions): Promise<Rep> {\n      return ship.call(agent, \"demo\", \"Count\", {}, options) as Promise<Rep>;"), "{text}");
    assert!(text.contains("Its input is google.protobuf.Empty, so it takes none, and `{}` is sent."), "{text}");
}

#[test]
fn when_a_service_breaks_two_rules_the_first_in_the_walks_order_is_said() {
    let one = |services: Vec<ServiceDescriptorProto>| bytes(vec![file("demo.proto", "demo", vec![message("Req", vec![])], services)]);
    let both_ways = MethodDescriptorProto { client_streaming: Some(true), ..method("Up", ".demo.Req", ".demo.Req") };
    // Its name before its methods.
    assert_eq!(refused(&one(vec![service("_Bad", vec![both_ways.clone()])])), "service demo._Bad does not turn into a valid interface name");
    // Its methods in order: a client stream before a second log, and the reverse.
    assert_eq!(refused(&one(vec![service("Demo", vec![both_ways.clone(), log("A", ".demo.Req", ".demo.Req"), log("B", ".demo.Req", ".demo.Req")])])), "method demo.Demo.Up streams from its caller");
    assert_eq!(refused(&one(vec![service("Demo", vec![log("A", ".demo.Req", ".demo.Req"), log("B", ".demo.Req", ".demo.Req"), both_ways.clone()])])), "service demo.Demo has two streaming methods, A and B: an interface has at most one log");
    // Its methods before whether an earlier service was the same interface.
    assert_eq!(refused(&one(vec![service("FooBar", vec![]), service("foo_bar", vec![both_ways])])), "method demo.foo_bar.Up streams from its caller");
}

#[test]
fn two_fields_of_one_name_cannot_share_a_spelling() {
    let a = field("x", 1, Type::String, None);
    let b = field("x", 2, Type::Int32, None);
    let both = demo(vec![message("Holder", vec![a, b])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    assert_eq!(refused(&both), "fields demo.Holder.x and demo.Holder.x are both read under the name \"x\"");
}

#[test]
fn every_length_charged_is_the_length_made() {
    let samples = ["", "plain", "q\"b\\c", "\n\r\t\u{0}\u{7f}", "\u{e9}\u{1F600}\u{2028}", "*/ @internal @ts-x a@b ** / */*/", "@\\u0064 @1 @@ @\u{2028}x @\u{a0} @\t @", "\u{202e}\u{feff}\u{e0001}", &"\u{1}".repeat(50)];
    for text in samples {
        assert_eq!(ts_string_len(text), ts_string(text).len(), "{text:?}");
        assert_eq!(comment_line_len(text), comment_line(text).len(), "{text:?}");
        assert!(printable(text).len() <= printable_len_bound(text.len()), "{text:?}");
        assert_eq!(printable_len(text), printable(text).len(), "{text:?}");
    }
    let lines: Vec<String> = samples.iter().map(|text| text.to_string()).collect();
    for depth in 0..3 {
        for count in [1, 2, lines.len()] {
            let mut written = String::new();
            write_docs(&mut written, depth, &lines[..count]);
            assert_eq!(docs_len(depth, &lines[..count]), written.len(), "{depth} {count}");
        }
    }
}

#[test]
fn a_comment_is_charged_at_the_length_it_has_once_escaped() {
    // 100,000 control characters, each written `\u{1}` (five bytes) in the doc comment of a field
    // that appears twice (in the type and its input): about a million bytes, where twice the
    // source would be four hundred thousand.
    let mut commented = file("demo.proto", "demo", vec![message("Req", vec![field("name", 1, Type::String, None)]), message("Rep", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Rep")])]);
    commented.source_code_info = Some(SourceCodeInfo { location: vec![Location { path: vec![4, 0, 2, 0], leading_comments: Some("\u{1}".repeat(100_000)), ..Default::default() }] });
    let description = bytes(vec![commented]);
    let text = generate(&description, "demo").unwrap();
    assert_eq!(text.matches("\\u{1}").count(), 200_000);
    assert_eq!(generate_within(&description, "demo", 900 << 10), Err(Refused("writing this client would take more than 921600 bytes of text, the generator's budget".into())));
}

#[test]
fn only_a_real_rename_is_said_to_be_one() {
    // A message really named `Promise_` was not renamed, and its doc does not say it was.
    let text = generated(&demo(vec![message("Promise_", vec![])], vec![method("Hold", ".demo.Promise_", ".demo.Rep")]));
    assert!(text.contains("export interface Promise_ {"), "{text}");
    assert!(!text.contains("Named `Promise_`"), "{text}");
}

#[test]
fn the_index_and_the_places_of_comments_are_charged_as_they_grow() {
    // A package of 30,000 parts: a node of the index for each, though nothing is declared there.
    let dotted = (0..30_000).map(|i| format!("p{i}")).collect::<Vec<_>>().join(".");
    let mut long = file("demo.proto", "demo", vec![message("Req", vec![]), message("Rep", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Rep")])]);
    let parts = file("parts.proto", &dotted, vec![], vec![]);
    long.dependency.push("parts.proto".into());
    let description = bytes(vec![parts.clone(), long.clone()]);
    generate(&description, "demo").unwrap();
    assert!(generate_within(&description, "demo", 1 << 20).is_err(), "30,000 nodes of the index fit in a MiB");
    // 20,000 places with a comment, each one byte, none of them where anything is written.
    let mut commented = long;
    commented.source_code_info = Some(SourceCodeInfo { location: (0..20_000).map(|i| Location { path: vec![99, i], leading_comments: Some("x".into()), ..Default::default() }).collect() });
    let description = bytes(vec![commented]);
    generate(&description, "demo").unwrap();
    assert!(generate_within(&description, "demo", 1 << 20).is_err(), "20,000 places of comments fit in a MiB");
}

#[test]
fn a_json_name_is_charged_at_the_length_it_has_once_escaped() {
    // 100,000 control characters as a field's JSON name, written `\u0001` (six bytes) in a quoted
    // property, twice: about 1.2 MB, where its source is 100,000 bytes. All told it takes about
    // 2.6 MB of the budget; charged at its source's length, about 1.6 MB, so 2 MiB tells them apart.
    let mut odd = field("odd", 1, Type::String, None);
    odd.json_name = Some("\u{1}".repeat(100_000));
    let description = demo(vec![message("Holder", vec![odd])], vec![method("Hold", ".demo.Holder", ".demo.Rep")]);
    generate(&description, "demo").unwrap();
    assert!(generate_within(&description, "demo", 2 << 20).is_err());
}

#[test]
fn a_refusals_words_are_charged_before_they_are_made() {
    // A proto2 file with a long name, under a budget too small for the words naming it: the
    // budget is what is said, since the words were charged before being made.
    let mut old = file(&"n".repeat(10_000), "demo", vec![message("Req", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Req")])]);
    old.syntax = None;
    let description = bytes(vec![old]);
    assert!(generate(&description, "demo").unwrap_err().0.ends_with("is proto2: every application file must be syntax = \"proto3\""));
    assert_eq!(generate_within(&description, "demo", 4_096), Err(Refused("writing this client would take more than 4096 bytes of text, the generator's budget".into())));
}

/// The least budget a description is written within, found by halving: how much work it takes,
/// as the generator counts it, without timing anything.
fn least_budget(description: &[u8]) -> usize {
    let (mut low, mut high) = (0, MOST_TEXT_BYTES);
    generate_within(description, "demo", high).unwrap_or_else(|Refused(why)| panic!("refused within the whole budget: {why}"));
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if generate_within(description, "demo", middle).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

/// A package of 20,000 one-letter parts, and a file declaring the message `V` there.
fn deep() -> (String, FileDescriptorProto) {
    let package = vec!["p"; 20_000].join(".");
    let file = file("deep.proto", &package, vec![message("V", vec![field("n", 1, Type::Uint32, None)])], vec![]);
    (package, file)
}

/// `Demo` with a command taking `Holder`, whose fields are `fields`, and its nested messages.
fn holding_deep(fields: Vec<FieldDescriptorProto>, nested: Vec<DescriptorProto>) -> Vec<u8> {
    let (_, deep) = deep();
    let holder = DescriptorProto { nested_type: nested, ..message("Holder", fields) };
    let mut demo = file("demo.proto", "demo", vec![holder, message("Rep", vec![])], vec![service("Demo", vec![method("Hold", ".demo.Holder", ".demo.Rep")])]);
    demo.dependency.push("deep.proto".into());
    bytes(vec![deep, demo])
}

#[test]
fn a_map_entry_used_by_many_fields_is_worked_out_once() {
    // 1,000 fields share one map entry whose value is a message under a package of 20,000 parts.
    // Resolving the value's name is charged at its length, about 40 kB; once for the entry, that
    // is nothing, but once per field it would be 40 MB, past the whole budget.
    let (package, _) = deep();
    let value = format!(".{package}.V");
    let entry = || vec![map_entry("EEntry", Type::String, field("value", 2, Type::Message, Some(&value)))];
    let fields = |count: usize| (0..count).map(|i| repeated(field(&format!("m{i}"), i as i32 + 1, Type::Message, Some(".demo.Holder.EEntry")))).collect::<Vec<_>>();
    let one = least_budget(&holding_deep(fields(1), entry()));
    let many = least_budget(&holding_deep(fields(1_000), entry()));
    // (Were it resolved again for each field, `least_budget` would find even the whole budget
    // too small for 1,000 fields.)
    assert!(many - one < 999 * 4_096, "999 more fields took {} bytes of work, more than 4 KiB each", many - one);
    // What is kept for the entry is the value's own type, for the second field as for the first.
    let text = generate(&holding_deep(fields(2), entry()), "demo").unwrap();
    assert_eq!(text.matches("Record<string, V>").count(), 2, "both written properties are maps of V:\n{text}");
    assert_eq!(text.matches("Record<string, VInput>").count(), 2, "both read properties are maps of VInput:\n{text}");
}

#[test]
fn every_walk_of_a_long_type_name_is_charged() {
    // 20 fields, each naming the message under a package of 20,000 parts itself: each walk of
    // its name through the index is charged at the name's length.
    let (package, _) = deep();
    let value = format!(".{package}.V");
    let fields = |count: usize| (0..count).map(|i| field(&format!("v{i}"), i as i32 + 1, Type::Message, Some(&value))).collect::<Vec<_>>();
    let one = least_budget(&holding_deep(fields(1), vec![]));
    let twenty = holding_deep(fields(20), vec![]);
    generate(&twenty, "demo").unwrap();
    assert_eq!(
        generate_within(&twenty, "demo", one + 19 * 4_096),
        Err(Refused(format!("writing this client would take more than {} bytes of text, the generator's budget", one + 19 * 4_096))),
        "19 more walks of a {}-byte name were not charged",
        value.len()
    );
    // A method's names are walked the same way.
    let (_, deep) = deep();
    let methods = |count: usize| (0..count).map(|i| method(&format!("M{i}"), &value, &value)).collect::<Vec<_>>();
    let served = |count: usize| {
        let mut demo = file("demo.proto", "demo", vec![], vec![service("Demo", methods(count))]);
        demo.dependency.push("deep.proto".into());
        bytes(vec![deep.clone(), demo])
    };
    let one = least_budget(&served(1));
    assert!(generate_within(&served(10), "demo", one + 9 * 4_096).is_err(), "18 more walks of a long name were not charged");
    // And a package shared by many files is walked once for each, charged each time.
    let files = |count: usize| {
        let mut all: Vec<FileDescriptorProto> = (0..count).map(|i| file(&format!("deep{i}.proto"), &package, vec![], vec![])).collect();
        all.push(file("demo.proto", "demo", vec![message("Req", vec![]), message("Rep", vec![])], vec![service("Demo", vec![method("Do", ".demo.Req", ".demo.Rep")])]));
        bytes(all)
    };
    let one = least_budget(&files(1));
    assert!(generate_within(&files(20), "demo", one + 19 * 4_096).is_err(), "19 more walks of a long package were not charged");
}

/// The doc comment written just before the first `marker` in `text`.
fn doc_before<'t>(text: &'t str, marker: &str) -> &'t str {
    let at = text.find(marker).unwrap_or_else(|| panic!("{marker:?} is not in:\n{text}"));
    let start = text[..at].rfind("/**").unwrap_or_else(|| panic!("no doc before {marker:?}"));
    let doc = &text[start..at];
    assert!(!doc.contains(";\n") && !doc.contains("{\n  "), "the doc before {marker:?} is not its own:\n{doc}");
    doc
}

#[test]
fn the_dictionary_note_is_on_maps_and_struct_and_the_json_note_on_json_values() {
    let wk = |name: &str, number: i32, ty: &str| field(name, number, Type::Message, Some(&format!(".google.protobuf.{ty}")));
    let fields = vec![
        repeated(field("by_name", 1, Type::Message, Some(".demo.Holder.ByNameEntry"))),
        wk("one", 2, "Struct"),
        repeated(wk("many", 3, "Struct")),
        wk("value", 4, "Value"),
        wk("list", 5, "ListValue"),
        repeated(wk("values", 6, "Value")),
        field("plain", 7, Type::String, None),
    ];
    let holder = DescriptorProto { nested_type: vec![map_entry("ByNameEntry", Type::String, field("value", 2, Type::String, None))], ..message("Holder", fields) };
    let description = demo(
        vec![holder],
        vec![
            method("Hold", ".demo.Holder", ".demo.Rep"),
            method("Shape", ".demo.Req", ".google.protobuf.Struct"),
            method("Json", ".demo.Req", ".google.protobuf.Value"),
            log("Feed", ".google.protobuf.Struct", ".google.protobuf.Struct"),
        ],
    );
    let text = generated(&description);
    for marker in ["  byName: ", "  one?: ", "  shape(input: ", "export type DemoEntry = ", "export type DemoState = "] {
        let doc = doc_before(&text, marker);
        assert!(doc.contains(OBJECT_NOTE), "{marker:?}: {doc}");
        assert!(!doc.contains(JSON_OBJECT_NOTE), "{marker:?}: {doc}");
    }
    assert!(doc_before(&text, "  many: ").contains(EACH_OBJECT_NOTE));
    for marker in ["  value?: ", "  list?: ", "  values: ", "  json(input: ", "export type JsonValue = "] {
        let doc = doc_before(&text, marker);
        assert!(doc.contains(JSON_OBJECT_NOTE), "{marker:?}: {doc}");
        assert!(!doc.contains("ordinary JavaScript object"), "{marker:?}: {doc}");
    }
    assert!(text.contains(";\n  plain: string;"), "a plain string has no doc: {text}");
    assert!(!doc_before(&text, "  do(input: ").contains("hasOwn"));
    // Each note where it was asked for, and nowhere else: the five dictionaries (the map, the
    // `Struct` field, the method's reply, the log's entry and state), the list of `Struct`, and
    // the five JSON values (three fields, the method's reply and the file's `JsonValue`). The
    // input interface repeats the fields' docs.
    assert_eq!(text.matches(OBJECT_NOTE).count(), 2 * 2 + 3, "{text}");
    assert_eq!(text.matches(EACH_OBJECT_NOTE).count(), 2, "{text}");
    assert_eq!(text.matches(JSON_OBJECT_NOTE).count(), 3 * 2 + 2, "{text}");
}

/// The least budget a description with a log and questions for another ship fits, found by
/// halving, pinned: every charge for the text the generator writes for a log's functions and for
/// another ship's questions counts toward it, so a charge left out moves it. (A change to what the
/// generator writes or charges there moves it too, on purpose: then the number is set again.)
#[test]
fn the_text_for_logs_and_other_ships_is_charged_to_the_budget() {
    let methods = vec![
        question("Look", ".demo.Req", ".demo.Rep"),
        question("Count", ".google.protobuf.Empty", ".demo.Rep"),
        question("Then", ".demo.Req", ".demo.Rep"),
        log("Things", ".demo.Req", ".demo.Rep"),
    ];
    let description = bytes(vec![
        file("demo.proto", "demo", vec![message("Req", vec![field("name", 1, Type::String, None)]), message("Rep", vec![field("n", 1, Type::Uint64, None)])], vec![service("Demo", methods.clone()), service("Other", vec![log("History", ".google.protobuf.Empty", ".demo.Rep")])]),
    ]);
    let text = generate(&description, "demo").unwrap();
    let (mut low, mut high) = (0usize, MOST_TEXT_BYTES);
    while low + 1 < high {
        let middle = (low + high) / 2;
        if generate_within(&description, "demo", middle).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert!(text.len() <= high, "{} > {high}", text.len());
    eprintln!("the least budget: {high}; the text: {} bytes", text.len());
    assert_eq!(high, PINNED_LEAST_BUDGET);
}

const PINNED_LEAST_BUDGET: usize = 53_791;
