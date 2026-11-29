//! What the generator holds and allocates while it works, measured with a counting allocator in a
//! test binary of its own: the index of declarations borrows every name from the description, so
//! a long package shared by thousands of declarations, none of them reached, is not copied for
//! each; a long package with thousands of methods is not copied for each method either, so what
//! is allocated in all stays within a small multiple of the budget; and a refusal past the budget
//! holds little more than the budget. The tests take turns, since they share the counters.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use prost::Message;
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MethodDescriptorProto, ServiceDescriptorProto};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let held = HELD.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(held, Ordering::SeqCst);
            TOTAL.fetch_add(layout.size(), Ordering::SeqCst);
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

#[test]
fn a_long_package_shared_by_thousands_of_declarations_not_reached_is_not_copied_for_each() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    const MESSAGES: usize = 3_000;
    let package = "p".repeat(60_000);
    let string = |name: &str| FieldDescriptorProto { name: Some(name.into()), number: Some(1), label: Some(Label::Optional as i32), r#type: Some(Type::String as i32), json_name: Some(name.into()), ..Default::default() };
    let mut messages: Vec<DescriptorProto> = (0..MESSAGES).map(|i| DescriptorProto { name: Some(format!("M{i}")), field: vec![string("x")], ..Default::default() }).collect();
    messages.push(DescriptorProto { name: Some("Req".into()), field: vec![string("name")], ..Default::default() });
    let call = MethodDescriptorProto { name: Some("Do".into()), input_type: Some(format!(".{package}.Req")), output_type: Some(format!(".{package}.Req")), ..Default::default() };
    let file = FileDescriptorProto {
        name: Some("many.proto".into()),
        package: Some(package),
        syntax: Some("proto3".into()),
        message_type: messages,
        service: vec![ServiceDescriptorProto { name: Some("Demo".into()), method: vec![call], ..Default::default() }],
        ..Default::default()
    };
    let bytes = FileDescriptorSet { file: vec![file] }.encode_to_vec();
    assert!(bytes.len() < 1 << 20, "{} bytes", bytes.len());
    let start = HELD.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let text = ship_client_gen::generate(&bytes, "demo").unwrap();
    let held = PEAK.load(Ordering::SeqCst) - start;
    assert!(text.contains("export interface Req {"));
    assert!(!text.contains("M1"));
    // A copy of the package for each declaration would be 180 MB.
    assert!(held < 8 << 20, "the generator held {held} bytes at most");
}

/// What `run` held at most above what was held when it began, and what it allocated in all.
fn measured<T>(run: impl FnOnce() -> T) -> (T, usize, usize) {
    let start = HELD.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let total = TOTAL.load(Ordering::SeqCst);
    let value = run();
    (value, PEAK.load(Ordering::SeqCst) - start, TOTAL.load(Ordering::SeqCst) - total)
}

#[test]
fn a_long_package_with_thousands_of_methods_allocates_within_a_small_multiple_of_the_budget() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // A package of 128 KiB and 2,000 methods taking and giving google.protobuf.Empty: a copy of
    // the package for each method, as for a refusal's words made ahead of time, would be 256 MiB.
    const METHODS: usize = 2_000;
    let package = "p".repeat(128 << 10);
    let methods: Vec<MethodDescriptorProto> = (0..METHODS)
        .map(|i| MethodDescriptorProto { name: Some(format!("M{i}")), input_type: Some(".google.protobuf.Empty".into()), output_type: Some(".google.protobuf.Empty".into()), ..Default::default() })
        .collect();
    let file = FileDescriptorProto {
        name: Some("many.proto".into()),
        package: Some(package),
        syntax: Some("proto3".into()),
        service: vec![ServiceDescriptorProto { name: Some("Demo".into()), method: methods, ..Default::default() }],
        ..Default::default()
    };
    let bytes = FileDescriptorSet { file: vec![file] }.encode_to_vec();
    assert!(bytes.len() < 1 << 20, "{} bytes", bytes.len());
    let (text, held, total) = measured(|| ship_client_gen::generate(&bytes, "demo"));
    let text = text.unwrap();
    assert!(text.contains("m1999(options?: CallOptions)"));
    let budget = ship_client_gen::MOST_TEXT_BYTES;
    eprintln!("2,000 methods under a 128 KiB package: {total} bytes allocated in all, {held} held at most, a client of {} bytes", text.len());
    assert!(total < 4 * budget, "the generator allocated {total} bytes in all, and held {held} at most");
}

#[test]
fn a_refusal_past_the_budget_holds_little_more_than_the_budget() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // A long oneof name copied into the doc of each of many members: a client of megabytes, refused
    // under a budget of 256 KiB.
    let group = "g".repeat(5_000);
    let string = |name: String, number: i32| FieldDescriptorProto {
        name: Some(name.clone()),
        number: Some(number),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        json_name: Some(name),
        oneof_index: Some(0),
        ..Default::default()
    };
    let wide = DescriptorProto {
        name: Some("Wide".into()),
        field: (0..400).map(|i| string(format!("m{i}"), i + 1)).collect(),
        oneof_decl: vec![prost_types::OneofDescriptorProto { name: Some(group), ..Default::default() }],
        ..Default::default()
    };
    let call = MethodDescriptorProto { name: Some("Do".into()), input_type: Some(".demo.Wide".into()), output_type: Some(".demo.Wide".into()), ..Default::default() };
    let file = FileDescriptorProto {
        name: Some("wide.proto".into()),
        package: Some("demo".into()),
        syntax: Some("proto3".into()),
        message_type: vec![wide],
        service: vec![ServiceDescriptorProto { name: Some("Demo".into()), method: vec![call], ..Default::default() }],
        ..Default::default()
    };
    let bytes = FileDescriptorSet { file: vec![file] }.encode_to_vec();
    let budget = 256 << 10;
    let (refused, held, _) = measured(|| ship_client_gen::generate_within(&bytes, "demo", budget));
    assert!(refused.is_err());
    eprintln!("a refusal past a budget of {budget}: {held} bytes held at most, the description being {}", bytes.len());
    assert!(held < 2 * budget + 4 * bytes.len() + (64 << 10), "a refusal past a budget of {budget} held {held} bytes, the description being {}", bytes.len());
}

#[test]
fn a_refusal_past_the_budget_keeps_no_list_of_services_it_did_not_charge() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // 20,000 services: each one kept by the walk is charged first, so a small budget stops the
    // list early instead of holding all of them.
    let file = FileDescriptorProto {
        name: Some("many.proto".into()),
        package: Some("demo".into()),
        syntax: Some("proto3".into()),
        service: (0..20_000).map(|i| ServiceDescriptorProto { name: Some(format!("S{i}")), ..Default::default() }).collect(),
        ..Default::default()
    };
    let bytes = FileDescriptorSet { file: vec![file] }.encode_to_vec();
    // What decoding alone holds, so that only the generator's own share is measured beyond it.
    let (_, decoding, _) = measured(|| ship_proto::describe::decode(&bytes).map(|set| set.file.len()));
    let budget = 64 << 10;
    let (refused, held, _) = measured(|| ship_client_gen::generate_within(&bytes, "demo", budget));
    assert!(refused.is_err());
    eprintln!("20,000 services under a budget of {budget}: {held} bytes held at most, decoding alone {decoding}");
    assert!(held < decoding + 2 * budget + (64 << 10), "a refusal past a budget of {budget} held {held} bytes, decoding alone {decoding}");
}
