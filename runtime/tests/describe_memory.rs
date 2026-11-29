//! What reading a description holds while it reads, not only what it keeps at the end. The
//! checks a description must pass are shared with the client generator
//! (`ship_proto::describe`); the walk keeps nothing of its own, and asks the reader whether an
//! earlier service was the same interface, so checking costs no more than keeping. A long
//! package shared by thousands of services must not be copied once per service while the walk
//! runs. Measured with a counting allocator, in a test binary of its own.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use prost_types::{FileDescriptorProto, FileDescriptorSet, ServiceDescriptorProto};
use ship_proto::describe::{self, Service, Sink};
use ship_proto::Message;

/// The system allocator, counting the bytes held now and the most held since the last reset.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Taken first by each test and held to its end, its fixtures' making and dropping included, so
/// that no other test allocates or resets the peak while one measures (the tests of a binary run
/// on threads at once).
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

/// The most bytes held above what was held when `run` began, while it ran.
fn peak_while<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let start = HELD.load(Ordering::SeqCst);
    PEAK.store(start, Ordering::SeqCst);
    let value = run();
    (value, PEAK.load(Ordering::SeqCst) - start)
}

/// A reader that keeps nothing, so that only what the walk holds is measured.
struct Nothing(usize);

impl<'a> Sink<'a> for Nothing {
    fn earlier(&self, _: &str) -> Option<String> {
        None
    }

    fn keep(&mut self, _: Service<'a>) {
        self.0 += 1;
    }
}

#[test]
fn a_long_package_shared_by_thousands_of_services_is_not_copied_for_each_while_checking() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // Inside the default limit of 256 KiB: a package of 60,000 bytes, and 3,000 services.
    const SERVICES: usize = 3_000;
    let package = "p".repeat(60_000);
    let file = FileDescriptorProto {
        name: Some("many.proto".into()),
        package: Some(package),
        service: (0..SERVICES).map(|i| ServiceDescriptorProto { name: Some(format!("S{i}")), ..Default::default() }).collect(),
        ..Default::default()
    };
    let bytes = FileDescriptorSet { file: vec![file] }.encode_to_vec();
    assert!(bytes.len() < 256 << 10, "{} bytes", bytes.len());
    let set = describe::decode(&bytes).unwrap();
    // The walk alone: a copy of the package for each service would be 180 MB.
    let (walked, held) = peak_while(|| {
        let mut sink = Nothing(0);
        describe::services(&set, &mut sink).map(|()| sink.0)
    });
    assert_eq!(walked, Ok(SERVICES));
    assert!(held < 64 << 10, "the walk held {held} bytes at most");
    // The runtime's reading, which keeps every interface: the package once, shared.
    let (described, held) = peak_while(|| runtime::api::describe(&bytes).map(|description| description.interfaces().count()));
    assert_eq!(described, Ok(SERVICES));
    assert!(held < 4 << 20, "describe held {held} bytes at most");
}

/// A one-service description whose service has these methods, each `(name, client streaming,
/// server streaming)`.
fn one_service(methods: &[(&str, bool, bool)]) -> Vec<u8> {
    use prost_types::MethodDescriptorProto;
    let method = |&(name, client, server): &(&str, bool, bool)| MethodDescriptorProto {
        name: Some(name.into()),
        input_type: Some(".demo.Thing".into()),
        output_type: Some(".demo.Thing".into()),
        client_streaming: Some(client),
        server_streaming: Some(server),
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("one.proto".into()),
        package: Some("demo".into()),
        service: vec![ServiceDescriptorProto { name: Some("Demo".into()), method: methods.iter().map(method).collect(), ..Default::default() }],
        ..Default::default()
    };
    FileDescriptorSet { file: vec![file] }.encode_to_vec()
}

#[test]
fn a_refusal_copies_no_name_before_its_one_sentence() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // A first method streaming from its caller, with a name of 200 KiB; and two logs with names
    // of 100 KiB each. The base made the service's full name and then the sentence; the walk
    // now borrows every name, and the sentence is the one thing made from them.
    let long = "m".repeat(200 << 10);
    let first = "a".repeat(100 << 10);
    let second = "b".repeat(100 << 10);
    for (methods, names) in [(vec![(long.as_str(), true, false)], long.len()), (vec![(first.as_str(), false, true), (second.as_str(), false, true)], first.len() + second.len())] {
        let bytes = one_service(&methods);
        assert!(bytes.len() < 256 << 10);
        let set = describe::decode(&bytes).unwrap();
        let mut sink = Nothing(0);
        let (refused, held) = peak_while(|| describe::services(&set, &mut sink).is_err());
        assert!(refused);
        assert!(held < 4 << 10, "the walk held {held} bytes to refuse");
        drop(set);
        // The runtime's whole reading: the decoded description and the one sentence, which is
        // what the base needed too, and no copy of a name beyond them.
        let (said, held) = peak_while(|| runtime::api::describe(&bytes).err().map(|why| why.len()));
        let said = said.expect("refused");
        assert!(said > names, "the sentence names the methods");
        assert!(held < names + said + (32 << 10), "describe held {held} bytes to refuse, the names being {names} and the sentence {said}");
    }
}
