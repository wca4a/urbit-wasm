//! What the SDK makes of receipts and answers, and the check `typed_agent!` makes at compile
//! time. These parts call no host function, so they run on the machine doing the build.

use super::*;
use crate::{Receipt, Verdict};

fn receipt(verdict: Verdict, replied: bool, reply: Vec<u8>) -> Receipt {
    Receipt { verdict: verdict as i32, replied, reply, reason: "why".into(), ..Default::default() }
}

#[test]
fn a_lost_a_failed_and_a_replyless_receipt_are_told_apart() {
    let lost = __receipt::<Fault>(&receipt(Verdict::Lost, false, vec![]));
    let failed = __receipt::<Fault>(&receipt(Verdict::Failed, false, vec![]));
    let replyless = __receipt::<Fault>(&receipt(Verdict::Ran, false, vec![]));
    assert_eq!(lost, Err(CallError::Lost("why".into())));
    assert_eq!(failed, Err(CallError::NotRun(Verdict::Failed, "why".into())));
    assert_eq!(replyless, Err(CallError::NoReply("why".into())));
    assert_eq!(lost.unwrap_err().to_string(), "the command is lost, and nobody can tell whether it ran: why");
    assert_eq!(failed.unwrap_err().to_string(), "the command did not run (VERDICT_FAILED): why");
    // With a reply, it is decoded.
    let reply = CallReply { result: Some(Replied::Body(fault("a", "b").encode_to_vec())) }.encode_to_vec();
    assert_eq!(__receipt::<Fault>(&receipt(Verdict::Ran, true, reply)), Ok(fault("a", "b")));
}

#[test]
fn a_refused_receipt_is_its_fault_or_did_not_run_without_one() {
    // REFUSED with a fault: the fault, typed, whatever the reason says.
    let refused = Receipt { fault: Some(fault("no-name", "a signature needs a name")), ..receipt(Verdict::Refused, false, vec![]) };
    let called = __receipt::<Fault>(&refused);
    assert_eq!(called, Err(CallError::Fault(fault("no-name", "a signature needs a name"))));
    assert_eq!(called.unwrap_err().to_string(), "no-name: a signature needs a name");
    // REFUSED with none (the other ship broke the protocol, or its fault was let go): not run,
    // with the reason.
    let bare = __receipt::<Fault>(&receipt(Verdict::Refused, false, vec![]));
    assert_eq!(bare, Err(CallError::NotRun(Verdict::Refused, "why".into())));
    assert_eq!(bare.unwrap_err().to_string(), "the command did not run (VERDICT_REFUSED): why");
    // A fault beside any other verdict is not taken for one (this ship's runtime lets such a
    // fault go before the agent is told; if one came anyway, the verdict decides).
    let odd = Receipt { fault: Some(fault("x", "y")), ..receipt(Verdict::Failed, false, vec![]) };
    assert_eq!(__receipt::<Fault>(&odd), Err(CallError::NotRun(Verdict::Failed, "why".into())));
    // RAN with a reply that is a CallReply holding a fault: the command answered with a fault
    // without refusing, and may have kept its changes. Not a refusal: not understood.
    let faulted = CallReply { result: Some(Replied::Fault(fault("oops", "kept anyway"))) }.encode_to_vec();
    match __receipt::<Fault>(&receipt(Verdict::Ran, true, faulted.clone())) {
        Err(CallError::NotUnderstood(why)) => assert!(why.contains("ran and answered with a fault (oops: kept anyway) without refusing"), "{why}"),
        other => panic!("{other:?}"),
    }
    // A question's reply holding a fault is still that fault.
    assert_eq!(__decode_reply::<Fault>(&faulted), Err(CallError::Fault(fault("oops", "kept anyway"))));
}

#[test]
fn the_compile_time_check_wants_the_same_interfaces_both_ways() {
    assert!(__same_interfaces(&["a", "b"], &["b", "a"]));
    assert!(!__same_interfaces(&["a", "b"], &["a"]));
    assert!(!__same_interfaces(&["a"], &["a", "b"]));
    assert!(!__same_interfaces(&["ab"], &["a"]));
    assert!(__same_interfaces(&[], &[]));
    // One wired twice, with every served one wired.
    assert!(!__same_interfaces(&["a", "b"], &["a", "a", "b"]));
}

#[test]
fn a_reply_is_written_in_the_form_the_call_asked_for_and_reserved_codes_are_rewritten() {
    use pbjson_types::Int64Value;
    let five = Int64Value { value: 5 };
    assert_eq!(__reply(Ok(five.clone()), false), Ok(five.encode_to_vec()));
    assert_eq!(__reply(Ok(five), true), Ok(b"\"5\"".to_vec()));
    assert_eq!(__reply::<Int64Value>(Err(fault("ship.no-such-method", "m")), true), Err(fault("app.ship.no-such-method", "m")));
    assert_eq!(__reply::<Int64Value>(Err(fault("mine", "m")), true), Err(fault("mine", "m")));
}

fn piece_of(piece: &ship_proto::Piece) -> Result<&str, &str> {
    match piece.is.as_ref().expect("a piece is one or the other") {
        ship_proto::piece::Is::Json(json) => Ok(json),
        ship_proto::piece::Is::Why(why) => Err(why),
    }
}

/// `ship.render` writes each entry and the state as JSON, says why for each that does not decode
/// or cannot be written, answers anyone but the owner as an unknown method is answered, and
/// refuses a body that is not a protobuf `Render`.
#[test]
fn a_render_writes_each_piece_or_says_why_and_is_the_owners_alone() {
    use pbjson_types::{Field, Int64Value};
    let entry: fn(&[u8]) -> ship_proto::Piece = __piece::<Int64Value>;
    let state: fn(&[u8]) -> ship_proto::Piece = __piece::<Field>;
    let unknown_kind = Field { kind: 99, ..Default::default() }.encode_to_vec();
    let asked = ship_proto::Render { entries: vec![Int64Value { value: 7 }.encode_to_vec(), vec![0xff, 0xff, 0xff], Vec::new()], state: Some(unknown_kind) };
    let body = asked.encode_to_vec();
    let rendered = ship_proto::Rendered::decode(&*render("book", &body, false, entry, Some(state)).unwrap()).unwrap();
    assert_eq!(rendered.entries.len(), 3);
    assert_eq!(piece_of(&rendered.entries[0]), Ok("\"7\""));
    // The decoder's own words, as `Undecoded::why` has them.
    let undecoded = Int64Value::decode(&[0xff, 0xff, 0xff][..]).unwrap_err().to_string();
    assert_eq!(piece_of(&rendered.entries[1]), Err(undecoded.as_str()));
    assert_eq!(piece_of(&rendered.entries[2]), Ok("\"0\""));
    let written = piece_of(rendered.state.as_ref().unwrap()).unwrap_err();
    assert!(written.starts_with("it decodes, and cannot be written as JSON: "), "{written}");
    // No state asked, none answered; a state for a history is why there is none.
    let bare = ship_proto::Render { entries: vec![], state: None }.encode_to_vec();
    assert_eq!(ship_proto::Rendered::decode(&*render("book", &bare, false, entry, Some(state)).unwrap()).unwrap(), ship_proto::Rendered::default());
    let history = ship_proto::Rendered::decode(&*render("book", &body, false, entry, None).unwrap()).unwrap();
    assert_eq!(piece_of(history.state.as_ref().unwrap()), Err(HISTORY_HAS_NO_STATE));
    // Through the generated entry: anyone but the owner itself (another agent, another ship, no
    // source at all) is answered exactly as an unknown method is; the owner is rendered for.
    let by = |owner: Option<bool>| Invocation { source: owner.map(|owner| ship_proto::Source { owner, ..Default::default() }), ..Default::default() };
    for other in [by(Some(false)), by(None)] {
        assert_eq!(__render("book", &other, &body, false, entry, Some(state)), Err(__no_such_method("book", RENDER)));
    }
    assert_eq!(__render("book", &by(Some(true)), &body, false, entry, Some(state)), render("book", &body, false, entry, Some(state)));
    // An interface's `read` never renders, and an interface with no log of its own answers its
    // render entry as an unknown method.
    struct Plain;
    impl Serve<()> for Plain {
        const INTERFACE: &'static str = "plain";
        fn command(method: &str, _: &[u8], _: bool) -> Result<Vec<u8>, Fault> {
            Err(__no_such_method("plain", method))
        }
        fn read(method: &str, _: &[u8], _: bool) -> Result<Vec<u8>, Fault> {
            Err(__no_such_method("plain", method))
        }
        fn checkpoint() -> Option<Vec<u8>> {
            None
        }
    }
    assert_eq!(<Plain as Serve<()>>::render(&by(Some(true)), &body, false), Err(__no_such_method("plain", RENDER)));
    // JSON, or a body that is not a Render: not understood.
    assert_eq!(render("book", &body, true, entry, Some(state)).unwrap_err().code, NOT_UNDERSTOOD);
    assert_eq!(render("book", &[0x0a, 0x05], false, entry, Some(state)).unwrap_err().code, NOT_UNDERSTOOD);
}
