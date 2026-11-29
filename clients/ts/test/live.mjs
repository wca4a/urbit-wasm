// Every case of the README's "JSON, as the generated code reads and writes it" that the
// generated clients can show, against a real ship with the guestbook (as `guestbook`) and the kit
// (as `kit`), the kit's `WellKnown` carrying every supported well-known type, the floats and the
// maps with integer and bool keys there and back. Run by runtime/tests/client_ts.rs.

import assert from "node:assert/strict";
import { ShipFault, base64ToBytes, bytesToBase64, isFault, signIn } from "../ship.ts";
import { guestbook, visits } from "../generated/guestbook.ts";
import { api, command, files, kit } from "../generated/kit.ts";
import { cases, env, rejection } from "./support.mjs";

const { ship, token } = await signIn({ url: env("SHIP_URL"), ship: env("SHIP_NAME"), code: env("SHIP_CODE"), label: "the live tests" });
assert.equal(typeof token, "string");
const book = guestbook(ship);
const tools = kit(ship);
const total = async () => (await book.lookup({ prefix: "", limit: 0 })).total;

await cases([
  ["every-field", async () => {
    const signed = await book.sign({
      signature: {
        name: "every field",
        stamp: bytesToBase64(new Uint8Array([0, 1, 2, 250, 255])),
        mood: "MOOD_GRUMPY",
        from: { town: "Lisbon", ship: "~sampel-palnet" },
        tags: ["first", "second"],
        scores: { chess: "9007199254740993", go: -3n },
        email: "guest@example.com",
        age: 41,
        signedAt: 18446744073709551615n,
      },
    });
    assert.deepEqual(signed, { number: "1", total: "1" });
    const back = await book.get({ number: signed.number });
    assert.deepEqual(back, {
      number: "1", name: "every field", stamp: "AAEC+v8=", mood: "MOOD_GRUMPY", from: { town: "Lisbon", ship: "~sampel-palnet" },
      tags: ["first", "second"], scores: { chess: "9007199254740993", go: "-3" }, email: "guest@example.com", age: 41, signedAt: "18446744073709551615",
    });
    assert.deepEqual(base64ToBytes(back.stamp), new Uint8Array([0, 1, 2, 250, 255]));
  }],
  ["64-bit-string-or-bigint", async () => {
    for (const signedAt of ["18446744073709551615", 2n ** 60n, 18446744073709551615n]) {
      const { number } = await book.sign({ signature: { name: "long", signedAt } });
      assert.equal((await book.get({ number })).signedAt, BigInt(signedAt).toString());
    }
    assert.equal((await book.get({ number: 1n })).name, "every field");
    assert.equal((await book.get({ number: "1" })).name, "every field");
  }],
  ["defaults-written", async () => {
    const { number } = await book.sign({ signature: { name: "plain" } });
    assert.deepEqual(await book.get({ number }), { number, name: "plain", stamp: "", mood: "MOOD_UNSPECIFIED", tags: [], scores: {}, signedAt: "0" });
  }],
  ["enum-name-or-number", async () => {
    const { number } = await book.sign({ signature: { name: "by number", mood: 1 } });
    assert.equal((await book.get({ number })).mood, "MOOD_HAPPY");
  }],
  ["oneof-alone", async () => {
    const { number } = await book.sign({ signature: { name: "by ship", ship: "~zod" } });
    const back = await book.get({ number });
    assert.equal(back.ship, "~zod");
    assert.equal("email" in back, false);
  }],
  ["optional-left-out-or-zero", async () => {
    const before = await total();
    assert.equal((await book.lookup({ prefix: "every" })).signatures.length, 1);
    assert.equal((await book.lookup({ prefix: "every", limit: 0 })).signatures.length, 0);
    assert.equal(await total(), before);
  }],
  ["timestamp-and-wrapper", async () => {
    assert.deepEqual(await tools.clock("2026-11-25T12:00:00.250Z"), { at: "2026-11-25T12:00:00.250+00:00", millis: "1795608000250" });
    assert.deepEqual(await tools.clock("2026-11-25T12:00:00+01:00"), { at: "2026-11-25T11:00:00+00:00", millis: "1795604400000" });
  }],
  ["bare-wrapper", async () => {
    assert.equal(await tools.flag(true), false);
    assert.equal(await tools.flag(false), true);
  }],
  ["declared-json-names-and-type", async () => {
    assert.deepEqual(await tools.type({ name: "x", alias: "y", counts: ["1", 2n, "3"], level: "LEVEL_HIGH", "::pbjson::alias": "kept" }), {
      name: "the type of x", alias: "y", counts: ["1", "2", "3"], level: "LEVEL_HIGH", "::pbjson::alias": "kept",
    });
    assert.equal((await tools.type({ level: 1 })).level, "LEVEL_HIGH");
  }],
  ["echo-command", async () => {
    assert.deepEqual(await tools.echo({ name: "echo" }), { name: "echo", alias: "", counts: [], level: "LEVEL_UNSPECIFIED", "::pbjson::alias": "" });
  }],
  ["interfaces-api-command-files", async () => {
    assert.equal((await api(ship).which()).name, "api");
    assert.equal((await command(ship).which()).name, "command");
    assert.equal((await files(ship).which()).name, "files");
  }],
  ["empty-in-and-out", async () => {
    const counter = visits(ship);
    assert.deepEqual(await counter.count(), { visits: "0" });
    assert.deepEqual(await counter.visit({ who: "~nec" }), { visits: "1" });
    assert.deepEqual(await counter.count(), { visits: "1" });
    assert.deepEqual(await tools.followCounter(), {});
  }],
  ["every-well-known-type-live", async () => {
    const one = {
      empty: {}, timestamp: "2026-11-25T12:00:00.250Z", duration: "1.5s", fieldMask: { paths: ["a.b", "c"] }, any: { typeUrl: "type.googleapis.com/x.Y", value: "AQID" },
      struct: { a: 1, b: [null, "x"], c: { d: true } }, value: { k: [1, null] }, listValue: [1, "x", null, false], doubleValue: "NaN", floatValue: 1.5,
      int64Value: "-5", uint64Value: 18446744073709551615n, int32Value: -1, uint32Value: 4000000000, boolValue: true, stringValue: "s", bytesValue: "AAEC",
    };
    const sent = {
      ...one,
      emptys: [{}, {}], timestamps: ["1970-01-01T00:00:00Z"], durations: ["-0.000000005s", "60s"], fieldMasks: [{ paths: [] }, { paths: ["x"] }], anys: [{}],
      structs: [{}, { n: null }], values: [null, 2, "two", [], {}], listValues: [[1, null], [], [[null]]], doubleValues: ["Infinity", "-Infinity", 2.5], floatValues: [0.5],
      int64Values: [-9007199254740993n], uint64Values: ["1"], int32Values: [2147483647], uint32Values: [0], boolValues: [false], stringValues: [""], bytesValues: ["/w=="],
      nullValue: null, maybeNull: null, real: "-Infinity", single: 2.5, reals: [1.5, "NaN", "Infinity"],
      byInt32: { "1": "one", "-2": "minus two" }, byInt64: { "9007199254740993": "big" }, byBool: { true: "yes", false: "no" }, listsByName: { a: [1, null], b: [] },
      nulls: [null, null],
    };
    const back = await tools.wellKnown(sent);
    assert.deepEqual(back, {
      empty: {}, timestamp: "2026-11-25T12:00:00.250+00:00", duration: "1.500s", fieldMask: { paths: ["a.b", "c"] }, any: { typeUrl: "type.googleapis.com/x.Y", value: "AQID" },
      struct: { a: 1, b: [null, "x"], c: { d: true } }, value: { k: [1, null] }, listValue: [1, "x", null, false], doubleValue: null, floatValue: 1.5,
      int64Value: "-5", uint64Value: "18446744073709551615", int32Value: -1, uint32Value: 4000000000, boolValue: true, stringValue: "s", bytesValue: "AAEC",
      emptys: [{}, {}], timestamps: ["1970-01-01T00:00:00+00:00"], durations: ["-0.000000005s", "60s"], fieldMasks: [{}, { paths: ["x"] }], anys: [{}],
      structs: [{}, { n: null }], values: [null, 2, "two", [], {}], listValues: [[1, null], [], [[null]]], doubleValues: [null, null, 2.5], floatValues: [0.5],
      int64Values: ["-9007199254740993"], uint64Values: ["1"], int32Values: [2147483647], uint32Values: [0], boolValues: [false], stringValues: [""], bytesValues: ["/w=="],
      nullValue: null, real: null, single: 2.5, reals: [1.5, null, null],
      byInt32: { "1": "one", "-2": "minus two" }, byInt64: { "9007199254740993": "big" }, byBool: { true: "yes", false: "no" }, listsByName: { a: [1, null], b: [] },
      nulls: [null, null],
    });
    // Unset: the fields with presence are left out, and a null for one with presence is read as left out.
    const empty = await tools.wellKnown({ maybeNull: null });
    assert.equal("maybeNull" in empty, false);
    assert.equal("timestamp" in empty, false);
    assert.equal(empty.nullValue, null);
    assert.deepEqual([empty.real, empty.single, empty.emptys, empty.byBool], [0, 0, [], {}]);
  }],
  ["map-keys-two-spellings-one-key", async () => {
    const back = await tools.wellKnown({ byInt32: { "1": "first", "01": "second" } });
    assert.deepEqual(Object.keys(back.byInt32), ["1"]);
  }],
  ["refusal-keeps-nothing", async () => {
    const before = await total();
    const fault = await rejection(book.sign({ signature: { name: "" } }), ShipFault);
    assert.equal(isFault(fault, "no-name"), true);
    assert.deepEqual([fault.code, fault.message, fault.status], ["no-name", "a signature needs a name", 422]);
    assert.equal(await total(), before);
    // Spoil writes the book, appends to the log and counts, then refuses: none of it is kept.
    const spoils = (await book.report()).spoils;
    const spoilt = await rejection(book.spoil(), ShipFault);
    assert.equal(spoilt.code, "spoilt");
    assert.equal(await total(), before);
    assert.equal((await book.report()).spoils, spoils);
  }],
  ["question-fault", async () => {
    const fault = await rejection(book.get({ number: "999" }), ShipFault);
    assert.deepEqual([fault.code, fault.message, fault.status], ["no-such-signature", "this book has no signature 999", 422]);
    const borrowed = await rejection(tools.borrow({ agent: "guestbook", number: "999" }), ShipFault);
    assert.equal(borrowed.code, "no-such-signature");
  }],
  ["body-not-understood", async () => {
    const fault = await rejection(ship.call("guestbook", "guestbook", "Sign", { signature: { name: 5 } }), ShipFault);
    assert.deepEqual([fault.code, fault.status], ["ship.not-understood", 400]);
    assert.match(fault.message, /the body of Sign is not its input written as JSON/);
  }],
  ["app-ship-code", async () => {
    const fault = await rejection(tools.refuse({ name: "ship.anything", alias: "m" }), ShipFault);
    assert.deepEqual([fault.code, fault.message, fault.status], ["app.ship.anything", "m", 422]);
  }],
]);
await ship.signOut();
