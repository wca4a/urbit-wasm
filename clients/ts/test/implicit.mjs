// A client generated from a description whose service is `Then` and whose methods are named as
// functions JavaScript calls by itself (`ToJSON`, `Then`, `ToString`, `ValueOf`, `__proto__`):
// loading it, awaiting it, writing its functions as JSON and making them strings calls nothing,
// and every name in its metadata is a property of its own. Run by runtime/tests/client_ts.rs,
// which writes the client.

import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { cases, env } from "./support.mjs";

const file = env("SHIP_IMPLICIT_FILE");
const sent = [];
const caller = { call: async (...args) => { sent.push(args); return {}; } };

await cases([
  ["nothing-called-by-itself", async () => {
    // A module that exported `then` would be awaited by its own `then` here.
    const client = await import(pathToFileURL(file).href);
    assert.equal(typeof client.then, "undefined");
    assert.equal(typeof client.then_, "function");
    const functions = client.then_(caller);
    assert.deepEqual(Object.keys(functions).sort(), ["__proto___", "then_", "toJSON_", "toString_", "valueOf_"]);
    // Written as JSON, awaited, made a string and a number: nothing is sent.
    JSON.stringify({ book: functions });
    await Promise.resolve(functions);
    void `${String(functions)}`;
    void (Number(functions) + 1);
    assert.deepEqual(sent, []);
    await functions.toJSON_("x");
    assert.deepEqual(sent, [["then", "then", "ToJSON", "x", undefined]]);
  }],
  ["every-metadata-key-is-its-own", async () => {
    const client = await import(pathToFileURL(file).href);
    const methods = client.INTERFACES.then.methods;
    assert.equal(Object.hasOwn(methods, "__proto__"), true);
    assert.equal(methods.__proto__ === "command" || Object.getOwnPropertyDescriptor(methods, "__proto__").value === "command", true);
    assert.equal(Object.getPrototypeOf(methods), Object.prototype);
    assert.deepEqual(Object.keys(methods), ["ToJSON", "Then", "ToString", "ValueOf", "__proto__"]);
  }],
]);
