// Sign-in speaks protobuf, written by hand in ship.ts: the SignInRequest it sends is held byte
// for byte to what prost (the Rust side) encodes, and the token is read from a SignInReply that
// prost encoded, with a device beside it. A valid reply followed by each malformed suffix is
// taken or refused as prost takes or refuses it, apart from the cases where the client is
// stricter on purpose (a group, a token whose bytes are not printable ASCII). Run by
// runtime/tests/client_ts.rs, which gives the Rust encodings and what prost made of each.

import assert from "node:assert/strict";
import { ShipError, signIn } from "../ship.ts";
import { cases, env, fakeServer, rejection } from "./support.mjs";

const requests = JSON.parse(env("SHIP_SIGNIN_CASES"));
const reply = Buffer.from(env("SHIP_SIGNIN_REPLY"), "hex");
const token = env("SHIP_SIGNIN_TOKEN");
const replies = JSON.parse(env("SHIP_SIGNIN_REPLIES"));

/** Sign in against a server that answers with `bytes`: the token, or the error. */
async function signInWith(bytes) {
  const server = await fakeServer((_request, response) => { response.writeHead(200, { "Content-Type": "application/x-protobuf" }); response.end(bytes); });
  try {
    return await signIn({ url: server.url, code: "c", label: "l" });
  } finally {
    await server.close();
  }
}

await cases([
  ["request-bytes-as-prost-writes-them", async () => {
    assert.ok(requests.length >= 4);
    for (const { code, label, hex } of requests) {
      const server = await fakeServer((_request, response) => { response.writeHead(200, { "Content-Type": "application/x-protobuf" }); response.end(reply); });
      await signIn({ url: server.url, ship: "zod", code, label });
      const [sent] = server.requests;
      assert.equal(sent.method, "POST");
      assert.equal(sent.url, "/ships/zod/signin");
      assert.equal(sent.headers["content-type"], "application/x-protobuf");
      assert.equal(sent.body.toString("hex"), hex, JSON.stringify({ code, label }));
      await server.close();
    }
  }],
  ["token-read-and-sent-after", async () => {
    let calls = 0;
    const server = await fakeServer((request, response) => {
      calls += 1;
      if (request.url.endsWith("/signin")) {
        response.writeHead(200, { "Content-Type": "application/x-protobuf" });
        response.end(reply);
      } else {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(JSON.stringify({ authorization: request.headers.authorization }));
      }
    });
    const signed = await signIn({ url: `${server.url}/`, code: "c", label: "l" });
    assert.equal(signed.token, token);
    assert.deepEqual(await signed.ship.call("a", "i", "m", {}), { authorization: `Bearer ${token}` });
    assert.equal(server.requests[0].url, "/signin", "with no ship named, the host is the ship");
    assert.equal(calls, 2);
    await server.close();
  }],
  ["malformed-replies-refused-as-prost-refuses-them", async () => {
    assert.ok(replies.length >= 12);
    for (const { name, hex, prost, stricter, token: expected } of replies) {
      const bytes = Buffer.from(hex, "hex");
      // Taken when prost decodes it, it holds a token (a reply without one is no sign-in), and
      // the client is not stricter on purpose.
      const taken = prost && expected !== "" && !stricter;
      if (taken) {
        let signed;
        try {
          signed = await signInWith(bytes);
        } catch (error) {
          assert.fail(`${name}: prost takes it, and the client refused it: ${error}`);
        }
        assert.equal(signed.token, expected, name);
      } else {
        const error = await rejection(signInWith(bytes), ShipError, name);
        assert.deepEqual([error.kind, error.status, error.text], ["failed", 200, "the sign-in reply could not be read"], name);
      }
    }
  }],
]);
