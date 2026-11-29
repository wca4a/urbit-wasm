// Each way a call ends lands in the right one of the three outcomes: the reply, a ShipFault, or
// a ShipError of the right kind. Against the real ship where the real ship can say it, and
// against servers and transports on this machine that misbehave on purpose where it cannot. The
// token never shows. Run by runtime/tests/client_ts.rs.

import assert from "node:assert/strict";
import { inspect } from "node:util";
import { Ship, ShipError, ShipFault, base64ToBytes, isFault, signIn } from "../ship.ts";
import { guestbook } from "../generated/guestbook.ts";
import { kit } from "../generated/kit.ts";
import { cases, closedPort, env, fakeServer, rawServer, rejection, shown } from "./support.mjs";

const url = env("SHIP_URL");
const name = env("SHIP_NAME");
const codes = env("SHIP_CODES").split(",");
// A device's token, made by the Rust test, so that it can be looked for in everything an error
// shows, with every other token these tests hold.
const token = env("SHIP_TOKEN");
const ship = new Ship({ url, ship: name, token });
const tokens = [token];
const thrown = [];
const caught = async (promise, type) => {
  const error = await rejection(promise, type);
  thrown.push(error);
  return error;
};
const shipError = async (promise, kind, status) => {
  const error = await caught(promise, ShipError);
  assert.equal(error.kind, kind, inspect(error));
  assert.equal(error.status, status, inspect(error));
  return error;
};

const fakeToken = "fake-token-0123456789abcdef-0123456789";
tokens.push(fakeToken);
const atFake = (server) => new Ship({ url: server.url, token: fakeToken });
const answer = (status, body, type = "application/json", headers = {}) => (_request, response) => {
  response.writeHead(status, { "Content-Type": type, ...headers });
  response.end(body);
};
/** `promise`, or a failure naming `what` if it has not settled within `ms`: a deadline of a case's own. */
const within = async (promise, ms, what) => {
  let timer;
  const late = new Promise((_resolve, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not settled within ${ms} ms`)), ms); });
  try {
    return await Promise.race([promise, late]);
  } finally {
    clearTimeout(timer);
  }
};
/**
 * A body that gives `text` and then stays open, whose cancellation is recorded when it starts and
 * ends only when `release` is called.
 */
const heldBody = (text) => {
  const state = { cancelStarted: false, cancelEnded: false };
  let release = () => {};
  const body = new ReadableStream({
    start(controller) { controller.enqueue(new TextEncoder().encode(text)); },
    cancel() {
      state.cancelStarted = true;
      return new Promise((resolve) => { release = () => { state.cancelEnded = true; resolve(); }; });
    },
  });
  return { body, state, release: () => release() };
};
/** A `fetch` that answers every request with what `make` gives, counting how often it is asked. */
const transport = (make) => {
  const asked = [];
  const fetch = async (address, init) => {
    asked.push({ address, init });
    return make(address, init);
  };
  return { fetch, asked };
};

await cases([
  ["signin-gives-ship-and-token", async () => {
    const signed = await signIn({ url, ship: name, code: codes[0], label: "the outcome tests" });
    assert.deepEqual(Object.keys(signed).sort(), ["ship", "token"]);
    assert.ok(signed.ship instanceof Ship);
    tokens.push(signed.token);
    assert.deepEqual(await guestbook(new Ship({ url, ship: name, token: signed.token })).lookup({ limit: 0 }), { signatures: [], total: "0" });
    await signed.ship.signOut();
  }],
  ["reply", async () => {
    assert.deepEqual(await guestbook(ship).lookup({ prefix: "" }), { signatures: [], total: "0" });
  }],
  ["not-signed-in-unknown-token", async () => {
    const stranger = new Ship({ url, ship: name, token: "not-a-token-the-ship-ever-gave-to-anyone" });
    tokens.push("not-a-token-the-ship-ever-gave-to-anyone");
    const error = await shipError(guestbook(stranger).lookup({}), "not-signed-in", 401);
    assert.equal(error.text, "not signed in");
  }],
  ["not-signed-in-wrong-code", async () => {
    const error = await shipError(signIn({ url, ship: name, code: "wrong", label: "x" }), "not-signed-in", 401);
    assert.equal(error.text, "that sign-in code is not accepted");
  }],
  ["not-found-door-words", async () => {
    for (const [agent, iface, method, text] of [["nobody", "guestbook", "Get", "no such agent"], ["guestbook", "nothing", "Get", "this agent describes no such interface"], ["guestbook", "guestbook", "Nope", "this interface has no such method"], ["guestbook", "guestbook", "Signatures", "this interface has no such method"]]) {
      const error = await shipError(ship.call(agent, iface, method, {}), "not-found", 404);
      assert.equal(error.text, text);
    }
  }],
  ["too-large", async () => {
    // The Rust test starts this server taking at most 4096 bytes of body.
    const error = await shipError(guestbook(ship).sign({ signature: { name: "x".repeat(5000) } }), "too-large", 413);
    assert.ok(error.text.length > 0);
  }],
  ["agent-broke", async () => {
    await shipError(ship.call("fake", "guestbook", "Get", { number: "1" }), "agent-broke", 502);
  }],
  ["failed-refusal-breaking-the-code-rule", async () => {
    const error = await shipError(kit(ship).refuse({ name: "has a space", alias: "m" }), "failed", 422);
    assert.equal(error.text, "the command failed");
  }],
  ["failed-name-not-one", async () => {
    const error = await shipError(ship.call("Book", "guestbook", "Get", {}), "failed", 400);
    assert.equal(error.text, "not a valid name");
  }],
  ["failed-before-sending", async () => {
    const server = await fakeServer(answer(200, "{}"));
    const at = atFake(server);
    for (const [agent, iface, method] of [["", "i", "m"], [".", "i", "m"], ["a", "..", "m"], ["a", "i", "."], ["a\ud800", "i", "m"], ["a", "\udc00i", "m"]]) {
      await shipError(at.call(agent, iface, method, {}), "failed", 0);
    }
    const cycle = {};
    cycle.self = cycle;
    await shipError(at.call("a", "i", "m", cycle), "failed", 0);
    await shipError(at.call("a", "i", "m", undefined), "failed", 0);
    for (const odd of [NaN, Infinity, -Infinity]) {
      const error = await shipError(kit(at).wellKnown({ real: odd }), "failed", 0);
      assert.match(error.text, /give NaN and the infinities as the strings "NaN", "Infinity" and "-Infinity"; nothing was sent/);
    }
    assert.equal(server.requests.length, 0, "nothing was sent");
    // A bigint is written as its decimal string, and a name is percent-encoded part by part.
    await at.call("a/b", "i?x", "m#y", { n: 18446744073709551615n });
    assert.equal(server.requests[0].url, "/agents/a%2Fb/api/i%3Fx/m%23y");
    assert.equal(server.requests[0].body.toString(), "{\"n\":\"18446744073709551615\"}");
    assert.equal(server.requests[0].headers["content-type"], "application/json");
    await server.close();
  }],
  ["signin-refuses-with-shiperror-before-sending", async () => {
    const server = await fakeServer(answer(200, ""));
    for (const options of [{ url: "ftp://x", code: "c", label: "l" }, { url: "not an address", code: "c", label: "l" }, { url: server.url, code: "c\ud800", label: "l" }, { url: server.url, code: "c", label: "\udfffl" }, { url: server.url, ship: "..", code: "c", label: "l" }, { url: server.url, ship: "z\ud800", code: "c", label: "l" }]) {
      await shipError(signIn(options), "failed", 0);
    }
    const saved = globalThis.fetch;
    delete globalThis.fetch;
    try {
      await shipError(signIn({ url: server.url, code: "c", label: "l" }), "failed", 0);
    } finally {
      globalThis.fetch = saved;
    }
    assert.equal(server.requests.length, 0);
    await server.close();
  }],
  ["locked-after-five-wrong-codes", async () => {
    const locked = env("SHIP_LOCK_SHIP");
    const kinds = [];
    let last;
    for (let i = 0; i < 6; i++) {
      last = await caught(signIn({ url, ship: locked, code: `wrong-${i}`, label: "x" }), ShipError);
      kinds.push(last.kind);
    }
    assert.deepEqual(kinds, ["not-signed-in", "not-signed-in", "not-signed-in", "not-signed-in", "not-signed-in", "locked"]);
    assert.equal(last.status, 429);
    assert.ok(Number.isInteger(last.retryAfterSeconds) && last.retryAfterSeconds >= 1 && last.retryAfterSeconds <= 60, inspect(last));
  }],
  ["call-after-sign-out", async () => {
    const { ship: second, token: secondToken } = await signIn({ url, ship: name, code: codes[1], label: "to sign out" });
    tokens.push(secondToken);
    assert.deepEqual(await guestbook(second).lookup({ limit: 0 }), { signatures: [], total: "0" });
    await second.signOut();
    await shipError(guestbook(second).lookup({}), "not-signed-in", 401);
    await shipError(second.signOut(), "not-signed-in", 401);
  }],
  ["aborted-before-sending", async () => {
    const server = await fakeServer(answer(200, "{}"));
    const controller = new AbortController();
    controller.abort();
    await shipError(atFake(server).call("a", "i", "m", {}, { signal: controller.signal }), "aborted", 0);
    await shipError(signIn({ url: server.url, code: "c", label: "l", signal: controller.signal }), "aborted", 0);
    assert.equal(server.requests.length, 0);
    // Not even a fetch that pays no heed to signals is asked.
    const heedless = transport(() => new Response("{}", { headers: { "Content-Type": "application/json" } }));
    await shipError(new Ship({ url: server.url, token: fakeToken, fetch: heedless.fetch }).call("a", "i", "m", {}, { signal: controller.signal }), "aborted", 0);
    assert.equal(heedless.asked.length, 0);
    await server.close();
  }],
  ["aborted-while-held", async () => {
    let arrived;
    const held = new Promise((resolve) => { arrived = resolve; });
    const server = await rawServer(() => arrived());
    const controller = new AbortController();
    const call = atFake(server).call("a", "i", "m", {}, { signal: controller.signal });
    await held;
    controller.abort();
    await shipError(call, "aborted", 0);
    await server.close();
  }],
  ["no-answer-nothing-listening", async () => {
    const error = await shipError(new Ship({ url: await closedPort(), token: fakeToken }).call("a", "i", "m", {}), "no-answer", 0);
    assert.ok(error.text.startsWith("Nothing came back. This covers a ship that could not be reached at all as well as an answer lost on the way; the client cannot tell them apart, so treat a command as one that may have run."), error.text);
  }],
  ["no-answer-closed-before-answering", async () => {
    const server = await rawServer((socket) => socket.destroy());
    await shipError(atFake(server).call("a", "i", "m", {}), "no-answer", 0);
    assert.equal(server.seen(), 1, "sent once, never again");
    await server.close();
  }],
  ["no-answer-closed-mid-answer", async () => {
    const server = await rawServer((socket) => {
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"number\": \"1");
      socket.destroy();
    });
    await shipError(atFake(server).call("a", "i", "m", {}), "no-answer", 0);
    assert.equal(server.seen(), 1, "sent once, never again");
    await server.close();
  }],
  ["no-answer-body-fails-after-the-answer-began", async () => {
    // A Response that arrived, whose body then fails: the answer began and did not come whole.
    let resolved = 0;
    const broken = transport(() => {
      resolved += 1;
      const body = new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode("{\"par")); controller.error(new Error("the line dropped")); } });
      return new Response(body, { status: 200, headers: { "Content-Type": "application/json", "Retry-After": "30" } });
    });
    const error = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: broken.fetch }).call("a", "i", "m", {}), "no-answer", 0);
    assert.equal(resolved, 1, "fetch resolved, and the body failed after");
    assert.match(error.text, /the line dropped/);
    assert.equal(error.retryAfterSeconds, 30, "the delay the headers gave is kept");
    // Abandoned while the body was coming: aborted, and the delay kept too. The signal is live
    // when the headers arrive and is aborted only once the body is being read, so a client that
    // looked at the signal only when the headers came would call this no-answer.
    const controller = new AbortController();
    let reading;
    const began = new Promise((resolve) => { reading = resolve; });
    let fail;
    const abandoned = transport(() => {
      const response = new Response("{}", { status: 200, headers: { "Content-Type": "application/json", "Retry-After": "30" } });
      response.arrayBuffer = () => new Promise((_resolve, reject) => { fail = reject; reading(); });
      return response;
    });
    const call = new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: abandoned.fetch }).call("a", "i", "m", {}, { signal: controller.signal });
    await began;
    assert.equal(controller.signal.aborted, false, "the body was being read before the caller gave up");
    controller.abort();
    fail(new Error("the caller gave up"));
    const aborted = await shipError(call, "aborted", 0);
    assert.equal(aborted.retryAfterSeconds, 30, "the delay the headers gave is kept");
  }],
  ["forbidden", async () => {
    const server = await fakeServer(answer(403, "this request did not come from the ship's own page", "text/plain; charset=utf-8"));
    const error = await shipError(atFake(server).call("a", "i", "m", {}), "forbidden", 403);
    assert.equal(error.text, "this request did not come from the ship's own page");
    await server.close();
  }],
  ["locked-on-a-call-and-retry-after-on-any-answer", async () => {
    let server = await fakeServer(answer(429, "slow down", "text/plain", { "Retry-After": "7" }));
    const error = await shipError(atFake(server).call("a", "i", "m", {}), "locked", 429);
    assert.equal(error.retryAfterSeconds, 7);
    await server.close();
    server = await fakeServer(answer(503, "too busy; try again shortly", "text/plain", { "Retry-After": "5" }));
    const busy = await shipError(atFake(server).call("a", "i", "m", {}), "failed", 503);
    assert.equal(busy.retryAfterSeconds, 5);
    await server.close();
    server = await fakeServer(answer(503, "too busy", "text/plain", { "Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT" }));
    assert.equal((await shipError(atFake(server).call("a", "i", "m", {}), "failed", 503)).retryAfterSeconds, undefined);
    await server.close();
    // Ten digits are still whole seconds; a redirect carries its delay too.
    server = await fakeServer(answer(503, "much later", "text/plain", { "Retry-After": "1000000000" }));
    assert.equal((await shipError(atFake(server).call("a", "i", "m", {}), "failed", 503)).retryAfterSeconds, 1000000000);
    await server.close();
    server = await fakeServer((_request, response) => { response.writeHead(302, { Location: "/elsewhere", "Retry-After": "5" }); response.end(); });
    assert.equal((await shipError(atFake(server).call("a", "i", "m", {}), "failed", 302)).retryAfterSeconds, 5);
    await server.close();
    server = await fakeServer(answer(503, "past safe", "text/plain", { "Retry-After": "90071992547409930" }));
    assert.equal((await shipError(atFake(server).call("a", "i", "m", {}), "failed", 503)).retryAfterSeconds, undefined);
    await server.close();
  }],
  ["fault-only-at-the-doors-four-statuses", async () => {
    for (const status of [400, 404, 409, 422]) {
      const server = await fakeServer(answer(status, "{\"code\": \"c\", \"message\": \"m\"}"));
      const error = await caught(atFake(server).call("a", "i", "m", {}), ShipFault);
      assert.deepEqual([error.code, error.message, error.status], ["c", "m", status]);
      assert.equal(isFault(error, "c"), true);
      assert.equal(isFault(error, "other"), false);
      await server.close();
    }
    for (const [status, body, type, kind] of [
      [401, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "not-signed-in"],
      [403, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "forbidden"],
      [413, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "too-large"],
      [429, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "locked"],
      [502, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "agent-broke"],
      [500, "{\"code\": \"c\", \"message\": \"m\"}", "application/json", "failed"],
      [422, "{\"code\": \"c\", \"message\": \"m\"}", "text/plain", "failed"],
      [422, "{\"code\": 5, \"message\": \"m\"}", "application/json", "failed"],
      [422, "{\"code\": \"c\", \"message\": 5}", "application/json", "failed"],
      [422, "{\"code\": \"c\"}", "application/json", "failed"],
      [422, "{\"message\": \"m\"}", "application/json", "failed"],
      [422, "[\"c\", \"m\"]", "application/json", "failed"],
      [422, "null", "application/json", "failed"],
      [404, "not json", "application/json", "not-found"],
      [503, "too busy; try again shortly", "text/plain", "failed"],
    ]) {
      const server = await fakeServer(answer(status, body, type));
      const error = await shipError(atFake(server).call("a", "i", "m", {}), kind, status);
      assert.equal(isFault(error), false);
      await server.close();
    }
  }],
  ["signin-and-signout-never-give-a-fault", async () => {
    const server = await fakeServer(answer(422, "{\"code\": \"c\", \"message\": \"m\"}"));
    await shipError(signIn({ url: server.url, code: "c", label: "l" }), "failed", 422);
    await shipError(atFake(server).signOut(), "failed", 422);
    await server.close();
    const unauthorised = await fakeServer(answer(401, "{\"code\": \"c\", \"message\": \"m\"}"));
    await shipError(signIn({ url: unauthorised.url, code: "c", label: "l" }), "not-signed-in", 401);
    await unauthorised.close();
  }],
  ["failed-reply-not-json", async () => {
    for (const [body, type] of [["{\"broken\": ", "application/json"], ["{}", "text/plain"], [Buffer.from([0x22, 0xff, 0x22]), "application/json"], ["", "application/json"]]) {
      const server = await fakeServer(answer(200, body, type, { "Retry-After": "4" }));
      const error = await shipError(atFake(server).call("a", "i", "m", {}), "failed", 200);
      assert.equal(error.retryAfterSeconds, 4, "an answer's delay goes on every error made from it");
      await server.close();
    }
  }],
  ["redirect-not-followed", async () => {
    const elsewhere = await fakeServer(answer(200, "{}"));
    const server = await fakeServer((_request, response) => { response.writeHead(302, { Location: `${elsewhere.url}/stolen` }); response.end(); });
    const error = await shipError(atFake(server).call("a", "i", "m", {}), "failed", 302);
    assert.equal(error.text, "the server answered with a redirect, which the client does not follow");
    assert.equal(elsewhere.requests.length, 0);
    await server.close();
    await elsewhere.close();
  }],
  ["redirect-followed-by-the-platform-is-refused", async () => {
    // As on React Native, where the platform follows redirects whatever the client asks.
    const followed = (property, value) => transport(() => {
      const response = new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
      Object.defineProperty(response, property, { value });
      return response;
    });
    for (const [property, value] of [["redirected", true], ["url", "http://elsewhere.example/stolen"]]) {
      const { fetch } = followed(property, value);
      const error = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), "failed", 200);
      assert.equal(error.text, "a redirect was followed, so where the answer came from is not the ship asked");
    }
    // The address asked, as the platform writes it, is not a redirect.
    const { fetch } = followed("url", "http://127.0.0.1:9/agents/a/api/i/m");
    assert.deepEqual(await new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), {});
  }],
  ["signin-reads-its-options-once", async () => {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const reply = Buffer.from(env("SHIP_SIGNIN_REPLY"), "hex");
    const first = await fakeServer((request, response) => {
      if (request.url.endsWith("/signin")) {
        gate.then(() => { response.writeHead(200, { "Content-Type": "application/x-protobuf" }); response.end(reply); });
      } else {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end("{}");
      }
    });
    const second = await fakeServer(answer(200, "{}"));
    const options = { url: first.url, ship: "zod", code: "c", label: "l" };
    const signing = signIn(options);
    while (first.requests.length === 0) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    options.url = second.url;
    options.ship = "other";
    options.fetch = async () => { throw new Error("the changed fetch was used"); };
    release();
    const { ship: signed, token: given } = await signing;
    tokens.push(given);
    await signed.call("a", "i", "m", {});
    assert.equal(second.requests.length, 0, "nothing went to the second address");
    assert.deepEqual(first.requests.map((request) => request.url), ["/ships/zod/signin", "/ships/zod/agents/a/api/i/m"]);
    assert.equal(first.requests[1].headers.authorization, `Bearer ${given}`);
    await first.close();
    await second.close();
  }],
  ["token-only-in-the-authorization-header", async () => {
    const server = await fakeServer((request, response) => {
      if (request.url === "/signout") {
        response.writeHead(204);
        response.end();
      } else {
        answer(200, "{}")(request, response);
      }
    });
    await atFake(server).call("agent", "iface", "Method", { x: 1 });
    await atFake(server).signOut();
    assert.deepEqual(server.requests.map((request) => `${request.method} ${request.url}`), ["POST /agents/agent/api/iface/Method", "POST /signout"]);
    for (const request of server.requests) {
      assert.equal(request.headers.authorization, `Bearer ${fakeToken}`);
      assert.ok(!request.url.includes(fakeToken));
      assert.ok(!request.body.toString().includes(fakeToken));
    }
    await server.close();
  }],
  ["token-hidden-in-what-comes-back", async () => {
    // A transport whose error quotes the header it was given.
    const quoting = async (_address, init) => { throw new TypeError(`refused to send ${init.headers.Authorization}`); };
    const lost = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: quoting }).call("a", "i", "m", {}), "no-answer", 0);
    assert.equal(lost.cause, undefined);
    assert.match(lost.text, /TypeError: refused to send Bearer \[token\]/);
    // A server that echoes the header, in a text error and in a JSON fault.
    const echoText = await fakeServer((request, response) => { response.writeHead(500, { "Content-Type": "text/plain" }); response.end(`you sent ${request.headers.authorization}`); });
    const text = await shipError(atFake(echoText).call("a", "i", "m", {}), "failed", 500);
    assert.equal(text.text, "you sent Bearer [token]");
    await echoText.close();
    const echoFault = await fakeServer((request, response) => {
      response.writeHead(422, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ code: `code-${request.headers.authorization}`, message: `you sent ${request.headers.authorization}` }));
    });
    const fault = await caught(atFake(echoFault).call("a", "i", "m", {}), ShipFault);
    assert.deepEqual([fault.code, fault.message], ["code-Bearer [token]", "you sent Bearer [token]"]);
    await echoFault.close();
  }],
  ["token-hidden-across-the-excerpts-cut", async () => {
    // The token straddling the 200 characters the message keeps: hidden in the whole text, so
    // the message holds neither it nor a piece of it.
    const across = await fakeServer((request, response) => { response.writeHead(500, { "Content-Type": "text/plain" }); response.end(`${"x".repeat(190)}${request.headers.authorization.slice(7)} after`); });
    const straddled = await shipError(atFake(across).call("a", "i", "m", {}), "failed", 500);
    assert.equal(straddled.text, `${"x".repeat(190)}[token] after`);
    assert.ok(!straddled.message.includes(fakeToken));
    await across.close();
    // A token ending in "..." that the cut itself would spell: the text holds it but for its
    // last three characters, and the cut adds "...". Hidden in the message all the same.
    const dotted = "dotted-token-0123456789abcdefghij...";
    tokens.push(dotted);
    const spelling = await fakeServer((_request, response) => { response.writeHead(500, { "Content-Type": "text/plain" }); response.end(`${"x".repeat(200 - (dotted.length - 3))}${dotted.slice(0, -3)}Z and more`); });
    const spelt = await shipError(new Ship({ url: spelling.url, token: dotted }).call("a", "i", "m", {}), "failed", 500);
    assert.ok(!spelt.text.includes(dotted), "the whole text did not hold it");
    assert.ok(!spelt.message.includes(dotted), spelt.message);
    assert.ok(spelt.message.endsWith("[token]"), spelt.message);
    await spelling.close();
  }],
  ["code-hidden-in-what-signin-rejects-with", async () => {
    const code = "a-sign-in-code-of-some-length";
    // A server that echoes the request it was sent, and a transport that quotes the code.
    const echo = await fakeServer((request, response) => { response.writeHead(401, { "Content-Type": "text/plain" }); response.end(`no such code: ${request.body.toString("latin1")}`); });
    const refused = await shipError(signIn({ url: echo.url, code, label: "l" }), "not-signed-in", 401);
    assert.ok(refused.text.includes("[code]") && !refused.text.includes(code) && !refused.message.includes(code), refused.text);
    await echo.close();
    const quoting = async () => { throw new Error(`could not send the code ${code}`); };
    const lost = await shipError(signIn({ url: "http://127.0.0.1:9", code, label: "l", fetch: quoting }), "no-answer", 0);
    assert.ok(lost.text.endsWith("(Error: could not send the code [code])"), lost.text);
    // A text in which the markers and what is around them still spell the code is withheld.
    const respelt = await fakeServer((_request, response) => { response.writeHead(401, { "Content-Type": "text/plain" }); response.end("[code]abab"); });
    const withheld = await shipError(signIn({ url: respelt.url, code: "[code]ab", label: "l" }), "not-signed-in", 401);
    assert.equal(withheld.text, "(withheld: it showed a secret)");
    assert.ok(!withheld.message.includes("[code]ab"), withheld.message);
    await respelt.close();
    // A code shorter than 8 characters is not hidden: hiding a short word would mangle the text.
    const short = await fakeServer((_request, response) => { response.writeHead(401, { "Content-Type": "text/plain" }); response.end("bad code: abc"); });
    assert.equal((await shipError(signIn({ url: short.url, code: "abc", label: "l" }), "not-signed-in", 401)).text, "bad code: abc");
    await short.close();
  }],
  ["a-token-shorter-than-32-is-refused-unshown", async () => {
    const short = "short-token-0123456789-012345678";
    assert.equal(short.length, 32);
    new Ship({ url, token: short });
    const shorter = short.slice(1);
    const error = (() => { try { new Ship({ url, token: shorter }); } catch (error) { return error; } })();
    assert.ok(error instanceof TypeError);
    assert.ok(!shown(error).includes(shorter));
    // A sign-in reply whose token is shorter is not a reply.
    const bytes = Buffer.concat([Buffer.from([0x0a, shorter.length]), Buffer.from(shorter)]);
    const server = await fakeServer((_request, response) => { response.writeHead(200, { "Content-Type": "application/x-protobuf", "Retry-After": "6" }); response.end(bytes); });
    const unread = await shipError(signIn({ url: server.url, code: "c", label: "l" }), "failed", 200);
    assert.equal(unread.text, "the sign-in reply could not be read");
    assert.equal(unread.retryAfterSeconds, 6);
    await server.close();
  }],
  ["default-fetch-taken-once", async () => {
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const reply = Buffer.from(env("SHIP_SIGNIN_REPLY"), "hex");
    const server = await fakeServer((request, response) => {
      if (request.url.endsWith("/signin")) {
        gate.then(() => { response.writeHead(200, { "Content-Type": "application/x-protobuf" }); response.end(reply); });
      } else {
        answer(200, "{}")(request, response);
      }
    });
    const signing = signIn({ url: server.url, code: "c", label: "l" });
    while (server.requests.length === 0) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    const saved = globalThis.fetch;
    const replaced = [];
    globalThis.fetch = async (...args) => { replaced.push(args); throw new Error("the replaced fetch was used"); };
    try {
      release();
      const { ship: signed, token: given } = await signing;
      tokens.push(given);
      await signed.call("a", "i", "m", {});
      // A ship made now takes the global as it is now.
      await shipError(new Ship({ url: server.url, token: fakeToken }).call("a", "i", "m", {}), "no-answer", 0);
    } finally {
      globalThis.fetch = saved;
    }
    assert.equal(replaced.length, 1, "only the ship made after the change used the replacement");
    assert.equal(server.requests.length, 2);
    await server.close();
  }],
  ["a-rejection-that-will-not-say-what-it-is", async () => {
    const unshowable = [Object.create(null), (() => { const error = new Error("x"); Object.defineProperty(error, "message", { get() { throw new Error("no"); } }); return error; })()];
    for (const value of unshowable) {
      const rejecting = async () => { throw value; };
      const lost = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: rejecting }).call("a", "i", "m", {}), "no-answer", 0);
      assert.ok(lost.text.endsWith("(a value that could not be shown)"), lost.text);
      const controller = new AbortController();
      const abortingThenRejecting = async () => { controller.abort(); throw value; };
      await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: abortingThenRejecting }).call("a", "i", "m", {}, { signal: controller.signal }), "aborted", 0);
      await shipError(signIn({ url: "http://127.0.0.1:9", code: "c", label: "l", fetch: rejecting }), "no-answer", 0);
    }
  }],
  ["an-answer-that-cannot-be-read", async () => {
    // What fetch handed back throws when it is looked at: an answer that could not be read.
    // Its body, which nobody will read, has its cancellation started.
    let cancelled = 0;
    const body = { cancel() { cancelled += 1; return new Promise(() => {}); } };
    for (const broken of [{ body, get status() { throw new Error("no status"); } }, { body, status: 200, type: "basic", url: "", redirected: false, headers: { get() { throw new Error("no headers"); } } }]) {
      const fetch = async () => broken;
      const error = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), "no-answer", 0);
      assert.match(error.text, /no (status|headers)/);
    }
    assert.equal(cancelled, 2, "each unread body's cancellation was started");
  }],
  ["a-followed-redirect-is-refused-without-waiting-for-its-body", async () => {
    // A body that stays open, whose cancellation ends only when released.
    const held = heldBody("{}");
    const fetch = async () => {
      const response = new Response(held.body, { status: 200, headers: { "Content-Type": "application/json", "Retry-After": "3" } });
      Object.defineProperty(response, "redirected", { value: true });
      return response;
    };
    const refusing = shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), "failed", 200);
    const error = await within(refusing, 10_000, "the refusal of a followed redirect");
    assert.equal(error.text, "a redirect was followed, so where the answer came from is not the ship asked");
    assert.equal(error.retryAfterSeconds, 3);
    assert.equal(held.state.cancelStarted, true, "the body's cancellation was started");
    assert.equal(held.state.cancelEnded, false, "the refusal came before the cancellation ended");
    held.release();
  }],
  ["a-redirect-handed-over-is-refused-while-its-body-stays-open", async () => {
    // A 302 whose body stays open: refused from its headers, its body never read.
    const held = heldBody("<html>moved</html>");
    const fetch = async () => new Response(held.body, { status: 302, headers: { Location: "http://elsewhere.example/stolen", "Content-Type": "text/html", "Retry-After": "6" } });
    const refusing = shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), "failed", 302);
    const error = await within(refusing, 10_000, "the refusal of a redirect whose body stays open");
    assert.equal(error.text, "the server answered with a redirect, which the client does not follow");
    assert.equal(error.retryAfterSeconds, 6);
    assert.equal(held.state.cancelStarted, true, "the body's cancellation was started");
    assert.equal(held.state.cancelEnded, false, "the refusal came while the body was still open");
    held.release();
    // The same for sign-in and sign-out.
    const again = heldBody("moved");
    const signFetch = async () => new Response(again.body, { status: 307, headers: { Location: "http://elsewhere.example/" } });
    await within(shipError(signIn({ url: "http://127.0.0.1:9", code: "c", label: "l", fetch: signFetch }), "failed", 307), 10_000, "a sign-in redirect");
    assert.equal(again.state.cancelStarted, true);
    again.release();
    const out = heldBody("moved");
    await within(shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch: async () => new Response(out.body, { status: 301, headers: { Location: "/x" } }) }).signOut(), "failed", 301), 10_000, "a sign-out redirect");
    assert.equal(out.state.cancelStarted, true);
    out.release();
  }],
  ["an-opaque-redirect-of-status-zero", async () => {
    const fetch = async () => {
      const response = new Response(null, { status: 200 });
      Object.defineProperty(response, "type", { value: "opaqueredirect" });
      Object.defineProperty(response, "status", { value: 0 });
      return response;
    };
    const error = await shipError(new Ship({ url: "http://127.0.0.1:9", token: fakeToken, fetch }).call("a", "i", "m", {}), "failed", 0);
    assert.equal(error.text, "the server answered with a redirect, which the client does not follow");
  }],
  ["bad-options-throw-a-typeerror-without-the-token", async () => {
    // Short ones, and ones past the length a token needs, so that only the alphabet refuses them.
    for (const bad of ["has space", "line\nbreak", "", `${"a".repeat(40)} ${"b".repeat(8)}`, `${"c".repeat(40)}\n${"d".repeat(8)}`]) {
      const error = (() => { try { new Ship({ url, token: bad }); } catch (error) { return error; } })();
      assert.ok(error instanceof TypeError);
      if (bad !== "") assert.ok(!shown(error).includes(bad));
    }
    assert.throws(() => new Ship({ url: "ftp://x", token: fakeToken }), TypeError);
    assert.throws(() => new Ship({ url: `${url}?q=1`, token: fakeToken }), TypeError);
    assert.throws(() => new Ship({ url, ship: "z\ud800", token: fakeToken }), TypeError);
    const saved = globalThis.fetch;
    delete globalThis.fetch;
    try {
      assert.throws(() => new Ship({ url, token: fakeToken }), /there is no fetch here/);
    } finally {
      globalThis.fetch = saved;
    }
  }],
  ["base64-tails", async () => {
    for (const [text, bytes] of [["", []], ["AA==", [0]], ["AA", [0]], ["AQ==", [1]], ["AAA=", [0, 0]], ["AAE", [0, 1]], ["AAEC+v8=", [0, 1, 2, 250, 255]]]) {
      assert.deepEqual(base64ToBytes(text), new Uint8Array(bytes), text);
    }
    for (const text of ["AB==", "AB", "AAB=", "A", "A*==", "AA=", "AAAAA"]) {
      assert.throws(() => base64ToBytes(text), TypeError, text);
    }
  }],
  ["token-never-shows", async () => {
    assert.ok(thrown.length > 40, `only ${thrown.length} errors were gathered`);
    const all = thrown.map(shown).join("\n") + inspect(ship, { depth: 8, showHidden: true }) + JSON.stringify(ship) + String(ship);
    for (const each of tokens) {
      assert.ok(!all.includes(each), "a token showed");
    }
  }],
]);
await ship.signOut();
