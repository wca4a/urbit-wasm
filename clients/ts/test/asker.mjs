// Questions to an agent on another ship through the generated client (`<interface>On`, given what
// `ship.at(otherShip)` gives): the reply, each fault by its status, a command refused there
// without running, and each outcome of the route as its own kind; never sent again by the
// client, nothing sent for options or names that cannot work, and the token never shown. Against
// two real ships, and against servers and transports that misbehave on purpose for the outcomes
// two ships on one machine cannot be made to give. Run by runtime/tests/client_ts.rs.

import assert from "node:assert/strict";
import { Ship, ShipError, ShipFault } from "../ship.ts";
import { guestbook, guestbookOn, visitsOn } from "../generated/guestbook.ts";
import { cases, env, fakeServer, rejection, shown } from "./support.mjs";

const url = env("SHIP_URL");
const name = env("SHIP_NAME");
const token = env("SHIP_TOKEN");
const other = env("SHIP_OTHER");
const ship = new Ship({ url, ship: name, token });
const there = guestbookOn(ship.at(other), "book");
const thrown = [];
const caught = async (promise, type, label) => {
  const error = await rejection(promise, type, label);
  thrown.push(error);
  return error;
};
const shipError = async (promise, kind, status, label) => {
  const error = await caught(promise, ShipError, label);
  assert.equal(error.kind, kind, `${label}: ${error.message}`);
  assert.equal(error.status, status, `${label}: ${error.message}`);
  return error;
};
const shipFault = async (promise, code, status, label) => {
  const fault = await caught(promise, ShipFault, label);
  assert.equal(fault.code, code, `${label}: ${fault.message}`);
  assert.equal(fault.status, status, label);
  return fault;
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
  ["reply-from-the-other-ships-agent", async () => {
    const signature = await there.get({ number: "1" }, { withinSeconds: 10 });
    assert.equal(signature.name, "on zod");
    assert.equal(signature.number, "1");
    const page = await there.lookup({ prefix: "on" });
    assert.equal(page.total, "1");
    const report = await there.report();
    assert.ok(Array.isArray(report.receipts));
  }],
  ["each-fault-by-its-status", async () => {
    await shipFault(there.get({ number: "42" }), "no-such-signature", 422, "an application's fault");
    await shipFault(there.lookup({ prefix: "ship.odd" }), "app.ship.odd", 422, "a handler's ship. code, rewritten");
    await shipFault(there.get({ number: "not a number" }), "ship.not-understood", 400, "a body the agent cannot read");
    await shipFault(ship.at(other).ask("book", "guestbook", "Nothing", {}), "ship.no-such-method", 404, "no such method");
    await shipFault(ship.at(other).ask("book", "guestbook", "ship.render", {}), "ship.no-such-method", 404, "rendering is not for another ship");
  }],
  ["a-command-is-refused-there-and-not-run", async () => {
    const before = (await there.lookup({ prefix: "" })).total;
    await shipFault(ship.at(other).ask("book", "guestbook", "Sign", { signature: { name: "from afar" } }), "ship.wrong-kind", 409, "a command reached as a question");
    assert.equal((await there.lookup({ prefix: "" })).total, before);
  }],
  ["forbidden-by-the-other-ships-rules", async () => {
    const error = await shipError(visitsOn(ship.at(other), "book").count(), "forbidden", 403, "an interface not open to questions");
    assert.match(error.text, /^the other ship would not let it be asked: /);
  }],
  ["unreachable", async () => {
    await shipError(guestbookOn(ship.at("bus"), "book").get({ number: "1" }, { withinSeconds: 2 }), "unreachable", 503, "a ship the directory does not list");
  }],
  ["too-large", async () => {
    await shipError(there.lookup({ prefix: "a".repeat(70_000) }), "too-large", 413, "a question past what the ship asks");
  }],
  ["refused-before-anything-is-sent", async () => {
    const { fetch, asked } = transport(() => assert.fail("nothing may be sent"));
    const quiet = new Ship({ url, ship: name, token, fetch });
    for (const [withinSeconds, label] of [[0, "no time"], [1.5, "a fraction"], ["5", "text"], [-1, "less than nothing"]]) {
      await shipError(guestbookOn(quiet.at(other), "book").get({ number: "1" }, { withinSeconds }), "failed", 0, `within ${label}`);
    }
    for (const ship of ["", ".", "..", "\ud800"]) {
      await shipError(guestbookOn(quiet.at(ship), "book").get({ number: "1" }), "failed", 0, `the ship ${JSON.stringify(ship)}`);
    }
    await shipError(guestbookOn(quiet.at(other), "..").get({ number: "1" }), "failed", 0, "a dot segment for the agent");
    await shipError(quiet.at(other).ask("book", "guestbook", "Get", { n: NaN }), "failed", 0, "a number JSON cannot carry");
    await shipError(quiet.at(other).ask("book", "guestbook", "Get", {}, { get withinSeconds() { throw new Error("no"); } }), "failed", 0, "options that throw");
    // What `at` gives is made whatever it is given: nothing is checked until a question is asked.
    assert.equal(typeof quiet.at(5).ask, "function");
    assert.equal(asked.length, 0);
  }],
  ["within-goes-in-the-address", async () => {
    const server = await fakeServer((_request, response) => {
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end("{}");
    });
    try {
      const fake = new Ship({ url: server.url, token });
      await guestbookOn(fake.at("zod"), "book").get({ number: "1" }, { withinSeconds: 7 });
      await guestbookOn(fake.at("zod"), "book").report();
      assert.deepEqual(server.requests.map((request) => [request.method, request.url, request.headers["content-type"]]), [
        ["POST", "/ask/zod/book/api/guestbook/Get?within=7", "application/json"],
        ["POST", "/ask/zod/book/api/guestbook/Report", "application/json"],
      ]);
      assert.equal(server.requests[1].body.toString(), "{}");
    } finally {
      await server.close();
    }
  }],
  ["each-status-of-the-route-as-its-own-kind", async () => {
    let reply;
    const server = await fakeServer((_request, response) => {
      response.writeHead(reply.status, { "Content-Type": reply.type ?? "text/plain; charset=utf-8", ...(reply.headers ?? {}) });
      response.end(reply.body ?? "words");
    });
    try {
      const fake = guestbookOn(new Ship({ url: server.url, token }).at("zod"), "book");
      const named = (status, word, body, headers = {}) => ({ status, body, headers: { "Ship-Outcome": word, ...headers } });
      for (const [answer, kind, retryAfterSeconds] of [
        // Each word the route names, as the route gives it.
        [named(403, "denied", "the other ship would not let it be asked: no"), "forbidden", undefined],
        [named(502, "failed", "the agent asked on the other ship failed to answer"), "agent-broke", undefined],
        [named(502, "limit", "the question or its answer is larger than one of the two ships allows"), "too-large", undefined],
        [named(501, "not-understood", "the other ship does not understand questions"), "not-supported", undefined],
        [named(503, "busy", "too busy; try again shortly", { "Retry-After": "1" }), "failed", 1],
        [named(503, "unreachable", "the other ship could not be reached"), "unreachable", undefined],
        [named(503, "no-network", "this ship is not on the network just now", { "Retry-After": "5" }), "failed", 5],
        [named(504, "timed-out", "no answer came in time"), "timed-out", undefined],
        [named(413, "too-large", "the question is larger than this ship asks"), "too-large", undefined],
        [named(400, "bad-request", "not a ship other than this one"), "failed", undefined],
        [named(415, "bad-request", "send the body as application/json"), "failed", undefined],
        [named(503, "too-many-waiting", "too many requests waiting at once; try again shortly", { "Retry-After": "1" }), "failed", 1],
        [named(502, "bad-reply", "the other ship's answer is not what a JSON question answers"), "agent-broke", undefined],
        // Sorted by the word, not by the status or a Retry-After: an unreachable with one.
        [named(503, "unreachable", "the other ship could not be reached", { "Retry-After": "1" }), "unreachable", 1],
        // No word, or one not known: by status, as a call's answer is.
        [{ status: 503, body: "the other ship could not be reached" }, "failed", undefined],
        [{ status: 504, body: "no answer came in time" }, "failed", undefined],
        [{ status: 501, body: "the other ship does not understand questions" }, "failed", undefined],
        [named(504, "slow", "no answer came in time"), "failed", undefined],
        [named(502, "", "an empty word"), "agent-broke", undefined],
        [named(503, "toString", "a word every object inherits"), "failed", undefined],
        [{ status: 502, body: "the agent asked on the other ship failed to answer" }, "agent-broke", undefined],
        [{ status: 413, body: "the question is larger than this ship asks" }, "too-large", undefined],
        [{ status: 401, body: "not signed in" }, "not-signed-in", undefined],
        [{ status: 403, body: "this request did not come from the ship's own page" }, "forbidden", undefined],
        [{ status: 404, body: "not found" }, "not-found", undefined],
      ]) {
        reply = answer;
        const error = await shipError(fake.get({ number: "1" }), kind, answer.status, `${answer.status} ${answer.headers?.["Ship-Outcome"]} ${answer.body}`);
        assert.equal(error.retryAfterSeconds, retryAfterSeconds, answer.body);
        assert.equal(error.text, answer.body);
      }
      for (const status of [400, 404, 409, 422]) {
        reply = { status, type: "application/json", body: JSON.stringify({ code: `code-${status}`, message: "said there" }) };
        await shipFault(fake.get({ number: "1" }), `code-${status}`, status, `a fault at ${status}`);
      }
      reply = { status: 200, type: "text/plain", body: "{}" };
      await shipError(fake.get({ number: "1" }), "failed", 200, "a reply not said to be JSON");
    } finally {
      await server.close();
    }
  }],
  ["a-recognised-word-decides-before-the-body", async () => {
    // A route's refusal whose body happens to be fault-shaped JSON is the route's, by its word;
    // with no word, the same answer is the agent's fault, as a call's is.
    let headers;
    let status = 400;
    let posts = 0;
    const server = await fakeServer((_request, response) => {
      posts += 1;
      response.writeHead(status, { "Content-Type": "application/json", ...headers });
      response.end(JSON.stringify({ code: "bad-request", message: "invalid address" }));
    });
    try {
      const fake = guestbookOn(new Ship({ url: server.url, token }).at("zod"), "book");
      headers = { "Ship-Outcome": "bad-request" };
      await shipError(fake.get({ number: "1" }), "failed", 400, "a refusal named by its word");
      headers = { "Ship-Outcome": "something-new" };
      await shipFault(fake.get({ number: "1" }), "bad-request", 400, "an unknown word: a fault");
      headers = {};
      await shipFault(fake.get({ number: "1" }), "bad-request", 400, "no word: a fault");
      // A word the client knows decides before the status, a 200 included: a gateway that kept the
      // word and the body and made the status 200 gives no reply; one POST.
      status = 200;
      headers = { "Ship-Outcome": "unreachable" };
      posts = 0;
      await shipError(fake.get({ number: "1" }), "unreachable", 200, "a known word at 200");
      assert.equal(posts, 1);
      // At 200 with no word, or one not known, the body is the reply, as now.
      for (const word of [undefined, "something-new"]) {
        headers = word === undefined ? {} : { "Ship-Outcome": word };
        assert.deepEqual(await fake.get({ number: "1" }), { code: "bad-request", message: "invalid address" });
      }
    } finally {
      await server.close();
    }
  }],
  ["only-a-question-reads-ship-outcome", async () => {
    // A transport whose answers throw when asked for Ship-Outcome: a call, a log's entries and
    // signing out are answered as before; only a question, which reads it, cannot read its answer.
    const answer = (status, body) => {
      const response = new Response(body, { status, headers: { "Content-Type": "application/json" } });
      const get = response.headers.get.bind(response.headers);
      Object.defineProperty(response, "headers", { value: { get: (name) => { if (name.toLowerCase() === "ship-outcome") throw new Error("not this one"); return get(name); } } });
      return response;
    };
    const { fetch } = transport((address) => {
      if (address.endsWith("/signout")) return answer(204, null);
      if (address.includes("/log/entries")) return answer(200, JSON.stringify({ entries: [], head: { seq: "0", hash: "" } }));
      return answer(200, "{}");
    });
    const ship = new Ship({ url: "http://127.0.0.1:1", ship: name, token, fetch });
    assert.deepEqual(await ship.call("book", "guestbook", "Get", {}), {});
    assert.deepEqual(await ship.logEntries("book", "guestbook"), { entries: [], head: { seq: "0", hash: "" } });
    await ship.signOut();
    await shipError(ship.at(other).ask("book", "guestbook", "Get", {}), "no-answer", 0, "a question whose answer cannot be read");
  }],
  ["the-token-never-shows-on-a-question", async () => {
    const server = await fakeServer((request, response) => {
      response.writeHead(503, { "Content-Type": "text/plain", "Ship-Outcome": "unreachable" });
      response.end(`no way to ${request.headers.authorization}`);
    });
    try {
      const error = await shipError(guestbookOn(new Ship({ url: server.url, token }).at("zod"), "book").get({ number: "1" }), "unreachable", 503, "a refusal quoting the token");
      assert.match(error.text, /\[token\]/);
    } finally {
      await server.close();
    }
    const quoting = new Ship({ url, ship: name, token, fetch: async () => { throw new TypeError(`fetch failed for Bearer ${token}`); } });
    await shipError(guestbookOn(quoting.at(other), "book").get({ number: "1" }), "no-answer", 0, "a transport error quoting the token");
    // Options read once each.
    const reads = {};
    const options = {};
    for (const [field, value] of [["withinSeconds", 5], ["signal", undefined]]) {
      Object.defineProperty(options, field, { enumerable: true, get() { reads[field] = (reads[field] ?? 0) + 1; return value; } });
    }
    await there.get({ number: "1" }, options);
    assert.deepEqual(reads, { withinSeconds: 1, signal: 1 });
  }],
  ["never-sent-again-by-the-client", async () => {
    for (const make of [
      () => { throw new TypeError("fetch failed"); },
      () => new Response("too busy; try again shortly", { status: 503, headers: { "Retry-After": "1", "Ship-Outcome": "busy" } }),
      () => new Response("the other ship could not be reached", { status: 503, headers: { "Ship-Outcome": "unreachable" } }),
    ]) {
      const { fetch, asked } = transport(make);
      await caught(guestbookOn(new Ship({ url, ship: name, token, fetch }).at(other), "book").get({ number: "1" }), ShipError, "one try");
      assert.equal(asked.length, 1);
    }
  }],
  ["the-ship-itself-is-still-called-as-before", async () => {
    assert.equal((await guestbook(ship, "book").lookup({ prefix: "" })).total, "0");
  }],
  ["token-never-shows", async () => {
    assert.ok(thrown.length > 20, `${thrown.length} errors`);
    for (const error of thrown) {
      assert.ok(!shown(error).includes(token), shown(error));
    }
  }],
]);
