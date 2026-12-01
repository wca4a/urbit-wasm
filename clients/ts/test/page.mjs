// `Ship.here()`, the client in an app's page, against a real ship's app address: no token, each
// request to the page's own address under /_ship/, `credentials: "same-origin"`, and the page's
// session cookie, which here the test holds and adds, as a browser adds it by itself. Run by
// runtime/tests/client_ts.rs, which opens the session and passes its token.

import assert from "node:assert/strict";
import { Ship, ShipError, ShipFault } from "../ship.ts";
import { guestbook } from "../generated/guestbook.ts";
import { cases, env, rejection } from "./support.mjs";

const origin = env("SHIP_PAGE_ORIGIN");
const token = env("SHIP_PAGE_TOKEN");
const sent = [];

/** What a browser does for a page's own request: its session cookie, and `Sec-Fetch-Site`. */
function browser(cookie) {
  return (url, init) => {
    sent.push({ url, init });
    // A browser holds a same-origin request to the page's own origin; Node has no origin of its
    // own, so the test checks it here and does not pass the mode on.
    assert.equal(init.mode, "same-origin");
    assert.equal(init.referrerPolicy, "same-origin");
    assert.equal(new URL(url).origin, origin);
    const headers = { ...init.headers, "Sec-Fetch-Site": "same-origin" };
    if (cookie !== undefined && init.credentials === "same-origin") {
      headers.Cookie = `ship_page=${cookie}`;
    }
    const { mode, ...rest } = init;
    void mode;
    return fetch(url, { ...rest, headers });
  };
}

const page = Ship.here({ origin, fetch: browser(token) });

await cases([
  ["calls-go-to-the-pages-own-address-without-a-token", async () => {
    sent.length = 0;
    const signed = await page.call("whatever-it-is-called", "guestbook", "Sign", { signature: { name: "from a page" } });
    assert.equal(typeof signed.number, "string");
    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, `${origin}/_ship/api/guestbook/Sign`);
    assert.equal(sent[0].init.credentials, "same-origin");
    assert.equal(sent[0].init.method, "POST");
    assert.deepEqual(Object.keys(sent[0].init.headers), ["Content-Type"]);
    assert.ok(!JSON.stringify(sent[0]).includes("Bearer"));
  }],
  ["the-generated-client-takes-a-page-ship", async () => {
    const book = guestbook(page, "book");
    const found = await book.lookup({ prefix: "from a page" });
    assert.equal(found.signatures[0].name, "from a page");
    await assert.rejects(book.sign({ signature: { name: "" } }), (error) => error instanceof ShipFault && error.code === "no-name" && error.status === 422 && error.message === "a signature needs a name");
  }],
  ["logs-through-the-page", async () => {
    const book = guestbook(page);
    const read = await book.log.entries();
    assert.ok("entries" in read && read.entries.some((entry) => "value" in entry && entry.value.name === "from a page"));
    assert.equal(sent.at(-1).url, `${origin}/_ship/api/guestbook/log/entries?after=0`);
    assert.equal(await book.log.checkpoint(), undefined);
    const stop = new AbortController();
    for await (const step of book.log.follow({ signal: stop.signal })) {
      assert.ok("entries" in step && step.entries.length > 0);
      stop.abort();
    }
  }],
  ["a-page-ship-has-no-at-and-no-sign-out", async () => {
    assert.deepEqual(Object.keys(page), ["call", "logEntries", "logCheckpoint", "logFollow", "leave"]);
    assert.ok(Object.isFrozen(page));
    assert.equal("at" in page, false);
    assert.equal("signOut" in page, false);
    assert.equal(page instanceof Ship, false);
  }],
  ["no-session-is-not-signed-in", async () => {
    const none = Ship.here({ origin, fetch: browser(undefined) });
    const error = await rejection(none.call("book", "guestbook", "Lookup", {}), ShipError);
    assert.equal(error.kind, "not-signed-in");
    assert.equal(error.status, 401);
    const wrong = Ship.here({ origin, fetch: browser("0".repeat(64)) });
    assert.equal((await rejection(wrong.logEntries("book", "guestbook"), ShipError)).kind, "not-signed-in");
  }],
  ["the-origin-is-the-pages-own-or-none", async () => {
    assert.throws(() => Ship.here(), TypeError);
    assert.throws(() => Ship.here({ origin: `${origin}/a/path` }), TypeError);
    assert.throws(() => Ship.here({ origin: "ftp://book-0-zod.localhost" }), TypeError);
    assert.throws(() => Ship.here({ origin: "not an address" }), TypeError);
    // In a page, its own location gives the origin, and no other may be given.
    globalThis.location = { origin };
    try {
      const here = Ship.here({ fetch: browser(token) });
      sent.length = 0;
      await here.call("book", "visits", "Count", {});
      assert.equal(sent[0].url, `${origin}/_ship/api/visits/Count`);
      assert.equal(sent[0].init.mode, "same-origin");
      Ship.here({ origin, fetch: browser(token) });
      assert.throws(() => Ship.here({ origin: "http://other-0-zod.localhost:1", fetch: browser(token) }), TypeError);
      assert.throws(() => Ship.here({ origin: `${origin}/`, fetch: browser(token) }), TypeError);
    } finally {
      delete globalThis.location;
    }
    // A name that is no name is refused before anything is sent, as on a ship.
    sent.length = 0;
    assert.equal((await rejection(page.call("..", "guestbook", "Lookup", {}), ShipError)).kind, "failed");
    assert.equal(sent.length, 0);
  }],
  ["a-page-on-plain-http-posts-with-its-own-origin", async () => {
    // A browser on an address that is not potentially trustworthy sends no Sec-Fetch-Site. For a
    // same-origin request other than GET it sends Origin: the page's own under the referrer
    // policy the client asks for, "null" under the page's own no-referrer. The ship takes the
    // first and refuses the second.
    const plain = (cookie) => (url, init) => {
      sent.push({ url, init });
      const said = init.referrerPolicy === "same-origin" ? origin : "null";
      const headers = { ...init.headers, Cookie: `ship_page=${cookie}`, ...(init.method === "GET" ? {} : { Origin: said }) };
      const { mode, referrerPolicy, ...rest } = init;
      void mode;
      void referrerPolicy;
      return fetch(url, { ...rest, headers });
    };
    const here = Ship.here({ origin, fetch: plain(token) });
    const signed = await here.call("book", "guestbook", "Sign", { signature: { name: "over plain http" } });
    assert.equal(typeof signed.number, "string");
    const nulled = await fetch(`${origin}/_ship/api/guestbook/Sign`, { method: "POST", headers: { "Content-Type": "application/json", Cookie: `ship_page=${token}`, Origin: "null" }, body: JSON.stringify({ signature: { name: "with a null origin" } }) });
    assert.equal(nulled.status, 403);
  }],
  ["leaving-ends-the-session", async () => {
    sent.length = 0;
    await page.leave();
    assert.equal(sent[0].url, `${origin}/_ship/leave`);
    assert.equal(sent[0].init.method, "POST");
    assert.equal(sent[0].init.credentials, "same-origin");
    assert.equal((await rejection(page.call("book", "guestbook", "Lookup", {}), ShipError)).kind, "not-signed-in");
    assert.equal((await rejection(page.leave(), ShipError)).kind, "not-signed-in");
  }],
]);
