// The guestbook's page script (agents/guestbook/page/app.js) run under Node, against a real
// ship's app address, with a small stand-in for the document: the elements it looks up by id,
// `createElement`, `textContent`, `value`, `className`, `append`, `remove` and
// `addEventListener`. The page's session cookie is held by the test and added, as a browser adds
// it. What a browser does beyond that (loading the files, the page's policy, laying it out) is not
// exercised here. Run by runtime/tests/client_ts.rs.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { getEventListeners } from "node:events";
import { start } from "../../../agents/guestbook/page/app.js";
import { cases, env } from "./support.mjs";

const origin = env("SHIP_PAGE_ORIGIN");
const token = env("SHIP_PAGE_TOKEN");

/** An element as far as the page uses one. */
class Element {
  constructor(id) {
    this.id = id;
    this.textContent = "";
    this.value = "";
    this.className = "";
    this.children = [];
    this.parent = undefined;
    this.handlers = {};
  }
  append(child) {
    child.parent = this;
    this.children.push(child);
  }
  remove() {
    if (this.parent !== undefined) this.parent.children = this.parent.children.filter((child) => child !== this);
    this.parent = undefined;
  }
  addEventListener(name, handler) {
    this.handlers[name] = handler;
  }
}

const elements = Object.fromEntries(["signatures", "state", "said", "sign", "name", "leave"].map((id) => [id, new Element(id)]));
const document = {
  getElementById: (id) => elements[id] ?? null,
  createElement: () => new Element(undefined),
};

const browser = (url, init) => {
  assert.equal(new URL(url).origin, origin);
  const headers = { ...init.headers, "Sec-Fetch-Site": "same-origin" };
  if (init.credentials === "same-origin") headers.Cookie = `ship_page=${token}`;
  const { mode, ...rest } = init;
  void mode;
  return fetch(url, { ...rest, headers });
};

/** Wait for `done()`, looking every 20 ms, for at most 20 seconds. */
async function until(what, done) {
  const deadline = Date.now() + 20_000;
  while (!done()) {
    assert.ok(Date.now() < deadline, `waited 20 seconds for ${what}; the state says "${elements.state.textContent}", the form "${elements.said.textContent}"`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

/** A fresh set of the elements a page uses, and a document that finds them. */
const fresh = () => Object.fromEntries(["signatures", "state", "said", "sign", "name", "leave"].map((id) => [id, new Element(id)]));
const documentOf = (els) => ({ getElementById: (id) => els[id] ?? null, createElement: () => new Element(undefined) });
// A browser holding the session of the empty book's page.
const emptyBrowser = (url, init) => {
  const { mode, ...rest } = init;
  void mode;
  return fetch(url, { ...rest, headers: { ...init.headers, "Sec-Fetch-Site": "same-origin", Cookie: `ship_page=${env("SHIP_EMPTY_TOKEN")}` } });
};
// Each item as it shows: its number, from its decimal string, then its name.
const lines = () => elements.signatures.children.map((child) => child.textContent);
const running = start(document, { origin, fetch: browser });

await cases([
  ["an-empty-book-shows-as-empty", async () => {
    const els = fresh();
    const page = start(documentOf(els), { origin: env("SHIP_EMPTY_ORIGIN"), fetch: emptyBrowser });
    await until("the empty book", () => els.state.textContent === "The book holds no signatures yet.");
    assert.equal(els.signatures.children.length, 0);
    page.stop();
    await page.following;
  }],
  ["the-book-as-it-is", async () => {
    await until("the signature made before the page opened", () => lines().includes("1. before the page"));
    await until("the count", () => elements.state.textContent === "The book holds 1 signature.");
  }],
  ["signing-shows-the-signature-live", async () => {
    elements.name.value = "from the page script";
    await elements.sign.handlers.submit({ preventDefault() {} });
    assert.equal(elements.said.textContent, "Signed, as number 2.");
    assert.equal(elements.said.className, "");
    assert.equal(elements.name.value, "");
    await until("the new signature, through the log", () => lines().includes("2. from the page script"));
    assert.deepEqual(lines(), ["1. before the page", "2. from the page script"]);
    assert.ok(elements.signatures.children.every((child) => /^[0-9]+\. /.test(child.textContent) && !/^[0-9]+\. [0-9]+\. /.test(child.textContent)), "each number shown once");
  }],
  ["a-refusal-is-shown-as-its-sentence", async () => {
    elements.name.value = "";
    await elements.sign.handlers.submit({ preventDefault() {} });
    assert.equal(elements.said.textContent, "Not signed: a signature needs a name.");
    assert.equal(elements.said.className, "refused");
  }],
  ["a-failed-leave-keeps-following", async () => {
    // A Leave the ship does not take leaves the page following its book.
    const els = fresh();
    const failingLeave = (url, init) => (url.endsWith("/_ship/leave") ? Promise.resolve(new Response("not now", { status: 500 })) : browser(url, init));
    const page = start(documentOf(els), { origin, fetch: failingLeave });
    await until("the book on the second page", () => els.state.textContent.startsWith("The book holds"));
    await els.leave.handlers.click();
    assert.equal(page.stopped(), false);
    els.name.value = "after a failed leave";
    await els.sign.handlers.submit({ preventDefault() {} });
    await until("the signature made after the failed leave, through the log", () => els.signatures.children.some((child) => child.textContent.endsWith(". after a failed leave")));
    page.stop();
    await page.following;
  }],
  ["a-failed-first-read-still-follows", async () => {
    // The first read of the book fails once; the page follows the book from where it was, and the
    // reads after are healthy.
    const els = fresh();
    let failed = 0;
    const flaky = (url, init) => {
      if (failed === 0 && url.includes("/log/entries") && !url.includes("wait=")) {
        failed += 1;
        return Promise.resolve(new Response("not now", { status: 503 }));
      }
      return browser(url, init);
    };
    const page = start(documentOf(els), { origin, fetch: flaky });
    await until("the book through the following after a failed first read", () => els.state.textContent.startsWith("The book holds"));
    assert.equal(failed, 1);
    assert.ok(els.signatures.children.some((child) => child.textContent === "1. before the page"));
    // And it goes on following: a signature made after the recovered read shows on this page.
    els.name.value = "after a failed first read";
    await els.sign.handlers.submit({ preventDefault() {} });
    await until("the signature made after the recovered read, through the log", () => els.signatures.children.some((child) => child.textContent.endsWith(". after a failed first read")));
    page.stop();
    await page.following;
  }],
  ["a-read-that-cannot-pass-is-shown-and-not-tried-again", async () => {
    // A first read answered 404 is no failure that can pass: the page says so and stops there,
    // having asked once.
    const els = fresh();
    let asked = 0;
    const missing = (url, init) => {
      if (url.includes("/log/entries")) {
        asked += 1;
        return Promise.resolve(new Response("no such log", { status: 404 }));
      }
      return browser(url, init);
    };
    const page = start(documentOf(els), { origin, fetch: missing });
    let timer;
    const bound = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("the page was still trying after 20 seconds")), 20_000);
    });
    await Promise.race([page.following, bound]).finally(() => clearTimeout(timer));
    assert.equal(asked, 1);
    assert.ok(els.state.textContent !== "" && !els.state.textContent.startsWith("The book holds"), els.state.textContent);
    assert.equal(page.stopped(), false);
    page.stop();
  }],
  ["after-a-failed-read-an-empty-book-shows-as-empty", async () => {
    // The empty book's first read fails twice; the next read that works, empty as it is, brings
    // the page up to date. Each wait between reads takes back the listener it put on the page's
    // stop signal when it ends: at the start of each read after a wait, the signal the read is
    // given (the page's own) holds exactly the listeners it held at the first read, whatever
    // they are named. (The two failed reads are answered here, before a real fetch could add any.)
    const els = fresh();
    let failed = 0;
    let left = [];
    const flaky = (url, init) => {
      if (url.includes("/log/entries") && init.signal !== undefined) {
        left.push(getEventListeners(init.signal, "abort"));
      }
      if (failed < 2 && url.includes("/log/entries")) {
        failed += 1;
        return Promise.resolve(new Response("not now", { status: 503 }));
      }
      return emptyBrowser(url, init);
    };
    const page = start(documentOf(els), { origin: env("SHIP_EMPTY_ORIGIN"), fetch: flaky });
    await until("the empty book after two failed reads", () => els.state.textContent === "The book holds no signatures yet.");
    assert.equal(failed, 2);
    assert.ok(left.length >= 3, `${left.length}`);
    for (const later of left.slice(1, 3)) {
      assert.ok(later.length === left[0].length && later.every((listener, n) => listener === left[0][n]), "a wait's listener was left on the stop signal");
    }
    page.stop();
    await page.following;
  }],
  ["a-503-reached-by-a-redirect-is-shown-and-not-tried-again", async () => {
    // A 503 the platform reached by following a redirect is not the log route's own: by the
    // client's own test it may not be asked again, so the page shows it after one request.
    const els = fresh();
    let asked = 0;
    const redirected = (url, init) => {
      if (url.includes("/log/entries")) {
        asked += 1;
        const response = new Response("too busy", { status: 503, headers: { "Content-Type": "text/plain" } });
        Object.defineProperty(response, "redirected", { value: true });
        return Promise.resolve(response);
      }
      return browser(url, init);
    };
    const page = start(documentOf(els), { origin, fetch: redirected });
    let timer;
    const bound = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("the page was still trying after 20 seconds")), 20_000);
    });
    await Promise.race([page.following, bound]).finally(() => clearTimeout(timer));
    assert.equal(asked, 1);
    assert.ok(/redirect/.test(els.state.textContent), els.state.textContent);
    page.stop();
  }],
  ["a-read-that-met-no-answer-is-tried-again", async () => {
    // The first read's fetch is refused outright (no answer at all): it is tried again, and the
    // book shows.
    const els = fresh();
    let refused = 0;
    const unreachable = (url, init) => {
      if (refused === 0 && url.includes("/log/entries")) {
        refused += 1;
        return Promise.reject(new TypeError("fetch failed"));
      }
      return browser(url, init);
    };
    const page = start(documentOf(els), { origin, fetch: unreachable });
    await until("the book after a read that met no answer", () => els.state.textContent.startsWith("The book holds"));
    assert.equal(refused, 1);
    page.stop();
    await page.following;
  }],
  ["a-number-past-two-to-the-53-shows-as-written", async () => {
    // The number is shown from its decimal string, unchanged, and the list shows no marker of its
    // own (the page's style, as served, says so).
    const big = "9007199254740993";
    const els = fresh();
    const rewriting = async (url, init) => {
      const answer = await browser(url, init);
      if (!url.includes("/log/entries") || url.includes("wait=")) return answer;
      const text = (await answer.text()).replace('"number":"1"', `"number":"${big}"`);
      return new Response(text, { status: answer.status, headers: answer.headers });
    };
    const page = start(documentOf(els), { origin, fetch: rewriting });
    await until("the signature with its large number", () => els.signatures.children.some((child) => child.textContent.startsWith(`${big}. `)));
    page.stop();
    await page.following;
    const style = readFileSync(new URL("../../../agents/guestbook/page/style.css", import.meta.url), "utf8");
    assert.ok(style.includes("#signatures { list-style: none;"), "the list's own marker is off");
  }],
  ["leaving-ends-it", async () => {
    await elements.leave.handlers.click();
    assert.equal(elements.state.textContent, "You have left this page. Open it again from your ship's page.");
    await running.following;
    elements.name.value = "after leaving";
    await elements.sign.handlers.submit({ preventDefault() {} });
    assert.equal(elements.said.textContent, "This page is not open any more. Open it again from your ship's page.");
  }],
]);
running.stop();
