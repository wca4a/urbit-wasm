// A described interface's log through the generated client: its entries in JSON (values, and
// what the agent could not render), a checkpoint, a trimmed log as a value, and `follow`, which
// asks again by itself, across a trim, a 503, no answer and a server restart, ends when its signal
// aborts, throws anything else, and never gives an entry twice or skips one. Against a real
// ship, and against servers and transports that misbehave on purpose. Run by
// runtime/tests/client_ts.rs, which restarts the server when this script asks it to.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { Ship, ShipError, base64ToBytes, bytesToBase64 } from "../ship.ts";
import { guestbook, visits } from "../generated/guestbook.ts";
import { cases, env, fakeServer, rejection, shown } from "./support.mjs";

const url = env("SHIP_URL");
const name = env("SHIP_NAME");
const token = env("SHIP_TOKEN");
const restartDir = env("SHIP_RESTART_DIR");
const ship = new Ship({ url, ship: name, token });
const small = guestbook(ship, "small");
const book = guestbook(ship, "book");
const thrown = [];
const shipError = async (promise, kind, status, label) => {
  const error = await rejection(promise, ShipError, label);
  thrown.push(error);
  assert.equal(error.kind, kind, `${label}: ${error.message}`);
  assert.equal(error.status, status, `${label}: ${error.message}`);
  return error;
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
/** Wait, looking every 20 ms, until `done()` says so, failing after `ms`. */
const until = async (done, ms, what) => {
  const started = Date.now();
  while (!(await done())) {
    assert.ok(Date.now() - started < ms, `${what}: not within ${ms} ms`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
};
/**
 * A `fetch` that hands each request to `meddle(address, init, n)` first, which may answer for it
 * (a Response, or a thrown error); otherwise the request goes to the real fetch. It records every
 * request asked and every one that failed.
 */
const meddling = (meddle) => {
  const asked = [];
  const failed = [];
  const fetch = async (address, init) => {
    asked.push(address);
    try {
      const own = await meddle(address, init, asked.length);
      if (own !== undefined) return own;
      return await globalThis.fetch(address, init);
    } catch (error) {
      failed.push(address);
      throw error;
    }
  };
  return { fetch, asked, failed };
};
const head = async (log) => {
  const page = await log.entries({ after: "0", maxBytes: 1 });
  return "trimmed" in page ? BigInt((await log.entries({ after: page.trimmed, maxBytes: 1 })).head.seq) : BigInt(page.head.seq);
};
/** Follow `log` with `options`, collecting steps until `enough(steps)`, then abort it; the steps. */
const collect = async (log, options, enough, ms, what) => {
  const controller = new AbortController();
  const steps = [];
  await within((async () => {
    for await (const step of log.follow({ ...options, signal: controller.signal })) {
      steps.push(step);
      if (enough(steps)) controller.abort();
    }
  })(), ms, what);
  return steps;
};
/**
 * Run `body(t)` with the platform's timers and clock handed to the case: `setTimeout` records each
 * timer and sets none, `t.next()` waits (on the real event loop, with a deadline) for the next timer
 * set and not yet fired, `t.fire(timer)` moves the clock on by its delay and fires it, and
 * `t.clock` is what `performance.now()` says (`t.withoutPerformance()` takes it away). Everything is
 * put back afterwards.
 */
const handed = async (body) => {
  const real = { setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout, performance: Object.getOwnPropertyDescriptor(globalThis, "performance"), dateNow: Date.now };
  const timers = [];
  const t = {
    clock: 0,
    async next(what) {
      const started = real.dateNow.call(Date);
      for (;;) {
        const pending = timers.find((timer) => !timer.fired && !timer.cleared);
        if (pending !== undefined) return pending;
        assert.ok(real.dateNow.call(Date) - started < 5_000, `${what}: no timer set within 5000 ms`);
        await new Promise((resolve) => real.setTimeout(resolve, 1));
      }
    },
    fire(timer) {
      timer.fired = true;
      t.clock += timer.ms;
      timer.callback();
    },
    withoutPerformance() {
      Object.defineProperty(globalThis, "performance", { value: undefined, configurable: true, writable: true });
    },
  };
  globalThis.setTimeout = (callback, ms) => {
    const timer = { callback, ms, fired: false, cleared: false };
    timers.push(timer);
    return timer;
  };
  globalThis.clearTimeout = (timer) => {
    if (typeof timer === "object" && timer !== null) timer.cleared = true;
  };
  Object.defineProperty(globalThis, "performance", { value: { now: () => t.clock }, configurable: true, writable: true });
  try {
    await body(t);
  } finally {
    globalThis.setTimeout = real.setTimeout;
    globalThis.clearTimeout = real.clearTimeout;
    Date.now = real.dateNow;
    if (real.performance === undefined) delete globalThis.performance;
    else Object.defineProperty(globalThis, "performance", real.performance);
  }
};
const jsonAnswer = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
const emptyPage = (head = "1") => jsonAnswer({ entries: [], head: { seq: head, hash: "" } });
const seqs = (steps) => steps.flatMap((step) => ("entries" in step ? step.entries.map((entry) => BigInt(entry.seq)) : []));
const contiguous = (numbers, first) => numbers.every((seq, i) => seq === first + BigInt(i));
const long = (n) => `visitor ${n} with a name long enough to fill the log quickly`;

await cases([
  ["entries-values-undecoded-and-head", async () => {
    assert.deepEqual(await small.log.entries(), { entries: [], head: { seq: "0", hash: "" } });
    await small.sign({ signature: { name: "one", mood: "MOOD_HAPPY" } });
    await small.scribble({ raw: bytesToBase64(new Uint8Array([0xff, 0xff, 0xff])) });
    const odd = new Uint8Array([0x12, 3, 0x6f, 0x64, 0x64, 0x20, 7]);
    await small.scribble({ raw: bytesToBase64(odd) });
    await small.sign({ signature: { name: "two" } });
    const page = await small.log.entries();
    assert.equal(page.entries.length, 4);
    assert.deepEqual(page.entries[0], { seq: "1", value: await small.get({ number: "1" }) });
    assert.equal(page.entries[0].value.mood, "MOOD_HAPPY");
    assert.equal(page.entries[1].seq, "2");
    assert.equal(page.entries[1].undecoded, "////");
    assert.ok(typeof page.entries[1].why === "string" && page.entries[1].why !== "" && !("value" in page.entries[1]));
    assert.equal(page.entries[2].undecoded, bytesToBase64(odd));
    assert.match(page.entries[2].why, /^it decodes, and cannot be written as JSON: /);
    assert.deepEqual(page.entries[3], { seq: "4", value: await small.get({ number: "2" }) });
    assert.equal(page.head.seq, "4");
    assert.match(page.head.hash, /^[A-Za-z0-9+/]{43}=$/);
  }],
  ["entries-after-and-max-bytes", async () => {
    const numbers = async (options) => (await small.log.entries(options)).entries.map((entry) => entry.seq);
    assert.deepEqual(await numbers({ after: "2" }), ["3", "4"]);
    assert.deepEqual(await numbers({ after: 2n }), ["3", "4"]);
    assert.deepEqual(await numbers({ maxBytes: 1 }), ["1"]);
    assert.deepEqual(await numbers({ after: "1", maxBytes: 0 }), ["2"]);
    assert.deepEqual(await small.log.entries({ after: "4" }), { entries: [], head: (await small.log.entries()).head });
    // A reader ahead of the log is answered with nothing, and the head says where it ends.
    assert.deepEqual((await small.log.entries({ after: "9" })).entries, []);
  }],
  ["checkpoint-none-and-a-history-has-no-function-for-one", async () => {
    assert.equal(await guestbook(ship, "empty").log.checkpoint(), undefined);
    // The small book may have one already: the state as of one of its entries, the first signature in it.
    const checkpoint = await small.log.checkpoint();
    assert.ok(checkpoint === undefined || ("state" in checkpoint && checkpoint.state.signatures[0].name === "one" && BigInt(checkpoint.seq) <= 4n), JSON.stringify(checkpoint));
    const history = visits(ship, "small");
    assert.equal("checkpoint" in history.log, false);
    await history.visit({ who: "~nec" });
    assert.deepEqual((await history.log.entries()).entries, [{ seq: "1", value: { who: "~nec" } }]);
  }],
  ["trimmed-is-a-value-and-the-checkpoint-carries-on", async () => {
    for (let n = 0; n < 40; n++) {
      await book.sign({ signature: { name: long(n) } });
    }
    const trimmed = await book.log.entries({ after: "0" });
    assert.deepEqual(Object.keys(trimmed), ["trimmed"]);
    assert.ok(BigInt(trimmed.trimmed) > 0n, trimmed.trimmed);
    const checkpoint = await book.log.checkpoint();
    assert.ok(checkpoint !== undefined && "state" in checkpoint, JSON.stringify(checkpoint));
    assert.ok(BigInt(checkpoint.seq) >= BigInt(trimmed.trimmed));
    assert.equal(checkpoint.state.signatures.length, Number(checkpoint.seq));
    assert.equal(checkpoint.state.signatures[0].name, long(0));
    await book.sign({ signature: { name: "after the checkpoint" } });
    const after = await book.log.entries({ after: checkpoint.seq });
    assert.equal(after.entries[0]?.seq, (BigInt(checkpoint.seq) + 1n).toString());
    assert.equal(after.entries.at(-1)?.value.name, "after the checkpoint");
  }],
  ["follow-across-a-trim", async () => {
    const end = await head(book.log);
    const steps = await collect(book.log, { after: "0" }, (steps) => seqs(steps).at(-1) === end, 20_000, "following a trimmed log");
    assert.ok("checkpoint" in steps[0], JSON.stringify(steps[0]).slice(0, 200));
    const from = BigInt(steps[0].checkpoint.seq);
    assert.equal(steps[0].checkpoint.state.signatures.length, Number(from));
    assert.ok(steps.slice(1).every((step) => "entries" in step && step.entries.length > 0));
    const numbers = seqs(steps);
    assert.ok(contiguous(numbers, from + 1n) && numbers.at(-1) === end, numbers.join(","));
  }],
  ["follow-no-duplicate-and-no-gap-under-appends-racing-the-poll", async () => {
    const start = await head(book.log);
    const count = 30;
    const following = collect(book.log, { after: start.toString(), waitSeconds: 5 }, (steps) => seqs(steps).length >= count, 60_000, "following appends");
    // Appends as fast as they go, some while a poll waits and some between polls.
    for (let n = 0; n < count; n++) {
      await book.sign({ signature: { name: `racer ${n}` } });
    }
    const steps = await following;
    const numbers = seqs(steps);
    assert.equal(numbers.length, count, numbers.join(","));
    assert.ok(contiguous(numbers, start + 1n), numbers.join(","));
    const names = steps.flatMap((step) => step.entries.map((entry) => entry.value.name));
    assert.deepEqual(names, Array.from({ length: count }, (_, n) => `racer ${n}`));
  }],
  ["follow-across-a-503", async () => {
    const start = await head(book.log);
    await book.sign({ signature: { name: "after a 503" } });
    // Retry-After says two seconds, longer than the first pause of its own: it is what is waited.
    const meddler = meddling((address, _init, n) => (n === 1 && address.includes("/log/entries") ? new Response("too busy; try again shortly", { status: 503, headers: { "Content-Type": "text/plain", "Retry-After": "2" } }) : undefined));
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const began = Date.now();
    const steps = await collect(through.log, { after: start.toString() }, (steps) => seqs(steps).length >= 1, 20_000, "following across a 503");
    assert.ok(Date.now() - began >= 1_900, `asked again after ${Date.now() - began} ms`);
    assert.equal(meddler.asked.length, 2);
    assert.deepEqual(seqs(steps), [start + 1n]);
    assert.equal(steps[0].entries[0].value.name, "after a 503");
  }],
  ["follow-across-no-answer", async () => {
    const start = await head(book.log);
    await book.sign({ signature: { name: "after no answer" } });
    // Twice no answer: a pause of one second, then of two.
    const meddler = meddling((_address, _init, n) => {
      if (n <= 2) throw new TypeError("fetch failed: the line went quiet");
      return undefined;
    });
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const began = Date.now();
    const steps = await collect(through.log, { after: start.toString() }, (steps) => seqs(steps).length >= 1, 20_000, "following across no answer");
    assert.ok(Date.now() - began >= 2_900, `asked again after ${Date.now() - began} ms in all`);
    assert.deepEqual(seqs(steps), [start + 1n]);
    assert.equal(meddler.failed.length, 2);
  }],
  ["follow-aborted-mid-wait-ends-without-error", async () => {
    const start = await head(book.log);
    let waiting;
    const asked = new Promise((resolve) => { waiting = resolve; });
    const meddler = meddling((address) => {
      if (address.includes("wait=20")) waiting();
      return undefined;
    });
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const controller = new AbortController();
    const steps = [];
    const following = (async () => {
      for await (const step of through.log.follow({ after: start.toString(), waitSeconds: 20, signal: controller.signal })) {
        steps.push(step);
      }
    })();
    await within(asked, 10_000, "the long poll to be asked");
    const aborted = Date.now();
    controller.abort();
    await within(following, 5_000, "following to end once aborted");
    assert.ok(Date.now() - aborted < 5_000);
    assert.deepEqual(steps, []);
  }],
  ["follow-yields-only-answers-that-hold-entries", async () => {
    // A quiet log, asked with a wait of a second: polls come back empty, and none is a step.
    const start = await head(book.log);
    const meddler = meddling(() => undefined);
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const controller = new AbortController();
    const steps = [];
    // How following ended: undefined while it runs, null without an error, or the error.
    let ended;
    const following = (async () => {
      for await (const step of through.log.follow({ after: start.toString(), waitSeconds: 1, signal: controller.signal })) {
        steps.push(step);
      }
    })().then(() => { ended = null; }, (error) => { ended = error; });
    await until(() => ended !== undefined || meddler.asked.length >= 3, 15_000, "three polls");
    controller.abort();
    await within(following, 5_000, "following to end once aborted");
    assert.equal(ended, null, `following ended with an error: ${ended}`);
    assert.deepEqual(steps, []);
  }],
  ["follow-aborted-while-it-pauses-ends-without-error", async () => {
    // A 503 that asks for a minute's pause; the abort comes once the pause has begun (its abort
    // listener installed), and ends it at once, after exactly one request.
    const meddler = meddling(() => new Response("too busy", { status: 503, headers: { "Content-Type": "text/plain", "Retry-After": "60" } }));
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const controller = new AbortController();
    let listening;
    const paused = new Promise((resolve) => { listening = resolve; });
    const add = controller.signal.addEventListener.bind(controller.signal);
    controller.signal.addEventListener = (type, listener, options) => {
      add(type, listener, options);
      if (type === "abort") listening();
    };
    const following = (async () => {
      for await (const _ of through.log.follow({ signal: controller.signal })) {
        assert.fail("nothing can come");
      }
    })();
    await within(paused, 10_000, "the pause to begin");
    const aborted = Date.now();
    controller.abort();
    await within(following, 2_000, "following to end while it pauses");
    assert.ok(Date.now() - aborted < 1_000, `${Date.now() - aborted} ms`);
    assert.equal(meddler.asked.length, 1);
  }],
  ["follow-paces-answers-that-come-back-empty-at-once", async () => {
    // On timers handed to the case. Empty answers back at once: 1, 2, 4, 8, 16, 30 and 30 seconds
    // between asks; an answer with entries resets the pause, and so does a poll that waited; a 503,
    // its backoff, and an empty answer 10 ms after the GET that followed it is paced from that GET
    // alone; a wall clock set back an hour during a GET changes nothing, with `performance.now` or
    // without it; an abort in a pause ends following at once.
    await handed(async (t) => {
      const realNow = Date.now;
      const setBy = (ms) => { const set = realNow.call(Date) + ms; Date.now = () => set; };
      // Every answer, in the order the asks come; the case only fires timers, and does what it
      // does between them while the follower is paused.
      const script = [
        ...Array.from({ length: 7 }, () => () => emptyPage()),
        () => jsonAnswer({ entries: [{ seq: "2", value: {} }], head: { seq: "2", hash: "" } }),
        () => emptyPage("2"),
        () => { t.clock += 1500; return emptyPage("2"); },
        () => emptyPage("2"),
        () => new Response("busy", { status: 503, headers: { "Content-Type": "text/plain" } }),
        () => { t.clock += 10; return emptyPage("2"); },
        () => { setBy(-3_600_000); return emptyPage("2"); },
        () => { setBy(3_600_000); return emptyPage("2"); },
        () => { setBy(-3_600_000); return emptyPage("2"); },
      ];
      const asked = [];
      const fetch = async (address) => {
        asked.push(address);
        const next = script.shift();
        assert.ok(next !== undefined, "asked more often than the case allows");
        return next();
      };
      const controller = new AbortController();
      const steps = [];
      const following = (async () => {
        for await (const step of guestbook(new Ship({ url, ship: name, token, fetch }), "book").log.follow({ after: "1", signal: controller.signal })) steps.push(step);
      })();
      const pause = async (what) => {
        const timer = await t.next(what);
        t.fire(timer);
        return timer.ms;
      };
      const delays = [];
      for (let i = 0; i < 7; i++) delays.push(await pause(`empty answer ${i + 1}`));
      assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000, 30000, 30000]);
      // Then the answer with an entry, and an empty one: paced from one second again.
      assert.equal(await pause("an empty answer after progress"), 1000);
      assert.equal(steps.length, 1);
      // A poll that waited a second and a half, then an empty answer at once: one second, not two.
      assert.equal(await pause("an empty answer after a poll that waited"), 1000);
      // A 503 and its backoff of a second, then an empty answer 10 ms after the GET that followed:
      // the floor is two seconds now and that GET took 10 ms, so 1990 ms; the backoff is not its.
      assert.equal(await pause("the backoff after a 503"), 1000);
      assert.equal(await pause("an empty answer after the backoff"), 1990);
      // The wall clock set back an hour during a GET, and then forward an hour: four seconds and
      // eight, as the floor says.
      assert.equal(await pause("an empty answer with the wall clock set back"), 4000);
      const forward = await t.next("an empty answer with the wall clock set forward");
      assert.equal(forward.ms, 8000);
      // And with no performance.now, on the wall clock itself, set back an hour during the GET:
      // sixteen seconds, never an hour more.
      Date.now = realNow;
      t.withoutPerformance();
      t.fire(forward);
      const last = await t.next("an empty answer on the wall clock set back");
      assert.equal(last.ms, 16000);
      assert.equal(script.length, 0);
      // An abort while that pause is pending ends following, with nothing more asked.
      const before = asked.length;
      controller.abort();
      await assert.doesNotReject(following, "following ends without error when aborted in a pause");
      assert.equal(asked.length, before);
      assert.equal(steps.length, 1);
    });
  }],
  ["follow-gives-no-step-for-an-empty-answer", async () => {
    // Empty answers only, on timers handed to the case: no step, and an abort in a pause ends
    // following without error.
    await handed(async (t) => {
      const fetch = async () => emptyPage();
      const controller = new AbortController();
      const steps = [];
      const following = (async () => {
        for await (const step of guestbook(new Ship({ url, ship: name, token, fetch }), "book").log.follow({ after: "1", signal: controller.signal })) steps.push(step);
      })();
      t.fire(await t.next("the first pause"));
      await t.next("the second pause");
      controller.abort();
      await assert.doesNotReject(following, "following ends without error");
      assert.deepEqual(steps, []);
    });
  }],
  ["follow-yields-nothing-once-aborted-while-an-answer-was-on-its-way", async () => {
    // The answer arrives whole, and the signal aborts in the same turn, before the follower
    // resumes: no step is given.
    const start = await head(book.log);
    await book.sign({ signature: { name: "arrives as it aborts" } });
    const controller = new AbortController();
    let deliver;
    const meddler = meddling(async (address) => {
      if (!address.includes("/log/entries")) return undefined;
      const real = await globalThis.fetch(address, { headers: { Authorization: `Bearer ${token}` } });
      const bytes = new Uint8Array(await real.arrayBuffer());
      return new Response(new ReadableStream({
        start(stream) { deliver = () => { stream.enqueue(bytes); stream.close(); controller.abort(); }; },
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    });
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const steps = [];
    const following = (async () => { for await (const step of through.log.follow({ after: start.toString(), signal: controller.signal })) steps.push(step); })();
    await until(() => deliver !== undefined, 10_000, "the answer to be on its way");
    deliver();
    await within(following, 5_000, "following to end");
    assert.deepEqual(steps, []);
  }],
  ["follow-ends-without-error-once-aborted-while-a-checkpoint-was-on-its-way", async () => {
    // The entries are gone (410), and the checkpoint arrives whole as the signal aborts: following
    // ends, with no step and no error.
    const controller = new AbortController();
    let deliver;
    const meddler = meddling(async (address) => {
      if (address.includes("/log/entries")) {
        return new Response(JSON.stringify({ base: "5" }), { status: 410, headers: { "Content-Type": "application/json" } });
      }
      const bytes = new TextEncoder().encode(JSON.stringify({ seq: "5", state: { signatures: [] } }));
      return new Response(new ReadableStream({
        start(stream) { deliver = () => { stream.enqueue(bytes); stream.close(); controller.abort(); }; },
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    });
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const steps = [];
    const following = (async () => { for await (const step of through.log.follow({ after: "1", signal: controller.signal })) steps.push(step); })();
    await until(() => deliver !== undefined, 10_000, "the checkpoint to be on its way");
    deliver();
    await within(following, 5_000, "following to end without an error");
    assert.deepEqual(steps, []);
    assert.equal(meddler.asked.length, 2);
  }],
  ["follow-asks-again-only-after-its-own-503", async () => {
    // A 503 the platform reached by following a redirect is not the log route's: one request, and
    // a ShipError that ends following.
    const meddler = meddling(() => {
      const response = new Response("too busy", { status: 503, headers: { "Content-Type": "text/plain", "Retry-After": "1" } });
      Object.defineProperty(response, "redirected", { value: true });
      return response;
    });
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const run = (async () => { for await (const _ of through.log.follow({})) { /* nothing */ } })();
    const error = await shipError(within(run, 5_000, "following a redirected 503"), "failed", 503, "a redirected 503");
    assert.match(error.text, /redirect/);
    assert.equal(meddler.asked.length, 1);
  }],
  ["follow-refuses-a-history-that-does-not-add-up", async () => {
    // Answers in turn, from a server made to give them.
    let answers = [];
    let n = 0;
    const server = await fakeServer((request, response) => {
      const answer = answers[Math.min(n++, answers.length - 1)];
      response.writeHead(answer.status ?? 200, { "Content-Type": "application/json", ...(answer.retry === undefined ? {} : { "Retry-After": answer.retry }) });
      response.end(JSON.stringify(answer.body));
    });
    const page = (first, count, head) => ({ entries: Array.from({ length: count }, (_, i) => ({ seq: String(first + i), value: {} })), head: { seq: String(head), hash: "" } });
    // Each error carries the status and Retry-After of the answer it was made from; 0 is kept for
    // nothing sent or nothing back.
    const follow = async (after, status, label) => {
      n = 0;
      const steps = [];
      const run = (async () => { for await (const step of guestbook(new Ship({ url: server.url, token }), "book").log.follow({ after, waitSeconds: 1 })) steps.push(step); })();
      const error = await shipError(within(run, 10_000, label), "failed", status, label);
      return { steps, error };
    };
    try {
      // A trim that does not reach past where it asked from: from 10, a 410 with base 10 and
      // Retry-After: 4.
      answers = [{ status: 410, body: { base: "10" }, retry: "4" }, { body: { seq: "20", state: {} } }];
      const short = await follow("10", 410, "a trim short of the cursor");
      assert.match(short.error.text, /had not reached/);
      assert.equal(short.error.retryAfterSeconds, 4);
      // A head behind one already seen: entries through 3 with head 3, then nothing with head 1.
      answers = [{ body: page(1, 3, 3) }, { body: page(4, 0, 1), retry: "7" }];
      const restored = await follow("0", 200, "a head that went back");
      assert.equal(restored.steps.length, 1);
      assert.match(restored.error.text, /went back to an earlier state/);
      assert.equal(restored.error.retryAfterSeconds, 7);
      // A checkpoint behind a head already seen.
      // The 410 and the checkpoint carry different delays, and each error about a checkpoint
      // carries the checkpoint's.
      answers = [{ body: page(1, 0, 30) }, { status: 410, body: { base: "5" }, retry: "3" }, { body: { seq: "6", state: {} }, retry: "9" }];
      const behind = await follow("0", 200, "a checkpoint that went back");
      assert.equal(behind.error.retryAfterSeconds, 9);
      assert.match(behind.error.text, /The reported checkpoint precedes a head this follower already saw\. This can happen after compaction or after restoring a copy\. Start again from a fresh checkpoint\./);
      // A checkpoint short of the trim, and none at all: the checkpoint's answer, 200.
      answers = [{ status: 410, body: { base: "5" }, retry: "3" }, { body: { seq: "3", state: {} }, retry: "9" }];
      const shortOf = await follow("0", 200, "a checkpoint short of the trim");
      assert.match(shortOf.error.text, /does not reach where its entries now start/);
      assert.equal(shortOf.error.retryAfterSeconds, 9);
      answers = [{ status: 410, body: { base: "5" }, retry: "3" }, { body: null, retry: "9" }];
      const absent = await follow("0", 200, "a trim with no checkpoint");
      assert.match(absent.error.text, /has no checkpoint to carry on from/);
      assert.equal(absent.error.retryAfterSeconds, 9);
      // A follower that starts ahead of the log is still let start: nothing, then the log grows.
      answers = [{ body: page(10, 0, 4) }, { body: page(10, 1, 10) }, { body: page(11, 0, 1) }];
      const ahead = await follow("9", 200, "a start ahead, then a regression");
      assert.equal(ahead.steps.length, 1);
      assert.equal(ahead.steps[0].entries[0].seq, "10");
    } finally {
      await server.close();
    }
  }],
  ["what-is-handed-out-is-made-from-what-was-checked", async () => {
    let reply;
    const server = await fakeServer((_request, response) => {
      response.writeHead(reply.status ?? 200, { "Content-Type": "application/json" });
      response.end(JSON.stringify(reply.body));
    });
    try {
      const fake = guestbook(new Ship({ url: server.url, token }), "book");
      // Extra fields are left behind: the page, the head, each entry and a checkpoint are made anew.
      reply = { body: { entries: [{ seq: "1", value: { a: 1 }, extra: true }, { seq: "2", undecoded: "AA==", why: "no", extra: 2 }], head: { seq: "2", hash: "", extra: 3 }, extra: 4 } };
      const page = await fake.log.entries();
      assert.deepEqual(page, { entries: [{ seq: "1", value: { a: 1 } }, { seq: "2", undecoded: "AA==", why: "no" }], head: { seq: "2", hash: "" } });
      assert.deepEqual(Object.keys(page), ["entries", "head"]);
      reply = { body: { seq: "5", state: { b: 2 }, extra: true } };
      assert.deepEqual(await fake.log.checkpoint(), { seq: "5", state: { b: 2 } });
      reply = { status: 410, body: { base: "7", extra: true } };
      assert.deepEqual(await fake.log.entries(), { trimmed: "7" });
      // Fields that contradict the form: failed.
      for (const [body, status, label] of [
        [{ entries: [{ seq: "1", value: {} }], head: { seq: "1", hash: "" }, trimmed: "bad" }, 200, "a page that also says it is trimmed"],
        [{ entries: [], head: { seq: "0", hash: "" }, checkpoint: { seq: "1", state: {} } }, 200, "a page that also carries a checkpoint"],
        [{ base: "7", entries: [] }, 410, "a trim that also carries entries"],
      ]) {
        reply = { status, body };
        await shipError(fake.log.entries(), "failed", status, label);
      }
      for (const field of ["entries", "head", "trimmed", "checkpoint", "base"]) {
        reply = { body: { seq: "5", state: {}, [field]: [] } };
        await shipError(fake.log.checkpoint(), "failed", 200, `a checkpoint that also has ${field}`);
      }
      // Fields of another form on the wire's names, and base64 the route writes that is not
      // base64 (the standard alphabet, padded): failed. An application's value passes as parsed.
      for (const [body, status, label] of [
        [{ entries: [], head: { seq: "7", hash: "" }, base: "7" }, 200, "a page that also has where a trimmed log starts"],
        [{ base: "7", head: { seq: "7", hash: "" } }, 410, "a trim that also has a head"],
        [{ entries: [{ seq: "1", value: {}, undecoded: "AA==", why: "no" }], head: { seq: "1", hash: "" } }, 200, "an entry with both a value and the bytes as stored"],
        [{ entries: [{ seq: "1", undecoded: "!", why: "unknown" }], head: { seq: "1", hash: "" } }, 200, "an entry whose stored bytes are not base64"],
        [{ entries: [{ seq: "1", undecoded: "AAA", why: "unpadded" }], head: { seq: "1", hash: "" } }, 200, "an entry whose stored bytes are not padded"],
        [{ entries: [], head: { seq: "0", hash: "a-b_" } }, 200, "a head whose hash is not standard base64"],
      ]) {
        reply = { status, body };
        await shipError(fake.log.entries(), "failed", status, label);
      }
      for (const [body, label] of [
        [{ seq: "5", state: {}, undecoded: "AA==", why: "no" }, "a checkpoint with both its state and the bytes as stored"],
        [{ seq: "5", undecoded: "%%%%", why: "no" }, "a checkpoint whose stored bytes are not base64"],
      ]) {
        reply = { body };
        await shipError(fake.log.checkpoint(), "failed", 200, label);
      }
      reply = { body: { entries: [{ seq: "1", value: { undecoded: "!", base: "7", why: 1 } }, { seq: "2", undecoded: "", why: "empty" }], head: { seq: "2", hash: "AAEC" } } };
      assert.deepEqual((await fake.log.entries()).entries, [{ seq: "1", value: { undecoded: "!", base: "7", why: 1 } }, { seq: "2", undecoded: "", why: "empty" }]);
      // The reviewer's two: a checkpoint that also holds an entry's value, and an entry that also
      // holds a checkpoint's state. What is inside `state` and `value` passes as parsed.
      reply = { body: { seq: "5", state: {}, value: { name: "entry" } } };
      await shipError(fake.log.checkpoint(), "failed", 200, "a checkpoint that also holds an entry's value");
      reply = { body: { entries: [{ seq: "1", value: {}, state: {} }], head: { seq: "1", hash: "" } } };
      await shipError(fake.log.entries(), "failed", 200, "an entry that also holds a checkpoint's state");
      reply = { body: { seq: "5", state: { value: 1, entries: [], seq: "x" } } };
      assert.deepEqual(await fake.log.checkpoint(), { seq: "5", state: { value: 1, entries: [], seq: "x" } });
      // Each of the four forms refuses every top-level field that belongs only to another.
      const refused = {
        page: ["base", "seq", "state", "value", "undecoded", "why", "trimmed", "checkpoint"],
        trim: ["entries", "head", "seq", "state", "value", "undecoded", "why", "checkpoint"],
        checkpoint: ["entries", "head", "base", "value", "trimmed", "checkpoint"],
        entry: ["entries", "head", "base", "state"],
      };
      for (const field of refused.page) {
        reply = { body: { entries: [], head: { seq: "0", hash: "" }, [field]: "1" } };
        await shipError(fake.log.entries(), "failed", 200, `a page with ${field}`);
      }
      for (const field of refused.trim) {
        reply = { status: 410, body: { base: "7", [field]: "1" } };
        await shipError(fake.log.entries(), "failed", 410, `a trim with ${field}`);
      }
      for (const field of refused.checkpoint) {
        reply = { body: { seq: "5", state: {}, [field]: "1" } };
        await shipError(fake.log.checkpoint(), "failed", 200, `a checkpoint with ${field}`);
      }
      for (const field of refused.entry) {
        reply = { body: { entries: [{ seq: "1", value: {}, [field]: "1" }], head: { seq: "1", hash: "" } } };
        await shipError(fake.log.entries(), "failed", 200, `an entry with ${field}`);
      }
      // Base64 with bits past the last byte that are not zero is refused, where the route itself
      // writes base64; with them zero, accepted.
      for (const undecoded of ["AB==", "AAB="]) {
        reply = { body: { seq: "5", undecoded, why: "unknown" } };
        await shipError(fake.log.checkpoint(), "failed", 200, `a checkpoint whose stored bytes are ${undecoded}`);
        reply = { body: { entries: [], head: { seq: "0", hash: undecoded } } };
        await shipError(fake.log.entries(), "failed", 200, `a head whose hash is ${undecoded}`);
      }
      for (const undecoded of ["AA==", "AAA="]) {
        reply = { body: { seq: "5", undecoded, why: "unknown" } };
        assert.deepEqual(await fake.log.checkpoint(), { seq: "5", undecoded, why: "unknown" });
      }
      // And a follower given a page that also says it is trimmed ends, never taking the trim; and
      // one given the reviewer's checkpoint after a 410 ends, never yielding it.
      reply = { body: { entries: [{ seq: "1", value: {} }], head: { seq: "1", hash: "" }, trimmed: "bad" } };
      const run = (async () => { for await (const _ of fake.log.follow()) { /* nothing */ } })();
      await shipError(within(run, 5_000, "following a contradicting page"), "failed", 200, "following a contradicting page");
      const steps = [];
      const both = guestbook(new Ship({ url, ship: name, token, fetch: async (address) => (address.includes("/log/entries") ? jsonAnswer({ base: "5" }, 410) : jsonAnswer({ seq: "5", state: {}, value: { name: "entry" } })) }), "book");
      const after = (async () => { for await (const step of both.log.follow({ after: "1" })) steps.push(step); })();
      await shipError(within(after, 5_000, "following to a checkpoint that also holds a value"), "failed", 200, "following to a checkpoint that also holds a value");
      assert.deepEqual(steps, []);
    } finally {
      await server.close();
    }
  }],
  ["what-the-client-takes-as-base64-its-decoder-decodes", async () => {
    // Every string of four characters over a set that has each place's padding and each pattern of
    // the bits past the last byte (A 0, B 1, P 15, Q 16, g 32, w 48, + 62, / 63, and =): a
    // checkpoint whose stored bytes are one the client takes decodes with base64ToBytes, and one it
    // refuses is refused for a reason base64ToBytes also has (it throws, or the string is not
    // padded to whole quanta, which base64ToBytes takes and the ship never writes).
    const chars = ["A", "B", "P", "Q", "g", "w", "+", "/", "="];
    let undecoded = "";
    const fake = guestbook(new Ship({ url, ship: name, token, fetch: async () => jsonAnswer({ seq: "5", undecoded, why: "unknown" }) }), "book");
    let taken = 0;
    for (const a of chars) for (const b of chars) for (const c of chars) for (const d of chars) {
      undecoded = a + b + c + d;
      let decoded;
      try {
        decoded = base64ToBytes(undecoded);
      } catch {
        decoded = undefined;
      }
      let accepted;
      try {
        await fake.log.checkpoint();
        accepted = true;
      } catch (error) {
        assert.ok(error instanceof ShipError && error.kind === "failed", `${undecoded}: ${error}`);
        accepted = false;
      }
      if (accepted) {
        taken += 1;
        assert.ok(decoded !== undefined, `${undecoded} is taken, and base64ToBytes refuses it`);
      } else {
        assert.ok(decoded === undefined || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(undecoded), `${undecoded} decodes and is a padded string, and is refused`);
      }
    }
    // The sweep checks every value of the last data character before padding, including its four
    // unused bits with `==` and its two with `=`: what the client takes is what its decoder decodes.
    for (const x of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
      for (const tail of [`A${x}==`, `AA${x}=`]) {
        undecoded = tail;
        let decodes = true;
        try {
          base64ToBytes(undecoded);
        } catch {
          decodes = false;
        }
        let takes = true;
        try {
          await fake.log.checkpoint();
        } catch (error) {
          assert.ok(error instanceof ShipError && error.kind === "failed", `${undecoded}: ${error}`);
          takes = false;
        }
        assert.equal(takes, decodes, `${undecoded}: taken ${takes}, decodes ${decodes}`);
      }
    }
    // Each of the four characters' places, with each pattern: the count of what is taken.
    assert.equal(taken, 8 ** 4 + 8 * 8 * 4 + 8 * 4 * 1, `${taken} taken`);
  }],
  ["the-token-never-shows-on-these-routes", async () => {
    // A server that quotes the token in a refusal of each log route, and a transport whose error
    // quotes it.
    const server = await fakeServer((request, response) => {
      response.writeHead(503, { "Content-Type": "text/plain" });
      response.end(`not now, ${request.headers.authorization}`);
    });
    try {
      const fake = guestbook(new Ship({ url: server.url, token }), "book");
      const busy = await shipError(fake.log.entries(), "failed", 503, "a refusal quoting the token");
      assert.match(busy.text, /\[token\]/);
      await shipError(fake.log.checkpoint(), "failed", 503, "a checkpoint refusal quoting the token");
    } finally {
      await server.close();
    }
    const quoting = new Ship({ url, ship: name, token, fetch: async () => { throw new TypeError(`fetch failed for Bearer ${token}`); } });
    await shipError(guestbook(quoting, "book").log.entries(), "no-answer", 0, "a transport error quoting the token");
    await shipError(guestbook(quoting, "book").log.checkpoint(), "no-answer", 0, "a transport error quoting the token");
  }],
  ["guards-on-what-the-platform-hands-over", async () => {
    // A Retry-After of a trillion seconds is waited as the longest a timer can be set for, never
    // as no wait at all.
    const delays = [];
    const realSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (callback, delay, ...rest) => { delays.push(delay); return realSetTimeout(callback, delay, ...rest); };
    try {
      const meddler = meddling(() => new Response("later", { status: 503, headers: { "Content-Type": "text/plain", "Retry-After": "1000000000000" } }));
      const controller = new AbortController();
      const run = (async () => { for await (const _ of guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book").log.follow({ signal: controller.signal })) { /* nothing */ } })();
      await until(() => delays.includes(2 ** 31 - 1), 5_000, "the capped timer");
      controller.abort();
      await within(run, 2_000, "following to end");
    } finally {
      globalThis.setTimeout = realSetTimeout;
    }
    // A signal whose listener methods throw: following still pauses, asks again, and ends.
    const start = await head(book.log);
    await book.sign({ signature: { name: "past a strange signal" } });
    let first = true;
    // (The platform's fetch takes only an AbortSignal, so the strange one is not passed on to it.)
    const meddler = meddling((address, init) => {
      if (!first) return globalThis.fetch(address, { ...init, signal: undefined });
      first = false;
      return new Response("busy", { status: 503, headers: { "Content-Type": "text/plain", "Retry-After": "1" } });
    });
    const strange = { aborted: false, addEventListener() { throw new Error("no listeners here"); }, removeEventListener() { throw new Error("none"); } };
    const steps = [];
    const run = (async () => {
      for await (const step of guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book").log.follow({ after: start.toString(), signal: strange })) {
        steps.push(step);
        strange.aborted = true;
      }
    })();
    await within(run, 10_000, "following with a strange signal");
    assert.equal(steps.length, 1);
    // Options are read once each, on every new path.
    const counted = (fields) => {
      const reads = {};
      const options = {};
      for (const [field, value] of Object.entries(fields)) {
        Object.defineProperty(options, field, { enumerable: true, get() { reads[field] = (reads[field] ?? 0) + 1; return value; } });
      }
      return { options, reads };
    };
    const entries = counted({ after: "0", maxBytes: 1, waitSeconds: 0, signal: undefined });
    await small.log.entries(entries.options);
    assert.deepEqual(entries.reads, { after: 1, maxBytes: 1, waitSeconds: 1, signal: 1 });
    const checkpoint = counted({ signal: undefined });
    await small.log.checkpoint(checkpoint.options);
    assert.deepEqual(checkpoint.reads, { signal: 1 });
    const controller = new AbortController();
    const followed = counted({ after: "0", waitSeconds: 0, signal: controller.signal });
    for await (const _ of small.log.follow(followed.options)) {
      controller.abort();
    }
    assert.deepEqual(followed.reads, { after: 1, waitSeconds: 1, signal: 1 });
  }],
  ["follow-throws-anything-else", async () => {
    const throwsOut = async (log, kind, status, label) => {
      const run = (async () => { for await (const _ of log.follow({ waitSeconds: 1 })) { /* nothing */ } })();
      await shipError(within(run, 10_000, label), kind, status, label);
    };
    await throwsOut(guestbook(ship, "nobody").log, "not-found", 404, "no such agent");
    await throwsOut(guestbook(ship, "fake").log, "agent-broke", 502, "a reply that is not what was asked for");
    await throwsOut(guestbook(ship, "old").log, "not-supported", 501, "a module built before rendering");
    await throwsOut(guestbook(new Ship({ url, ship: name, token: "x".repeat(64) }), "book").log, "not-signed-in", 401, "a token the ship does not know");
  }],
  ["not-supported-agent-broke-and-not-found", async () => {
    await shipError(guestbook(ship, "old").log.entries(), "not-supported", 501, "entries of an old module");
    assert.equal(await guestbook(ship, "old").log.checkpoint(), undefined);
    await shipError(guestbook(ship, "fake").log.entries(), "agent-broke", 502, "entries of a module that answers what is not a CallReply");
    await shipError(ship.logEntries("small", "nothing"), "not-found", 404, "no such interface");
    await shipError(ship.logCheckpoint("nobody", "guestbook"), "not-found", 404, "a checkpoint of no such agent");
  }],
  ["options-refused-before-anything-is-sent", async () => {
    const meddler = meddling(() => assert.fail("nothing may be sent"));
    const quiet = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    for (const [options, label] of [
      [{ after: -1n }, "a negative bigint"],
      [{ after: 2n ** 64n }, "past 64 bits"],
      [{ after: "18446744073709551616" }, "past 64 bits, as text"],
      [{ after: "01" }, "a leading zero"],
      [{ after: "1.5" }, "a fraction"],
      [{ after: " 1" }, "a space"],
      [{ after: 3 }, "a number"],
      [{ maxBytes: -1 }, "a negative size"],
      [{ maxBytes: 1.5 }, "a fractional size"],
      [{ waitSeconds: "5" }, "a wait as text"],
      [{ get after() { throw new Error("no"); } }, "options that throw"],
    ]) {
      await shipError(quiet.log.entries(options), "failed", 0, label);
      // Following takes no size; every other option it is refused for the same way.
      if (!("maxBytes" in options)) {
        const run = (async () => { for await (const _ of quiet.log.follow(options)) { /* nothing */ } })();
        await shipError(within(run, 5_000, `follow with ${label}`), "failed", 0, `follow with ${label}`);
      }
    }
    await shipError(ship.logEntries("", "guestbook"), "failed", 0, "an empty agent name");
    await shipError(ship.logCheckpoint("book", ".."), "failed", 0, "a dot segment");
    assert.equal(meddler.asked.length, 0);
  }],
  ["answers-not-what-was-asked-for-are-refused", async () => {
    let reply = { status: 200, type: "application/json", body: "" };
    const server = await fakeServer((_request, response) => {
      response.writeHead(reply.status, { "Content-Type": reply.type });
      response.end(reply.body);
    });
    try {
      const fake = guestbook(new Ship({ url: server.url, token }), "book");
      const entry = (seq) => ({ seq, value: {} });
      const wrong = [
        ["a gap", { entries: [entry("1"), entry("3")], head: { seq: "3", hash: "" } }],
        ["the same entry twice", { entries: [entry("1"), entry("1")], head: { seq: "1", hash: "" } }],
        ["not from after", { entries: [entry("2")], head: { seq: "2", hash: "" } }],
        ["a head older than its entries", { entries: [entry("1"), entry("2")], head: { seq: "1", hash: "" } }],
        ["an entry with a value and why", { entries: [{ seq: "1", value: {}, undecoded: "", why: "" }], head: { seq: "1", hash: "" } }],
        ["an entry with neither", { entries: [{ seq: "1" }], head: { seq: "1", hash: "" } }],
        ["a number for a seq", { entries: [{ seq: 1, value: {} }], head: { seq: "1", hash: "" } }],
        ["no head", { entries: [] }],
        ["not an object", [1, 2]],
      ];
      for (const [label, body] of wrong) {
        reply = { status: 200, type: "application/json", body: JSON.stringify(body) };
        await shipError(fake.log.entries(), "failed", 200, label);
      }
      reply = { status: 200, type: "text/plain", body: "{}" };
      await shipError(fake.log.entries(), "failed", 200, "not said to be JSON");
      reply = { status: 410, type: "application/json", body: JSON.stringify({ base: 5 }) };
      await shipError(fake.log.entries(), "failed", 410, "a trim without where");
      reply = { status: 410, type: "application/json", body: JSON.stringify({ base: "5" }) };
      assert.deepEqual(await fake.log.entries(), { trimmed: "5" });
      reply = { status: 200, type: "application/json", body: JSON.stringify({ seq: "5" }) };
      await shipError(fake.log.checkpoint(), "failed", 200, "a checkpoint with nothing");
      // None is 200 with null; every 404 is not-found, whatever its words.
      reply = { status: 200, type: "application/json", body: "null" };
      assert.equal(await fake.log.checkpoint(), undefined);
      reply = { status: 404, type: "text/plain", body: "this log has no checkpoint" };
      await shipError(fake.log.checkpoint(), "not-found", 404, "a 404 in the words a ship once used for none");
      reply = { status: 200, type: "text/plain", body: "null" };
      await shipError(fake.log.checkpoint(), "failed", 200, "null not said to be JSON");
      // Following: a checkpoint that does not reach where the entries start, and none at all.
      const answers = [
        { status: 410, type: "application/json", body: JSON.stringify({ base: "9" }) },
        { status: 200, type: "application/json", body: JSON.stringify({ seq: "4", state: {} }) },
      ];
      let n = 0;
      const sequenced = await fakeServer((_request, response) => {
        const answer = answers[Math.min(n++, answers.length - 1)];
        response.writeHead(answer.status, { "Content-Type": answer.type });
        response.end(answer.body);
      });
      try {
        const run = (async () => { for await (const _ of guestbook(new Ship({ url: sequenced.url, token }), "book").log.follow()) { /* nothing */ } })();
        const short = await shipError(within(run, 10_000, "a checkpoint short of the trim"), "failed", 200, "a checkpoint short of the trim");
        assert.match(short.text, /does not reach where its entries now start/);
        answers[1] = { status: 200, type: "application/json", body: "null" };
        n = 0;
        const none = (async () => { for await (const _ of guestbook(new Ship({ url: sequenced.url, token }), "book").log.follow()) { /* nothing */ } })();
        const missing = await shipError(within(none, 10_000, "trimmed with no checkpoint"), "failed", 200, "trimmed with no checkpoint");
        assert.match(missing.text, /has no checkpoint to carry on from/);
      } finally {
        await sequenced.close();
      }
    } finally {
      await server.close();
    }
  }],
  ["follow-a-server-that-answers-short-prefixes", async () => {
    // A log of twenty entries, answered one or two at a time, as a ship whose rendering budget is
    // spent answers: each step runs on from the last entry given, with no gap and none twice.
    const asked = [];
    const server = await fakeServer((request, response) => {
      const after = Number(new URL(request.url, "http://x").searchParams.get("after"));
      asked.push(after);
      const count = Math.min(after % 2 === 0 ? 1 : 2, 20 - after);
      const entries = Array.from({ length: count }, (_, i) => ({ seq: String(after + 1 + i), value: { n: after + 1 + i } }));
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ entries, head: { seq: "20", hash: "" } }));
    });
    try {
      const fake = guestbook(new Ship({ url: server.url, token }), "book");
      const steps = await collect(fake.log, { after: "0" }, (steps) => seqs(steps).at(-1) === 20n, 20_000, "following short prefixes");
      const numbers = seqs(steps);
      assert.ok(contiguous(numbers, 1n) && numbers.length === 20, numbers.join(","));
      assert.ok(steps.every((step) => step.entries.length <= 2));
      assert.deepEqual(asked.slice(0, 4), [0, 1, 3, 5]);
    } finally {
      await server.close();
    }
  }],
  ["follow-across-a-server-restart", async () => {
    const start = await head(book.log);
    const meddler = meddling(() => undefined);
    const through = guestbook(new Ship({ url, ship: name, token, fetch: meddler.fetch }), "book");
    const controller = new AbortController();
    const steps = [];
    let polled;
    const firstPoll = new Promise((resolve) => { polled = resolve; });
    const following = (async () => {
      for await (const step of through.log.follow({ after: start.toString(), waitSeconds: 20, signal: controller.signal })) {
        steps.push(step);
        if (seqs(steps).length >= 1) controller.abort();
      }
    })();
    await until(() => { if (meddler.asked.length >= 1) polled(); return meddler.asked.length >= 1; }, 10_000, "the first poll");
    await firstPoll;
    // The Rust test stops the server, cutting the poll off, and starts it again on the same
    // address.
    fs.writeFileSync(path.join(restartDir, "restart"), "");
    await until(() => fs.existsSync(path.join(restartDir, "restarted")), 30_000, "the server to be restarted");
    await book.sign({ signature: { name: "after a restart" } });
    await within(following, 60_000, "following across a restart");
    assert.ok(meddler.failed.length >= 1, "the poll was not cut off by the restart");
    assert.deepEqual(seqs(steps), [start + 1n]);
    assert.equal(steps[0].entries[0].value.name, "after a restart");
  }],
  ["token-never-shows", async () => {
    assert.ok(thrown.length > 20, `${thrown.length} errors`);
    for (const error of thrown) {
      assert.ok(!shown(error).includes(token), shown(error));
    }
  }],
]);
