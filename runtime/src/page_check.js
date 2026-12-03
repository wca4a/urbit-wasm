// The ship's check page script, served byte for byte at /_ship/check/in/check.js (see `check_page`
// in server.rs). It finds out whether this browser holds the page to the list of addresses in the
// page's Connection-Allowlist, which names the ship's fixed addresses under /_ship/check/in/ and
// not their twins under /_ship/check/out/. It fetches and frames one of each, in five steps, each
// given at most STEP_MILLIS. Only if every named address answers and every unnamed one is kept out
// does it open the page by itself, with no click. When it opens the page by itself the script sets
// sealed=1 and disables the button where there is one. An unnamed address seen to answer shows the
// "does not" words at once, and they stay. Otherwise an unknown verdict or a failed check shows the
// "could not check" words when the check ends. While it runs, it marks the page as being checked,
// which keeps the words hidden for longer (see `CHECK_STYLE` in server.rs).
//
// It reads no storage and no cookie. The verdict, each step and the part that touches the page are
// exported so that a test under Node imports these very bytes: each takes what it uses (the fetch
// to call, the clock, the timers, the document, and a small function that looks at a frame) as an
// argument, and the browser's own are given only where the check really runs, which is only where
// there is a document.

// How long each step may take. A step that took longer is "late", whichever way it ended, and a
// late step is never "sealed".
export const STEP_MILLIS = 5000;

// What a fetch can come to: "right" (answered 200 with the word asked for), "other" (answered, but
// not with that, or its body could not be read: the address was reached all the same; for the
// unnamed address, any answer at all, its body never read), "refused" (the promise fetch returned
// rejected, and not because the step's own limit stopped it), "late" (no answer within its limit,
// or one that came after it). A call to fetch that throws before it returns a promise is none of
// these: the check fails as a whole.
export const FETCH_OUTCOMES = Object.freeze(["right", "other", "refused", "late"]);

// What a frame can come to: "right" (it loaded, and the document asked for was read: readable, and
// titled as asked), "closed" (it loaded, and its document cannot be read: there is none to read, as
// Chrome 158 was seen to give for a frame its list does not name, or reading it was refused as a
// SecurityError), "odd" (it loaded, and something else was found: a document that can be read but
// is not the one asked for, or any other error), "late" (it did not load within its limit, or it
// loaded after it).
export const FRAME_OUTCOMES = Object.freeze(["right", "closed", "odd", "late"]);

// What the five steps say, in order: fetch in/fetch, fetch out/fetch, frame in/frame, frame
// out/frame, fetch in/fetch again. "sealed" only when every named address answered as asked and
// every unnamed one was kept out (the fetch refused, the frame's document not readable);
// "unsealed" when an unnamed one got through (out/fetch answered at all, or out/frame's own
// document was read); "unknown" for anything else.
export function verdict(steps) {
  const [inFetch, outFetch, inFrame, outFrame, again] = steps;
  if (outFetch === "right" || outFetch === "other" || outFrame === "right") {
    return "unsealed";
  }
  if (inFetch === "right" && outFetch === "refused" && inFrame === "right" && outFrame === "closed" && again === "right") {
    return "sealed";
  }
  return "unknown";
}

// What the steps taken so far say, those not yet taken counted as not having answered: "unsealed"
// as soon as an unnamed address got through, else "unknown".
export function soFar(steps) {
  return verdict([...steps, "late", "late", "late", "late", "late"].slice(0, 5)) === "unsealed" ? "unsealed" : "unknown";
}

// What a frame comes to once it has loaded: `look` gives its document (the frame's
// contentDocument), or throws.
export function seenInFrame(look, title) {
  try {
    const inside = look();
    if (inside === null) {
      return "closed";
    }
    return inside.title === title ? "right" : "odd";
  } catch (error) {
    return error !== null && typeof error === "object" && error.name === "SecurityError" ? "closed" : "odd";
  }
}

// One fetch of an address at the page's own origin, within its limit. With `word` it must answer
// 200 with that word; with none (the unnamed address) any answer is the outcome as soon as it comes,
// and its body is let go unread.
export async function fetched(path, word, world) {
  const began = world.now();
  const stop = new AbortController();
  let timer;
  let stopped = false;
  const late = new Promise((done) => {
    timer = world.setTimeout(() => {
      stopped = true;
      stop.abort();
      done("late");
    }, STEP_MILLIS);
  });
  let pending;
  try {
    pending = world.fetch(path, { cache: "no-store", credentials: "same-origin", redirect: "manual", signal: stop.signal });
  } catch (error) {
    // Not a refusal: the call itself failed, and the check with it.
    world.clearTimeout(timer);
    throw error;
  }
  const asked = (async () => {
    let answer;
    try {
      answer = await pending;
    } catch {
      return stopped ? "late" : "refused";
    }
    // From here the address was reached: whatever becomes of the body, it is no refusal.
    if (word === undefined) {
      try {
        Promise.resolve(answer.body?.cancel?.()).catch(() => {});
      } catch {
        // The body is not wanted; failing to let it go changes nothing.
      }
      return "other";
    }
    try {
      const body = await answer.text();
      return answer.status === 200 && body === word ? "right" : "other";
    } catch {
      return "other";
    }
  })();
  try {
    const outcome = await Promise.race([asked, late]);
    return world.now() - began > STEP_MILLIS ? "late" : outcome;
  } finally {
    world.clearTimeout(timer);
  }
}

// One frame of an address at the page's own origin, within its limit.
export function framed(path, title, world) {
  return new Promise((done) => {
    const began = world.now();
    const frame = world.document.createElement("iframe");
    frame.hidden = true;
    let timer;
    let ended = false;
    const finish = (outcome) => {
      if (ended) {
        return;
      }
      ended = true;
      world.clearTimeout(timer);
      frame.remove();
      done(world.now() - began > STEP_MILLIS ? "late" : outcome);
    };
    timer = world.setTimeout(() => finish("late"), STEP_MILLIS);
    frame.addEventListener("load", () => finish(seenInFrame(() => world.look(frame), title)), { once: true });
    frame.src = path;
    world.document.body.append(frame);
  });
}

// The five steps, in order, telling `show` once, as soon as an unnamed address is seen to get
// through.
export async function check(world, show) {
  const steps = [];
  let shown = false;
  const step = async (taken) => {
    steps.push(await taken);
    if (!shown && soFar(steps) === "unsealed") {
      shown = true;
      show("unsealed");
    }
  };
  await step(fetched("/_ship/check/in/fetch", "in", world));
  await step(fetched("/_ship/check/out/fetch", undefined, world));
  await step(framed("/_ship/check/in/frame", "in", world));
  await step(framed("/_ship/check/out/frame", "out", world));
  // What the first four say, with the last assumed to answer: sent in the last step's address,
  // for the tests to see (the server does not look at it).
  const said = verdict([...steps, "right"]);
  steps.push(await fetched(`/_ship/check/in/fetch?v=${said}`, "in", world));
  return verdict(steps);
}

// The part that touches the page: marks it as being checked, runs the check, and then shows the
// words (in their "does not" form for "unsealed") or, for "sealed", sends the form. The form is sent
// once, whoever sends it first: one latch for the script and the button. The script sets it and
// disables the button before it sends the form; a press of the button sets it too, and a `submit`
// after it is set is cancelled. What the check found, once the page has been dealt with ("unsealed"
// whenever an unnamed address was seen to answer, even if a later step failed).
export async function start(doc, world) {
  const root = doc.documentElement;
  const form = doc.getElementById("open");
  const button = form.querySelector("button");
  let latched = false;
  form.addEventListener("submit", (event) => {
    if (latched) {
      event.preventDefault();
    } else {
      latched = true;
    }
  });
  // Both paragraphs are set from the state asked for, each time, under one rule: what was seen stays
  // seen. Once an unnamed address has been seen to answer, the "does not" words stay, whatever
  // happens to the steps after.
  let seenUnsealed = false;
  const show = (found) => {
    if (found === "unsealed") {
      seenUnsealed = true;
    }
    const doesNot = seenUnsealed;
    doc.getElementById("unknown").hidden = doesNot;
    doc.getElementById("unsealed").hidden = !doesNot;
    root.classList.add("checked");
  };
  root.classList.add("checking");
  let found;
  try {
    found = await check(world, show);
  } catch {
    found = "failed";
  }
  if (found !== "sealed") {
    show(found);
  } else if (!latched) {
    latched = true;
    if (button !== null) {
      button.disabled = true;
    }
    form.elements.namedItem("sealed").value = "1";
    form.submit();
  }
  return seenUnsealed ? "unsealed" : found;
}

if (typeof document !== "undefined") {
  start(document, {
    fetch: (path, options) => fetch(path, options),
    now: () => performance.now(),
    setTimeout: (run, millis) => setTimeout(run, millis),
    clearTimeout: (timer) => clearTimeout(timer),
    document,
    look: (frame) => frame.contentDocument,
  });
}
