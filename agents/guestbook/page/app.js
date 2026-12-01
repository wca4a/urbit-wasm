// The guestbook's own page, served by the ship at the guestbook's address. It follows the book's
// log, so that every signature shows as it is made, signs the book from the form, and shows a
// refusal as the guestbook's own sentence. Plain JavaScript and no framework: lib/ship.js and
// lib/guestbook.js are the TypeScript client with its types taken out (see the README, An app's
// page). The page is the owner's hands inside this one app: it reaches nothing else on the ship.

import { Ship, isFault, mayAskAgain, ShipError } from "./lib/ship.js";
import { guestbook } from "./lib/guestbook.js";

/** How long the page waits before reading the book again after a read that failed. */
const AGAIN_MILLIS = 1000;

/** What an error comes to, in a sentence for the page. */
function sentence(error) {
  if (error instanceof ShipError && error.kind === "not-signed-in") {
    return "This page is not open any more. Open it again from your ship's page.";
  }
  return error instanceof Error ? error.message : String(error);
}

/**
 * Run the page in `document`. `options` go to `Ship.here()` (a page leaves them out; a test
 * gives the origin and a `fetch`). Gives back what stops it, whether it has stopped following,
 * and the promise of its following.
 */
export function start(document, options = {}) {
  const ship = Ship.here(options);
  const book = guestbook(ship);
  const find = (id) => document.getElementById(id);
  const [list, state, said, form, name, leave] = ["signatures", "state", "said", "sign", "name", "leave"].map(find);
  const stop = new AbortController();
  // Each signature on show, by its number.
  const shown = new Map();

  const put = (signature) => {
    const number = String(signature.number);
    const item = shown.get(number);
    // An erased signature comes back with its number and no name.
    if (signature.name === "") {
      item?.remove();
      shown.delete(number);
      return;
    }
    // The signature's own number, once, from its decimal string (it is a 64-bit number, which
    // the list's own marker could not show), before its name; the list shows no marker.
    const line = item ?? document.createElement("li");
    line.textContent = `${number}. ${signature.name}`;
    if (item === undefined) {
      shown.set(number, line);
      list.append(line);
    }
  };
  const count = () => {
    state.textContent = shown.size === 0 ? "The book holds no signatures yet." : shown.size === 1 ? "The book holds 1 signature." : `The book holds ${shown.size} signatures.`;
  };
  const restart = (state) => {
    for (const line of shown.values()) line.remove();
    shown.clear();
    for (const signature of state.signatures) put(signature);
  };

  const following = (async () => {
    try {
      // The book as it is, read once, so that an empty book shows as empty; then followed on
      // from there. A read that fails for a reason that may pass is said, and the book is read
      // again a moment later, so that the next read that works, empty or not, brings the page
      // up to date.
      let after = "0";
      for (;;) {
        try {
          const first = await book.log.entries({ signal: stop.signal });
          if ("trimmed" in first) {
            const checkpoint = await book.log.checkpoint({ signal: stop.signal });
            if (checkpoint !== undefined) {
              if ("state" in checkpoint) restart(checkpoint.state);
              after = checkpoint.seq;
            }
          } else {
            for (const entry of first.entries) {
              if ("value" in entry) put(entry.value);
              after = entry.seq;
            }
          }
          count();
          break;
        } catch (error) {
          // Only a failure that can pass is tried again, by the client's own test, the one its
          // following uses: no answer at all, or the log route's own 503. Anything else is shown,
          // and not tried again.
          if (stop.signal.aborted || !mayAskAgain(error)) throw error;
          state.textContent = sentence(error);
          await new Promise((resolve) => {
            // The listener goes when the wait ends, whichever way it ends.
            const done = () => {
              clearTimeout(timer);
              stop.signal.removeEventListener("abort", done);
              resolve();
            };
            const timer = setTimeout(done, AGAIN_MILLIS);
            stop.signal.addEventListener("abort", done, { once: true });
          });
          if (stop.signal.aborted) throw error;
        }
      }
      for await (const step of book.log.follow({ after, signal: stop.signal })) {
        if ("checkpoint" in step) {
          // The entries asked for were gone: the whole book, as of one entry, stands in for them.
          if ("state" in step.checkpoint) restart(step.checkpoint.state);
        } else {
          for (const entry of step.entries) {
            if ("value" in entry) put(entry.value);
          }
        }
        count();
      }
    } catch (error) {
      if (!stop.signal.aborted) state.textContent = sentence(error);
    }
  })();

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    said.className = "";
    said.textContent = "Signing.";
    try {
      const signed = await book.sign({ signature: { name: name.value, signedAt: String(Date.now()) } });
      said.textContent = `Signed, as number ${signed.number}.`;
      name.value = "";
    } catch (error) {
      said.className = "refused";
      said.textContent = isFault(error) ? `Not signed: ${error.message}.` : sentence(error);
    }
  });

  leave.addEventListener("click", async () => {
    try {
      await ship.leave();
      // Following stops only once the session has ended: a Leave that failed leaves it going.
      stop.abort();
      state.textContent = "You have left this page. Open it again from your ship's page.";
    } catch (error) {
      state.textContent = sentence(error);
    }
  });

  return { stop: () => stop.abort(), stopped: () => stop.signal.aborted, following };
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  start(document);
}
