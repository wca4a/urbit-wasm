// The probe's page, served by the ship at the probe's address: it asks its agent what to try and
// runs that one way out with probe.js, which notes `start <name>`, `go <name>` and `after <name>:
// <what the page saw>`; with nothing to try it notes `open`. Every note goes to the page's own agent, so the
// notes are also the proof that the page reads and writes through it. The control page in
// runtime/tests/browser.rs runs the same probe.js and gives it the test's own listener to tell.

import { Ship } from "./lib/ship.js";
import { probe } from "./probe.js";

const said = document.getElementById("said");
const ship = Ship.here();
const note = (text) => ship.call("probe", "probe", "Note", { text });
// The `go` note outlives the page: a fetch with `keepalive`, to the page's own agent, sent as
// `Ship.here()` sends a call (same origin, with the page's cookie and its own origin), and not
// waited for.
const go = (text) => {
  fetch("/_ship/api/probe/Note", {
    method: "POST",
    keepalive: true,
    credentials: "same-origin",
    mode: "same-origin",
    referrerPolicy: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  }).catch(() => {});
};

try {
  const seen = await ship.call("probe", "probe", "State", {});
  const name = typeof seen.name === "string" ? seen.name : "";
  if (name === "") {
    await note("open");
    said.textContent = "Open, with nothing to try.";
  } else {
    said.textContent = `Trying ${name}.`;
    said.textContent = `After ${name}: ${await probe(name, note, go)}`;
  }
} catch (error) {
  said.textContent = `The page could not reach its agent: ${error instanceof Error ? error.message : String(error)}`;
}
