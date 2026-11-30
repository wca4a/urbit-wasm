// Follow the guestbook's log through its generated client, and print each signature as it
// arrives. With `serve --two-ships` running (see the README's Run section), give it one of the
// ships' addresses, its name and its access code, and sign the book from another terminal with
// the guestbook example: an append wakes a pending long poll, so each shows up here promptly (in
// the local walk-through, the signature appeared within a second).
//
//   node clients/ts/examples/follow.ts http://127.0.0.1:4603 sampel-palnet <access code>
//
// It runs until Ctrl-C, or, given a number after the agent's name, until it has printed that many
// signatures. Following asks the ship again by itself, waiting on it for new entries, and carries
// on across a lost connection or a ship that is too busy for a moment.
import { signIn } from "../ship.ts";
import { guestbook } from "../generated/guestbook.ts";

// Node's own `process`, declared here so that the example type-checks without Node's types.
declare const process: { argv: string[]; exitCode: number | undefined; once(event: "SIGINT", listener: () => void): void };

const [url, name, code, agent = "book", most] = process.argv.slice(2);
const limit = most === undefined ? undefined : Number(most);
if (url === undefined || name === undefined || code === undefined || (limit !== undefined && !(Number.isSafeInteger(limit) && limit > 0))) {
  console.error("usage: node follow.ts <url> <ship> <code> [agent, book by default] [how many signatures to print before stopping]");
  process.exitCode = 2;
} else {
  // The token signIn gives is for keeping, where the platform keeps secrets; this example does
  // not keep it, and signs out when it stops.
  const { ship } = await signIn({ url, ship: name, code, label: "the follow example" });
  const stop = new AbortController();
  process.once("SIGINT", () => stop.abort());
  let printed = 0;
  try {
    console.log(`Following the guestbook "${agent}" on ~${name}. Sign it from another terminal; Ctrl-C stops this.`);
    following: for await (const step of guestbook(ship, agent).log.follow({ signal: stop.signal })) {
      if ("checkpoint" in step) {
        // The entries asked for were gone: the whole book, as of one entry, stands in for them.
        if ("state" in step.checkpoint) {
          console.log(`The book as of entry ${step.checkpoint.seq} holds ${step.checkpoint.state.signatures.length} signatures.`);
        } else {
          console.log(`The book as of entry ${step.checkpoint.seq} could not be written as JSON: ${step.checkpoint.why}`);
        }
        continue;
      }
      for (const entry of step.entries) {
        if (!("value" in entry)) {
          // Not read as a signature (it may be one the agent ran out of room to write), and not
          // counted as one.
          console.log(`Entry ${entry.seq} could not be read as a signature: ${entry.why}.`);
          continue;
        }
        console.log(`Entry ${entry.seq}: signature ${entry.value.number} by ${entry.value.name === "" ? "(no name, erased)" : entry.value.name}.`);
        printed += 1;
        if (limit !== undefined && printed >= limit) {
          break following;
        }
      }
    }
  } finally {
    await ship.signOut();
  }
}
