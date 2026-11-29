// The guestbook through its generated client: sign in with a code, sign the book, read the
// signature back, and see a refusal caught by its code. With `serve --two-ships` running (see
// the README's Run section), give it one of the ships' addresses, its name and its access code:
//
//   node clients/ts/examples/guestbook.ts http://127.0.0.1:4603 sampel-palnet <access code>
import { isFault, signIn } from "../ship.ts";
import { guestbook } from "../generated/guestbook.ts";

// Node's own `process`, declared here so that the example type-checks without Node's types.
declare const process: { argv: string[]; exitCode: number | undefined };

const [url, name, code, agent = "book"] = process.argv.slice(2);
if (url === undefined || name === undefined || code === undefined) {
  console.error("usage: node guestbook.ts <url> <ship> <code> [agent, book by default]");
  process.exitCode = 2;
} else {
  // The token signIn gives is for keeping, where the platform keeps secrets; this example does
  // not keep it. After signing in, the example attempts to sign out in a finally block, including
  // when a guestbook call fails.
  const { ship } = await signIn({ url, ship: name, code, label: "the guestbook example" });
  try {
    const book = guestbook(ship, agent);
    const signed = await book.sign({ signature: { name: "from TypeScript", mood: "MOOD_HAPPY", tags: ["example"], signedAt: BigInt(Date.now()) } });
    console.log(`Signed as number ${signed.number}; the book holds ${signed.total}.`);
    const back = await book.get({ number: signed.number });
    console.log(`Read back: ${back.name}, ${back.mood}, tagged ${back.tags.join(", ")}, signed at ${back.signedAt}.`);
    try {
      await book.sign({ signature: { name: "" } });
      console.error("A signature with no name was taken, and should have been refused.");
      process.exitCode = 1;
    } catch (error) {
      if (!isFault(error, "no-name")) {
        throw error;
      }
      console.log(`Refused, as it should be: ${error.code} (${error.message}), status ${error.status}.`);
    }
  } finally {
    await ship.signOut();
  }
}
