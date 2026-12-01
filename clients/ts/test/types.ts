// Type checks of the generated client, run by the tests with the pinned TypeScript: what must
// compile, and, on each line marked `@ts-expect-error`, what must not. A marked line that
// compiles makes the check fail.
import { Ship, mayAskAgain, type ShipError, type ShipFault, type ShipErrorKind, type SignedIn, type OtherShip, type PageShip } from "../ship.ts";
import { guestbook, guestbookOn, visits, visitsOn, type Signature, type Mood, type GuestbookEntry, type GuestbookState, type VisitsState, type VisitsEntry, type ShipLogEntry, type ShipCaller, INTERFACES } from "../generated/guestbook.ts";
import { api, command, files, kit, type Everything, type EverythingInput, type Name } from "../generated/kit.ts";

declare const ship: Ship;
declare const signedIn: SignedIn;
const book = guestbook(ship);
const visitsOf = visits(ship, "book");
const kitOf = kit(ship);
const other: OtherShip = ship.at("nec");
const bookThere = guestbookOn(other, "book");

export async function compiles(): Promise<void> {
  // A page's ship takes the generated clients as a Ship does, and can leave.
  const fromPage = guestbook(Ship.here({ origin: "https://book-0-zod.example.net" }));
  await fromPage.sign({ signature: { name: "from a page" } });
  for await (const step of fromPage.log.follow()) void step;
  await Ship.here().leave();
  // 64-bit integers go in as a string or a bigint, and come out as a string.
  const signed = await book.sign({ signature: { name: "a", number: 1n, signedAt: "2", scores: { chess: "3", go: -1n } } });
  const number: string = signed.number;
  const got: Signature = await book.get({ number });
  const mood: Mood = got.mood;
  // An enum goes in by its name or its number.
  await book.sign({ signature: { mood: "MOOD_HAPPY" } });
  await book.sign({ signature: { mood: 2 } });
  // Fields with presence are optional when read back.
  const age: number | undefined = got.age;
  const email: string | undefined = got.email;
  const from: string | undefined = got.from?.town;
  const tags: readonly string[] = got.tags;
  const scores: Record<string, string> = got.scores;
  // A method whose input is Empty takes none.
  await visitsOf.count();
  await visitsOf.count({ signal: new AbortController().signal });
  await book.report();
  // Well-known types: a timestamp is a string, a wrapper its bare value.
  const at: string | undefined = (await kitOf.clock("2026-11-25T12:00:00Z")).at;
  const flag: boolean = await kitOf.flag(true);
  // The declared JSON name, and the method named Type.
  const named: Name = await kitOf.type({ alias: "y", "::pbjson::alias": "z" });
  const odd: string = named["::pbjson::alias"];
  await api(ship).which();
  await command(ship).which();
  await files(ship).which();
  const entry: GuestbookEntry = got;
  const state: GuestbookState = { signatures: [got], next: "1" };
  const kinds: "command" = INTERFACES.guestbook.methods.Sign;
  const question: "question" = INTERFACES.guestbook.methods.Get;
  const kind: ShipErrorKind = "no-answer";
  // Every well-known type, both forms, lists of lists among them.
  const everything: Everything = await kitOf.wellKnown({ listValues: [[1, null], []], values: [null, "x"], value: { a: [null] }, byBool: { true: "yes" }, byInt32: { "1": "one" }, real: "NaN" });
  const rows: readonly (readonly unknown[])[] = everything.listValues;
  const fromBool: string | undefined = everything.byBool.true;
  const input: EverythingInput = { listsByName: { a: [1, "b", null] }, nullValue: null };
  const token: string = signedIn.token;
  // A log in JSON: each entry its value or the bytes as stored and why; a trimmed log a value.
  const page = await book.log.entries({ after: "3", maxBytes: 1024, waitSeconds: 10 });
  if ("trimmed" in page) {
    const base: string = page.trimmed;
    void base;
  } else {
    const head: string = page.head.seq;
    for (const one of page.entries) {
      const at: string = one.seq;
      const value: Signature | string = "value" in one ? one.value : one.undecoded;
      void [head, at, value];
    }
  }
  await book.log.entries({ after: 3n });
  const checkpoint = await book.log.checkpoint();
  const bookState: GuestbookState | string | undefined = checkpoint === undefined ? undefined : "state" in checkpoint ? checkpoint.state : checkpoint.why;
  for await (const step of book.log.follow({ after: "0", signal: new AbortController().signal })) {
    const entries: readonly ShipLogEntry<GuestbookEntry>[] | undefined = "entries" in step ? step.entries : undefined;
    void entries;
  }
  for await (const step of visitsOf.log.follow()) {
    const visited: readonly ShipLogEntry<VisitsEntry>[] | undefined = "entries" in step ? step.entries : undefined;
    void visited;
  }
  // Questions to another ship's agent: the same inputs and replies as on this ship.
  const there: Signature = await bookThere.get({ number: "1" }, { withinSeconds: 5 });
  await bookThere.report({ withinSeconds: 1, signal: new AbortController().signal });
  await visitsOn(other).count();
  const asked: unknown = await other.ask("book", "guestbook", "Get", { number: "1" });
  const errors: ShipErrorKind[] = ["not-supported", "unreachable", "timed-out"];
  void [number, mood, age, email, from, tags, scores, at, flag, odd, entry, state, kinds, question, kind, rows, fromBool, input, token, bookState, there, asked, errors];
}

export async function doesNotCompile(): Promise<void> {
  // @ts-expect-error a wrong field type: a name is a string
  await book.sign({ signature: { name: 5 } });
  // @ts-expect-error a misspelt enum name
  await book.sign({ signature: { mood: "MOOD_HAPY" } });
  // @ts-expect-error a missing method
  await book.erase2({ number: "1" });
  // @ts-expect-error a field that is not there
  await book.get({ numbr: "1" });
  // @ts-expect-error a 64-bit integer goes in as a string or a bigint, never a number (which past 2^53 is rounded)
  await book.get({ number: 1 });
  // @ts-expect-error a 64-bit integer comes out as a string, never a number
  const wrong: number = (await book.get({ number: "1" })).number;
  // @ts-expect-error a field with presence may be missing
  const age: number = (await book.get({ number: "1" })).age;
  // @ts-expect-error an alias that is not the first name is not taken
  await kitOf.type({ level: "LEVEL_TOP" });
  // @ts-expect-error appending to a repeated field on a reply
  (await book.get({ number: "1" })).tags.push("x");
  // @ts-expect-error a history has no state
  const state: VisitsState = {};
  // @ts-expect-error a method whose input is Empty takes no input
  await visitsOf.count({ x: 1 });
  // @ts-expect-error a timestamp is a string
  await kitOf.clock(5);
  // @ts-expect-error a singular google.protobuf.Value field does not take null (the ship reads it as the field left out)
  await kitOf.wellKnown({ value: null });
  // @ts-expect-error a map keyed by bools has only the keys true and false
  await kitOf.wellKnown({ byBool: { yes: "x" } });
  // @ts-expect-error signIn gives the ship and its token, not the ship alone
  guestbook(signedIn);
  // @ts-expect-error a command is not among the questions for another ship's agent
  await bookThere.sign({ signature: { name: "a" } });
  // @ts-expect-error nor is any other command
  await guestbookOn(other).erase({ number: "1" });
  // @ts-expect-error nor the log
  void guestbookOn(other).log;
  // @ts-expect-error a history has no checkpoint
  await visitsOf.log.checkpoint();
  // @ts-expect-error an entry's number goes in as a string or a bigint, never a number
  await book.log.entries({ after: 3 });
  // @ts-expect-error a log's functions need a reader, which a bare caller is not
  guestbook({ call: async () => undefined } as ShipCaller);
  // @ts-expect-error what another ship gives asks questions; it calls nothing on this ship
  guestbook(other);
  // A page's ship has no way to another ship, signs nothing out but itself, and is not a Ship.
  const page: PageShip = Ship.here({ origin: "https://book-0-zod.example.net" });
  // @ts-expect-error a page reaches other ships only through its own agent
  page.at("nec");
  // @ts-expect-error a page does not sign the device out
  await page.signOut();
  // @ts-expect-error a token Ship has no leave
  await ship.leave();
  // @ts-expect-error what Ship.here gives is not a Ship
  const notShip: Ship = Ship.here();
  // @ts-expect-error what another ship gives is no page's ship
  const notPage: PageShip = other;
  void [notShip, notPage];
  const oneEntry = {} as ShipLogEntry<GuestbookEntry>;
  if ("value" in oneEntry) {
    // @ts-expect-error an entry's value is the log's type
    const notEntry: number = oneEntry.value;
    void notEntry;
  }
  void [wrong, age, state];
}

// `mayAskAgain` says nothing of the type: a ShipError that may not be asked again (a 401, say)
// is still a ShipError, which has no code.
export function afterMayAskAgain(error: ShipError | ShipFault): string {
  if (!mayAskAgain(error)) {
    // @ts-expect-error the error may still be a ShipError, which has no code
    return error.code;
  }
  return "";
}
