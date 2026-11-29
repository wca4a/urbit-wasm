// The runtime half of a client for a ship: signing in, calling an agent's methods through the
// JSON door (POST /agents/<agent>/api/<interface>/<method>), and telling apart what can come
// back. Hand-written, with no dependencies: it needs `fetch`, `URL`, `TextEncoder` and
// `TextDecoder`, and the files ship-client-gen writes take a `Ship` from here; the generator
// writes this file beside them.
//
// A call ends in one of three ways: the reply; a `ShipFault`, when the agent said no; or a
// `ShipError`, for everything else. A command from a device is not exactly-once: if its answer
// is lost the client cannot tell whether it ran. The client never sends a call again by itself.
// The `fetch` underneath may, in the cases its standard allows (an answer of 421 from something
// in front of the ship, for one); a ship itself never gives such an answer.
//
// The token is kept in a private field and sent only in the Authorization header, never in an
// address. Every `ShipError` and `ShipFault` the client hands back is made in one place
// (`shipError`, `shipFault`), which writes the token as `[token]`, and while signing in a code
// of 8 characters or more as `[code]`, wherever either turns up.

/** What went wrong, for a `ShipError`. */
export type ShipErrorKind =
  | "not-signed-in"
  | "forbidden"
  | "not-found"
  | "too-large"
  | "locked"
  | "agent-broke"
  | "failed"
  | "no-answer"
  | "aborted";

/** The `fetch` to use, when it is not the global one. */
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

/** What a call may be given beside its input: a signal that abandons it. There is no time limit of the client's own: pass a signal to give up. */
export interface CallOptions {
  readonly signal?: AbortSignal;
}

/** The agent said no: a question's fault, or the fault a command was refused with (nothing it did was kept). Only a call makes one. */
export class ShipFault extends Error {
  /** The fault's code, such as "no-name" or "ship.not-understood". */
  readonly code: string;
  /** The HTTP status the door gave it: 400, 404, 409 or 422 by its code. */
  readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.name = "ShipFault";
    this.code = code;
    this.status = status;
  }
}

/** `isFault(error, "no-name")` checks the code at runtime and narrows the error to `ShipFault`. */
export function isFault(error: unknown, code?: string): error is ShipFault {
  return error instanceof ShipFault && (code === undefined || error.code === code);
}

/** Everything that is neither the reply nor the agent's fault. */
export class ShipError extends Error {
  readonly kind: ShipErrorKind;
  /** The HTTP status, or 0 when no answer arrived (or nothing was sent). */
  readonly status: number;
  /** The plain text the server gave, or the client's own words when it gave none. */
  readonly text: string;
  /** From the answer's Retry-After header, in seconds, when it had one. */
  readonly retryAfterSeconds: number | undefined;

  constructor(kind: ShipErrorKind, status: number, text: string, retryAfterSeconds?: number) {
    super(`${WORDS[kind]} (status ${status})${text === "" ? "" : `: ${excerpt(text)}`}`);
    this.name = "ShipError";
    this.kind = kind;
    this.status = status;
    this.text = text;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const WORDS: { readonly [kind in ShipErrorKind]: string } = {
  "not-signed-in": "not signed in to the ship",
  forbidden: "the ship refused the request",
  "not-found": "the ship has no such agent, interface or method",
  "too-large": "the request is larger than the ship takes",
  locked: "signing in is locked after too many wrong codes",
  "agent-broke": "the agent's reply was not what a typed call answers",
  failed: "the request failed",
  "no-answer": "nothing came back, so treat a command as one that may have run",
  aborted: "the call was abandoned, so a command may or may not have run",
};

/** What a `no-answer` says, before what `fetch` said. */
const NOTHING_CAME_BACK =
  "Nothing came back. This covers a ship that could not be reached at all as well as an answer lost on the way; the client cannot tell them apart, so treat a command as one that may have run.";

/** At most 200 characters of text, with control characters made spaces, for an error's message. */
function excerpt(text: string): string {
  const flat = text.replace(/[\u0000-\u001f\u007f]/g, " ");
  return flat.length > 200 ? `${flat.slice(0, 200)}...` : flat;
}

/** The secrets an error must not show: the token, and while signing in the code. */
interface Secrets {
  readonly token?: string | undefined;
  readonly code?: string | undefined;
}

/** A code shorter than this is not hidden: hiding a short, ordinary word would mangle the text around it. */
const SHORTEST_CODE_HIDDEN = 8;

/** What an error says in place of text that still showed a secret after it was hidden. */
const WITHHELD = "(withheld: it showed a secret)";

/**
 * Text with the token written as `[token]` and a code of 8 characters or more as `[code]`. If a
 * secret could still be read in what is left (the markers and the text around them spelling it
 * again), the whole text is withheld.
 */
function hideAll(text: string, secrets: Secrets): string {
  const { token, code } = secrets;
  const hidden: Array<[string, string]> = [];
  if (token !== undefined && token !== "") hidden.push([token, "[token]"]);
  if (code !== undefined && code.length >= SHORTEST_CODE_HIDDEN) hidden.push([code, "[code]"]);
  let out = text;
  for (const [secret, marker] of hidden) {
    out = out.split(secret).join(marker);
  }
  return hidden.some(([secret]) => out.includes(secret)) ? WITHHELD : out;
}

/**
 * The one place a `ShipError` is made: the secrets are hidden in the whole text first, the
 * message is composed from it (the excerpt cut there), and the secrets are hidden again in the
 * message, since a cut can spell a secret that the whole text did not.
 */
function shipError(kind: ShipErrorKind, status: number, text: string, secrets: Secrets, retryAfterSeconds?: number): ShipError {
  const error = new ShipError(kind, status, hideAll(text, secrets), retryAfterSeconds);
  error.message = hideAll(error.message, secrets);
  return error;
}

/** The one place a `ShipFault` is made: the secrets hidden in its code and its message. */
function shipFault(code: string, message: string, status: number, secrets: Secrets): ShipFault {
  return new ShipFault(hideAll(code, secrets), hideAll(message, secrets), status);
}

/** How to reach a ship. */
export interface ShipOptions {
  /** The server, such as "http://127.0.0.1:8080" or "https://zod.example.net". */
  readonly url: string;
  /** The ship's name, for a server that names ships in the path (/ships/<ship>/...). Leave it out when the host name is the ship. */
  readonly ship?: string;
  /** A token from signing in, kept from before: at least 32 characters (a ship's is 64 hexadecimal digits). */
  readonly token: string;
  readonly fetch?: FetchLike;
}

/** What signing in takes. */
export interface SignInOptions {
  readonly url: string;
  readonly ship?: string;
  /** A one-time sign-in code, or the ship's access code. */
  readonly code: string;
  /** What to call this device in the owner's list, such as "Bill's phone". */
  readonly label: string;
  readonly fetch?: FetchLike;
  readonly signal?: AbortSignal;
}

/** What signing in gives. */
export interface SignedIn {
  /** The ship signed in to. */
  readonly ship: Ship;
  /**
   * The device's token. It is shown this once: it is what `new Ship({ url, token })` takes next
   * time. Keep it where the platform keeps secrets, and never log it (nor this object, which
   * holds it).
   */
  readonly token: string;
}

/** Whether a token is one a ship gives: at least 32 characters of printable ASCII with no spaces (a ship's is 64 hexadecimal digits). */
const TOKEN = /^[\x21-\x7e]{32,}$/;

/** A ship signed in to: calls to its agents' methods go out as its owner. */
export class Ship {
  readonly url: string;
  readonly ship: string | undefined;
  #root: string;
  #token: string;
  #fetch: FetchLike;

  /** Throws a `TypeError` for options that cannot work (an address that is not http or https, a token no ship gives, no `fetch`). */
  constructor(options: ShipOptions) {
    // Each option is read once, here, and the default `fetch` taken once.
    const { url, ship, token, fetch } = options;
    this.#root = rootOf(url, ship);
    if (typeof token !== "string" || !TOKEN.test(token)) {
      // The token itself is never put in the message.
      throw new TypeError("the token is not one a ship gives: it must be at least 32 characters of printable ASCII with no spaces");
    }
    this.url = url;
    this.ship = ship;
    this.#token = token;
    this.#fetch = fetchOf(fetch);
  }

  /**
   * Call a method of an agent's interface, with `body` as its input: one POST, JSON both ways.
   * Resolves to the reply as JSON; rejects with a `ShipFault` when the agent said no, and with a
   * `ShipError` for everything else. The client refuses a body when `JSON.stringify` throws or
   * returns no string, and refuses a number that is not finite. As `JSON.stringify` does, it
   * leaves out an object property that is `undefined`, writes an `undefined` array element as
   * `null`, and writes negative zero as `0`. The client never sends a call again by itself. The
   * `fetch` underneath may, in the cases its standard allows (an answer of 421 from something in
   * front of the ship, for one); a ship itself never gives such an answer. There is no time
   * limit of the client's own: pass a signal to give up.
   */
  async call(agent: string, iface: string, method: string, body: unknown, options?: CallOptions): Promise<unknown> {
    const signal = options?.signal;
    const secrets = { token: this.#token };
    const url = `${this.#root}/agents/${part(agent, secrets)}/api/${part(iface, secrets)}/${part(method, secrets)}`;
    const text = jsonOf(body, secrets);
    const headers = { "Content-Type": "application/json", Authorization: `Bearer ${this.#token}` };
    const answer = await exchange(this.#fetch, url, { method: "POST", headers, body: text }, signal, secrets);
    return replyOf(answer, secrets);
  }

  /** Sign this device out: its token stops working. Rejects as a call does (never with a `ShipFault`) when the ship does not say it is done. */
  async signOut(options?: CallOptions): Promise<void> {
    const signal = options?.signal;
    const secrets = { token: this.#token };
    const headers = { Authorization: `Bearer ${this.#token}` };
    const answer = await exchange(this.#fetch, `${this.#root}/signout`, { method: "POST", headers }, signal, secrets);
    if (answer.status !== 204) {
      throw failureOf(answer, secrets, false);
    }
  }
}

/** Sign in with a code. Rejects with a `ShipError` for everything that goes wrong, an address that cannot work and no `fetch` among them; never with a `ShipFault`. */
export async function signIn(options: SignInOptions): Promise<SignedIn> {
  // Each option is read once, here, and the default `fetch` taken once, before anything is
  // awaited: what was signed in to, and through what, is what the ship given back calls.
  const { url, ship, code, label, fetch, signal } = options;
  const secrets: Secrets = { code: typeof code === "string" ? code : undefined };
  let root: string;
  let fetcher: FetchLike;
  try {
    root = rootOf(url, ship);
    fetcher = fetchOf(fetch);
  } catch (error) {
    throw shipError("failed", 0, `${said(error)}, so nothing was sent`, secrets);
  }
  if (typeof code !== "string" || typeof label !== "string" || !wellFormed(code) || !wellFormed(label)) {
    throw shipError("failed", 0, "the code or the label is not well-formed text (it holds half of a surrogate pair), so nothing was sent", secrets);
  }
  const body = encodeSignInRequest(code, label);
  const answer = await exchange(fetcher, `${root}/signin`, { method: "POST", headers: { "Content-Type": "application/x-protobuf" }, body }, signal, secrets);
  if (answer.status !== 200) {
    throw failureOf(answer, secrets, false);
  }
  const token = decodeToken(answer.bytes);
  if (token === undefined || !TOKEN.test(token)) {
    throw shipError("failed", answer.status, "the sign-in reply could not be read", secrets, answer.retryAfterSeconds);
  }
  return { ship: new Ship({ url, ...(ship === undefined ? {} : { ship }), token, fetch: fetcher }), token };
}

/** The `fetch` given, or the global one, taken now (bound to `globalThis`) and never looked up again. */
function fetchOf(given: FetchLike | undefined): FetchLike {
  if (given !== undefined) {
    return given;
  }
  const found: unknown = globalThis.fetch;
  if (typeof found !== "function") {
    throw new TypeError("there is no fetch here: pass one as `fetch`");
  }
  const taken = found as typeof globalThis.fetch;
  return (url, init) => taken.call(globalThis, url, init);
}

/** The server's address, and the ship's path on it when the ship is named in the path. */
function rootOf(url: string, ship: string | undefined): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new TypeError("the url is not an address");
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.search !== "" || parsed.hash !== "" || parsed.username !== "" || parsed.password !== "") {
    throw new TypeError("the url must be http or https, with no query, fragment or credentials");
  }
  const base = `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
  if (ship === undefined) {
    return base;
  }
  if (typeof ship !== "string" || ship === "" || ship === "." || ship === ".." || !wellFormed(ship)) {
    throw new TypeError("the ship's name is empty, \".\" or \"..\", or not well-formed text");
  }
  return `${base}/ships/${encodeURIComponent(ship)}`;
}

/** Whether a string is well-formed UTF-16: no half of a surrogate pair on its own. */
function wellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * One part of a path, percent-encoded. An empty part, ".", or "..", would change which address
 * is asked (an address's dot segments are resolved, even percent-encoded), and text that is not
 * well-formed cannot be encoded, so each is refused before anything is sent.
 */
function part(name: string, secrets: Secrets): string {
  if (typeof name !== "string" || name === "" || name === "." || name === "..") {
    throw shipError("failed", 0, "a name in the address is empty, \".\" or \"..\", which no ship takes, so nothing was sent", secrets);
  }
  if (!wellFormed(name)) {
    throw shipError("failed", 0, "a name in the address is not well-formed text (it holds half of a surrogate pair), so nothing was sent", secrets);
  }
  return encodeURIComponent(name);
}

/** What `jsonOf` throws from inside `JSON.stringify` on a number JSON cannot hold. */
const NOT_FINITE: unique symbol = Symbol("not finite");

/**
 * A body as JSON, with a bigint written as its decimal string, as the ship reads a 64-bit
 * integer. Refused when `JSON.stringify` throws or returns no string, and for a number that is
 * not finite. As `JSON.stringify` does, an `undefined` property is left out, an `undefined`
 * array element written as `null`, and negative zero as `0`.
 */
function jsonOf(body: unknown, secrets: Secrets): string {
  let text: string | undefined;
  try {
    text = JSON.stringify(body, (_key, value: unknown) => {
      if (typeof value === "bigint") {
        return value.toString();
      }
      if (typeof value === "number" && !Number.isFinite(value)) {
        throw NOT_FINITE;
      }
      return value;
    });
  } catch (error) {
    if (error === NOT_FINITE) {
      throw shipError("failed", 0, "the input holds a number that is not finite, which JSON cannot carry: give NaN and the infinities as the strings \"NaN\", \"Infinity\" and \"-Infinity\"; nothing was sent", secrets);
    }
    throw shipError("failed", 0, "the input cannot be written as JSON, so nothing was sent", secrets);
  }
  if (typeof text !== "string") {
    throw shipError("failed", 0, "the input cannot be written as JSON, so nothing was sent", secrets);
  }
  return text;
}

/** An answer, read whole. A redirect never is one: it is refused as soon as its headers are read. */
interface Answer {
  readonly status: number;
  readonly contentType: string;
  readonly retryAfterSeconds: number | undefined;
  readonly bytes: Uint8Array;
}

/**
 * What a rejected value said, as text: its name and message, never the value itself. Reading
 * them, and making anything a string, cannot throw out of here: a value that will not say falls
 * back to fixed words.
 */
function said(error: unknown): string {
  try {
    if (error instanceof Error) {
      return `${String(error.name)}: ${String(error.message)}`;
    }
    return String(error);
  } catch {
    return "a value that could not be shown";
  }
}

/** Decimal delay-seconds from a Retry-After header, when it is a safe integer; anything else (a date among it) gives none. */
function retryAfter(value: string | null): number | undefined {
  const trimmed = value?.trim() ?? "";
  if (!/^\d+$/.test(trimmed)) {
    return undefined;
  }
  const seconds = Number(trimmed);
  return Number.isSafeInteger(seconds) ? seconds : undefined;
}

/** Start cancelling a body nobody will read, and do not wait for it: a cancellation that never ends must not hold the answer up. */
function abandon(response: Response): void {
  try {
    void Promise.resolve(response.body?.cancel()).catch(() => {});
  } catch {
    // Nothing more is wanted of it.
  }
}

/** What a redirect the client was handed instead of following it is refused with. */
const REDIRECT_REFUSED = "the server answered with a redirect, which the client does not follow";

/**
 * Send one request and read its answer whole. The client requests manual redirect handling and
 * refuses a response it can identify as redirected, and a redirect it was handed, as soon as the
 * headers are read, starting the body's cancellation without reading it or waiting for it. The
 * answer is read as something the client did not make: a property that throws on being read is
 * an answer that could not be read, a `no-answer` (or `aborted`), never an exception of its own.
 * A body that fails once the headers came keeps the `Retry-After` they gave.
 */
async function exchange(fetcher: FetchLike, url: string, init: RequestInit, signal: AbortSignal | undefined, secrets: Secrets): Promise<Answer> {
  if (signal?.aborted) {
    throw shipError("aborted", 0, "abandoned before it was sent", secrets);
  }
  const lost = (error: unknown, retryAfterSeconds?: number): ShipError =>
    signal?.aborted
      ? shipError("aborted", 0, `abandoned before its answer came (${said(error)})`, secrets, retryAfterSeconds)
      : shipError("no-answer", 0, `${NOTHING_CAME_BACK} (${said(error)})`, secrets, retryAfterSeconds);
  let response: Response;
  try {
    response = await fetcher(url, { ...init, redirect: "manual", ...(signal === undefined ? {} : { signal }) });
  } catch (error) {
    throw lost(error);
  }
  let head: { status: number; type: string; contentType: string; retryAfterSeconds: number | undefined; followed: boolean };
  try {
    const status: unknown = response.status;
    const type: unknown = response.type;
    const contentType: unknown = response.headers.get("Content-Type");
    const retry: unknown = response.headers.get("Retry-After");
    const where: unknown = response.url;
    head = {
      status: typeof status === "number" ? status : 0,
      type: typeof type === "string" ? type : "",
      contentType: typeof contentType === "string" ? contentType : "",
      retryAfterSeconds: retryAfter(typeof retry === "string" ? retry : null),
      // Where a platform follows redirects by itself, the answer may be from another address.
      followed: response.redirected === true || (typeof where === "string" && where !== "" && where !== new URL(url).href),
    };
  } catch (error) {
    abandon(response);
    throw lost(error);
  }
  if (head.followed) {
    abandon(response);
    throw shipError("failed", head.status, "a redirect was followed, so where the answer came from is not the ship asked", secrets, head.retryAfterSeconds);
  }
  if (head.type === "opaqueredirect" || (head.status >= 300 && head.status < 400)) {
    abandon(response);
    throw shipError("failed", head.status, REDIRECT_REFUSED, secrets, head.retryAfterSeconds);
  }
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    throw lost(error, head.retryAfterSeconds);
  }
  return {
    status: head.status,
    contentType: head.contentType,
    retryAfterSeconds: head.retryAfterSeconds,
    bytes,
  };
}

/** Whether a media type is JSON, ignoring its parameters and capitals. */
function isJson(contentType: string): boolean {
  return (contentType.split(";")[0] ?? "").trim().toLowerCase() === "application/json";
}

/** JSON from bytes, or `NOT_JSON` when they are not UTF-8 JSON. What it gives is plain data, with no getters. */
const NOT_JSON: unique symbol = Symbol("not JSON");
function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return NOT_JSON;
  }
}

/** The reply in a call's answer, or what the answer is instead, thrown. */
function replyOf(answer: Answer, secrets: Secrets): unknown {
  if (answer.status !== 200) {
    throw failureOf(answer, secrets, true);
  }
  const reply = isJson(answer.contentType) ? parseJson(answer.bytes) : NOT_JSON;
  if (reply === NOT_JSON) {
    throw shipError("failed", answer.status, "the reply is not JSON", secrets, answer.retryAfterSeconds);
  }
  return reply;
}

/** The statuses at which the door gives an agent's fault. */
const FAULT_STATUSES: readonly number[] = [400, 404, 409, 422];

/** What an answer that is not the reply stands for: the agent's fault (only for a call, `faults`), or a `ShipError`. */
function failureOf(answer: Answer, secrets: Secrets, faults: boolean): ShipFault | ShipError {
  const { status, retryAfterSeconds } = answer;
  if (faults && FAULT_STATUSES.includes(status) && isJson(answer.contentType)) {
    const fault = parseJson(answer.bytes);
    if (typeof fault === "object" && fault !== null) {
      const { code, message } = fault as { code?: unknown; message?: unknown };
      if (typeof code === "string" && typeof message === "string") {
        return shipFault(code, message, status, secrets);
      }
    }
  }
  const kind: ShipErrorKind =
    status === 401 ? "not-signed-in"
    : status === 403 ? "forbidden"
    : status === 404 ? "not-found"
    : status === 413 ? "too-large"
    : status === 429 ? "locked"
    : status === 502 ? "agent-broke"
    : "failed";
  return shipError(kind, status, new TextDecoder("utf-8").decode(answer.bytes), secrets, retryAfterSeconds);
}

// Sign-in speaks protobuf: a SignInRequest { string code = 1; string label = 2; } goes up, and a
// SignInReply { string token = 1; Device device = 2; } comes back. The protobuf is written here
// by hand; a test holds it to the Rust encoding.

function varint(value: number, out: number[]): void {
  let rest = value;
  while (rest >= 0x80) {
    out.push((rest & 0x7f) | 0x80);
    rest = Math.floor(rest / 128);
  }
  out.push(rest);
}

function encodeSignInRequest(code: string, label: string): Uint8Array<ArrayBuffer> {
  const out: number[] = [];
  const encoder = new TextEncoder();
  for (const [tag, text] of [[0x0a, code], [0x12, label]] as const) {
    // proto3 leaves out a string that is empty, as prost does.
    if (text === "") {
      continue;
    }
    const bytes = encoder.encode(text);
    out.push(tag);
    varint(bytes.length, out);
    for (const byte of bytes) {
      out.push(byte);
    }
  }
  return new Uint8Array(out);
}

/**
 * Protobuf fields read from bytes, strictly: a key of at most 32 bits with a field number other
 * than 0; a varint of at most ten bytes, the tenth only 0 or 1; wire types 0, 1, 2 and 5 only
 * (no groups); every length inside the bytes. Calls `each(field, wire, start, end)` for each
 * field, with where its bytes are (for a varint, where it is); `each` returns false to refuse.
 * Whether all of it was read so.
 */
function fields(bytes: Uint8Array, each: (field: number, wire: number, start: number, end: number) => boolean): boolean {
  let at = 0;
  const read = (): number | undefined => {
    let value = 0;
    let scale = 1;
    for (let i = 0; i < 10; i++) {
      const byte = bytes[at++];
      if (byte === undefined || (i === 9 && byte > 1)) {
        return undefined;
      }
      value += (byte & 0x7f) * scale;
      scale *= 128;
      if (byte < 0x80) {
        return value;
      }
    }
    return undefined;
  };
  while (at < bytes.length) {
    const key = read();
    if (key === undefined || key < 8 || key > 0xffffffff) {
      return false;
    }
    const field = Math.floor(key / 8);
    const wire = key % 8;
    const start = at;
    if (wire === 0) {
      if (read() === undefined) return false;
    } else if (wire === 1 || wire === 5) {
      at += wire === 1 ? 8 : 4;
      if (at > bytes.length) return false;
    } else if (wire === 2) {
      const length = read();
      if (length === undefined || length > bytes.length - at) {
        return false;
      }
      if (!each(field, wire, at, at + length)) {
        return false;
      }
      at += length;
      continue;
    } else {
      return false;
    }
    if (!each(field, wire, start, at)) {
      return false;
    }
  }
  return true;
}

/**
 * The token in a SignInReply, or undefined when the bytes are not one. Field 1 only as a
 * length-delimited string whose bytes are printable ASCII (checked as bytes, nothing decoded
 * away); field 2, the device, only length-delimited, and walked one level (its label valid
 * UTF-8, its numbers varints). Other fields are skipped as protobuf allows.
 */
function decodeToken(bytes: Uint8Array): string | undefined {
  let token: string | undefined;
  const device = (start: number, end: number): boolean =>
    fields(bytes.subarray(start, end), (field, wire, from, to) => {
      if (field === 1 || field === 3) return wire === 0;
      if (field === 2) {
        if (wire !== 2) return false;
        try {
          new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(start + from, start + to));
          return true;
        } catch {
          return false;
        }
      }
      return true;
    });
  const read = fields(bytes, (field, wire, start, end) => {
    if (field === 1) {
      if (wire !== 2) return false;
      const raw = bytes.subarray(start, end);
      if (raw.length === 0 || !raw.every((byte) => byte >= 0x21 && byte <= 0x7e)) return false;
      // Printable ASCII, checked above, decodes to itself.
      token = new TextDecoder("utf-8").decode(raw);
      return true;
    }
    if (field === 2) {
      return wire === 2 && device(start, end);
    }
    return true;
  });
  return read ? token : undefined;
}

// Bytes travel in JSON as base64 with padding, the standard alphabet.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Bytes as base64 with padding, as the ship writes and reads a `bytes` field. */
export function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    const c = bytes[i + 2] ?? 0;
    const n = (a << 16) | (b << 8) | c;
    out += ALPHABET.charAt((n >> 18) & 63) + ALPHABET.charAt((n >> 12) & 63);
    out += i + 1 < bytes.length ? ALPHABET.charAt((n >> 6) & 63) : "=";
    out += i + 2 < bytes.length ? ALPHABET.charAt(n & 63) : "=";
  }
  return out;
}

/** Bytes from base64 in the standard alphabet, with or without padding. Throws a TypeError on anything else, leftover bits that are not zero among it. */
export function base64ToBytes(text: string): Uint8Array<ArrayBuffer> {
  const bare = text.endsWith("==") ? text.slice(0, -2) : text.endsWith("=") ? text.slice(0, -1) : text;
  if (bare.length % 4 === 1 || (bare.length !== text.length && text.length % 4 !== 0)) {
    throw new TypeError("not base64: its length is wrong");
  }
  const out = new Uint8Array(Math.floor((bare.length * 3) / 4));
  let bits = 0;
  let count = 0;
  let at = 0;
  for (const char of bare) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) {
      throw new TypeError("not base64: it holds a character outside the alphabet");
    }
    bits = (bits << 6) | value;
    count += 6;
    if (count >= 8) {
      count -= 8;
      out[at++] = (bits >> count) & 0xff;
      bits &= (1 << count) - 1;
    }
  }
  if (bits !== 0) {
    throw new TypeError("not base64: its last character holds bits past the last byte");
  }
  return out;
}
