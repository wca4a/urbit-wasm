// Made from ship.ts by node clients/ts/tools/strip.mjs: its types taken out, nothing else changed.
// Do not edit it: change the TypeScript and run that again.
// The runtime half of a client for a ship: signing in, calling an agent's methods through the
// JSON door (POST /agents/<agent>/api/<interface>/<method>), reading and following a described
// interface's log in JSON (GET /agents/<agent>/api/<interface>/log/...), asking an agent on
// another ship a question in JSON (POST /ask/<ship>/<agent>/api/<interface>/<method>), and
// telling apart what can come back. Hand-written, with no dependencies: it needs `fetch`, `URL`,
// `TextEncoder`, `TextDecoder`, `setTimeout` and `clearTimeout`, and `performance.now` where there
// is one (else `Date.now`); the files ship-client-gen writes take a `Ship` from here; the
// generator writes this file beside them.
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
//
// Following a log is the one place the client asks again by itself, because reading is safe to
// repeat. A question to another ship is never sent again by the client.
//
// In an app's page served by the ship (`Ship.here()`) there is no token: every request goes to
// the page's own address under /_ship/, and the browser sends the page's session cookie with it
// by itself (`credentials: "same-origin"`). The page's own agent is the one its address names.

/** What went wrong, for a `ShipError`. */
                           
                   
               
               
               
            
                 
            
               
             
                   
                 
                

/** The `fetch` to use, when it is not the global one. */
                                                                              

/** What a call may be given beside its input: a signal that abandons it. There is no time limit of the client's own: pass a signal to give up. */
                              
                                
 

/** The agent said no: a question's fault, or the fault a command was refused with (nothing it did was kept). A local method call or a question to another ship can throw `ShipFault` when the agent refuses it. */
export class ShipFault extends Error {
  /** The fault's code, such as "no-name" or "ship.not-understood". */
           code        ;
  /** The HTTP status the door gave it: 400, 404, 409 or 422 by its code. */
           status        ;

  constructor(code        , message        , status        ) {
    super(message);
    this.name = "ShipFault";
    this.code = code;
    this.status = status;
  }
}

/** `isFault(error, "no-name")` checks the code at runtime and narrows the error to `ShipFault`. */
export function isFault(error         , code         )                     {
  return error instanceof ShipFault && (code === undefined || error.code === code);
}

/** Everything that is neither the reply nor the agent's fault. */
export class ShipError extends Error {
           kind               ;
  /** The HTTP status, or 0 when no answer arrived (or nothing was sent). */
           status        ;
  /** The plain text the server gave, or the client's own words when it gave none. */
           text        ;
  /** From the answer's Retry-After header, in seconds, when it had one. */
           retryAfterSeconds                    ;

  constructor(kind               , status        , text        , retryAfterSeconds         ) {
    super(`${WORDS[kind]} (status ${status})${text === "" ? "" : `: ${excerpt(text)}`}`);
    this.name = "ShipError";
    this.kind = kind;
    this.status = status;
    this.text = text;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const WORDS                                               = {
  "not-signed-in": "not signed in to the ship",
  forbidden: "the ship refused the request",
  "not-found": "the ship has no such agent, interface or method",
  "too-large": "the request is larger than the ship takes",
  locked: "signing in is locked after too many wrong codes",
  "agent-broke": "the agent's reply was not what a typed call answers",
  failed: "the request failed",
  "no-answer": "nothing came back, so treat a command as one that may have run",
  aborted: "the call was abandoned, so a command may or may not have run",
  "not-supported": "The requested operation is unsupported.",
  unreachable: "the other ship could not be reached",
  "timed-out": "no answer came from the other ship in time",
};

/** What a `no-answer` says, before what `fetch` said. */
const NOTHING_CAME_BACK =
  "Nothing came back. This covers a ship that could not be reached at all as well as an answer lost on the way; the client cannot tell them apart, so treat a command as one that may have run.";

/** At most 200 characters of text, with control characters made spaces, for an error's message. */
function excerpt(text        )         {
  const flat = text.replace(/[\u0000-\u001f\u007f]/g, " ");
  return flat.length > 200 ? `${flat.slice(0, 200)}...` : flat;
}

/** The secrets an error must not show: the token, and while signing in the code. */
                   
                                      
                                     
 

/** A code shorter than this is not hidden: hiding a short, ordinary word would mangle the text around it. */
const SHORTEST_CODE_HIDDEN = 8;

/** What an error says in place of text that still showed a secret after it was hidden. */
const WITHHELD = "(withheld: it showed a secret)";

/**
 * Text with the token written as `[token]` and a code of 8 characters or more as `[code]`. If a
 * secret could still be read in what is left (the markers and the text around them spelling it
 * again), the whole text is withheld.
 */
function hideAll(text        , secrets         )         {
  const { token, code } = secrets;
  const hidden                          = [];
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
function shipError(kind               , status        , text        , secrets         , retryAfterSeconds         )            {
  const error = new ShipError(kind, status, hideAll(text, secrets), retryAfterSeconds);
  error.message = hideAll(error.message, secrets);
  return error;
}

/** The one place a `ShipFault` is made: the secrets hidden in its code and its message. */
function shipFault(code        , message        , status        , secrets         )            {
  return new ShipFault(hideAll(code, secrets), hideAll(message, secrets), status);
}

/** How to reach a ship. */
                              
                                                                                  
                       
                                                                                                                                     
                         
                                                                                                               
                         
                             
 

/** What signing in takes. */
                                
                       
                         
                                                            
                        
                                                                              
                         
                             
                                
 

/** What signing in gives. */
                           
                               
                      
     
                                                                                                
                                                                                             
               
     
                         
 

/** Whether a token is one a ship gives: at least 32 characters of printable ASCII with no spaces (a ship's is 64 hexadecimal digits). */
const TOKEN = /^[\x21-\x7e]{32,}$/;

/** What reading a log's entries takes. `after` is an entry's number, a decimal string or a bigint (0, before the first, by default); `maxBytes` and `waitSeconds` are whole numbers. There is no time limit of the client's own beyond the wait: pass a signal to give up. */
                             
                                   
                             
                                
                                
 

/** What following a log takes: where to start (`after`, as for `LogOptions`), how long each ask waits on the ship (`waitSeconds`, 25 by default, under the ship's 30), and a signal that ends it. */
                                
                                   
                                
                                
 

/** What a question to another ship may be given beside its input: how long, in whole seconds, it is given (the ship's 10 by default), and a signal that abandons it. */
                             
                                  
                                
 

/** One entry of a log: its value, rendered by the agent, or the bytes as stored, in base64, and why the agent could not render them. `seq` is the entry's number, a decimal string. */
                                                                                                                                                      

/** Entries of a log, numbered on from where they were asked for with no gap, and the head (`hash` in base64; `seq` "0" for a log with none). The ship samples the head after selecting the entries and before rendering them. More entries can arrive before the response. */
                          
                                        
                                                                 
 

/** The entries asked for are gone: the log now starts after entry `trimmed`. */
                          
                           
 

/** A checkpoint: the state as of entry `seq`, rendered by the agent, or the bytes as stored, in base64, and why the agent could not render them. */
                                                                                                                                                           

/** What following a log gives: entries, or the checkpoint to carry on from when the entries asked for were gone. */
                                                                       

/** Another ship, as `ship.at(otherShip)` gives it: questions to its agents go out as this ship's owner. */
                            
     
                                                                                              
                                                                                              
                                                                                              
                                                                                               
                                            
                                                                            
     
                                                                                                           
 

/** How long following waits on the ship for each ask by default, under the ship's 30 seconds. */
const FOLLOW_WAIT_SECONDS = 25;

/** The longest following waits between tries by itself, and its first wait. */
const FOLLOW_PAUSE_MOST = 30;
const FOLLOW_PAUSE_FIRST = 1;

/** The largest entry number there is: a 64-bit unsigned integer. */
const MOST_SEQ = (1n << 64n) - 1n;

/** What `Ship.here()` takes: the page's own origin, where there is no `location` to take it from (under Node, in a test), and the `fetch` to use. */
                              
                                                                                                                              
                           
                             
 

/**
 * The ship as an app's page served by it sees it: its own agent's methods and logs, as the
 * owner, through the page's own address. There is no `at` (a page reaches other ships only
 * through its own agent) and no `signOut` (a page signs nothing out but itself: `leave`).
 */
                           
                                                                                                                                                                   
                                                                                                             
                                                        
                                                                                             
                                                           
                                                                                                         
                                                       
                                                                                                             
                                                                                                                                                   
                                              
 

/** Set by `Ship.here()` for the one `new Ship` it makes, which reads it and clears it. */
let building                                                                    ;

/** A ship signed in to: calls to its agents' methods go out as its owner. */
export class Ship {
           url        ;
           ship                    ;
  #root        ;
  #token                    ;
  #fetch           ;
  /** Made by `Ship.here()`: no token, the page's own address, the page's session cookie. */
  #here         ;

  /**
   * The ship as seen from an app's page it serves: no token, each request to the page's own
   * address under `/_ship/`, with `credentials: "same-origin"`, so that the browser sends the
   * page's session cookie (which a script cannot read). Everything else is as for a `Ship`:
   * `call`, `logEntries`, `logCheckpoint`, `logFollow`, the errors, nothing sent again. Throws a
   * `TypeError` when there is no origin to be had (no `origin` given and no `location`), an
   * origin that is not an http or https origin alone, an `origin` that is not the page's own when
   * there is a page (`location.origin`), or no `fetch`. Its requests also say `mode:
   * "same-origin"`, so that a browser refuses one that would go anywhere else, and
   * `referrerPolicy: "same-origin"`, so that a `POST` carries the page's own origin.
   */
  static here(options              )           {
    const given = options?.origin;
    const found          = (globalThis                                       ).location?.origin;
    let origin        ;
    if (typeof found === "string") {
      if (given !== undefined && given !== found) {
        throw new TypeError("in a page the origin is the page's own: leave `origin` out, or give exactly `location.origin`");
      }
      origin = found;
    } else if (given !== undefined) {
      origin = given;
    } else {
      throw new TypeError("there is no page here to take an origin from: pass one as `origin`");
    }
    let parsed     ;
    try {
      parsed = new URL(origin);
    } catch {
      throw new TypeError("the origin is not an address");
    }
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.origin !== origin.replace(/\/$/, "")) {
      throw new TypeError("the origin must be an http or https origin alone, with no path, query, fragment or credentials");
    }
    building = { origin: parsed.origin, fetch: fetchOf(options?.fetch) };
    const ship = new Ship({ url: parsed.origin, token: "" });
    return Object.freeze({
      call: (agent        , iface        , method        , body         , callOptions              ) => ship.call(agent, iface, method, body, callOptions),
      logEntries: (agent        , iface        , logOptions             ) => ship.logEntries(agent, iface, logOptions),
      logCheckpoint: (agent        , iface        , callOptions              ) => ship.logCheckpoint(agent, iface, callOptions),
      logFollow: (agent        , iface        , followOptions                ) => ship.logFollow(agent, iface, followOptions),
      leave: (callOptions              ) => ship.#leave(callOptions),
    });
  }

  /** Throws a `TypeError` for options that cannot work (an address that is not http or https, a token no ship gives, no `fetch`). */
  constructor(options             ) {
    const here = building;
    building = undefined;
    if (here !== undefined) {
      this.url = here.origin;
      this.ship = undefined;
      this.#root = `${here.origin}/_ship`;
      this.#token = undefined;
      this.#fetch = here.fetch;
      this.#here = true;
      return;
    }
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
    this.#here = false;
  }

  /** Where a described interface of `agent` is reached: the JSON door's address for it, or in a page its own address's. `agent` is checked as a name either way. */
  #door(agent        , iface        , secrets         )         {
    const named = part(agent, secrets);
    return this.#here ? `${this.#root}/api/${part(iface, secrets)}` : `${this.#root}/agents/${named}/api/${part(iface, secrets)}`;
  }

  /**
   * What every request carries: the token in the Authorization header, or in a page the page's own
   * session cookie, which the browser adds, with `mode: "same-origin"` and `referrerPolicy:
   * "same-origin"` (so that a request other than `GET` says the page's own origin in `Origin`,
   * where a browser sends no `Sec-Fetch-Site`; under the page's `no-referrer` it would say `null`).
   */
  #init(method        , headers                        , body         )              {
    if (this.#here) {
      return { method, headers, credentials: "same-origin", mode: "same-origin", referrerPolicy: "same-origin", ...(body === undefined ? {} : { body }) };
    }
    return { method, headers: { ...headers, Authorization: `Bearer ${this.#token ?? ""}` }, ...(body === undefined ? {} : { body }) };
  }

  /** In a page, end its session (`PageShip.leave`). */
  async #leave(options                         )                {
    const signal = options?.signal;
    const secrets = { token: this.#token };
    const answer = await exchange(this.#fetch, `${this.#root}/leave`, this.#init("POST", {}), signal, secrets);
    if (answer.status !== 204) {
      throw failureOf(answer, secrets, "signin");
    }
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
  async call(agent        , iface        , method        , body         , options              )                   {
    const signal = options?.signal;
    const secrets = { token: this.#token };
    const url = `${this.#door(agent, iface, secrets)}/${part(method, secrets)}`;
    const text = jsonOf(body, secrets);
    const answer = await exchange(this.#fetch, url, this.#init("POST", { "Content-Type": "application/json" }, text), signal, secrets);
    return replyOf(answer, secrets, "call");
  }

  /**
   * A described interface's log in JSON: the entries after `after`, as many as `maxBytes` of
   * them take on the ship (256 KiB by default, at most 1 MiB, always at least one when there is
   * one), waiting up to `waitSeconds` for there to be some. One GET. The ship may give a prefix
   * of those, when rendering them takes longer or comes to more JSON than it allows; the head
   * then shows there is more. Resolves to the entries and the head, the entries checked to be
   * numbered on from `after` with no gap; or to
   * `{ trimmed }`, a value and not an error, when the entries asked for are gone (read
   * `logCheckpoint` and carry on from its `seq`). Rejects with a `ShipError` for everything else
   * (`not-supported` for an agent whose module was built before it could render its log). The
   * client never sends it again by itself.
   */
  async logEntries(agent        , iface        , options             )                             {
    return (await this.#logEntries(agent, iface, options)).value;
  }

  /** `logEntries`, with the status and `Retry-After` of the answer it was made from. */
  async #logEntries(agent        , iface        , options                        )                                       {
    const secrets = { token: this.#token };
    const { after, maxBytes, waitSeconds, signal } = readOptions(options, secrets, (given            ) => ({ after: given.after, maxBytes: given.maxBytes, waitSeconds: given.waitSeconds, signal: given.signal }));
    const from = seqOf(after, secrets);
    let url = `${this.#door(agent, iface, secrets)}/log/entries?after=${from}`;
    if (maxBytes !== undefined) url += `&max_bytes=${wholeOf(maxBytes, "maxBytes", 0, secrets)}`;
    if (waitSeconds !== undefined) url += `&wait=${wholeOf(waitSeconds, "waitSeconds", 0, secrets)}`;
    const answer = await exchange(this.#fetch, url, this.#init("GET", {}), signal, secrets);
    if (answer.status === 410 && isJson(answer.contentType)) {
      const gone = objectOf(parseJson(answer.bytes));
      // A trim, and nothing that says otherwise: what is handed out is made here, from the one
      // field checked.
      const base = gone?.base;
      if (gone === undefined || typeof base !== "string" || !isSeq(base) || NOT_IN_A_TRIM.some((field) => Object.hasOwn(gone, field))) {
        throw shipError("failed", answer.status, "the ship's answer is not what was asked for: a trimmed log without where it starts, or with more", secrets, answer.retryAfterSeconds);
      }
      return answered({ trimmed: base }, answer);
    }
    if (answer.status !== 200) {
      throw logFailure(answer, secrets);
    }
    const page = pageOf(isJson(answer.contentType) ? parseJson(answer.bytes) : NOT_JSON, from);
    if (typeof page === "string") {
      throw shipError("failed", answer.status, `the ship's answer is not what was asked for: ${page}`, secrets, answer.retryAfterSeconds);
    }
    return answered(page, answer);
  }

  /**
   * A described interface's log's newest checkpoint: the state as of entry `seq`, rendered by the
   * agent, or undefined when the log has none (the ship answers that with the JSON value null).
   * One GET; rejects with a `ShipError` for everything else, a 404 among it (`not-found`).
   */
  async logCheckpoint(agent        , iface        , options              )                                     {
    return (await this.#logCheckpoint(agent, iface, options)).value;
  }

  /** `logCheckpoint`, with the status and `Retry-After` of the answer it was made from. */
  async #logCheckpoint(agent        , iface        , options                         )                                               {
    const secrets = { token: this.#token };
    const { signal } = readOptions(options, secrets, (given             ) => ({ signal: given.signal }));
    const url = `${this.#door(agent, iface, secrets)}/log/checkpoint`;
    const answer = await exchange(this.#fetch, url, this.#init("GET", {}), signal, secrets);
    if (answer.status !== 200) {
      throw logFailure(answer, secrets);
    }
    const checkpoint = isJson(answer.contentType) ? parseJson(answer.bytes) : NOT_JSON;
    // The ship answers a log with no checkpoint with the JSON value null.
    if (checkpoint === null) {
      return answered(undefined, answer);
    }
    const made = pieceOf(checkpoint, "state", NOT_IN_A_CHECKPOINT);
    if (made === undefined) {
      throw shipError("failed", answer.status, "the ship's answer is not what was asked for: not a checkpoint", secrets, answer.retryAfterSeconds);
    }
    return answered(made                 , answer);
  }

  /**
   * Follow a described interface's log: every entry after `after`, as it comes, one step for each
   * answer that holds entries, and `{ checkpoint }` when the entries asked for are gone (replace
   * what you hold with its state, and it carries on from its `seq`). It asks again by itself,
   * since reading is safe to repeat: after each step for what comes after the last entry it gave
   * out, waiting up to `waitSeconds` (25 by default) on the ship; after no answer, or the log
   * route's own 503, it waits 1 second, doubling to 30, or what Retry-After says, and asks again.
   * After an empty answer that came back in less than a second it waits out the rest of a second
   * before asking again, doubling that, to at most 30 seconds, while such answers keep coming. It
   * never gives an entry twice and never skips one: a trim that does not reach past where it
   * asked from, and a head or checkpoint behind one it has seen, are `failed`, with the answer's
   * status and `Retry-After`. For a head, the log went back to an earlier state. For a checkpoint:
   * the reported checkpoint precedes a head this follower already saw. This can happen after
   * compaction or after restoring a copy. Start again from a fresh checkpoint. It ends
   * without error when its signal aborts, looked at after every wait and before every step, and
   * throws anything else (`not-signed-in`, `not-found`, ...).
   */
  async *logFollow(agent        , iface        , options                )                                           {
    const secrets = { token: this.#token };
    const { after, waitSeconds, signal } = readOptions(options, secrets, (given               ) => ({ after: given.after, waitSeconds: given.waitSeconds, signal: given.signal }));
    let from = seqOf(after, secrets);
    const wait = waitSeconds === undefined ? FOLLOW_WAIT_SECONDS : wholeOf(waitSeconds, "waitSeconds", 0, secrets);
    let pause = FOLLOW_PAUSE_FIRST;
    // The least time between two asks while answers come back empty and early, doubling while they
    // keep doing so.
    let floor = FOLLOW_PAUSE_FIRST;
    // The furthest the log has been seen to reach by this iterator (a head, or a checkpoint): a
    // later answer short of it means the log went back to an earlier state. A caller may start
    // ahead of the log; only what was seen counts.
    let seen                    ;
    // Each made from the answer that arrived, with its status and Retry-After.
    const restored = (got                   )            =>
      shipError("failed", got.status, "the log went back to an earlier state (the ship was restored from a copy), so what was followed no longer holds: start again from nothing", secrets, got.retryAfterSeconds);
    const precedes = (got                   )            =>
      shipError("failed", got.status, "The reported checkpoint precedes a head this follower already saw. This can happen after compaction or after restoring a copy. Start again from a fresh checkpoint.", secrets, got.retryAfterSeconds);
    // Each ask, again after a pause for as long as it meets no answer or the log route's own 503;
    // `undefined` once the signal has aborted.
    const patiently = async    (ask                  )                         => {
      for (;;) {
        if (signal?.aborted) return undefined;
        try {
          const got = await ask();
          if (signal?.aborted) return undefined;
          pause = FOLLOW_PAUSE_FIRST;
          return got;
        } catch (error) {
          if (signal?.aborted) return undefined;
          if (!(error instanceof ShipError) || !mayAskAgain(error)) throw error;
          await sleep(error.retryAfterSeconds ?? pause, signal);
          if (error.retryAfterSeconds === undefined) pause = Math.min(pause * 2, FOLLOW_PAUSE_MOST);
        }
      }
    };
    for (;;) {
      const asked = from;
      // Each entries GET is timed separately with `performance.now()` where available. Otherwise
      // the client uses `Date.now()` and treats a negative elapsed time as zero. A wait before a
      // retry is never counted as the next GET's time.
      let began = 0;
      const answer = await patiently(() => {
        began = now();
        return this.#logEntries(agent, iface, { after: asked, waitSeconds: wait, ...(signal === undefined ? {} : { signal }) });
      });
      if (answer === undefined || signal?.aborted) return;
      const got = answer.value;
      if ("trimmed" in got) {
        const base = BigInt(got.trimmed);
        if (base <= asked) {
          throw shipError("failed", answer.status, "the ship says entries are gone up to one this follower had not reached", secrets, answer.retryAfterSeconds);
        }
        const kept = await patiently(() => this.#logCheckpoint(agent, iface, signal === undefined ? {} : { signal }));
        if (kept === undefined || signal?.aborted) return;
        const checkpoint = kept.value;
        if (checkpoint === undefined) {
          throw shipError("failed", kept.status, "the entries asked for are gone and the log has no checkpoint to carry on from", secrets, kept.retryAfterSeconds);
        }
        const seq = BigInt(checkpoint.seq);
        if (seen !== undefined && seq < seen) throw precedes(kept);
        if (seq < base || seq <= from) {
          throw shipError("failed", kept.status, "the ship's checkpoint does not reach where its entries now start", secrets, kept.retryAfterSeconds);
        }
        seen = seen === undefined || seq > seen ? seq : seen;
        from = seq;
        floor = FOLLOW_PAUSE_FIRST;
        if (signal?.aborted) return;
        yield { checkpoint };
        continue;
      }
      const head = BigInt(got.head.seq);
      if (seen !== undefined && head < seen) throw restored(answer);
      seen = seen === undefined || head > seen ? head : seen;
      const last = got.entries[got.entries.length - 1];
      if (last === undefined) {
        // Empty, and back in less than a second: the ship did not wait (its waiting places are
        // full, or no wait was asked), so the rest of the floor is waited here before asking again.
        const took = Math.max(0, now() - began) / 1000;
        if (took < FOLLOW_PAUSE_FIRST) {
          await sleep(floor - took, signal);
          if (signal?.aborted) return;
          floor = Math.min(floor * 2, FOLLOW_PAUSE_MOST);
        } else {
          floor = FOLLOW_PAUSE_FIRST;
        }
        continue;
      }
      floor = FOLLOW_PAUSE_FIRST;
      from = BigInt(last.seq);
      if (signal?.aborted) return;
      yield got;
    }
  }

  /** Another ship, to ask questions of its agents as this ship's owner. Nothing is checked or sent until a question is asked. */
  at(other        )            {
    return { ask: (agent, iface, method, body, options) => this.#ask(other, agent, iface, method, body, options) };
  }

  async #ask(other        , agent        , iface        , method        , body         , options                        )                   {
    const secrets = { token: this.#token };
    const { withinSeconds, signal } = readOptions(options, secrets, (given            ) => ({ withinSeconds: given.withinSeconds, signal: given.signal }));
    let url = `${this.#root}/ask/${part(other, secrets)}/${part(agent, secrets)}/api/${part(iface, secrets)}/${part(method, secrets)}`;
    if (withinSeconds !== undefined) url += `?within=${wholeOf(withinSeconds, "withinSeconds", 1, secrets)}`;
    const text = jsonOf(body, secrets);
    const answer = await exchange(this.#fetch, url, this.#init("POST", { "Content-Type": "application/json" }, text), signal, secrets, true);
    return replyOf(answer, secrets, "ask");
  }

  /** Sign this device out: its token stops working. Rejects as a call does (never with a `ShipFault`) when the ship does not say it is done. */
  async signOut(options              )                {
    const signal = options?.signal;
    const secrets = { token: this.#token };
    const answer = await exchange(this.#fetch, `${this.#root}/signout`, this.#init("POST", {}), signal, secrets);
    if (answer.status !== 204) {
      throw failureOf(answer, secrets, "signin");
    }
  }
}

/** Sign in with a code. Rejects with a `ShipError` for everything that goes wrong, an address that cannot work and no `fetch` among them; never with a `ShipFault`. */
export async function signIn(options               )                    {
  // Each option is read once, here, and the default `fetch` taken once, before anything is
  // awaited: what was signed in to, and through what, is what the ship given back calls.
  const { url, ship, code, label, fetch, signal } = options;
  const secrets          = { code: typeof code === "string" ? code : undefined };
  let root        ;
  let fetcher           ;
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
    throw failureOf(answer, secrets, "signin");
  }
  const token = decodeToken(answer.bytes);
  if (token === undefined || !TOKEN.test(token)) {
    throw shipError("failed", answer.status, "the sign-in reply could not be read", secrets, answer.retryAfterSeconds);
  }
  return { ship: new Ship({ url, ...(ship === undefined ? {} : { ship }), token, fetch: fetcher }), token };
}

/** The `fetch` given, or the global one, taken now (bound to `globalThis`) and never looked up again. */
function fetchOf(given                       )            {
  if (given !== undefined) {
    return given;
  }
  const found          = globalThis.fetch;
  if (typeof found !== "function") {
    throw new TypeError("there is no fetch here: pass one as `fetch`");
  }
  const taken = found                           ;
  return (url, init) => taken.call(globalThis, url, init);
}

/** The server's address, and the ship's path on it when the ship is named in the path. */
function rootOf(url        , ship                    )         {
  let parsed     ;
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
function wellFormed(text        )          {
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
function part(name        , secrets         )         {
  if (typeof name !== "string" || name === "" || name === "." || name === "..") {
    throw shipError("failed", 0, "a name in the address is empty, \".\" or \"..\", which no ship takes, so nothing was sent", secrets);
  }
  if (!wellFormed(name)) {
    throw shipError("failed", 0, "a name in the address is not well-formed text (it holds half of a surrogate pair), so nothing was sent", secrets);
  }
  return encodeURIComponent(name);
}

/** What `jsonOf` throws from inside `JSON.stringify` on a number JSON cannot hold. */
const NOT_FINITE                = Symbol("not finite");

/**
 * A body as JSON, with a bigint written as its decimal string, as the ship reads a 64-bit
 * integer. Refused when `JSON.stringify` throws or returns no string, and for a number that is
 * not finite. As `JSON.stringify` does, an `undefined` property is left out, an `undefined`
 * array element written as `null`, and negative zero as `0`.
 */
function jsonOf(body         , secrets         )         {
  let text                    ;
  try {
    text = JSON.stringify(body, (_key, value         ) => {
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

/**
 * The options given, each read once through `pick`, before anything is sent. Options that cannot
 * be read (a property that throws) are a `ShipError`, as everything the client rejects with is.
 */
function readOptions                     (options               , secrets         , pick                 )             {
  if (options === undefined) {
    return {};
  }
  try {
    return pick(options);
  } catch (error) {
    throw shipError("failed", 0, `the options could not be read (${said(error)}), so nothing was sent`, secrets);
  }
}

/** Whether text is an entry's number as the ship writes it: decimal digits, a 64-bit unsigned integer. */
function isSeq(text        )          {
  return /^(0|[1-9][0-9]{0,19})$/.test(text) && BigInt(text) <= MOST_SEQ;
}

/** An entry's number from a decimal string or a bigint (0 when none is given), refused before anything is sent when it is not one. */
function seqOf(given         , secrets         )         {
  if (given === undefined) return 0n;
  if (typeof given === "bigint" && given >= 0n && given <= MOST_SEQ) return given;
  if (typeof given === "string" && isSeq(given)) return BigInt(given);
  throw shipError("failed", 0, `after is an entry's number: a decimal string or a bigint from 0 to ${MOST_SEQ}, so nothing was sent`, secrets);
}

/** A whole number of at least `least`, refused before anything is sent when it is not one. */
function wholeOf(given         , name        , least        , secrets         )         {
  if (typeof given === "number" && Number.isSafeInteger(given) && given >= least) return given;
  throw shipError("failed", 0, `${name} is a whole number of at least ${least}, so nothing was sent`, secrets);
}

/** Wait `seconds`, or until `signal` aborts, whichever is first. Never longer than a timer can be set for. */
function sleep(seconds        , signal                         )                {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve();
      return;
    }
    // A signal that is not a platform AbortSignal (one without its listeners) is looked at only
    // when the wait ends: nothing about it may throw out of here.
    const done = ()       => {
      clearTimeout(timer);
      try {
        signal?.removeEventListener("abort", done);
      } catch {
        // Nothing more is wanted of it.
      }
      resolve();
    };
    const timer = setTimeout(done, Math.min(seconds * 1000, 2 ** 31 - 1));
    try {
      signal?.addEventListener("abort", done, { once: true });
    } catch {
      // As above.
    }
  });
}

/** The time in milliseconds for timing each entries GET: `performance.now()` where available, otherwise `Date.now()` (the caller treats a negative elapsed time as zero). */
function now()         {
  try {
    const clock          = (globalThis                             ).performance;
    if (typeof clock === "object" && clock !== null && typeof (clock                     ).now === "function") {
      const at          = (clock                          ).now();
      if (typeof at === "number" && Number.isFinite(at)) return at;
    }
  } catch {
    // As if there were none.
  }
  return Date.now();
}

/** A value made from an answer, with that answer's status and `Retry-After`, for an error about it later. */
                       
                    
                          
                                                 
 

function answered   (value   , answer        )              {
  return { value, status: answer.status, retryAfterSeconds: answer.retryAfterSeconds };
}

/** A plain object parsed from JSON (not an array), or undefined. */
function objectOf(value         )                                      {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value                           ) : undefined;
}

/**
 * The errors following may ask again after: each made from a log route's own 503 answer, marked
 * where it is made. (A refused redirect, or anything else sorted as `failed`, is never in it.)
 */
const ASK_AGAIN                     = new WeakSet();

/**
 * Whether a log read that failed with `error` may be asked again after a pause, as `logFollow`
 * asks again: it met no answer at all, or the log route's own 503. Anything else (a 503 the
 * platform reached by following a redirect among it) may not.
 */
export function mayAskAgain(error         )          {
  return error instanceof ShipError && (error.kind === "no-answer" || ASK_AGAIN.has(error));
}

/** What a log route's answer that is not the answer stands for; a 503 of its own is marked as one following may ask again after. */
function logFailure(answer        , secrets         )                        {
  const failure = failureOf(answer, secrets, "log");
  if (answer.status === 503 && failure instanceof ShipError) {
    ASK_AGAIN.add(failure);
  }
  return failure;
}

/**
 * An entry or a checkpoint as the ship writes it, made afresh from the fields checked: a `seq`,
 * and the agent's `named` value, or the bytes as stored (`undecoded`) and `why`, and nothing of
 * the other; `undefined` when it is not one, or holds any of `contradicting`.
 */
function pieceOf(value         , named        , contradicting                    = [])                                      {
  const piece = objectOf(value);
  if (piece === undefined || typeof piece.seq !== "string" || !isSeq(piece.seq)) return undefined;
  if (contradicting.some((field) => Object.hasOwn(piece, field))) return undefined;
  const rendered = Object.hasOwn(piece, named);
  const undecoded = Object.hasOwn(piece, "undecoded") || Object.hasOwn(piece, "why");
  if (rendered) {
    return undecoded ? undefined : { seq: piece.seq, [named]: piece[named] };
  }
  return typeof piece.undecoded === "string" && isBase64(piece.undecoded) && typeof piece.why === "string" ? { seq: piece.seq, undecoded: piece.undecoded, why: piece.why } : undefined;
}

/**
 * Whether text is base64 as the ship writes it (the standard alphabet, padded, and the bits past
 * the last byte zero), looked at and not decoded: whatever it accepts, `base64ToBytes` decodes.
 */
function isBase64(text        )          {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) return false;
  // One byte in the last quantum leaves four bits of its second character unused; two bytes
  // leave two bits of its third.
  if (text.endsWith("==")) return (ALPHABET.indexOf(text.charAt(text.length - 3)) & 0x0f) === 0;
  if (text.endsWith("=")) return (ALPHABET.indexOf(text.charAt(text.length - 2)) & 0x03) === 0;
  return true;
}

// The four forms a log route writes, on the wire: a page `{ entries, head }`, a trim `{ base }`,
// a checkpoint `{ seq, state }` or `{ seq, undecoded, why }`, and an entry `{ seq, value }` or
// `{ seq, undecoded, why }`. Each refuses every top-level field that belongs only to another
// form. Pages and checkpoints also reject `trimmed` and `checkpoint`. Trims also reject
// `checkpoint`. What is inside `state` and `value` is the application's, and passes as parsed.
const NOT_IN_A_PAGE                    = ["base", "seq", "state", "value", "undecoded", "why", "trimmed", "checkpoint"];
const NOT_IN_A_TRIM                    = ["entries", "head", "seq", "state", "value", "undecoded", "why", "checkpoint"];
const NOT_IN_A_CHECKPOINT                    = ["entries", "head", "base", "value", "trimmed", "checkpoint"];
const NOT_IN_AN_ENTRY                    = ["entries", "head", "base", "state"];

/**
 * An answer of entries asked for after `from`, made afresh from the fields checked: entries
 * numbered on from `from` with no gap, each an entry, a head no older than they are, and nothing
 * that says it is something else (`trimmed`, `checkpoint`). Otherwise what is wrong with it.
 */
function pageOf(value         , from        )                   {
  const page = objectOf(value);
  if (page === undefined || !Array.isArray(page.entries)) return "no entries";
  if (NOT_IN_A_PAGE.some((field) => Object.hasOwn(page, field))) return "entries that also say they are something else";
  const head = objectOf(page.head);
  if (head === undefined || typeof head.seq !== "string" || !isSeq(head.seq) || typeof head.hash !== "string" || !isBase64(head.hash)) return "no head";
  const entries             = [];
  let expected = from + 1n;
  for (const entry of page.entries             ) {
    const made = pieceOf(entry, "value", NOT_IN_AN_ENTRY);
    if (made === undefined) return "an entry that is not one";
    if (BigInt(made.seq          ) !== expected) return "entries that are not numbered on from where they were asked for";
    entries.push(made            );
    expected += 1n;
  }
  if (entries.length > 0 && BigInt(head.seq) < expected - 1n) return "a head older than its entries";
  return { entries, head: { seq: head.seq, hash: head.hash } };
}

/** An answer, read whole. A redirect never is one: it is refused as soon as its headers are read. */
                  
                          
                               
                                                 
                                                                                                
                                       
                             
 

/**
 * What a rejected value said, as text: its name and message, never the value itself. Reading
 * them, and making anything a string, cannot throw out of here: a value that will not say falls
 * back to fixed words.
 */
function said(error         )         {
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
function retryAfter(value               )                     {
  const trimmed = value?.trim() ?? "";
  if (!/^\d+$/.test(trimmed)) {
    return undefined;
  }
  const seconds = Number(trimmed);
  return Number.isSafeInteger(seconds) ? seconds : undefined;
}

/** Start cancelling a body nobody will read, and do not wait for it: a cancellation that never ends must not hold the answer up. */
function abandon(response          )       {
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
async function exchange(fetcher           , url        , init             , signal                         , secrets         , readOutcome = false)                  {
  if (signal?.aborted) {
    throw shipError("aborted", 0, "abandoned before it was sent", secrets);
  }
  const lost = (error         , retryAfterSeconds         )            =>
    signal?.aborted
      ? shipError("aborted", 0, `abandoned before its answer came (${said(error)})`, secrets, retryAfterSeconds)
      : shipError("no-answer", 0, `${NOTHING_CAME_BACK} (${said(error)})`, secrets, retryAfterSeconds);
  let response          ;
  try {
    response = await fetcher(url, { ...init, redirect: "manual", ...(signal === undefined ? {} : { signal }) });
  } catch (error) {
    throw lost(error);
  }
  let head                                                                                                                                              ;
  try {
    const status          = response.status;
    const type          = response.type;
    const contentType          = response.headers.get("Content-Type");
    const retry          = response.headers.get("Retry-After");
    // Read only for a question to another ship: nothing else has ever read it.
    const named          = readOutcome ? response.headers.get("Ship-Outcome") : undefined;
    const where          = response.url;
    head = {
      status: typeof status === "number" ? status : 0,
      type: typeof type === "string" ? type : "",
      contentType: typeof contentType === "string" ? contentType : "",
      retryAfterSeconds: retryAfter(typeof retry === "string" ? retry : null),
      outcome: typeof named === "string" ? named.trim() : undefined,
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
  let bytes            ;
  try {
    bytes = new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    throw lost(error, head.retryAfterSeconds);
  }
  return {
    status: head.status,
    contentType: head.contentType,
    retryAfterSeconds: head.retryAfterSeconds,
    outcome: head.outcome,
    bytes,
  };
}

/** Whether a media type is JSON, ignoring its parameters and capitals. */
function isJson(contentType        )          {
  return (contentType.split(";")[0] ?? "").trim().toLowerCase() === "application/json";
}

/** JSON from bytes, or `NOT_JSON` when they are not UTF-8 JSON. What it gives is plain data, with no getters. */
const NOT_JSON                = Symbol("not JSON");
function parseJson(bytes            )          {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return NOT_JSON;
  }
}

/** The reply in a call's or a question's answer, or what the answer is instead, thrown. */
function replyOf(answer        , secrets         , route                )          {
  // On a question to another ship, a word the client knows decides before the status, a 200
  // included.
  if (answer.status !== 200 || (route === "ask" && named(answer) !== undefined)) {
    throw failureOf(answer, secrets, route);
  }
  const reply = isJson(answer.contentType) ? parseJson(answer.bytes) : NOT_JSON;
  if (reply === NOT_JSON) {
    throw shipError("failed", answer.status, "the reply is not JSON", secrets, answer.retryAfterSeconds);
  }
  return reply;
}

/** The statuses at which the door gives an agent's fault. */
const FAULT_STATUSES                    = [400, 404, 409, 422];

/** Where an answer came from, which decides what some statuses stand for. */
                                               

/**
 * The kind each word of the JSON question route's Ship-Outcome header stands for. A word not
 * here, or no header, is sorted by status as a call's answer is.
 */
const OUTCOMES                                             = {
  denied: "forbidden",
  failed: "agent-broke",
  limit: "too-large",
  "not-understood": "not-supported",
  busy: "failed",
  unreachable: "unreachable",
  "no-network": "failed",
  "timed-out": "timed-out",
  "too-large": "too-large",
  "bad-request": "failed",
  "too-many-waiting": "failed",
  "bad-reply": "agent-broke",
};

/** The kind the word an answer's Ship-Outcome header names stands for, when it is one the client knows. */
function named(answer        )                            {
  return answer.outcome !== undefined && Object.hasOwn(OUTCOMES, answer.outcome) ? OUTCOMES[answer.outcome] : undefined;
}

/**
 * What an answer that is not the reply stands for: the agent's fault (only for a call or a
 * question to another ship), or a `ShipError`. 501 is `not-supported` from a log's routes. A
 * question to another ship's answer is sorted by the word its Ship-Outcome header names
 * (`OUTCOMES`), and, with none or one not known, by status as a call's is.
 */
function failureOf(answer        , secrets         , route       )                        {
  const { status, retryAfterSeconds } = answer;
  // On a question to another ship, a word the client knows decides, before the body is looked at
  // for a fault: a route's refusal is never taken for the agent's.
  const word = route === "ask" ? named(answer) : undefined;
  if (word !== undefined) {
    return shipError(word, status, new TextDecoder("utf-8").decode(answer.bytes), secrets, retryAfterSeconds);
  }
  if ((route === "call" || route === "ask") && FAULT_STATUSES.includes(status) && isJson(answer.contentType)) {
    const fault = parseJson(answer.bytes);
    if (typeof fault === "object" && fault !== null) {
      const { code, message } = fault                                         ;
      if (typeof code === "string" && typeof message === "string") {
        return shipFault(code, message, status, secrets);
      }
    }
  }
  const kind                =
    status === 401 ? "not-signed-in"
    : status === 403 ? "forbidden"
    : status === 404 ? "not-found"
    : status === 413 ? "too-large"
    : status === 429 ? "locked"
    : status === 502 ? "agent-broke"
    : status === 501 && route === "log" ? "not-supported"
    : "failed";
  return shipError(kind, status, new TextDecoder("utf-8").decode(answer.bytes), secrets, retryAfterSeconds);
}

// Sign-in speaks protobuf: a SignInRequest { string code = 1; string label = 2; } goes up, and a
// SignInReply { string token = 1; Device device = 2; } comes back. The protobuf is written here
// by hand; a test holds it to the Rust encoding.

function varint(value        , out          )       {
  let rest = value;
  while (rest >= 0x80) {
    out.push((rest & 0x7f) | 0x80);
    rest = Math.floor(rest / 128);
  }
  out.push(rest);
}

function encodeSignInRequest(code        , label        )                          {
  const out           = [];
  const encoder = new TextEncoder();
  for (const [tag, text] of [[0x0a, code], [0x12, label]]         ) {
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
function fields(bytes            , each                                                                      )          {
  let at = 0;
  const read = ()                     => {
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
function decodeToken(bytes            )                     {
  let token                    ;
  const device = (start        , end        )          =>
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
export function bytesToBase64(bytes            )         {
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
export function base64ToBytes(text        )                          {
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
