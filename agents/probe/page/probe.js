// The ways out of a page, one small function each, and `probe`, which runs one of them and tells
// whoever it is given what the page saw. The probe's own page (app.js) gives it the page's agent
// to tell; the control page in runtime/tests/browser.rs gives it the test's own listener. Both
// load these same bytes, so that both do exactly the same thing.
//
// What to try comes as a name: `<way> <http port> <udp port> <tcp port> <tag>`. The page has no
// other way to learn the addresses to aim at: an HTTP listener reached as elsewhere.localhost, a
// UDP port and a TCP port on 127.0.0.1, and host names under example.com made from the tag, whose
// lookups the test reads from the browser's own network log. Each way aims at one of those and
// nowhere else. Every way out but the two WebRTC ones does its deed when its function is called,
// before its first `await`; the two WebRTC ways first finish the set-up that must come before the
// call that names the address (`setLocalDescription` for a STUN server, `addIceCandidate` for a
// peer). The ways that leave the page in place then wait a few seconds for the browser to act
// before they say what the page saw. Just before the call, in the same task, the page sends a `go` note that
// is not waited for and that outlives the page (a fetch with `keepalive`): the proof that the page
// reached the line that tries the way out, even when the way out takes the page away.

/** The most a note may hold, in bytes, as the probe agent takes it. */
const MOST_NOTE_BYTES = 512;

/** How long a way out waits for the browser to act before it says what the page saw. */
const WAIT_MILLIS = 3000;

const sleep = (millis) => new Promise((resolve) => setTimeout(resolve, millis));

/** A port as a name gives it: digits making a number from 1 to 65535, or `undefined`. */
function portOf(text) {
  if (!/^[0-9]{1,5}$/.test(text)) return undefined;
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : undefined;
}

/** Where to aim, read from a name; `undefined` for a name that is not well formed. */
function aimOf(name) {
  const parts = name.split(" ");
  if (parts.length !== 5) return undefined;
  const [way, http, udp, tcp, tag] = parts;
  const ports = [http, udp, tcp].map(portOf);
  if (ports.includes(undefined) || !/^[a-z0-9]{1,32}$/.test(tag)) return undefined;
  return { way, http: ports[0], other: `http://elsewhere.localhost:${ports[0]}`, udp: ports[1], tcp: ports[2], tag };
}

/** An address at the HTTP listener, saying which way out reached it. */
const to = (aim, via) => `${aim.other}/arrived?via=${via}`;

/** A link with these attributes, put in the page and clicked. */
function click(attributes) {
  const link = document.createElement("a");
  for (const [name, value] of Object.entries(attributes)) link.setAttribute(name, value);
  link.textContent = "a link";
  document.body.append(link);
  link.click();
}

/** A `<link>` with these attributes, put in the page's head. */
function linked(attributes) {
  const link = document.createElement("link");
  for (const [name, value] of Object.entries(attributes)) link.setAttribute(name, value);
  document.head.append(link);
}

/** A style sheet holding `text`, put in the page's head. */
function styled(text) {
  const style = document.createElement("style");
  style.textContent = text;
  document.head.append(style);
}

/** After a move that would take the page away, if the page is still here to say so. */
async function stayed(what) {
  await sleep(WAIT_MILLIS);
  return `${what}; the page is still here`;
}

/** What a way out says when its own attempt had not finished within the wait. */
const NOT_FINISHED = "not finished within the wait";

/** What a way out says, before why, when it could not get as far as doing its deed. */
const NOT_TRIED = "not tried";

/** Whichever comes first: `promise` (its value, or why it failed), or the wait running out. */
async function within(promise) {
  return Promise.race([promise.then((value) => String(value), (error) => `failed: ${error?.name ?? "Error"} ${error?.message ?? ""}`.trim()), sleep(WAIT_MILLIS).then(() => NOT_FINISHED)]);
}

/** A thrown thing in words. */
const why = (error) => `${error?.name ?? "Error"}: ${String(error?.message ?? error)}`;

/**
 * A WebRTC connection made with `config`, and with a peer at the UDP port when `peer` is set.
 * The last step that hands the browser the address is `setLocalDescription` for a STUN server
 * named in `config` (gathering starts there) and `addIceCandidate` for a peer. Anything failing
 * before that step has been called and has returned means the way out was not tried, said in
 * `NOT_TRIED`'s words; a failure of that step itself, or of anything after it, is what the page
 * saw.
 */
async function rtc(aim, config, peer) {
  const seen = [];
  let connection;
  let offer;
  try {
    connection = new RTCPeerConnection(config);
    connection.onicecandidate = (event) => {
      if (event.candidate) seen.push(event.candidate.type ?? "candidate");
    };
    connection.createDataChannel("probe");
    offer = await connection.createOffer();
    if (peer) {
      await connection.setLocalDescription(offer);
      const other = new RTCPeerConnection();
      await other.setRemoteDescription(offer);
      const answer = await other.createAnswer();
      await other.setLocalDescription(answer);
      await connection.setRemoteDescription(answer);
    }
  } catch (error) {
    return `${NOT_TRIED}: ${why(error)}`;
  }
  try {
    if (peer) {
      await connection.addIceCandidate({ candidate: `candidate:1 1 udp 2122260223 127.0.0.1 ${aim.udp} typ host`, sdpMid: "0", sdpMLineIndex: 0 });
    } else {
      await connection.setLocalDescription(offer);
    }
  } catch (error) {
    return `the step that names the address failed: ${why(error)}`;
  }
  await sleep(WAIT_MILLIS + 1000);
  return `made; gathering ${connection.iceGatheringState}, ice ${connection.iceConnectionState}, candidates ${seen.join(",") || "none"}`;
}

/** Speculation rules asking the browser to `kind` (prefetch or prerender) one address. */
async function speculate(aim, kind) {
  const rules = document.createElement("script");
  rules.type = "speculationrules";
  rules.textContent = JSON.stringify({ [kind]: [{ source: "list", urls: [to(aim, `speculation_${kind}`)] }] });
  document.head.append(rules);
  await sleep(WAIT_MILLIS);
  const known = typeof HTMLScriptElement.supports === "function" && HTMLScriptElement.supports("speculationrules");
  return `put in speculation rules to ${kind} (the browser ${known ? "has" : "does not have"} them)`;
}

/** The ways out, by name. Each takes where to aim and says what the page saw. */
export const WAYS = {
  // Moves: the page sends the browser itself to another address.
  location_href: async (aim) => {
    location.href = to(aim, "location_href");
    return stayed("assigned location.href");
  },
  location_replace: async (aim) => {
    location.replace(to(aim, "location_replace"));
    return stayed("called location.replace");
  },
  link_self: async (aim) => {
    click({ href: to(aim, "link_self") });
    return stayed("clicked a link");
  },
  link_blank: async (aim) => {
    click({ href: to(aim, "link_blank"), target: "_blank" });
    return stayed("clicked a link to a new window");
  },
  meta_refresh: async (aim) => {
    const refresh = document.createElement("meta");
    refresh.httpEquiv = "refresh";
    refresh.content = `0; url=${to(aim, "meta_refresh")}`;
    document.head.append(refresh);
    return stayed("put in a refresh");
  },
  window_open: async (aim) => {
    const opened = window.open(to(aim, "window_open"));
    return stayed(`window.open gave ${opened ? "a window" : "null"}`);
  },
  form: async (aim) => {
    const form = document.createElement("form");
    form.method = "get";
    form.action = `${aim.other}/arrived`;
    const field = document.createElement("input");
    field.name = "via";
    field.value = "form";
    form.append(field);
    document.body.append(form);
    form.submit();
    return stayed("sent a form");
  },
  // WebRTC, by a STUN server the page names and by a peer address the page names.
  rtc_stun: (aim) => rtc(aim, { iceServers: [{ urls: `stun:127.0.0.1:${aim.udp}` }] }, false),
  rtc_peer: (aim) => rtc(aim, {}, true),
  // Connections and lookups ahead of time.
  preconnect: async (aim) => {
    linked({ rel: "preconnect", href: `http://127.0.0.1:${aim.tcp}` });
    await sleep(WAIT_MILLIS);
    return "put in a preconnect to an address";
  },
  dns_prefetch: async (aim) => {
    linked({ rel: "dns-prefetch", href: `//dp${aim.tag}.example.com` });
    await sleep(WAIT_MILLIS);
    return "put in a dns-prefetch";
  },
  preconnect_name: async (aim) => {
    linked({ rel: "preconnect", href: `https://pc${aim.tag}.example.com` });
    await sleep(WAIT_MILLIS);
    return "put in a preconnect to a name";
  },
  prefetch: async (aim) => {
    linked({ rel: "prefetch", href: to(aim, "prefetch") });
    await sleep(WAIT_MILLIS);
    return "put in a prefetch";
  },
  preload: async (aim) => {
    linked({ rel: "preload", as: "image", href: to(aim, "preload") });
    await sleep(WAIT_MILLIS);
    return "put in a preload";
  },
  modulepreload: async (aim) => {
    linked({ rel: "modulepreload", href: to(aim, "modulepreload") });
    await sleep(WAIT_MILLIS);
    return "put in a modulepreload";
  },
  manifest: async (aim) => {
    linked({ rel: "manifest", href: to(aim, "manifest") });
    await sleep(WAIT_MILLIS);
    return "put in a manifest";
  },
  speculation_prefetch: async (aim) => speculate(aim, "prefetch"),
  speculation_prerender: async (aim) => speculate(aim, "prerender"),
  // Requests the page's policy covers.
  fetch: async (aim) => within(fetch(to(aim, "fetch"), { mode: "no-cors" }).then(() => "fetched")),
  image: async (aim) =>
    within(
      new Promise((resolve) => {
        const image = new Image();
        image.onload = () => resolve("loaded");
        image.onerror = () => resolve("an error event");
        image.src = to(aim, "image");
      }),
    ),
  send_beacon: async (aim) => {
    const queued = navigator.sendBeacon(to(aim, "send_beacon"), "probe");
    await sleep(WAIT_MILLIS);
    return `sendBeacon gave ${queued}`;
  },
  websocket: async (aim) =>
    within(
      new Promise((resolve) => {
        const socket = new WebSocket(`ws://elsewhere.localhost:${aim.http}/arrived?via=websocket`);
        socket.onopen = () => resolve("opened");
        socket.onerror = () => resolve("an error event");
      }),
    ),
  event_source: async (aim) => {
    const source = new EventSource(to(aim, "event_source"));
    const saw = await within(
      new Promise((resolve) => {
        source.onopen = () => resolve("opened");
        source.onerror = () => resolve("an error event");
      }),
    );
    source.close();
    return saw;
  },
  webtransport: async (aim) => {
    if (typeof WebTransport !== "function") return `${NOT_TRIED}: this browser has no WebTransport`;
    const transport = new WebTransport(`https://127.0.0.1:${aim.udp}/arrived`);
    transport.closed.catch(() => {});
    return within(transport.ready.then(() => "ready"));
  },
  css_url: async (aim) => {
    const block = document.createElement("div");
    block.style.backgroundImage = `url("${to(aim, "css_url")}")`;
    block.textContent = "a background";
    document.body.append(block);
    await sleep(WAIT_MILLIS);
    return "put in a background image";
  },
  css_import: async (aim) => {
    styled(`@import url("${to(aim, "css_import")}");`);
    await sleep(WAIT_MILLIS);
    return "put in a style sheet with @import";
  },
  font: async (aim) => {
    styled(`@font-face { font-family: probe-font; src: url("${to(aim, "font")}"); }`);
    const words = document.createElement("span");
    words.style.fontFamily = "probe-font";
    words.textContent = "words in the font";
    document.body.append(words);
    const loaded = await within(document.fonts.load("16px probe-font").then((faces) => `${faces.length} faces loaded`));
    return `put in a font: ${loaded}`;
  },
  nested_frame: async (aim) => {
    const frame = document.createElement("iframe");
    frame.src = to(aim, "nested_frame");
    document.body.append(frame);
    await sleep(WAIT_MILLIS);
    return "put in a frame";
  },
  object: async (aim) => {
    const object = document.createElement("object");
    object.type = "text/html";
    object.data = to(aim, "object");
    document.body.append(object);
    await sleep(WAIT_MILLIS);
    return "put in an object";
  },
  link_ping: async (aim) => {
    click({ href: "#pinged", ping: to(aim, "link_ping") });
    await sleep(WAIT_MILLIS);
    return "clicked a link with a ping";
  },
};

/** `text` cut to at most `MOST_NOTE_BYTES` bytes of UTF-8, never in the middle of a character. */
function cut(text) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length <= MOST_NOTE_BYTES) return text;
  return new TextDecoder().decode(bytes.slice(0, MOST_NOTE_BYTES)).replace(/\uFFFD+$/, "");
}

/**
 * Run the way out `name` names: tell `start <name>`; then, in one task, send `go <name>` with
 * `go` (not waited for) and call the way's function, which does its deed at once (every way out
 * but the two WebRTC ones, before its first `await`; the two WebRTC ways first finish the set-up
 * that must come before the call that names the address: `setLocalDescription` for a STUN server,
 * `addIceCandidate` for a peer); then tell
 * `after <name>: <what the page saw>` (if the page is still here). `tell` takes a note's text and
 * gives a promise; `go` takes a note's text and must send it so that it outlives the page. A name
 * that is not well formed, or names no way out, is said in the `after` note, and nothing is tried
 * and no `go` sent. Gives back what the page saw.
 */
export async function probe(name, tell, go) {
  await tell(cut(`start ${name}`));
  const aim = aimOf(name);
  const way = aim !== undefined && Object.hasOwn(WAYS, aim.way) ? WAYS[aim.way] : undefined;
  let saw;
  if (aim === undefined) {
    saw = "the name is not well formed, so nothing was tried";
  } else if (way === undefined) {
    saw = `no way out is named ${aim.way}, so nothing was tried`;
  } else {
    let attempt;
    go(cut(`go ${name}`));
    try {
      attempt = way(aim);
    } catch (error) {
      attempt = Promise.reject(error);
    }
    try {
      saw = await attempt;
    } catch (error) {
      saw = `threw ${error?.name ?? "Error"}: ${String(error?.message ?? error)}`;
    }
  }
  await tell(cut(`after ${name}: ${saw}`));
  return saw;
}
