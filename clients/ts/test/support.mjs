// What the Node tests share: a way to say a promise must reject in a certain way, servers that
// misbehave on purpose, and a search for the token in everything an error shows. The tests are
// run by runtime/tests/client_ts.rs, which starts a real server and passes its address and
// sign-in codes in the environment. Plain JavaScript, so that Node runs it with nothing else.

import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { inspect } from "node:util";

/** The environment variable `name`, which the Rust test must have set. */
export function env(name) {
  const value = process.env[name];
  assert.ok(value !== undefined && value !== "", `${name} is not set: run this from runtime/tests/client_ts.rs`);
  return value;
}

/**
 * Run each case in turn. A case that completes prints `case <id>`, which the Rust test holds
 * against the ids it expects, so a script that stops early, or runs nothing, fails there. The
 * first case that fails prints `FAIL <id>` and ends the script with its error.
 */
export async function cases(list) {
  for (const [id, run] of list) {
    try {
      await run();
    } catch (error) {
      console.error(`FAIL ${id}`);
      throw error;
    }
    console.log(`case ${id}`);
  }
}

/** The error `promise` rejects with, which must be an instance of `type`. `label` names the case in what a failure says. */
export async function rejection(promise, type, label = "") {
  const about = label === "" ? "" : `${label}: `;
  let resolved;
  try {
    resolved = await promise;
  } catch (error) {
    assert.ok(error instanceof type, `${about}expected a ${type.name}, got ${inspect(error)}`);
    return error;
  }
  assert.fail(`${about}expected a ${type.name}, and it resolved to ${inspect(resolved)}`);
}

/** Every way an error can be shown, joined, so that a test can look for the token in it. */
export function shown(error) {
  const parts = [String(error), error?.message, error?.stack, inspect(error, { depth: 8, showHidden: true })];
  try {
    parts.push(JSON.stringify(error));
  } catch {
    // An error that cannot be written as JSON shows nothing that way.
  }
  for (let cause = error?.cause; cause !== undefined && cause !== null; cause = cause.cause) {
    parts.push(String(cause), cause.message, cause.stack, inspect(cause, { depth: 8, showHidden: true }));
  }
  return parts.join("\n");
}

/** An HTTP server on this machine whose every request is answered by `handle`. It records each request. */
export async function fakeServer(handle) {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const record = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) };
      requests.push(record);
      handle(record, response);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}

/** A TCP server that hands each connection to `handle` as a raw socket, once the request's head has arrived. */
export async function rawServer(handle) {
  let seen = 0;
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let head = "";
    let handled = false;
    socket.on("data", (chunk) => {
      head += chunk.toString("latin1");
      if (!handled && head.includes("\r\n\r\n")) {
        handled = true;
        seen += 1;
        handle(socket, head);
      }
    });
    socket.on("error", () => {});
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    seen: () => seen,
    close: () => new Promise((resolve) => { for (const socket of sockets) socket.destroy(); server.close(() => resolve()); }),
  };
}

/** A port on this machine that nothing listens on: one a server had a moment ago. */
export async function closedPort() {
  const server = net.createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return `http://127.0.0.1:${port}`;
}
