// A client generated from an untrusted description whose strings hold quotes, backslashes,
// newlines, `*/`, backticks, `${`, `@ts-` and characters that turn text around: it type-checks
// (the Rust test checks that), and here it is loaded and holds each string exactly, with nothing
// run that the description put there. Run by runtime/tests/client_ts.rs, which writes the client.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { cases, env } from "./support.mjs";

const file = env("SHIP_UNTRUSTED_FILE");
const expected = JSON.parse(env("SHIP_UNTRUSTED_EXPECT"));
const method = env("SHIP_UNTRUSTED_METHOD");

await cases([
  ["strings-held-exactly-nothing-run", async () => {
    globalThis.shipInjected = false;
    const client = await import(pathToFileURL(file).href);
    assert.deepEqual(client.INTERFACES, expected);
    assert.equal(globalThis.shipInjected, false);
    const sent = [];
    const caller = { call: async (...args) => { sent.push(args); return {}; } };
    const iface = Object.keys(expected)[0];
    const functions = client[iface.replace(/-(.)/g, (_, c) => c.toUpperCase())](caller, "an-agent");
    assert.equal(typeof functions[method], "function");
    assert.deepEqual(Object.keys(functions), [method]);
    await functions[method]({ x: 1 });
    assert.equal(globalThis.shipInjected, false, "calling the generated function ran nothing of the description");
    assert.deepEqual(sent, [["an-agent", iface, Object.keys(expected[iface].methods)[0], { x: 1 }, undefined]]);
  }],
  ["the-compiler-reads-no-tag-on-the-quiet-field", async () => {
    // The tags the pinned compiler reads on each property named `name`, in each interface.
    const tagsOn = (path, text, name) => {
      const source = ts.createSourceFile(path, text, ts.ScriptTarget.ES2022, true);
      const found = [];
      const visit = (node) => {
        if (ts.isPropertySignature(node) && node.name.getText(source) === name) {
          found.push({ tags: ts.getJSDocTags(node).map((tag) => tag.tagName.text), deprecated: ts.getJSDocDeprecatedTag(node) !== undefined });
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
      return found;
    };
    // The control: the compiler reads a tag whose first letter is escaped, so the probe sees tags.
    const control = tagsOn("control.ts", "interface X {\n  /** @\\u0064eprecated */\n  quiet: string;\n}\n", "quiet");
    assert.deepEqual(control, [{ tags: ["deprecated"], deprecated: true }], "the control comment's tag was not read");
    // The field whose comment held `@internal`, `@ts-expect-error`, `@deprecated`, `@type`,
    // `@\u0064eprecated` and `a@b.example`, in the type and in its input: no deprecated tag, and
    // no tag with a name (an `@` and a space is read as a tag with an empty name, which does
    // nothing).
    const quiet = tagsOn(file, readFileSync(file, "utf8"), "quiet");
    assert.equal(quiet.length, 2, "the field is in the type and in its input");
    for (const { tags, deprecated } of quiet) {
      assert.equal(deprecated, false);
      assert.deepEqual(tags.filter((name) => name !== ""), [], `the compiler read named tags: ${tags.join(", ")}`);
    }
  }],
]);
