// Make JavaScript a page can load from one of the client's TypeScript files, with nothing but
// Node itself: the file's types are taken out by Node's own `stripTypeScriptTypes`, which
// leaves blanks where they were and changes nothing else, so every line keeps its place. The
// client's files are erasable TypeScript, so that is all it takes, and no bundler is needed.
//
//   node clients/ts/tools/strip.mjs <file.ts> <file.js>
//
// The guestbook's page carries two files made this way (see the README, An app's page):
//
//   node clients/ts/tools/strip.mjs clients/ts/ship.ts agents/guestbook/page/lib/ship.js
//   node clients/ts/tools/strip.mjs clients/ts/generated/guestbook.ts agents/guestbook/page/lib/guestbook.js
//
// Node 22.13 or later in the 22.x line, or 23.2 or later, has `stripTypeScriptTypes`; it says it
// is experimental, and that warning is left out of what this prints.

import { readFileSync, writeFileSync } from "node:fs";
import module from "node:module";
import { basename } from "node:path";

const [from, to] = process.argv.slice(2);
if (from === undefined || to === undefined) {
  console.error("usage: node clients/ts/tools/strip.mjs <file.ts> <file.js>");
  process.exit(2);
}
// The one warning Node gives for this is not passed on.
process.removeAllListeners("warning");
const source = readFileSync(from, "utf8");
const stripped = module.stripTypeScriptTypes(source, { mode: "strip" });
const header = `// Made from ${basename(from)} by node clients/ts/tools/strip.mjs: its types taken out, nothing else changed.\n// Do not edit it: change the TypeScript and run that again.\n`;
writeFileSync(to, header + stripped);
