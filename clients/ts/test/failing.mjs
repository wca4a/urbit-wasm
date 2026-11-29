// A control for the runner: a case whose callback fails after an await. The script must print
// `FAIL fails-on-purpose`, exit with a failure, and print no `case` line for it. Run by
// runtime/tests/client_ts.rs, which checks all three.

import { cases } from "./support.mjs";

await cases([
  ["fails-on-purpose", async () => {
    await Promise.resolve();
    throw new Error("this case fails on purpose");
  }],
]);
