import assert from "node:assert/strict";
import fs from "node:fs";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");

const advanced = html.match(/<details class="advanced-options">([\\s\\S]*?)<\\/details>/);
assert.ok(advanced, "advanced settings must use a native disclosure element");
assert.ok(!/<details class="advanced-options"[^>]*\\bopen\\b/.test(html),
  "advanced settings must be collapsed by default");

for (const id of [
  "tcpMode",
  "includeSipCorrelations",
  "includeSipDialogCorrelations",
  "includeRtcpCorrelations",
]) {
  assert.ok(advanced[1].includes(`id="${id}"`), `${id} must remain discoverable inside advanced settings`);
  assert.equal((html.match(new RegExp(`id="${id}"`, "g")) || []).length, 1,
    `${id} must keep a single stable DOM identity`);
}

assert.match(advanced[1], /data-i18n="advancedOptionsTitle"/);
assert.match(advanced[1], /data-i18n="advancedOptionsHelp"/);
assert.match(html, /advancedOptionsTitle:'[^']+'/);
assert.match(html, /advancedOptionsTitle:'Advanced analysis options/);
assert.match(html, /scenarioLabel:'排查重点（可选）'/);
assert.match(html, /scenarioLabel:'Troubleshooting focus \(optional\)'/);
assert.match(html, /id="scenario" aria-describedby="scenarioDesc"/);
assert.match(html, /id="selectedCount" aria-live="polite" aria-atomic="true"/);
assert.match(html, /id="file"[^>]*aria-describedby="uploadHelp"/);
assert.match(html, /button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible/);

for (const selector of [
  ".comm-event{font-size:12px",
  ".comm-finding p{font-size:12px",
  ".quality-note{font-size:11px",
]) assert.ok(html.includes(selector), `operator-facing readable typography must include ${selector}`);

assert.match(html, /@media\(max-width:680px\)[\\s\\S]*?\.advanced-options/);
console.log("Operator-first UI regression: progressive disclosure, stable control IDs, bilingual labels, accessible status/focus and readable responsive text passed.");
