import assert from "node:assert/strict";
import fs from "node:fs";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");

// Ordinary users get a short, bilingual path through the first-use workflow.
assert.match(html, /class="usage-steps"/);
for (const key of ["stepUpload", "stepScenario", "stepAnalyze"]) {
  assert.ok(html.includes(`data-i18n="${key}"`), `missing onboarding label: ${key}`);
}
assert.match(html, /subtitle:'Load captures and choose the field symptom/);
assert.match(html, /subtitle:'导入抓包后选择现场现象/);

// Experimental multi-point controls stay available but are closed by default.
const advanced = html.match(/<details class="advanced-options">([\s\S]*?)<\/details>/);
assert.ok(advanced, "advanced correlation disclosure must exist");
assert.ok(!/<details[^>]*class="advanced-options"[^>]*\sopen(?:\s|=|>)/.test(html), "advanced correlation must be closed by default");
for (const id of ["tcpMode", "includeSipCorrelations", "includeSipDialogCorrelations", "includeRtcpCorrelations"]) {
  assert.ok(advanced[1].includes(`id="${id}"`), `advanced control missing: ${id}`);
}
assert.match(advanced[1], /data-i18n="advancedOptionsHint"/);
assert.match(advanced[1], /data-i18n="tcpModeLabel"/);
assert.ok(advanced[1].includes('<option value="full"'), "TCP full mode remains the default");

// Match the visible instructions: load first, choose the scenario, then analyze.
const uploadStart = html.indexOf('<section class="panel upload"');
const scenarioBarStart = html.indexOf('<div class="scenario-bar"');
const scenarioPosition = html.indexOf('id="scenario"', scenarioBarStart);
const analyzePosition = html.indexOf('id="analyze"', scenarioBarStart);
assert.ok(uploadStart >= 0 && scenarioBarStart > uploadStart, "scenario selection follows capture import");
assert.ok(scenarioPosition > scenarioBarStart && analyzePosition > scenarioPosition, "scenario selection must precede the analyze action");
assert.ok(!html.slice(uploadStart, scenarioBarStart).includes('id="analyze"'), "analyze action must not appear before scenario selection");

// Capture scope and evidence quality precede totals so users see limitations first.
const results = html.slice(html.indexOf('<section id="results"'));
assert.ok(results.indexOf('id="captureQualityPanel"') < results.indexOf('class="metrics"'));

// Keep the four operator-facing counters compact; preserve technical counters behind details.
assert.match(html, /const coreMetrics=\[\[t\('commRegister'\)/);
assert.match(html, /<details class="advanced-stats">/);
assert.match(html, /const advancedMetrics=\[\[t\('commSip'\)/);
assert.match(html, /commMoreStats:'更多协议统计'/);
assert.match(html, /commMoreStats:'More protocol statistics'/);

// All prior controls remain present and the UX-only patch does not replace report/packet actions.
for (const id of ["file", "tcpMode", "scenario", "analyze", "export", "packetList", "detail"]) {
  assert.ok(html.includes(`id="${id}"`), `existing workflow control missing: ${id}`);
}

console.log("Operator UX UI regression: guided entry, progressive disclosure, capture-quality-first order, compact/advanced stats and existing workflow controls passed.");
