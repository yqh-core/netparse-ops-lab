import assert from "node:assert/strict";
import fs from "node:fs";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");

// Advanced cross-observation options are optional; TCP mode remains visible.
const disclosureTag = '<details class="advanced-associations">';
const disclosureStart = html.indexOf(disclosureTag);
const disclosureClose = html.indexOf("</details>", disclosureStart);
assert.ok(disclosureStart >= 0 && disclosureClose > disclosureStart,
  "advanced associations must use a native disclosure");
assert.ok(!/\bopen\b/.test(html.slice(disclosureStart, disclosureClose)),
  "advanced association disclosure must be collapsed by default");
const disclosure = html.slice(disclosureStart, disclosureClose);
for (const id of ["includeSipCorrelations", "includeSipDialogCorrelations", "includeRtcpCorrelations"]) {
  assert.ok(disclosure.includes(`id="${id}"`), `${id} must remain inside advanced associations`);
  assert.equal(html.split(`id="${id}"`).length - 1, 1, `${id} must keep one stable DOM identity`);
}
assert.ok(!disclosure.includes('id="tcpMode"'), "TCP analysis mode must remain outside the experimental disclosure");
assert.equal(html.split('id="tcpMode"').length - 1, 1, "TCP mode id must remain stable");
assert.match(html, /value="full" data-i18n="tcpModeFull"/);
assert.match(html, /value="diagnostics_only" data-i18n="tcpModeDiag"/);

// Capture evidence quality must be presented before aggregate packet/session metrics.
const resultsStart = html.indexOf('<section id="results"');
const qualityIndex = html.indexOf('id="captureQualityPanel"', resultsStart);
const metricsIndex = html.indexOf('<div class="metrics">', resultsStart);
assert.ok(resultsStart >= 0 && qualityIndex > resultsStart && metricsIndex > qualityIndex,
  "capture quality must precede global metrics");

// Communication summary keeps four simple core counters; specialist counters remain available on demand.
const renderStart = html.indexOf("function renderCommunication()");
const renderEnd = html.indexOf("function scenarioMatches(", renderStart);
assert.ok(renderStart >= 0 && renderEnd > renderStart, "renderCommunication must remain present");
const renderSource = html.slice(renderStart, renderEnd);
assert.match(renderSource, /const coreMetrics=\[\[t\('commRegister'\)/);
assert.match(renderSource, /\[t\('commCalls'\)/);
assert.match(renderSource, /\[t\('commRtp'\)/);
assert.match(renderSource, /\[t\('commDiameter'\)/);
assert.match(renderSource, /const moreMetrics=\[/);
assert.match(renderSource, /commSip/);
assert.match(renderSource, /commSipTcp/);
assert.match(renderSource, /commSdp/);
assert.match(renderSource, /commRtpUnlinked/);
assert.match(renderSource, /commRtcp/);
assert.match(renderSource, /commSctp/);
assert.match(renderSource, /<details class="comm-more-stats">/);
assert.ok(!renderSource.includes('<details class="comm-more-stats" open'),
  "more protocol statistics must be collapsed by default");

// Stable controls, bilingual labels, helper text and accessible interaction state.
for (const id of ["file", "scenario", "analyze", "export", "selectedCount"]) {
  assert.equal(html.split(`id="${id}"`).length - 1, 1, `${id} must remain unique`);
}
for (const expected of [
  'data-i18n="advancedCorrelationTitle"',
  'data-i18n="advancedCorrelationHelp"',
  "advancedCorrelationTitle:'高级关联（实验）'",
  "advancedCorrelationTitle:'Advanced correlations (experimental)'",
  "moreProtocolStatistics:'更多协议统计'",
  "moreProtocolStatistics:'More protocol statistics'",
  "scenarioLabel:'排查场景（可选）'",
  "scenarioLabel:'Troubleshooting focus (optional)'",
  'id="file" type="file" multiple accept=".pcap,.pcapng,.cap,application/octet-stream" aria-describedby="uploadHelp"',
  'id="selectedCount" aria-live="polite" aria-atomic="true"',
  "button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible",
]) assert.ok(html.includes(expected), `missing UX-01 requirement: ${expected}`);

// Ensure the visible first-use sequence matches the actual action placement.
const uploadStart = html.indexOf('<section class="panel upload"');
const scenarioBarStart = html.indexOf('<div class="scenario-bar"');
const scenarioSelect = html.indexOf('id="scenario"', scenarioBarStart);
const analyzeAction = html.indexOf('id="analyze"', scenarioBarStart);
assert.ok(uploadStart >= 0 && scenarioBarStart > uploadStart);
assert.ok(scenarioSelect > scenarioBarStart && analyzeAction > scenarioSelect,
  "scenario selection must precede Analyze");
assert.equal(html.split('id="analyze"').length - 1, 1, "Analyze control must be unique");
assert.ok(!html.slice(uploadStart, scenarioBarStart).includes('id="analyze"'),
  "Analyze action must not appear ahead of scenario selection");

console.log("UX-01 regression: capture-first ordering, 4 core counters, on-demand protocol statistics, progressive disclosure, stable controls and bilingual accessibility passed.");
