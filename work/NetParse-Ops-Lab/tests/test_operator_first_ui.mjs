import assert from "node:assert/strict";
import fs from "node:fs";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
const openTag = '<details class="advanced-options">';
const start = html.indexOf(openTag);
const close = html.indexOf("</details>", start);
assert.ok(start >= 0 && close > start, "advanced settings must use a native disclosure element");
const advanced = html.slice(start, close);
assert.equal(openTag, html.slice(start, start + openTag.length),
  "advanced settings must not be opened by default");

for (const id of [
  "tcpMode",
  "includeSipCorrelations",
  "includeSipDialogCorrelations",
  "includeRtcpCorrelations",
]) {
  assert.ok(advanced.includes(`id="${id}"`), `${id} must remain discoverable inside advanced settings`);
  assert.equal(html.split(`id="${id}"`).length - 1, 1,
    `${id} must keep a single stable DOM identity`);
}

for (const expected of [
  'data-i18n="advancedOptionsTitle"',
  'data-i18n="advancedOptionsHelp"',
  "advancedOptionsTitle:'高级分析选项（可选）'",
  "advancedOptionsTitle:'Advanced analysis options (optional)'",
  "scenarioLabel:'排查重点（可选）'",
  "scenarioLabel:'Troubleshooting focus (optional)'",
  'id="scenario" aria-describedby="scenarioDesc"',
  'id="selectedCount" aria-live="polite" aria-atomic="true"',
  'id="file" type="file" multiple accept=".pcap,.pcapng,.cap,application/octet-stream" aria-describedby="uploadHelp"',
  "button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible",
  ".comm-event{font-size:12px",
  ".comm-finding p{font-size:12px",
  ".quality-note{font-size:11px",
  "@media(max-width:680px){",
]) assert.ok(html.includes(expected), `missing operator-first UX contract: ${expected}`);

const mobileStyle = html.slice(html.indexOf("@media(max-width:680px){"));
assert.ok(mobileStyle.includes(".advanced-options"),
  "advanced controls must remain usable on narrow screens");

const resultsStart = html.indexOf('<section id="results"');
const qualityPosition = html.indexOf('id="captureQualityPanel"', resultsStart);
const globalMetricsPosition = html.indexOf('<div class="metrics">', resultsStart);
assert.ok(resultsStart >= 0 && qualityPosition > resultsStart && qualityPosition < globalMetricsPosition,
  "capture quality and evidence coverage must appear before aggregate counters");

for (const expected of [
  "commMoreStats:'更多协议统计（按需展开）'",
  "commMoreStats:'More protocol statistics (expand as needed)'",
  "const coreMetrics=[[t('commRegister')",
  "[t('commCalls'),cl.call_id_group_count||0]",
  "[t('commRtp'),m.rtp_confirmed_by_sdp_packets||0]",
  "[t('commDiameter'),d.message_count||0]]",
  "const advancedMetrics=[[t('commSip')",
  "[t('commSctp'),st.packet_count||0]]",
  '<details class="comm-advanced-stats">',
  "t('commMoreStats')",
]) assert.ok(html.includes(expected), `missing first-screen information hierarchy: ${expected}`);

const summaryRenderer = html.slice(html.indexOf("function renderCommunication(){"), html.indexOf("findingsRoot.innerHTML="));
assert.ok(summaryRenderer.includes("coreMetrics.length") === false,
  "summary should remain a fixed four-core-metric presentation");
assert.ok(summaryRenderer.includes("metricCards(coreMetrics)") && summaryRenderer.includes("metricCards(advancedMetrics)"),
  "core and advanced protocol statistics must use the same localized rendering path");

console.log("Operator-first UI regression: progressive disclosure, stable IDs, bilingual/accessibility support, capture-quality-first ordering and four-metric summary passed.");
