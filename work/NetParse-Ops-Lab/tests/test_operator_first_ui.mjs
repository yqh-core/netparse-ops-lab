import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");

// Ordinary operators get one visible sequence: load → choose optional focus → analyze.
assert.match(html, /class="usage-steps"/);
for (const key of ["stepUpload", "stepScenario", "stepAnalyze"]) {
  assert.ok(html.includes(`data-i18n="${key}"`), `missing step label: ${key}`);
}
const uploadStart = html.indexOf('<section class="panel upload"');
const scenarioStart = html.indexOf('<div class="scenario-bar"');
const scenarioSelect = html.indexOf('id="scenario"', scenarioStart);
const analyzeButton = html.indexOf('id="analyze"', scenarioStart);
assert.ok(uploadStart >= 0 && scenarioStart > uploadStart, "scenario focus follows capture import");
assert.ok(scenarioSelect > scenarioStart && analyzeButton > scenarioSelect,
  "analyze action must follow the optional scenario selector");
assert.ok(!html.slice(uploadStart, scenarioStart).includes('id="analyze"'),
  "analyze action must not appear before the scenario selector");

// TCP mode remains visible; only experimental cross-observation options are collapsed.
assert.match(html, /<div class="mode-control tcp-mode-control">/);
const disclosureStart = html.indexOf('<details class="advanced-associations">');
const disclosureEnd = html.indexOf("</details>", disclosureStart);
assert.ok(disclosureStart >= 0 && disclosureEnd > disclosureStart, "advanced associations use native details");
const disclosure = html.slice(disclosureStart, disclosureEnd);
assert.ok(!/\bopen\b/.test(disclosure), "advanced associations are closed by default");
for (const id of ["includeSipCorrelations", "includeSipDialogCorrelations", "includeRtcpCorrelations"]) {
  assert.ok(disclosure.includes(`id="${id}"`), `${id} remains available in advanced settings`);
  assert.equal(html.split(`id="${id}"`).length - 1, 1, `${id} retains one DOM identity`);
}
assert.ok(!disclosure.includes('id="tcpMode"'), "TCP mode is not hidden with experimental options");
assert.ok(html.includes('value="full" data-i18n="tcpModeFull"'), "full TCP mode remains the default option");

// Accessible selected-file status and help text association.
assert.ok(html.includes('aria-describedby="uploadHelp"'));
assert.ok(html.includes('id="selectedCount" aria-live="polite" aria-atomic="true"'));
assert.ok(html.includes("button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible"));

// Capture evidence quality precedes aggregate totals.
const resultStart = html.indexOf('<section id="results"');
const qualityIndex = html.indexOf('id="captureQualityPanel"', resultStart);
const metricsIndex = html.indexOf('<div class="metrics">', resultStart);
assert.ok(resultStart >= 0 && qualityIndex > resultStart && metricsIndex > qualityIndex);

// Four core counters; specialist counters are preserved behind a closed disclosure.
const renderStart = html.indexOf("function renderCommunication()");
const renderEnd = html.indexOf("function renderCommunication(" , renderStart + 10);
const renderSource = html.slice(renderStart, renderEnd > renderStart ? renderEnd : renderStart + 18000);
assert.match(renderSource, /const coreMetrics=\[\[t\('commRegister'\)/);
assert.match(renderSource, /\[t\('commCalls'\)/);
assert.match(renderSource, /\[t\('commRtp'\)/);
assert.match(renderSource, /\[t\('commDiameter'\)/);
assert.match(renderSource, /const moreMetrics=\[/);
for (const key of ["commSip", "commSipTcp", "commSipTcpIncomplete", "commSdp", "commRtpUnlinked", "commRtcp", "commSctp"]) {
  assert.ok(renderSource.includes(key), `advanced count ${key} remains available`);
}
assert.match(renderSource, /<details class="comm-more-stats">/);

// Existing controls remain unique and bilingual.
for (const id of ["file", "sample", "tcpMode", "scenario", "analyze", "export", "selectedCount", "packetList", "detail"]) {
  assert.equal(html.split(`id="${id}"`).length - 1, 1, `${id} remains unique`);
}
for (const label of [
  "排查场景（可选）", "Troubleshooting focus (optional)",
  "高级关联（实验）", "Advanced correlations (experimental)",
  "更多协议统计", "More protocol statistics"
]) assert.ok(html.includes(label), `missing bilingual copy: ${label}`);

// Empty states are actionable: clear packet filters and restore all communication Findings.
assert.match(html, /function renderPacketEmpty\(root,query,filter\)/);
assert.match(html, /data-clear-packet-filters/);
assert.match(html, /renderPacketEmpty\(root,query,filter\)/);
assert.match(html, /data-clear-comm-filter/);
assert.match(html, /communicationScenarioFilter.*value='all'.*renderCommunication\(\)/);
for (const label of [
  '清除筛选', 'Clear filters',
  '清除诊断筛选', 'Clear finding filter',
  '当前筛选条件没有匹配报文', 'No packets match these filters'
]) assert.ok(html.includes(label), "missing actionable empty-state copy: " + label);

// 360px-class viewports stack packet filters and keep pagination/file controls readable.
assert.match(html, /@media\(max-width:420px\)\{[\s\S]*?\.filters\{flex-direction:column\}/);
assert.match(html, /\.filters input,\.filters select\{width:100%;min-width:0\}/);
assert.match(html, /\.packet-pager-actions \.btn\{flex:1\}/);

// Call-group search is operator-first and privacy-safe: frame range, SIP methods and lifecycle state only.
assert.ok(html.includes('id="communicationCallToolbar"'), "call finder toolbar must be present");
assert.match(html, /id="communicationCallSearch" class="control" type="search"/);
assert.match(html, /id="communicationCallSearch"[^>]*aria-describedby="communicationCallSearchHelp"/);
const callMatcherSource = html.match(/function communicationCallMatchesSearch\(call,query\)\{[\s\S]*?\n\}/);
assert.ok(callMatcherSource, "call group matcher must be independently testable");
const callMatcherContext = {
  communicationState: (state) => state === "release_pending" ? "Release pending" : String(state ?? "unknown")
};
vm.runInNewContext(callMatcherSource[0] + "\nthis.matchCall = communicationCallMatchesSearch;", callMatcherContext);
const sampleCall = {
  first_frame: 100, last_frame: 120, request_methods: ["INVITE", "BYE"],
  state: "release_pending", dialog_count: 2, sdp_revision_count: 3,
  call_id: "private-call-id", sip_uri: "sip:private@example.invalid",
  initiating_tag: "private-tag", responding_tag: "private-tag-2"
};
assert.equal(callMatcherContext.matchCall(sampleCall, "110"), true, "numeric frame inside the call range must match");
assert.equal(callMatcherContext.matchCall(sampleCall, "invite"), true, "SIP methods must match case-insensitively");
assert.equal(callMatcherContext.matchCall(sampleCall, "release pending"), true, "localized lifecycle state must be searchable");
assert.equal(callMatcherContext.matchCall(sampleCall, "PRIVATE-CALL-ID"), false, "Call-ID must not be searched");
assert.equal(callMatcherContext.matchCall(sampleCall, "private@example.invalid"), false, "SIP URI must not be searched");
assert.equal(callMatcherContext.matchCall(sampleCall, "private-tag"), false, "Dialog tags must not be searched");
assert.equal(callMatcherContext.matchCall(sampleCall, "no-such-method"), false, "unmatched queries must be rejected");
assert.ok(html.includes("commCallSearchLabel") && html.includes("commCallSearchPlaceholder"));
assert.ok(html.includes("commCallSearchHelp") && html.includes("commCallSearchClear"));
 
// SCTP reassembly and Diameter application-message findings are separate operator filters.
assert.match(html, /<option value="transport" data-i18n="commTransportScenario">/);
assert.match(html, /commTransportScenario:'承载与重组'/);
assert.match(html, /commTransportScenario:'Transport & reassembly'/);
assert.match(html, /scenario==='transport'[\s\S]*?IMS_SCTP_DATA_[\s\S]*?IMS_CALL_SIP_TCP_/);
assert.match(html, /IMS_DIAMETER_MESSAGE_[\s\S]*?Diameter 消息结构未能完整解析/);
assert.match(html, /SCTP 承载数据分片未能完整重组/);
assert.match(html, /SCTP transport data could not be fully reassembled/);
assert.match(html, /Diameter message structure could not be fully decoded/);
assert.ok(html.includes("Array.isArray(kb.protocols)&&kb.protocols.length"), "Finding cards must expose the knowledge rule protocol layer");
assert.ok(html.includes("(scenario==='diameter'&&code.indexOf('IMS_DIAMETER')===0)"), "Diameter filter must remain application-layer only");
const callSearchFunction = html.match(/function communicationCallMatchesSearch\(call,query\)\{([\s\S]*?)\n\}/);
assert.ok(callSearchFunction, "call search must have a dedicated matcher");
assert.match(callSearchFunction[1], /first_frame/);
assert.match(callSearchFunction[1], /last_frame/);
assert.match(callSearchFunction[1], /request_methods/);
assert.match(callSearchFunction[1], /communicationState/);
assert.match(callSearchFunction[1], /withinFrameRange/);
assert.doesNotMatch(callSearchFunction[1], /call_id|callid|sip_uri|from_uri|to_uri|initiating_tag|responding_tag/i,
  "call finder must not index or expose private signaling identities");
assert.match(html, /callEntries=calls\.map[\s\S]*?filter\(function\(entry\)\{return communicationCallMatchesSearch/);
assert.match(html, /callEntries\.slice\(0,50\)/, "filtering must happen before the 50-row display cap so later calls remain findable");
assert.match(html, /commCallSearchNoMatches/);
assert.match(html, /communicationCallSearchClear.*addEventListener\('click'/);
assert.match(html, /communicationCallSearchTimer=setTimeout\(\(\)=>\{communicationCallSearchTimer=null;renderCommunication\(\);\},120\)/, "call search re-render is debounced to keep typing responsive");
assert.match(html, /communicationCallSearchCount.*aria-live="polite"|id="communicationCallSearchCount" class="field-meta" aria-live="polite"/);
assert.match(html, /function showReport\(data\)[\s\S]*?\$\('communicationCallSearch'\)\.value='';/, "a new analysis must not inherit a previous call search");
assert.match(html, /\.comm-call-toolbar/);
assert.match(html, /\.comm-call-toolbar label,\.comm-call-toolbar input\{flex-basis:100%\}/);

// Per-Dialog operator summary keeps the call list scannable; protocol details are revealed on demand.
assert.ok(html.includes('class="comm-dialog"'), "per-Dialog details use a native disclosure");
assert.match(html, /const dialogSummary='<summary>/);
assert.match(html, /const dialogStateClass=/);
assert.match(html, /Number\(dialog\.message_count\|\|0\)/);
assert.match(html, /non2xxAckHtml\+prackEvents\+mediaLifecycleHtml/);
assert.match(html, /return '<details class="comm-dialog">/);
assert.ok(!html.includes('<details class="comm-dialog" open'), "per-Dialog disclosures are collapsed by default");
assert.match(html, /\.comm-dialog>summary\{cursor:pointer/);
assert.ok(html.includes("esc(lang==='zh'?'通话组':'Call group')"), "call group title is bilingual");

// The selector filters diagnostic Findings only; its label must not imply that all timelines are filtered.
assert.match(html, /for="communicationScenarioFilter" data-i18n="commFindingFilter"/);
for (const label of ["诊断线索筛选", "Finding filter", "全部诊断线索", "All findings"]) {
  assert.ok(html.includes(label), `missing diagnostic-filter scope copy: ${label}`);
}
for (const key of ["commEarlyMedia", "commOffer", "commAnswer"]) {
  assert.ok(html.includes(key), `missing bilingual per-Dialog label: ${key}`);
}

// The custom file chooser remains keyboard reachable and exposes visible focus.
const fileInputRule = html.match(/\.filebtn input\{([^}]*)\}/);
assert.ok(fileInputRule, "file input must have a dedicated visual-hiding rule");
assert.ok(!/display\s*:\s*none/.test(fileInputRule[1]),
  "file input must not be display:none because that removes it from keyboard navigation");
for (const declaration of [
  "position:absolute", "width:1px", "height:1px", "clip:rect(0,0,0,0)", "clip-path:inset(50%)"
]) assert.ok(fileInputRule[1].includes(declaration), `file input visual hiding must preserve focusability: ${declaration}`);
assert.match(html, /\.filebtn\{position:relative\}/);
assert.match(html, /\.filebtn:focus-within\{outline:3px solid #7998f0;outline-offset:2px\}/,
  "keyboard focus on the native file input must be visible on its label");
const chooserLabelStart = html.indexOf('<label class="filebtn primary">');
const chooserInputIndex = html.indexOf('<input id="file" type="file"', chooserLabelStart);
const chooserLabelEnd = html.indexOf("</label>", chooserLabelStart);
assert.ok(chooserLabelStart >= 0 && chooserInputIndex > chooserLabelStart && chooserInputIndex < chooserLabelEnd,
  "the native file input remains inside its accessible wrapping label");
assert.ok(html.slice(chooserInputIndex, chooserLabelEnd).includes('aria-describedby="uploadHelp"'),
  "the input remains associated with upload help text");

// TCP session cards are paged in bounded batches without copying all session objects.
assert.match(html, /const PACKET_PAGE_SIZE=200, SESSION_PAGE_SIZE=50/);
assert.match(html, /sessionPage=0, lastAnalyzedTcpMode/);
assert.match(html, /const pageCount=Math\.max\(1,Math\.ceil\(total\/SESSION_PAGE_SIZE\)\)/);
assert.match(html, /const pageSessions=\[\];let cursor=0/);
assert.match(html, /pageSessions\.push\(\{session:sessions\[i-cursor\]/);
assert.match(html, /<nav class="session-pager"/);
assert.match(html, /data-session-page="prev"/);
assert.match(html, /data-session-page="next"/);
assert.match(html, /aria-live="polite"/);
assert.match(html, /sessionPage=0;if\(analysis\)renderSessions\(\)/, "scenario changes reset session pagination");
assert.match(html, /sessionPage=0;analysis=wrapReport\(data\)/, "new reports reset session pagination");
assert.match(html, /\.session-pager \.field-meta\{order:-1;flex-basis:100%\}/, "session pagination remains readable on narrow screens");

console.log("UX-01/02 regression: operator sequence, capture accessibility, filter recovery, responsive layout and bounded TCP session pagination passed.");
