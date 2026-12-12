import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const html = readFileSync("web/index.html", "utf8");

function extractFunction(startMarker, endMarker) {
  const start = html.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = html.indexOf(endMarker, start);
  assert.notEqual(end, -1, `missing function boundary: ${endMarker}`);
  return html.slice(start, end).trim();
}

const frameButtonsSource = extractFunction(
  "function communicationFrameButtons(",
  "\nfunction communicationState("
);
const rendererSource = extractFunction(
  "function renderSipDialogCorrelations(){",
  "\nfunction renderCommunication(){"
);

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function makeElement() {
  return {
    innerHTML: "",
    textContent: "",
    classList: {
      values: new Set(),
      add(value) { this.values.add(value); },
      remove(value) { this.values.delete(value); },
      contains(value) { return this.values.has(value); }
    }
  };
}

function renderWith(report, language = "en") {
  const elements = {
    sipDialogCorrelationPanel: makeElement(),
    sipDialogCorrelationSummary: makeElement(),
    sipDialogCorrelationEdges: makeElement(),
    sipDialogCorrelationSkipped: makeElement()
  };
  const jumps = [];
  const callbacks = [];

  elements.sipDialogCorrelationEdges.querySelectorAll = (selector) => {
    assert.equal(selector, "[data-comm-frame]");
    const buttons = [];
    const pattern = /<button\\b[^>]*data-comm-frame="(\\d+)"[^>]*data-comm-capture="(\\d+)"[^>]*>/g;
    let match;
    while ((match = pattern.exec(elements.sipDialogCorrelationEdges.innerHTML)) !== null) {
      const button = {
        dataset: {
          commFrame: match[1],
          commCapture: match[2]
        },
        addEventListener(eventName, callback) {
          assert.equal(eventName, "click");
          callbacks.push(callback);
        }
      };
      buttons.push(button);
    }
    return buttons;
  };

  const sandbox = {
    analysis: report ? { sip_dialog_correlations: report } : {},
    lang: language,
    $: (id) => {
      assert.ok(elements[id], `unexpected UI element requested: ${id}`);
      return elements[id];
    },
    esc: escapeHtml,
    t: (key) => `${language}:${key}`,
    communicationState: (state) => state || "unknown",
    jumpToCommunicationFrame: (capture, frame) => jumps.push([capture, frame]),
    Number,
    String,
    Object,
    Array,
    Set
  };

  const source = `${frameButtonsSource}\n${rendererSource}\nrenderSipDialogCorrelations;`;
  const render = vm.runInNewContext(source, sandbox);
  render();

  return { elements, jumps, callbacks, buttonsHtml: elements.sipDialogCorrelationEdges.innerHTML };
}

function makeSide(index, firstFrame, capturePoint) {
  return {
    observation_index: index,
    capture_point: capturePoint,
    capture_role: index === 0 ? "client" : "sbc",
    section_index: 0,
    interface_id: index + 1,
    local_dialog_state: "confirmed",
    initial_invite_frame: firstFrame,
    message_frames: [firstFrame + 1, firstFrame + 2],
    evidence_refs: [
      { frame: firstFrame + 2 },
      { frame: firstFrame + 3 },
      { frame: firstFrame + 4 }
    ],
    evidence_refs_count: 4,
    evidence_refs_observed: 4,
    dialog_message_count: 4,
    evidence_refs_truncated: false
  };
}

function makeEdge(respondingFingerprint, index = 0) {
  return {
    status: "candidate",
    confidence: "medium",
    rule_version: "D2.4.3-B2-A",
    identity_basis: {
      call_id_fingerprint: "0123456789abcdef0123456789abcdef",
      initiating_tag_fingerprint: "abcdef0123456789abcdef0123456789",
      responding_tag_fingerprint: respondingFingerprint,
      fork_branch_preserved: true
    },
    time_comparability: { status: "NOT_COMPARABLE" },
    left: makeSide(
      0,
      10 + index * 20,
      '<img src=x onerror="alert(1)">'
    ),
    right: makeSide(
      1,
      110 + index * 20,
      "SBC & media relay"
    )
  };
}

const report = {
  status: "candidate_edges_only",
  edge_count: 2,
  emitted_evidence_ref_count: 16,
  skipped_counts: { ambiguous_root: 1 },
  edges: [
    makeEdge("fork-response-tag-A", 0),
    makeEdge("fork-response-tag-B", 1)
  ]
};

const rendered = renderWith(report, "en");
const { sipDialogCorrelationPanel: panel, sipDialogCorrelationSummary: summary,
  sipDialogCorrelationEdges: root, sipDialogCorrelationSkipped: skipped } = rendered.elements;

assert.equal(panel.classList.contains("hidden"), false, "the Dialog panel should be visible");
assert.equal((root.innerHTML.match(/<article class="comm-box">/g) || []).length, 2,
  "two responding tags must render as two separate fork cards");
assert.equal((root.innerHTML.match(/en:sipDialogCorrelationFork/g) || []).length, 2,
  "each fork card should be marked as a preserved branch");
assert.ok(root.innerHTML.includes("NOT_COMPARABLE"), "cross-observation timing must remain non-comparable");
assert.ok(root.innerHTML.includes("0123456789abcdef"), "fingerprint prefix should be visible");
assert.ok(!root.innerHTML.includes('<img src=x onerror="alert(1)">'),
  "untrusted capture labels must not create HTML elements");
assert.ok(root.innerHTML.includes("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"),
  "untrusted capture labels must be HTML-escaped");
assert.ok(summary.innerHTML.includes("en:sipDialogCorrelationIdentity"));
assert.ok(skipped.textContent.includes("ambiguous_root: 1"));

const expectedFrames = [];
for (const [capture, start] of [[0, 10], [1, 110], [0, 30], [1, 130]]) {
  for (let frame = start; frame <= start + 4; frame += 1) expectedFrames.push([capture, frame]);
}
const actualButtons = [...root.innerHTML.matchAll(/data-comm-frame="(\\d+)" data-comm-capture="(\\d+)"/g)]
  .map((match) => [Number(match[2]), Number(match[1])]);
for (const expected of expectedFrames) {
  assert.ok(actualButtons.some(([capture, frame]) => capture === expected[0] && frame === expected[1]),
    `missing evidence-frame button for capture ${expected[0]} frame ${expected[1]}`);
}
assert.equal(rendered.callbacks.length, actualButtons.length,
  "every emitted frame button should have a click handler");
for (const callback of rendered.callbacks) callback();
assert.deepEqual(rendered.jumps, actualButtons,
  "clicking each button must navigate to its own capture/frame pair");

const truncatedReport = {
  ...report,
  edges: [{
    ...makeEdge("truncated-fork"),
    left: { ...makeSide(0, 51, "TAP"), evidence_refs_truncated: true }
  }]
};
const truncated = renderWith(truncatedReport, "zh");
assert.ok(truncated.elements.sipDialogCorrelationEdges.innerHTML.includes("zh:sipDialogCorrelationTruncated"),
  "truncated evidence warning must be visible in Chinese");
assert.ok(truncated.elements.sipDialogCorrelationSummary.innerHTML.includes("zh:sipDialogCorrelationIdentity"),
  "Chinese labels should be used for the summary");

const overflowReport = {
  ...report,
  edge_count: 101,
  edges: Array.from({ length: 101 }, (_, index) => makeEdge(`fork-${index}`, index))
};
const overflow = renderWith(overflowReport, "en");
assert.equal((overflow.elements.sipDialogCorrelationEdges.innerHTML.match(/<article class="comm-box">/g) || []).length, 100,
  "the operator UI must cap rendered cards at 100");
assert.ok(overflow.elements.sipDialogCorrelationSkipped.textContent.includes("UI shows the first 100 candidates"));

const empty = renderWith({ ...report, edge_count: 0, edges: [] }, "en");
assert.ok(empty.elements.sipDialogCorrelationEdges.innerHTML.includes("en:sipDialogCorrelationNone"),
  "empty candidate state should be rendered");
assert.equal(empty.elements.sipDialogCorrelationPanel.classList.contains("hidden"), false);

const absent = renderWith(null, "en");
assert.equal(absent.elements.sipDialogCorrelationPanel.classList.contains("hidden"), true,
  "the panel should stay hidden when no Dialog correlation report exists");
assert.equal(absent.elements.sipDialogCorrelationEdges.innerHTML, "");

console.log("SIP Dialog UI renderer regression: PASS");
