import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
const match = html.match(/function renderSipDialogCorrelations\(\)\s*\{[\s\S]*?\n\}\n\nfunction renderCommunication\(/);
assert.ok(match, "renderSipDialogCorrelations must remain present before renderCommunication");
const source = match[0].replace(/\n\nfunction renderCommunication\($/, "");

function makeHarness(report, language = "en") {
  const elements = new Map();
  const get = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        innerHTML: "",
        textContent: "",
        classList: { add() {}, remove() {} },
        querySelectorAll(selector) {
          assert.equal(selector, "[data-comm-frame]");
          const buttons = [];
          const pattern = /<button[^>]*data-comm-frame="(\d+)"[^>]*data-comm-capture="(\d+)"[^>]*>/g;
          for (const item of this.innerHTML.matchAll(pattern)) {
            buttons.push({
              dataset: { commFrame: item[1], commCapture: item[2] },
              addEventListener(event, callback) {
                assert.equal(event, "click");
                this.click = callback;
              },
            });
          }
          this.buttons = buttons;
          return buttons;
        },
      });
    }
    return elements.get(id);
  };
  const navigations = [];
  const context = {
    analysis: { sip_dialog_correlations: report },
    lang: language,
    $: get,
    t: (key) => language + ":" + key,
    esc: (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[ch]),
    communicationState: (state) => "state:" + String(state ?? "—"),
    communicationFrameButtons: (frames, captureIndex) =>
      (frames || []).filter((frame) => Number.isInteger(Number(frame)) && Number(frame) > 0)
        .map((frame) => '<button data-comm-frame="' + Number(frame) +
          '" data-comm-capture="' + Number(captureIndex) + '">#' + Number(frame) + "</button>")
        .join(""),
    jumpToCommunicationFrame: (captureIndex, frame) => navigations.push([captureIndex, frame]),
  };
  vm.runInNewContext(source + "\nthis.renderSipDialogCorrelations = renderSipDialogCorrelations;", context);
  context.renderSipDialogCorrelations();
  return { elements, navigations };
}

function edge(overrides = {}) {
  return {
    status: "candidate",
    confidence: "medium",
    rule_version: "sip-dialog-correlation.v1",
    identity_basis: {
      call_id_fingerprint: "call-fingerprint-123456789",
      initiating_tag_fingerprint: "initiator-fingerprint",
      responding_tag_fingerprint: "responder-fingerprint",
      fork_branch_preserved: true,
    },
    time_comparability: { status: "NOT_COMPARABLE" },
    left: {
      capture_point: "Client TAP",
      capture_role: "client",
      section_index: 0,
      interface_id: 1,
      local_dialog_state: "ringing_observed",
      dialog_message_count: 3,
      initial_invite_frame: 10,
      message_frames: [10, 11, 12],
      evidence_refs: [{ frame: 10 }, { frame: 11 }, { frame: 12 }],
      evidence_refs_count: 3,
      evidence_refs_observed: 3,
      observation_index: 0,
    },
    right: {
      capture_point: "SBC TAP",
      capture_role: "network",
      section_index: 0,
      interface_id: 2,
      local_dialog_state: "ringing_observed",
      dialog_message_count: 3,
      initial_invite_frame: 20,
      message_frames: [20, 21, 22],
      evidence_refs: [{ frame: 20 }, { frame: 21 }, { frame: 22 }],
      evidence_refs_count: 3,
      evidence_refs_observed: 3,
      observation_index: 1,
    },
    ...overrides,
  };
}

{
  const report = {
    status: "candidate_edges_only",
    edge_count: 1,
    emitted_evidence_ref_count: 6,
    edges: [edge()],
    skipped_counts: {},
  };
  const { elements, navigations } = makeHarness(report);
  const rendered = elements.get("sipDialogCorrelationEdges").innerHTML;
  assert.match(rendered, /Client TAP/);
  assert.match(rendered, /SBC TAP/);
  assert.match(rendered, /en:sipDialogCorrelationFork/);
  assert.match(rendered, /NOT_COMPARABLE/);
  for (const frame of [10, 11, 12, 20, 21, 22]) assert.match(rendered, new RegExp('data-comm-frame="' + frame + '"'));
  const buttons = elements.get("sipDialogCorrelationEdges").buttons;
  assert.equal(buttons.length, 6, "both initial INVITE and contributing frames should be navigable");
  for (const button of buttons) button.click();
  assert.deepEqual(navigations, [[0, 10], [0, 11], [0, 12], [1, 20], [1, 21], [1, 22]]);
}

{
  const hostile = edge({
    left: {
      ...edge().left,
      capture_point: '<img src=x onerror="alert(1)">',
      evidence_refs_truncated: true,
    },
    identity_basis: {
      ...edge().identity_basis,
      call_id_fingerprint: '<svg onload="alert(1)">',
    },
  });
  const { elements } = makeHarness({
    status: "candidate_edges_only", edge_count: 1,
    emitted_evidence_ref_count: 6, edges: [hostile], skipped_counts: {},
  });
  const rendered = elements.get("sipDialogCorrelationEdges").innerHTML;
  assert.ok(!rendered.includes('<img src=x'));
  assert.ok(!rendered.includes('<svg onload='));
  assert.match(rendered, /&lt;img/);
  assert.match(rendered, /&lt;svg/);
  assert.match(rendered, /evidence preview is truncated|sipDialogCorrelationTruncated/);
}

{
  const { elements } = makeHarness({
    status: "candidate_edges_only", edge_count: 0,
    emitted_evidence_ref_count: 0, edges: [], skipped_counts: {},
  });
  assert.match(elements.get("sipDialogCorrelationEdges").innerHTML, /en:sipDialogCorrelationNone/);
}

{
  const edges = Array.from({ length: 101 }, (_, index) => ({
    ...edge(),
    left: { ...edge().left, capture_point: "Client " + index },
  }));
  const { elements } = makeHarness({
    status: "candidate_edges_only", edge_count: 101,
    emitted_evidence_ref_count: 606, edges, skipped_counts: {},
  }, "zh");
  const rendered = elements.get("sipDialogCorrelationEdges").innerHTML;
  assert.equal((rendered.match(/<article class="comm-box">/g) || []).length, 100);
  assert.match(elements.get("sipDialogCorrelationSkipped").textContent, /界面仅展示前 100 条候选/);
  assert.match(elements.get("sipDialogCorrelationSummary").innerHTML, /zh:sipDialogCorrelationIdentity/);
}

console.log("SIP Dialog UI regression: non-empty rendering, fork, evidence navigation, escaping, truncation, empty state, bilingual and 100-edge limit passed.");
