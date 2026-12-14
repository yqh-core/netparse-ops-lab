import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
const match = html.match(/function renderPerDialogMediaLifecycle\([\s\S]*?\n\}\n\nfunction renderCommunication\(/);
assert.ok(match, "per-Dialog media lifecycle renderer must remain before renderCommunication");
const source = match[0].replace(/\n\nfunction renderCommunication\($/, "");

function makeRenderer(language = "en") {
  const context = {
    lang: language,
    t: (key) => language + ":" + key,
    esc: (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[ch]),
    communicationFrameButtons: (frames, captureIndex) =>
      (frames || []).filter((frame) => Number.isInteger(Number(frame)) && Number(frame) > 0)
        .map((frame) => '<button data-comm-frame="' + Number(frame) +
          '" data-comm-capture="' + Number(captureIndex) + '">#' + Number(frame) + "</button>")
        .join(""),
  };
  vm.runInNewContext(source + "\nthis.renderPerDialogMediaLifecycle = renderPerDialogMediaLifecycle;", context);
  return context.renderPerDialogMediaLifecycle;
}

const render = makeRenderer("en");
function dialog(overrides = {}) {
  return {
    source_call_index: 0,
    source_dialog_index: 1,
    association_status: "DERIVED",
    contract_count: 2,
    event_count: 2,
    limitations: [],
    rtp_stop_assessments: [{
      status: "not_assessed",
      candidate: false,
      reason_codes: ["expected_media_policy_not_configured"],
      media_type: "audio",
      media_index: 0,
      last_rtp_frame: 44,
    }],
    events: [
      {
        event_type: "media_contract_activated",
        contract_state: "negotiated_active",
        media_index: 0,
        media_type: "audio",
        frame: 12,
        effective_from: 123.25,
        time_basis: "capture_timestamp",
        evidence_status: "OBSERVED",
        evidence_refs: [{ frame: 10 }, { frame: 12 }],
      },
      {
        event_type: "media_contract_released",
        contract_state: "negotiated_active",
        media_index: 0,
        media_type: "audio",
        frame: 27,
        time_basis: "frame_evidence_only",
        evidence_status: "OBSERVED",
        evidence_refs: [{ frame: 27 }],
      },
    ],
    ...overrides,
  };
}

{
  const lifecycle = { dialogs: [dialog()] };
  const htmlOut = render(lifecycle, 0, 1, 3);
  assert.match(htmlOut, /en:commMediaLifecycle/);
  assert.match(htmlOut, /en:commMediaLifecycleDerived/);
  assert.match(htmlOut, /en:commMediaLifecycleActivated/);
  assert.match(htmlOut, /en:commMediaLifecycleReleased/);
  assert.match(htmlOut, /audio/);
  assert.match(htmlOut, /m-line #0/);
  assert.match(htmlOut, /en:commMediaLifecycleEffective/);
  assert.match(htmlOut, /en:commMediaLifecycleFrameOrder/);
  assert.match(htmlOut, /data-comm-frame="12"/);
  assert.match(htmlOut, /data-comm-frame="10"/);
  assert.match(htmlOut, /data-comm-capture="3"/);
  assert.match(htmlOut, /en:commMediaLifecycleCaveat/);
  assert.match(htmlOut, /en:rtpStopTitle/);
  assert.match(htmlOut, /en:rtpStopNotAssessed/);
  assert.match(htmlOut, /en:rtpStopMissingPolicy/);
  assert.match(htmlOut, /en:rtpStopLastPacket/);
  assert.match(htmlOut, /data-comm-frame="44"/);
  assert.match(htmlOut, /en:rtpStopCaveat/);
}

{
  const zhRender = makeRenderer("zh");
  const htmlOut = zhRender({ dialogs: [dialog({ association_status: "CANDIDATE" })] }, 0, 1, 0);
  assert.match(htmlOut, /zh:commMediaLifecycleCandidate/);
  assert.match(htmlOut, /zh:commMediaLifecycleActivated/);
  assert.match(htmlOut, /zh:commMediaLifecycleCaveat/);
  assert.match(htmlOut, /zh:rtpStopTitle/);
  assert.match(htmlOut, /zh:rtpStopNotAssessed/);
  assert.match(htmlOut, /zh:rtpStopMissingPolicy/);
  assert.match(htmlOut, /zh:rtpStopLastPacket/);
  assert.match(htmlOut, /zh:rtpStopCaveat/);
}

{
  const htmlOut = render({ dialogs: [dialog({ association_status: "UNKNOWN" })] }, 0, 1, 0);
  assert.match(htmlOut, /en:commMediaLifecycleUnknown/);
  assert.match(htmlOut, /class="status info"/);
}

{
  const unmatched = render({ dialogs: [dialog()] }, 4, 1, 0);
  assert.equal(unmatched, "");
  const ambiguous = render({ dialogs: [dialog(), dialog()] }, 0, 1, 0);
  assert.equal(ambiguous, "");
}

{
  const hostile = dialog({
    events: [{
      event_type: "media_contract_unresolved",
      contract_state: "unresolved",
      media_index: 0,
      media_type: '<svg onload="alert(1)">',
      frame: 9,
      time_basis: "frame_evidence_only",
      evidence_status: "INCOMPLETE",
      evidence_refs: [],
    }],
  });
  const htmlOut = render({ dialogs: [hostile] }, 0, 1, 0);
  assert.ok(!htmlOut.includes('<svg onload='));
  assert.match(htmlOut, /&lt;svg onload=/);
}

{
  const many = dialog({
    event_count: 55,
    rtp_stop_assessments: [],
    events: Array.from({ length: 55 }, (_, index) => ({
      event_type: "media_contract_changed",
      contract_state: "negotiated_active",
      media_index: 0,
      media_type: "audio",
      frame: index + 1,
      time_basis: "frame_evidence_only",
      evidence_status: "OBSERVED",
      evidence_refs: [{ frame: index + 1 }],
    })),
  });
  const htmlOut = render({ dialogs: [many] }, 0, 1, 0);
  assert.equal((htmlOut.match(/class="comm-event"/g) || []).length, 50);
  assert.match(htmlOut, /en:commMediaLifecycleLimit/);
}

console.log("Communication media lifecycle UI regression: exact Dialog locator, bilingual labels, frame navigation, timestamp caveat, ambiguity, XSS escaping and 50-event limit passed.");
