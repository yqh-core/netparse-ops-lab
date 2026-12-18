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

const unmatchedMatch = html.match(/function renderUnmatchedMediaContracts\([\s\S]*?\n\}\nfunction renderSipDialogCorrelations\(/);
assert.ok(unmatchedMatch, "unmatched media contract renderer must remain before renderCommunication");
const unmatchedSource = unmatchedMatch[0].replace(/\nfunction renderSipDialogCorrelations\($/, "");
function makeUnmatchedRenderer(language = "en") {
  const context = {
    lang: language,
    t: (key) => language + ":" + key,
    esc: (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[ch]),
    communicationFrameButtons: (frames, captureIndex) => (frames || []).map((frame) => '<button data-comm-frame="' + Number(frame) + '" data-comm-capture="' + Number(captureIndex) + '">#' + Number(frame) + "</button>").join(""),
  };
  vm.runInNewContext(unmatchedSource + "\nthis.renderUnmatchedMediaContracts = renderUnmatchedMediaContracts;", context);
  return context.renderUnmatchedMediaContracts;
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


{
  const d = candidateDialog({
    transport_finding_projection: {
      status: "complete",
      eligible_count: 14,
      returned_count: 14,
      global_limit: 4000,
    },
  });
  const findings = Array.from({ length: 14 }, (_, index) => {
    const item = normalizedFinding(d.dialog_ref);
    item.finding_id = String(index + 1).padStart(24, "0");
    return item;
  });
  const output = render({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: findings,
  }, 0, 1, 0);
  assert.match(output, /12 \/ 14 \/ 14/);
  assert.ok(!output.includes("en:rtpStopFindingProjectionTruncated"));
}


{
  const summaryMatch = html.match(/function renderRtpStopFindingProjectionSummary\([\s\S]*?\n}\n/);
  assert.ok(summaryMatch, "lifecycle projection summary helper must remain independently testable");
  function makeSummaryRenderer(language = "en") {
    const context = {
      lang: language,
      t: (key) => language + ":" + key,
      esc: (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
      })[ch]),
    };
    vm.runInNewContext(summaryMatch[0] + "\nthis.renderRtpStopFindingProjectionSummary = renderRtpStopFindingProjectionSummary;", context);
    return context.renderRtpStopFindingProjectionSummary;
  }
  const lifecycle = {
    transport_finding_projection: {
      status: "truncated",
      eligible_count: 0,
      eligible_count_is_lower_bound: true,
      inspected_dialog_count: 2000,
      input_dialog_count: 2001,
    },
  };
  assert.match(makeSummaryRenderer("en")(lifecycle), /en:rtpStopFindingDialogLimit 2000 \/ 2001 en:rtpStopFindingDialogLimitSuffix/);
  assert.match(makeSummaryRenderer("zh")(lifecycle), /zh:rtpStopFindingDialogLimit 2000 \/ 2001 zh:rtpStopFindingDialogLimitSuffix/);
  assert.equal(makeSummaryRenderer("en")({ transport_finding_projection: { eligible_count_is_lower_bound: false } }), "");
}

console.log("Communication media lifecycle UI regression: exact Dialog locator, bilingual labels, frame navigation, timestamp caveat, ambiguity, XSS escaping and 50-event limit passed.");


function normalizedFinding(dialogRef, captureId = "capture-test", sectionIndex = 0, interfaceId = 1) {
  return {
    schema_version: "transport-finding.v1",
    layer: "L5",
    finding_id: "a".repeat(24),
    rule_id: "RTP_STOP_CANDIDATE",
    protocol: "RTP",
    category: "media_activity",
    technical_alert: "warning",
    business_severity: "UNKNOWN",
    confidence: "LOW",
    evidence_kind: "DERIVED",
    relation_status: "candidate",
    scope: {
      capture_id: captureId,
      section_index: sectionIndex,
      interface_id: interfaceId,
      dialog_ref: dialogRef,
      media_section_ref: "media-section-" + "3".repeat(24),
    },
    evidence_refs: [{
      type: "frame",
      frame: 50,
      capture_id: captureId,
      section_index: sectionIndex,
      interface_id: interfaceId,
    }],
    facts: {
      status: "candidate",
      dialog_ref: dialogRef,
      contract_ref: "media-contract-" + "2".repeat(24),
      media_section_ref: "media-section-" + "3".repeat(24),
      media_index: 0,
      quiet_interval_ms: 3000,
      max_silence_ms: 2000,
    },
  };
}

function candidateDialog(overrides = {}) {
  return dialog({
    dialog_ref: "dialog-" + "1".repeat(24),
    rtp_stop_assessments: [{
      status: "candidate",
      candidate: true,
      evidence_kind: "DERIVED",
      contract_ref: "media-contract-" + "2".repeat(24),
      media_section_ref: "media-section-" + "3".repeat(24),
      media_type: "audio",
      media_index: 0,
      last_rtp_frame: 50,
    }],
    ...overrides,
  });
}

{
  const d = candidateDialog();
  const finding = normalizedFinding(d.dialog_ref);
  const lifecycle = {
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [finding],
  };
  const output = render(lifecycle, 0, 1, 2);
  assert.match(output, /en:rtpStopFindingTitle/);
  assert.match(output, /en:rtpStopCandidate/);
  assert.match(output, /en:rtpStopFindingConfidence/);
  assert.match(output, /en:rtpStopFindingBusinessImpact/);
  assert.match(output, /en:rtpStopQuietInterval/);
  assert.match(output, /3000 ms/);
  assert.match(output, /2000 ms/);
  assert.match(output, /data-comm-frame="50"/);
  assert.match(output, /data-comm-capture="2"/);
  assert.match(output, /en:rtpStopCandidateCaveat/);
}

{
  const d = candidateDialog();
  const lifecycle = {
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [normalizedFinding(d.dialog_ref)],
  };
  const zhRender = makeRenderer("zh");
  const output = zhRender(lifecycle, 0, 1, 0);
  assert.match(output, /zh:rtpStopFindingTitle/);
  assert.match(output, /zh:rtpStopCandidate/);
  assert.match(output, /zh:rtpStopFindingConfidence/);
  assert.match(output, /zh:rtpStopFindingBusinessImpact/);
  assert.match(output, /zh:rtpStopQuietInterval/);
  assert.match(output, /zh:rtpStopCandidateCaveat/);
  assert.match(output, /data-comm-frame="50"/);
}

{
  const d = candidateDialog();
  const good = normalizedFinding(d.dialog_ref);
  const wrongDialog = normalizedFinding("dialog-" + "9".repeat(24));
  const wrongScope = normalizedFinding(d.dialog_ref, "different-capture");
  const wrongMedia = normalizedFinding(d.dialog_ref);
  wrongMedia.scope.media_section_ref = "media-section-" + "8".repeat(24);
  const lifecycle = {
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [wrongDialog, wrongScope, wrongMedia],
  };
  const output = render(lifecycle, 0, 1, 0);
  assert.ok(!output.includes("rtpStopFindingTitle"));
  assert.ok(!output.includes("rtpStopFindingConfidence"));
  // The legacy assessment panel may still link its last observed packet; the
  // normalized Finding card must remain absent for mismatched opaque identity.

  const noCandidate = candidateDialog({
    rtp_stop_assessments: [{
      status: "not_assessed",
      candidate: false,
      evidence_kind: "UNKNOWN",
      contract_ref: "media-contract-" + "2".repeat(24),
      media_section_ref: "media-section-" + "3".repeat(24),
      media_index: 0,
    }],
  });
  const notCandidateOutput = render({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [noCandidate],
    transport_findings: [good],
  }, 0, 1, 0);
  assert.ok(!notCandidateOutput.includes("rtpStopFindingTitle"));
}

{
  const d = candidateDialog();
  const hostile = normalizedFinding(d.dialog_ref);
  hostile.facts.quiet_interval_ms = '<svg onload="alert(1)">';
  hostile.facts.max_silence_ms = '<img src=x onerror=alert(1)>';
  const output = render({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [hostile],
  }, 0, 1, 0);
  assert.ok(!output.includes('<svg onload='));
  assert.ok(!output.includes('<img src=x'));
}


{
  const d1 = candidateDialog({ source_call_index: 0, source_dialog_index: 1 });
  const d2 = candidateDialog({
    dialog_ref: "dialog-" + "4".repeat(24),
    source_call_index: 0,
    source_dialog_index: 2,
    rtp_stop_assessments: [{
      status: "candidate",
      candidate: true,
      evidence_kind: "DERIVED",
      contract_ref: "media-contract-" + "5".repeat(24),
      media_section_ref: "media-section-" + "6".repeat(24),
      media_type: "audio",
      media_index: 0,
      last_rtp_frame: 60,
    }],
  });
  const lifecycle = {
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d1, d2],
    transport_findings: [normalizedFinding(d1.dialog_ref), normalizedFinding(d2.dialog_ref)],
  };
  const firstDialogOutput = render(lifecycle, 0, 1, 0);
  assert.match(firstDialogOutput, /data-comm-frame="50"/);
  assert.ok(!firstDialogOutput.includes("data-comm-frame=\"60\""));
  assert.ok(!firstDialogOutput.includes("rtpStopFindingLimit"));
}

{
  const d = candidateDialog();
  const lateAssessment = {
    status: "candidate",
    candidate: true,
    evidence_kind: "DERIVED",
    contract_ref: "media-contract-" + "2".repeat(24),
    media_section_ref: "media-section-" + "3".repeat(24),
    media_type: "audio",
    media_index: 0,
    last_rtp_frame: 90,
  };
  const earlyAssessments = Array.from({ length: 12 }, (_, index) => ({
    status: "not_assessed",
    candidate: false,
    evidence_kind: "UNKNOWN",
    contract_ref: "media-contract-" + String(index + 10).padStart(24, "0"),
    media_section_ref: "media-section-" + String(index + 10).padStart(24, "0"),
    media_type: "audio",
    media_index: index,
  }));
  d.rtp_stop_assessments = earlyAssessments.concat([lateAssessment]);
  const lifecycle = {
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [normalizedFinding(d.dialog_ref)],
  };
  const output = render(lifecycle, 0, 1, 0);
  assert.match(output, /en:rtpStopFindingTitle/);
  assert.match(output, /data-comm-frame="50"/);
  assert.match(output, /12 \/ 13/);
  assert.ok(!output.includes("rtpStopFindingLimit"));
}


{
  const d = candidateDialog({
    transport_finding_projection: {
      status: "truncated",
      eligible_count: 20,
      returned_count: 15,
      global_limit: 4000,
    },
  });
  const findings = Array.from({ length: 14 }, (_, index) => {
    const item = normalizedFinding(d.dialog_ref);
    item.finding_id = String(index + 1).padStart(24, "0");
    return item;
  });
  const output = render({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: findings,
  }, 0, 1, 0);
  assert.match(output, /en:rtpStopFindingProjectionCount/);
  assert.match(output, /Showing 12 of 14/);
  assert.match(output, /12 \/ 15 \/ 20/);
  assert.match(output, /en:rtpStopFindingProjectionTruncated/);

  const zhOutput = makeRenderer("zh")({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: findings,
  }, 0, 1, 0);
  assert.match(zhOutput, /显示 12 \/ 14 条/);
  assert.match(zhOutput, /zh:rtpStopFindingProjectionCount 12 \/ 15 \/ 20/);
  assert.match(zhOutput, /zh:rtpStopFindingProjectionTruncated/);
}

{
  const d = candidateDialog({
    transport_finding_projection: {
      status: "truncated",
      eligible_count: 3,
      returned_count: 0,
      global_limit: 4000,
    },
  });
  const output = render({
    observation_scope: { capture_id: "capture-test", section_index: 0, interface_id: 1 },
    dialogs: [d],
    transport_findings: [],
  }, 0, 1, 0);
  assert.match(output, /0 \/ 0 \/ 3/);
  assert.match(output, /en:rtpStopFindingProjectionTruncated/);
}

{
  const renderUnmatched = makeUnmatchedRenderer("en");
  const output = renderUnmatched({ unmatched_contract_count: 99, unmatched_contracts: [
    { association_status: "UNKNOWN", association_reason: "ambiguous_multiple_dialog_matches", offer_frame: 18, answer_frame: 25 },
    { association_status: "UNKNOWN", association_reason: "incomplete_dialog_identity", offer_frame: 30 },
  ] }, 4);
  assert.match(output, /en:commMediaUnmatchedTitle/);
  assert.match(output, /en:commMediaUnmatchedAmbiguous/);
  assert.match(output, /en:commMediaUnmatchedIdentity/);
  assert.match(output, /data-comm-frame="18"/);
  assert.match(output, /data-comm-capture="4"/);
  assert.match(output, /2 unmatched contract\(s\)/);
  assert.doesNotMatch(output, /99 unmatched/);
  assert.match(output, /en:commMediaUnmatchedNoFallback/);
  const zhOutput = makeUnmatchedRenderer("zh")({ unmatched_contract_count: 1, unmatched_contracts: [{ association_status: "UNKNOWN", association_reason: "ambiguous_multiple_dialog_matches" }] }, 0);
  assert.match(zhOutput, /zh:commMediaUnmatchedAmbiguous/);
  assert.match(zhOutput, /zh:commMediaLifecycleUnknown/);
  const limited = renderUnmatched({ unmatched_contract_count: 25, unmatched_contracts: Array.from({ length: 25 }, () => ({ association_status: "UNKNOWN", association_reason: "ambiguous_multiple_dialog_matches" })) }, 0);
  assert.equal((limited.match(/class="comm-event"/g) || []).length, 20);
  assert.match(limited, /en:commMediaUnmatchedLimit/);
  const safe = renderUnmatched({ unmatched_contract_count: 1, unmatched_contracts: [{ association_status: "UNKNOWN", association_reason: "<img src=x onerror=alert(1)>" }] }, 0);
  assert.match(safe, /en:commMediaUnmatchedGeneric/);
  assert.doesNotMatch(safe, /<img/);
}