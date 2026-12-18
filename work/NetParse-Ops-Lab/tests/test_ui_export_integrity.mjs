import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8");
const match = html.match(/async function exportReport\(\)\{[\s\S]*?\n\}/);
assert.ok(match, "exportReport must remain available in the browser UI");
const source = match[0];

async function runExport({ payload, ok = true, analysisId = "analysis-123" }) {
  const events = { clicks: 0, alerts: [], blobs: [], revoked: [], requested: [] };
  class TestBlob {
    constructor(parts, options) {
      this.parts = parts;
      this.type = options.type;
      events.blobs.push(this);
    }
  }
  const context = {
    analysis: { analysis_id: analysisId },
    fetch: async (url) => {
      events.requested.push(url);
      return { ok, text: async () => payload };
    },
    encodeURIComponent,
    Blob: TestBlob,
    URL: {
      createObjectURL: () => "blob:test-export",
      revokeObjectURL: (url) => events.revoked.push(url),
    },
    document: {
      createElement: (tag) => {
        assert.equal(tag, "a");
        return { click: () => { events.clicks += 1; } };
      },
    },
    alert: (message) => events.alerts.push(message),
    t: (key) => key,
  };
  vm.runInNewContext(source + "\nthis.exportReport = exportReport;", context);
  await context.exportReport();
  return events;
}

for (const [name, payload] of [
  ["truncated JSON", '{"analysis_id":"analysis-123","captures":'],
  ["malformed JSON", '{"analysis_id":'],
  ["array root", '[{"analysis_id":"analysis-123"}]'],
  ["null root", "null"],
  ["wrong report identity", '{"analysis_id":"another-analysis","captures":[]}'],
]) {
  const events = await runExport({ payload });
  assert.equal(events.clicks, 0, name + " must not trigger a download");
  assert.equal(events.blobs.length, 0, name + " must not create a downloadable Blob");
  assert.equal(events.alerts.length, 1, name + " must show one user-visible error");
  assert.match(events.alerts[0], /exportIntegrityError/, name + " must use the integrity error message");
}

{
  const payload = JSON.stringify({ analysis_id: "analysis-123", captures: [{ packet_count: 3 }] });
  const events = await runExport({ payload });
  assert.equal(events.clicks, 1, "valid matching JSON must download exactly once");
  assert.equal(events.blobs.length, 1, "valid matching JSON must create one Blob");
  assert.equal(events.blobs[0].type, "application/json");
  assert.deepEqual(JSON.parse(events.blobs[0].parts[0]), JSON.parse(payload));
  assert.deepEqual(events.revoked, ["blob:test-export"]);
  assert.equal(events.alerts.length, 0);
  assert.match(events.requested[0], /analysis-123/);
}

console.log("Streamed JSON export browser behavior: malformed, truncated, non-object and mismatched reports rejected; valid report downloaded.");
