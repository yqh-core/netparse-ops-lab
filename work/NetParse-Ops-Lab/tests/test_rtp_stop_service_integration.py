from __future__ import annotations

from dataclasses import replace
import hashlib
import hmac
import ipaddress
import json
import struct

from netparse.capture_clock_trust import CLOCK_RECORD_TYPE, TrustedUtcReading
from netparse.rtp_stop_collector import RtpStopCollectorBinding, RtpStopCollectorRegistry
from netparse.rtp_stop_service import (
    BootstrapRtpStopTrustKeyring,
    RtpStopTrustKey,
    RtpStopTrustRuntime,
    SignedRtpStopTrustRecords,
)
from netparse.rtp_stop_trust import ENVELOPE_SCHEMA_VERSION
from netparse.service import (
    _capture_quality_with_verified_continuity,
    analyze_capture,
)


NOW = 1_700_000_000.0
SITE = "site-a"
COLLECTOR = "collector-a"
SENSOR = "sensor-a"
POLICY_SCOPE = {
    "site_id": SITE,
    "service_id": "dispatch-voice",
    "device_profile_id": "terminal-v1",
}
CLOCK_SECRET = b"clock-secret-material-32-bytes-long-synthetic-key"
POLICY_SECRET = b"policy-secret-material-32-bytes-synthetic-key"
CONTINUITY_SECRET = b"continuity-secret-material-32-synthetic-key"


def _option(code: int, value: bytes = b"") -> bytes:
    padding = b"\x00" * ((-len(value)) % 4)
    return struct.pack("<HH", code, len(value)) + value + padding


def _block(block_type: int, body: bytes) -> bytes:
    total_length = 12 + len(body)
    assert total_length % 4 == 0
    return struct.pack("<II", block_type, total_length) + body + struct.pack("<I", total_length)


def _timestamp_words(timestamp: float) -> tuple[int, int]:
    ticks = int(round(timestamp * 1_000_000))
    return (ticks >> 32) & 0xFFFFFFFF, ticks & 0xFFFFFFFF


def _enhanced_packet_block(packet: bytes, timestamp: float, direction: int) -> bytes:
    high, low = _timestamp_words(timestamp)
    padding = b"\x00" * ((-len(packet)) % 4)
    body = (
        struct.pack("<IIIII", 0, high, low, len(packet), len(packet))
        + packet
        + padding
        + _option(2, struct.pack("<I", direction))
        + _option(0)
    )
    return _block(6, body)


def _ethernet_udp_frame(
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    payload: bytes,
) -> bytes:
    source = ipaddress.ip_address(source_ip).packed
    destination = ipaddress.ip_address(destination_ip).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0) + payload
    total_length = 20 + len(udp)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 1, 0x4000, 64, 17, 0, source, destination,
    ) + udp
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + ipv4


def _sip(start_line: str, headers: list[str], body: str = "") -> bytes:
    payload = body.encode("ascii")
    rows = list(headers)
    rows.append(f"Content-Length: {len(payload)}")
    return (start_line + "\r\n" + "\r\n".join(rows) + "\r\n\r\n").encode("ascii") + payload


def _sdp(address: str, port: int, version: int) -> str:
    return (
        "v=0\r\n"
        f"o=- 7711 {version} IN IP4 {address}\r\n"
        "s=dispatch-trusted-media\r\n"
        f"c=IN IP4 {address}\r\n"
        "t=0 0\r\n"
        f"m=audio {port} RTP/AVP 0\r\n"
        "a=mid:audio\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
        "a=ptime:20\r\n"
        "a=sendrecv\r\n"
    )


def _pcapng() -> bytes:
    invite = _sip("INVITE sip:callee@dispatch.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-e2e-invite",
        "From: <sip:caller@dispatch.invalid>;tag=caller-tag",
        "To: <sip:callee@dispatch.invalid>",
        "Call-ID: synthetic-dispatch-call",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.1", 40000, 1))
    ok = _sip("SIP/2.0 200 OK", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-e2e-invite",
        "From: <sip:caller@dispatch.invalid>;tag=caller-tag",
        "To: <sip:callee@dispatch.invalid>;tag=callee-tag",
        "Call-ID: synthetic-dispatch-call",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
    ], _sdp("10.0.0.2", 50000, 1))
    ack = _sip("ACK sip:callee@dispatch.invalid SIP/2.0", [
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-e2e-ack",
        "From: <sip:caller@dispatch.invalid>;tag=caller-tag",
        "To: <sip:callee@dispatch.invalid>;tag=callee-tag",
        "Call-ID: synthetic-dispatch-call",
        "CSeq: 1 ACK",
    ])
    rtp = struct.pack("!BBHII", 0x80, 0, 1, 160, 0x12345678) + (b"\x7f" * 160)
    unrelated = b"dispatch-capture-window-end"
    packets = [
        (NOW + 0.1, 2, _ethernet_udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, invite)),
        (NOW + 0.2, 1, _ethernet_udp_frame("10.0.0.2", "10.0.0.1", 5060, 5060, ok)),
        (NOW + 0.3, 2, _ethernet_udp_frame("10.0.0.1", "10.0.0.2", 5060, 5060, ack)),
        (NOW + 1.0, 2, _ethernet_udp_frame("10.0.0.1", "10.0.0.2", 40000, 50000, rtp)),
        (NOW + 4.0, 1, _ethernet_udp_frame("10.0.0.2", "10.0.0.1", 9999, 9999, unrelated)),
    ]

    shb = _block(
        0x0A0D0D0A,
        struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1),
    )
    idb = _block(
        1,
        struct.pack("<HHI", 1, 0, 65535)
        + _option(9, b"\x06")
        + _option(0),
    )
    epbs = b"".join(
        _enhanced_packet_block(frame, timestamp, direction)
        for timestamp, direction, frame in packets
    )
    stats_high, stats_low = _timestamp_words(NOW + 4.0)
    isb = _block(
        5,
        struct.pack("<III", 0, stats_high, stats_low)
        + _option(4, struct.pack("<Q", len(packets)))
        + _option(5, struct.pack("<Q", 0))
        + _option(7, struct.pack("<Q", 0))
        + _option(0),
    )
    return shb + idb + epbs + isb



def _pcapng_with_same_flow_on_two_interfaces() -> bytes:
    """Duplicate the exact synthetic SIP/SDP/RTP flow onto two PCAPNG interfaces."""
    capture = _pcapng()
    blocks = []
    offset = 0
    while offset < len(capture):
        block_type, block_length = struct.unpack_from("<II", capture, offset)
        assert block_length >= 12 and block_length % 4 == 0
        block = capture[offset:offset + block_length]
        assert len(block) == block_length
        blocks.append((block_type, block))
        offset += block_length
    assert offset == len(capture)
    section = [block for kind, block in blocks if kind == 0x0A0D0D0A]
    interfaces = [block for kind, block in blocks if kind == 1]
    packets = [block for kind, block in blocks if kind == 6]
    statistics = [block for kind, block in blocks if kind == 5]
    assert len(section) == 1 and len(interfaces) == 1
    assert len(packets) == 5 and len(statistics) == 1

    packets_on_second_interface = []
    for original in packets:
        duplicate = bytearray(original)
        struct.pack_into("<I", duplicate, 8, 1)
        packets_on_second_interface.append(bytes(duplicate))
    second_interface_statistics = bytearray(statistics[0])
    struct.pack_into("<I", second_interface_statistics, 8, 1)
    return (
        section[0]
        + interfaces[0]
        + interfaces[0]
        + b"".join(packets)
        + b"".join(packets_on_second_interface)
        + statistics[0]
        + bytes(second_interface_statistics)
    )

def _resign_envelope(envelope: dict, secret: bytes) -> dict:
    unsigned = {key: value for key, value in envelope.items() if key != "signature"}
    canonical = json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    signed = dict(unsigned)
    signed["signature"] = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    return signed


def _signed_envelope(
    record_type: str,
    issuer_id: str,
    key_id: str,
    secret: bytes,
    payload: dict,
) -> dict:
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "record_type": record_type,
        "issuer_id": issuer_id,
        "key_id": key_id,
        "issued_at": NOW - 10,
        "expires_at": NOW + 100,
        "signature_algorithm": "hmac-sha256",
        "payload": payload,
    }
    canonical = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    envelope["signature"] = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    return envelope


class _FixedUtcSource:
    def read_trusted_utc(self):
        return TrustedUtcReading(
            observed_at_utc="2023-11-14T22:13:20Z",
            source_id="host-ntp-monitor",
            uncertainty_seconds=0.05,
            evidence_ref="host-time-audit/synthetic-e2e",
        )


class _SignedClockProvider:
    def get_signed_clock_evidence(self, request):
        payload = {
            "calibration_id": "dispatch-clock-calibration",
            "input_sha256": request.input_sha256,
            "scope": {
                "capture_id": request.capture_id,
                "section_index": request.section_index,
                "interface_id": request.interface_id,
            },
            "collector_id": COLLECTOR,
            "sensor_id": SENSOR,
            "site_id": SITE,
            "clock_evidence": {
                "clock_id": "dispatch-sensor-clock",
                "source": "synthetic-ptp-monitor",
                "reference_clock_id": "utc-reference",
                "timezone": "UTC",
                "time_scale": "UTC",
                "reference_time_scale": "UTC",
                "timestamp_resolution_seconds": 1e-6,
                "offset_seconds": 0.0,
                "uncertainty_seconds": 0.001,
                "sync_method": "signed-ptp-monitor-snapshot",
                "evidence_refs": ["synthetic-clock-audit/1"],
                "valid_from": "2023-11-14T22:00:00Z",
                "valid_until": "2023-11-14T23:00:00Z",
                "validity": "verified",
            },
        }
        return _signed_envelope(
            CLOCK_RECORD_TYPE, COLLECTOR, "clock-key-1", CLOCK_SECRET, payload,
        )


class _MutatingClockProvider:
    def __init__(self, mutation):
        self.mutation = mutation

    def get_signed_clock_evidence(self, request):
        envelope = _SignedClockProvider().get_signed_clock_evidence(request)
        payload = dict(envelope["payload"])
        clock = dict(payload["clock_evidence"])
        if self.mutation == "capture_digest_mismatch":
            payload["input_sha256"] = "0" * 64
        elif self.mutation == "collector_sensor_mismatch":
            payload["sensor_id"] = "unregistered-sensor"
        elif self.mutation == "calibration_does_not_cover_observation":
            clock["valid_until"] = "2023-11-14T22:12:00Z"
            payload["clock_evidence"] = clock
        else:
            raise AssertionError(f"unknown synthetic clock mutation: {self.mutation}")
        envelope["payload"] = payload
        return _resign_envelope(envelope, CLOCK_SECRET)


class _SignedRtpStopProvider:
    def __init__(self):
        self.request = None

    def get_signed_records(self, request):
        self.request = request
        policy = {
            "policy_id": "dispatch-continuous-audio-v1",
            "policy_version": "1",
            **POLICY_SCOPE,
            "validation_status": "validated",
            "validation_reference": "SYNTHETIC-CHANGE-100",
            "mode": "continuous_media",
            "max_silence_ms": 2000,
            "vad_silence_suppression": False,
            "dtx_silence_suppression": False,
            "rtp_direction": "offerer_to_answerer",
            "valid_from": "2023-11-14T22:00:00Z",
            "valid_until": "2023-11-14T23:00:00Z",
        }
        continuity = {
            "manifest_id": "dispatch-capture-manifest",
            "collector_id": COLLECTOR,
            "sensor_id": SENSOR,
            "integrity_reference": "synthetic-collector-audit/1",
            "scope": dict(request.capture_scope),
            "continuous": True,
            "direction": "source_to_destination",
            "direction_visibility_verified": True,
            "dropped_packet_count": 0,
            "truncated_packet_count": 0,
            "filter_applied": False,
            "timestamp_completeness": "complete",
            "timestamp_basis_id": request.timestamp_basis.basis_id,
            "timestamp_resolution_seconds": request.timestamp_basis.resolution_seconds,
            "timestamp_non_monotonic_count": 0,
            "coverage_start_timestamp": NOW + 0.1,
            "coverage_end_timestamp": NOW + 4.0,
        }
        return SignedRtpStopTrustRecords(
            media_policy_envelope=_signed_envelope(
                "media_policy", "policy-admin", "policy-key-1", POLICY_SECRET, policy,
            ),
            continuity_envelope=_signed_envelope(
                "capture_continuity", COLLECTOR, "continuity-key-1",
                CONTINUITY_SECRET, continuity,
            ),
        )


class _RecordingSignedRtpStopProvider(_SignedRtpStopProvider):
    def __init__(self):
        super().__init__()
        self.requests = []
        self.records = None

    def get_signed_records(self, request):
        self.requests.append(request)
        self.records = super().get_signed_records(request)
        return self.records


class _MutatingRtpStopProvider:
    def __init__(self, mutation):
        self.mutation = mutation

    def get_signed_records(self, request):
        records = _SignedRtpStopProvider().get_signed_records(request)
        policy = dict(records.media_policy_envelope)
        continuity = dict(records.continuity_envelope)
        if self.mutation == "tamper_policy_signature":
            policy["signature"] = "0" * 64
        elif self.mutation == "expire_policy":
            policy["expires_at"] = NOW - 1
        elif self.mutation == "policy_scope_mismatch":
            payload = dict(policy["payload"])
            payload["service_id"] = "other-service"
            policy["payload"] = payload
            policy = _resign_envelope(policy, POLICY_SECRET)
        elif self.mutation == "nonzero_capture_drop":
            payload = dict(continuity["payload"])
            payload["dropped_packet_count"] = 1
            continuity["payload"] = payload
            continuity = _resign_envelope(continuity, CONTINUITY_SECRET)
        elif self.mutation == "capture_filter_applied":
            payload = dict(continuity["payload"])
            payload["filter_applied"] = True
            continuity["payload"] = payload
            continuity = _resign_envelope(continuity, CONTINUITY_SECRET)
        elif self.mutation == "continuity_scope_mismatch":
            payload = dict(continuity["payload"])
            payload["scope"] = dict(payload["scope"])
            payload["scope"]["interface_id"] = 99
            continuity["payload"] = payload
            continuity = _resign_envelope(continuity, CONTINUITY_SECRET)
        else:
            raise AssertionError(f"unknown synthetic mutation: {self.mutation}")
        return SignedRtpStopTrustRecords(
            media_policy_envelope=policy,
            continuity_envelope=continuity,
        )


def _runtime(provider=None):
    keyring = BootstrapRtpStopTrustKeyring((
        RtpStopTrustKey(
            record_type=CLOCK_RECORD_TYPE,
            issuer_id=COLLECTOR,
            key_id="clock-key-1",
            secret=CLOCK_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
        RtpStopTrustKey(
            record_type="media_policy",
            issuer_id="policy-admin",
            key_id="policy-key-1",
            secret=POLICY_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
        RtpStopTrustKey(
            record_type="capture_continuity",
            issuer_id=COLLECTOR,
            key_id="continuity-key-1",
            secret=CONTINUITY_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
    ))
    registry = RtpStopCollectorRegistry((
        RtpStopCollectorBinding(
            issuer_id=COLLECTOR,
            collector_id=COLLECTOR,
            sensor_id=SENSOR,
            site_id=SITE,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
    ))
    return RtpStopTrustRuntime(
        provider=provider or _SignedRtpStopProvider(),
        time_source=_FixedUtcSource(),
        clock_provider=_SignedClockProvider(),
        key_resolver=keyring,
        collector_registry=registry,
        trusted_site_id=SITE,
        policy_scope=POLICY_SCOPE,
    )


def test_analyze_capture_trusted_rtp_stop_candidate_reaches_unified_finding():
    capture = _pcapng()
    report = analyze_capture(
        capture,
        filename="synthetic-dispatch-rtp-stop.pcapng",
        rtp_stop_trust_runtime=_runtime(),
    )
    communication = report["communication_analysis"]
    assert communication["observation_scope"]["section_index"] == 0
    assert communication["observation_scope"]["interface_id"] == 0
    lifecycle = communication["communication_lifecycle"]["media_lifecycle"]
    assert lifecycle["status"] == "analyzed"
    assert lifecycle["dialog_count"] == 1
    assert len(lifecycle["dialogs"]) == 1
    dialog = lifecycle["dialogs"][0]
    assert dialog["association_status"] == "DERIVED"
    assert len(dialog["rtp_stop_assessments"]) == 1
    assessment = dialog["rtp_stop_assessments"][0]
    assert assessment["status"] == "candidate", assessment
    assert assessment["candidate"] is True
    assert assessment["quiet_interval_ms"] == 3000.0

    findings = lifecycle["transport_findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["schema_version"] == "transport-finding.v1"
    assert finding["rule_id"] == "RTP_STOP_CANDIDATE"
    assert finding["protocol"] == "RTP"
    assert finding["layer"] == "L5"
    assert finding["confidence"] == "LOW"
    assert finding["business_severity"] == "UNKNOWN"
    assert finding["evidence_kind"] == "DERIVED"
    assert finding["relation_status"] == "candidate"
    assert finding["evidence_refs"][0]["frame"] == assessment["last_rtp_frame"]
    assert finding["scope"]["dialog_ref"] == dialog["dialog_ref"]
    assert finding["scope"]["media_section_ref"] == assessment["media_section_ref"]

    private_values = (
        "synthetic-dispatch-call", "caller-tag", "callee-tag",
        "10.0.0.1", "10.0.0.2",
        CLOCK_SECRET.decode("ascii"), POLICY_SECRET.decode("ascii"),
        CONTINUITY_SECRET.decode("ascii"),
    )
    serialized = repr(lifecycle)
    for value in private_values:
        assert value not in serialized


def test_analyze_capture_without_host_runtime_does_not_emit_rtp_stop_finding():
    report = analyze_capture(_pcapng(), filename="synthetic-dispatch-no-trust.pcapng")
    lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
    assert all(
        item["status"] == "not_assessed"
        for dialog in lifecycle["dialogs"]
        for item in dialog["rtp_stop_assessments"]
    )
    assert "transport_findings" not in lifecycle


def test_batch_api_keeps_single_capture_trust_runtime_isolated_per_file():
    """Batch analysis must not reuse the single-capture host RTP-stop runtime.

    Until a per-capture trust contract is designed, a configured host runtime is
    deliberately unavailable to batch requests. Similar SIP identity and media
    tuples across files must not create cross-capture trusted assessments.
    """
    from fastapi.testclient import TestClient
    from netparse.api import app

    provider = _SignedRtpStopProvider()
    previous_runtime = getattr(app.state, "rtp_stop_trust_runtime", None)
    app.state.rtp_stop_trust_runtime = _runtime(provider)
    capture = _pcapng()
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/analyze-batch",
                data={
                    "capture_points": json.dumps(["Endpoint capture", "SBC capture"]),
                    "capture_roles": json.dumps(["client", "sbc"]),
                    "capture_contexts": json.dumps([
                        {"sensor_id": SENSOR, "clock": {"clock_id": "client-asserted", "validity": "verified"}},
                        {"sensor_id": SENSOR, "clock": {"clock_id": "client-asserted", "validity": "verified"}},
                    ]),
                },
                files=[
                    ("files", ("endpoint.pcapng", capture, "application/octet-stream")),
                    ("files", ("sbc.pcapng", capture, "application/octet-stream")),
                ],
            )
    finally:
        app.state.rtp_stop_trust_runtime = previous_runtime

    assert response.status_code == 200, response.text
    report = response.json()
    captures = report["captures"]
    assert len(captures) == 2
    assert provider.request is None, "batch must not invoke the single-capture trusted provider"

    observation_scopes = [
        item["communication_analysis"]["observation_scope"]
        for item in captures
    ]
    assert len({scope["capture_id"] for scope in observation_scopes}) == 2

    for item in captures:
        lifecycle = item["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
        assert lifecycle["status"] == "analyzed"
        assert lifecycle["dialog_count"] == 1
        assert "transport_findings" not in lifecycle
        assessments = [
            assessment
            for dialog in lifecycle["dialogs"]
            for assessment in dialog["rtp_stop_assessments"]
        ]
        assert assessments
        assert all(assessment["status"] == "not_assessed" for assessment in assessments)

    serialized = json.dumps(report, ensure_ascii=False)
    for secret in (CLOCK_SECRET, POLICY_SECRET, CONTINUITY_SECRET):
        assert secret.decode("ascii") not in serialized


def test_batch_on_demand_api_and_json_export_preserve_not_assessed_scope():
    """On-demand batch API and JSON export must agree on per-file trust isolation."""
    from fastapi.testclient import TestClient
    from netparse.api import app

    provider = _SignedRtpStopProvider()
    previous_runtime = getattr(app.state, "rtp_stop_trust_runtime", None)
    app.state.rtp_stop_trust_runtime = _runtime(provider)
    capture = _pcapng()
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/analyze-batch",
                data={
                    "packet_detail_mode": "on_demand",
                    "capture_points": json.dumps(["Endpoint capture", "SBC capture"]),
                    "capture_roles": json.dumps(["client", "sbc"]),
                },
                files=[
                    ("files", ("endpoint.pcapng", capture, "application/octet-stream")),
                    ("files", ("sbc.pcapng", capture, "application/octet-stream")),
                ],
            )
            assert response.status_code == 200, response.text
            api_report = response.json()
            analysis_id = api_report["analysis_id"]

            export_response = client.get(f"/api/analysis/{analysis_id}/export")
            assert export_response.status_code == 200, export_response.text
            exported_report = json.loads(export_response.content)
            close_response = client.delete(f"/api/analysis/{analysis_id}")
            assert close_response.status_code == 200, close_response.text
    finally:
        app.state.rtp_stop_trust_runtime = previous_runtime

    assert provider.request is None, "batch must not invoke the single-capture trusted provider"
    assert len(api_report["captures"]) == len(exported_report["captures"]) == 2

    for api_capture, exported_capture in zip(api_report["captures"], exported_report["captures"]):
        api_lifecycle = api_capture["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
        exported_lifecycle = exported_capture["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
        assert api_lifecycle == exported_lifecycle
        assert api_lifecycle["status"] == "analyzed"
        assert "transport_findings" not in api_lifecycle
        assessments = [
            assessment
            for dialog in api_lifecycle["dialogs"]
            for assessment in dialog["rtp_stop_assessments"]
        ]
        assert assessments
        assert all(item["status"] == "not_assessed" for item in assessments)

    serialized = json.dumps(exported_report, ensure_ascii=False)
    for secret in (CLOCK_SECRET, POLICY_SECRET, CONTINUITY_SECRET):
        assert secret.decode("ascii") not in serialized


def test_single_capture_on_demand_api_and_json_export_keep_identical_rtp_finding():
    """The API report and streamed JSON export must preserve one Finding identically."""
    from fastapi.testclient import TestClient
    from netparse.api import app

    provider = _RecordingSignedRtpStopProvider()
    previous_runtime = getattr(app.state, "rtp_stop_trust_runtime", None)
    app.state.rtp_stop_trust_runtime = _runtime(provider)
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/analyze",
                data={"packet_detail_mode": "on_demand"},
                files={
                    "file": (
                        "trusted-dispatch.pcapng",
                        _pcapng(),
                        "application/octet-stream",
                    )
                },
            )
            assert response.status_code == 200, response.text
            api_report = response.json()
            analysis_id = api_report["analysis_id"]

            export_response = client.get(f"/api/analysis/{analysis_id}/export")
            assert export_response.status_code == 200, export_response.text
            exported_report = json.loads(export_response.content)
            close_response = client.delete(f"/api/analysis/{analysis_id}")
            assert close_response.status_code == 200, close_response.text
    finally:
        app.state.rtp_stop_trust_runtime = previous_runtime

    def normalized_findings(report):
        lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
        assert len(lifecycle["dialogs"]) == 1
        findings = lifecycle["transport_findings"]
        assert len(findings) == 1
        return findings

    api_findings = normalized_findings(api_report)
    export_findings = normalized_findings(exported_report)
    assert api_findings == export_findings
    assert api_findings[0]["schema_version"] == "transport-finding.v1"
    assert api_findings[0]["rule_id"] == "RTP_STOP_CANDIDATE"
    assert api_findings[0]["confidence"] == "LOW"
    assert api_findings[0]["business_severity"] == "UNKNOWN"

    serialized_api = json.dumps(api_report, ensure_ascii=False)
    serialized_export = json.dumps(exported_report, ensure_ascii=False)
    for serialized in (serialized_api, serialized_export):
        for secret in (CLOCK_SECRET, POLICY_SECRET, CONTINUITY_SECRET):
            assert secret.decode("ascii") not in serialized
        assert "media_policy_envelope" not in serialized
        assert "continuity_envelope" not in serialized

    assert provider.records is not None
    raw_envelopes = (
        provider.records.media_policy_envelope,
        provider.records.continuity_envelope,
    )
    for envelope in raw_envelopes:
        assert envelope["signature"] not in serialized_api
        assert envelope["signature"] not in serialized_export
        raw_envelope_json = json.dumps(
            envelope, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False,
        )
        assert raw_envelope_json not in serialized_api
        assert raw_envelope_json not in serialized_export


class _RaisingClockProvider:
    def get_signed_clock_evidence(self, request):
        raise RuntimeError("clock-provider-private-secret-do-not-leak")


class _RaisingRtpStopProvider:
    def get_signed_records(self, request):
        raise RuntimeError("rtp-record-provider-private-secret-do-not-leak")


def _assert_full_capture_rtp_stop_is_not_assessed(report, expected_reason):
    lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
    assert "transport_findings" not in lifecycle
    assessments = [
        assessment
        for dialog in lifecycle["dialogs"]
        for assessment in dialog["rtp_stop_assessments"]
    ]
    assert assessments
    assert all(item["status"] == "not_assessed" for item in assessments)
    assert any(expected_reason in item["reason_codes"] for item in assessments)
    serialized = json.dumps(report, ensure_ascii=False)
    assert "private-secret-do-not-leak" not in serialized


def test_full_analyze_capture_fails_closed_and_sanitizes_clock_provider_exceptions(caplog):
    base = _runtime()
    runtime = replace(base, clock_provider=_RaisingClockProvider())
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-clock-provider-error.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_clock_provider_failed",
    )
    assert "clock-provider-private-secret-do-not-leak" not in caplog.text


def test_full_analyze_capture_fails_closed_and_sanitizes_record_provider_exceptions(caplog):
    runtime = _runtime(_RaisingRtpStopProvider())
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-record-provider-error.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "trusted_rtp_stop_record_provider_failed",
    )
    assert "rtp-record-provider-private-secret-do-not-leak" not in caplog.text


def test_full_analyze_capture_rejects_tampered_policy_signature_before_finding_projection():
    runtime = _runtime(_MutatingRtpStopProvider("tamper_policy_signature"))
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-tampered-policy.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "trusted_record_signature_invalid",
    )


def test_full_analyze_capture_rejects_expired_policy_record_before_finding_projection():
    runtime = _runtime(_MutatingRtpStopProvider("expire_policy"))
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-expired-policy.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "trusted_record_expired",
    )


def test_full_analyze_capture_rejects_unregistered_collector_before_policy_lookup():
    runtime = replace(
        _runtime(),
        collector_registry=RtpStopCollectorRegistry(()),
    )
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-unregistered-collector.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_collector_unregistered",
    )


def test_full_analyze_capture_rejects_clock_capture_digest_mismatch():
    runtime = replace(_runtime(), clock_provider=_MutatingClockProvider("capture_digest_mismatch"))
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-clock-digest-mismatch.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_clock_capture_scope_or_digest_mismatch",
    )


def test_full_analyze_capture_rejects_clock_collector_sensor_mismatch():
    runtime = replace(_runtime(), clock_provider=_MutatingClockProvider("collector_sensor_mismatch"))
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-clock-sensor-mismatch.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_collector_sensor_mismatch",
    )


def test_full_analyze_capture_rejects_clock_calibration_not_covering_capture_window():
    runtime = replace(
        _runtime(),
        clock_provider=_MutatingClockProvider("calibration_does_not_cover_observation"),
    )
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-clock-window-expired.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_clock_calibration_window_does_not_cover_observation",
    )


def test_full_analyze_capture_rejects_wrong_purpose_policy_signing_key():
    runtime = _runtime()
    keyring = BootstrapRtpStopTrustKeyring((
        RtpStopTrustKey(
            record_type=CLOCK_RECORD_TYPE,
            issuer_id=COLLECTOR,
            key_id="clock-key-1",
            secret=CLOCK_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
        # Deliberately place the policy key under another record purpose.
        RtpStopTrustKey(
            record_type="capture_continuity",
            issuer_id="policy-admin",
            key_id="policy-key-1",
            secret=POLICY_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
        RtpStopTrustKey(
            record_type="capture_continuity",
            issuer_id=COLLECTOR,
            key_id="continuity-key-1",
            secret=CONTINUITY_SECRET,
            not_before_timestamp=NOW - 100,
            not_after_timestamp=NOW + 100,
        ),
    ))
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-wrong-purpose-key.pcapng",
        rtp_stop_trust_runtime=replace(runtime, key_resolver=keyring),
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "trusted_record_signing_key_unavailable",
    )


def test_full_analyze_capture_rejects_policy_scope_mismatch():
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-policy-scope-mismatch.pcapng",
        rtp_stop_trust_runtime=_runtime(_MutatingRtpStopProvider("policy_scope_mismatch")),
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "expected_media_policy_scope_mismatch",
    )


def test_full_analyze_capture_rejects_signed_continuity_nonzero_drop_count():
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-continuity-drop-count.pcapng",
        rtp_stop_trust_runtime=_runtime(_MutatingRtpStopProvider("nonzero_capture_drop")),
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_drop_count_nonzero",
    )


def test_full_analyze_capture_rejects_signed_continuity_filter_applied():
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-continuity-filtered.pcapng",
        rtp_stop_trust_runtime=_runtime(_MutatingRtpStopProvider("capture_filter_applied")),
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_filter_absence_not_verified",
    )


def test_full_analyze_capture_rejects_signed_continuity_scope_mismatch():
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-continuity-scope-mismatch.pcapng",
        rtp_stop_trust_runtime=_runtime(_MutatingRtpStopProvider("continuity_scope_mismatch")),
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_scope_mismatch",
    )


def test_full_analyze_capture_rejects_revoked_collector_registration():
    runtime = replace(
        _runtime(),
        collector_registry=RtpStopCollectorRegistry((
            RtpStopCollectorBinding(
                issuer_id=COLLECTOR,
                collector_id=COLLECTOR,
                sensor_id=SENSOR,
                site_id=SITE,
                not_before_timestamp=NOW - 100,
                not_after_timestamp=NOW + 100,
                status="revoked",
            ),
        )),
    )
    report = analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-revoked-collector.pcapng",
        rtp_stop_trust_runtime=runtime,
    )
    _assert_full_capture_rtp_stop_is_not_assessed(
        report,
        "capture_continuity_collector_revoked",
    )


def test_full_analyze_capture_skips_trusted_provider_for_ambiguous_internal_binding(monkeypatch):
    from netparse import service as service_module

    provider = _RecordingSignedRtpStopProvider()
    original_builder = service_module.build_per_dialog_media_lifecycle

    def duplicate_internal_contexts(*args, **kwargs):
        result = original_builder(*args, **kwargs)
        sink = kwargs.get("internal_rtp_stop_context_sink")
        if sink is not None and sink:
            sink.append(dict(sink[0]))
        return result

    monkeypatch.setattr(
        service_module,
        "build_per_dialog_media_lifecycle",
        duplicate_internal_contexts,
    )
    report = service_module.analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-ambiguous-internal-binding.pcapng",
        rtp_stop_trust_runtime=_runtime(provider),
    )

    assert provider.requests == [], "ambiguous Dialog/MediaLeg binding must not query trusted records"
    lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
    assert "transport_findings" not in lifecycle
    assert not any(
        assessment.get("candidate") is True
        for dialog in lifecycle["dialogs"]
        for assessment in dialog.get("rtp_stop_assessments", [])
    )


def test_full_analyze_capture_skips_trusted_provider_for_candidate_internal_binding(monkeypatch):
    from netparse import service as service_module

    provider = _RecordingSignedRtpStopProvider()
    original_builder = service_module.build_per_dialog_media_lifecycle

    def downgrade_internal_context(*args, **kwargs):
        result = original_builder(*args, **kwargs)
        sink = kwargs.get("internal_rtp_stop_context_sink")
        if sink is not None:
            for context in sink:
                context["association_status"] = "CANDIDATE"
        return result

    monkeypatch.setattr(
        service_module,
        "build_per_dialog_media_lifecycle",
        downgrade_internal_context,
    )
    report = service_module.analyze_capture(
        _pcapng(),
        filename="synthetic-dispatch-candidate-internal-binding.pcapng",
        rtp_stop_trust_runtime=_runtime(provider),
    )

    assert provider.requests == [], "CANDIDATE association is not trusted enough for provider lookup"
    lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
    assert "transport_findings" not in lifecycle
    assert not any(
        assessment.get("candidate") is True
        for dialog in lifecycle["dialogs"]
        for assessment in dialog.get("rtp_stop_assessments", [])
    )


def test_full_analyze_capture_keeps_identical_dialogs_isolated_by_pcapng_interface_scope():
    provider = _RecordingSignedRtpStopProvider()
    report = analyze_capture(
        _pcapng_with_same_flow_on_two_interfaces(),
        filename="synthetic-dispatch-two-interface-scopes.pcapng",
        rtp_stop_trust_runtime=_runtime(provider),
    )

    communication = report["communication_analysis"]
    assert communication["status"] == "scope_partitioned"
    observations = communication["observations"]
    assert len(observations) == 2
    interface_ids = [
        item["observation_scope"]["interface_id"]
        for item in observations
    ]
    assert interface_ids == [0, 1]
    assert len(provider.requests) == 2
    request_interfaces = [
        request.capture_scope["interface_id"]
        for request in provider.requests
    ]
    assert request_interfaces == [0, 1]

    dialog_refs = []
    media_section_refs = []
    for item in observations:
        analysis = item["analysis"]
        scope = analysis["observation_scope"]
        lifecycle = analysis["communication_lifecycle"]["media_lifecycle"]
        assert scope["interface_id"] == item["observation_scope"]["interface_id"]
        assert lifecycle["status"] == "analyzed"
        assert lifecycle["dialog_count"] == 1
        assert len(lifecycle["dialogs"]) == 1
        finding_list = lifecycle["transport_findings"]
        assert len(finding_list) == 1
        finding = finding_list[0]
        assert finding["scope"]["capture_id"] == scope["capture_id"]
        assert finding["scope"]["section_index"] == scope["section_index"] == 0
        assert finding["scope"]["interface_id"] == scope["interface_id"]
        dialog_refs.append(finding["scope"]["dialog_ref"])
        media_section_refs.append(finding["scope"]["media_section_ref"])

    assert len(set(dialog_refs)) == 2
    assert len(set(media_section_refs)) == 2
    assert communication["cross_scope_correlation"]["status"] == "not_performed"


def test_verified_continuity_only_fills_missing_filter_and_drop_metadata():
    scope = {"capture_id": "capture-a", "section_index": 0, "interface_id": 0}
    quality = {
        "scope": scope,
        "capture_filter_present": None,
        "drop_counter_status": "not_recorded",
        "truncated_packet_count": 0,
    }
    continuity = {
        "status": "verified",
        "scope": dict(scope),
        "filter_applied": False,
        "dropped_packet_count": 0,
        "truncated_packet_count": 0,
    }
    resolved = _capture_quality_with_verified_continuity(quality, continuity)
    assert resolved["capture_filter_absence_verified"] is True
    assert resolved["capture_drop_zero_verified"] is True
    assert "capture_filter_absence_verified" not in quality
    assert "capture_drop_zero_verified" not in quality


def test_verified_continuity_never_overrides_observed_filter_or_nonzero_drop():
    scope = {"capture_id": "capture-a", "section_index": 0, "interface_id": 0}
    quality = {
        "scope": scope,
        "capture_filter_present": True,
        "drop_counter_status": "nonzero",
        "truncated_packet_count": 1,
    }
    continuity = {
        "status": "verified",
        "scope": dict(scope),
        "filter_applied": False,
        "dropped_packet_count": 0,
        "truncated_packet_count": 0,
    }
    resolved = _capture_quality_with_verified_continuity(quality, continuity)
    assert "capture_filter_absence_verified" not in resolved
    assert "capture_drop_zero_verified" not in resolved
    assert resolved["capture_filter_present"] is True
    assert resolved["drop_counter_status"] == "nonzero"
    assert resolved["truncated_packet_count"] == 1


def test_api_and_on_demand_json_export_keep_provider_exception_private(caplog):
    """A failed trusted provider stays not_assessed across API and report export."""
    from fastapi.testclient import TestClient
    from netparse.api import app

    secret_marker = "rtp-record-provider-private-secret-do-not-leak"
    previous_runtime = getattr(app.state, "rtp_stop_trust_runtime", None)
    app.state.rtp_stop_trust_runtime = _runtime(_RaisingRtpStopProvider())
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/analyze",
                data={"packet_detail_mode": "on_demand"},
                files={
                    "file": (
                        "private-provider-error.pcapng",
                        _pcapng(),
                        "application/octet-stream",
                    )
                },
            )
            assert response.status_code == 200, response.text
            report = response.json()
            analysis_id = report["analysis_id"]
            lifecycle = report["communication_analysis"]["communication_lifecycle"]["media_lifecycle"]
            assert lifecycle["status"] == "analyzed"
            assert "transport_findings" not in lifecycle
            assessments = [
                item
                for dialog in lifecycle["dialogs"]
                for item in dialog["rtp_stop_assessments"]
            ]
            assert assessments
            assert all(item["status"] == "not_assessed" for item in assessments)
            assert any(
                "trusted_rtp_stop_record_provider_failed" in item["reason_codes"]
                for item in assessments
            )

            export = client.get(f"/api/analysis/{analysis_id}/export")
            assert export.status_code == 200, export.text
            exported = export.json()
            assert exported["communication_analysis"]["communication_lifecycle"]["media_lifecycle"] == lifecycle
            client.delete(f"/api/analysis/{analysis_id}")
    finally:
        app.state.rtp_stop_trust_runtime = previous_runtime

    for serialized in (response.text, json.dumps(exported, ensure_ascii=False), caplog.text):
        assert secret_marker not in serialized

