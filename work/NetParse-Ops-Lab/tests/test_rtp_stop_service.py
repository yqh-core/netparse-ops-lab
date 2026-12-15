from __future__ import annotations

import hashlib
import hmac
import json

from netparse.rtp_stop_collector import RtpStopCollectorBinding, RtpStopCollectorRegistry
from netparse.rtp_stop_secret_source import (
    AllowlistedRtpStopTrustKeyResolver,
    RtpStopSecretSourceUnavailable,
    RtpStopTrustKeyBinding,
)
from netparse.rtp_stop_service import (
    BootstrapRtpStopTrustKeyring,
    RtpStopTrustKey,
    RtpStopTrustRequest,
    RtpStopTrustRuntime,
    SignedRtpStopTrustRecords,
    derive_capture_timestamp_basis,
    resolve_rtp_stop_trust_inputs,
)
from netparse.rtp_stop_trust import ENVELOPE_SCHEMA_VERSION


CAPTURE_ID = "capture:sha256:abc"
SCOPE = {"capture_id": CAPTURE_ID, "section_index": 0, "interface_id": 1}
OBSERVATION = {
    "input_sha256": "a" * 64,
    "interfaces": [
        {
            "section_index": 0,
            "interface_id": 1,
            "timestamp_resolution_seconds": 1e-6,
            "timestamp_resolution_source": "pcapng_if_tsresol",
            "timestamp_offset_seconds": 0.0,
        }
    ],
}


def test_capture_timestamp_basis_is_stable_and_bound_to_exact_interface_and_input():
    first, errors = derive_capture_timestamp_basis(OBSERVATION, SCOPE)
    second, second_errors = derive_capture_timestamp_basis(OBSERVATION, SCOPE)

    assert errors == []
    assert second_errors == []
    assert first is not None and second is not None
    assert first.basis_id == second.basis_id
    assert first.input_sha256 == "a" * 64
    assert first.resolution_seconds == 1e-6
    assert first.offset_seconds == 0.0

    changed = {**OBSERVATION, "input_sha256": "b" * 64}
    third, third_errors = derive_capture_timestamp_basis(changed, SCOPE)
    assert third_errors == []
    assert third is not None
    assert third.basis_id != first.basis_id


def test_capture_timestamp_basis_fails_closed_for_missing_clock_metadata():
    bad = {
        **OBSERVATION,
        "interfaces": [{
            "section_index": 0,
            "interface_id": 1,
            "timestamp_resolution_seconds": None,
            "timestamp_resolution_source": None,
            "timestamp_offset_seconds": None,
        }],
    }
    basis, errors = derive_capture_timestamp_basis(bad, SCOPE)
    assert basis is None
    assert "capture_timestamp_resolution_unavailable" in errors
    assert "capture_timestamp_resolution_source_unavailable" in errors
    assert "capture_timestamp_offset_unavailable" in errors


def test_capture_timestamp_basis_rejects_ambiguous_and_wrong_interface_scope():
    ambiguous = {
        **OBSERVATION,
        "interfaces": OBSERVATION["interfaces"] * 2,
    }
    basis, errors = derive_capture_timestamp_basis(ambiguous, SCOPE)
    assert basis is None
    assert "capture_timestamp_interface_scope_ambiguous" in errors

    other = {**OBSERVATION, "interfaces": [{**OBSERVATION["interfaces"][0], "interface_id": 2}]}
    basis, errors = derive_capture_timestamp_basis(other, SCOPE)
    assert basis is None
    assert "capture_timestamp_interface_scope_not_found" in errors


def test_missing_provider_is_fail_closed_and_never_accepts_request_self_assertion():
    result = resolve_rtp_stop_trust_inputs(
        provider=None,
        capture_observation={**OBSERVATION, "verified": True},
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={"verified": True},
        dialog_state={"verified": True},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc=None,
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
    )
    assert result["trust_status"] == "incomplete"
    assert result["expected_media_policy"] is None
    assert result["continuity_evidence"] is None
    assert result["reason_codes"] == ["trusted_rtp_stop_provider_not_configured"]


def test_provider_is_not_called_until_exact_derived_dialog_context_exists():
    class MustNotBeCalled:
        def get_signed_records(self, request):
            raise AssertionError("provider must not be called for candidate/ambiguous Dialog")

    result = resolve_rtp_stop_trust_inputs(
        provider=MustNotBeCalled(),
        capture_observation=OBSERVATION,
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={"call_id": "call-a", "negotiation_id": "neg-a", "media_index": 0, "offer_frame": 10, "answer_frame": 15},
        dialog_state={"association_status": "CANDIDATE", "dialog_tags": ["from-a", "to-a"]},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
    )
    assert result["trust_status"] == "incomplete"
    assert result["reason_codes"] == ["rtp_stop_exact_dialog_context_not_derived"]


def test_provider_request_contains_only_capture_clock_basis_and_exact_media_identity():
    class TestProvider:
        def __init__(self):
            self.request = None

        def get_signed_records(self, request):
            self.request = request
            return None

    provider = TestProvider()
    collector_registry = RtpStopCollectorRegistry(())
    result = resolve_rtp_stop_trust_inputs(
        provider=provider,
        collector_registry=collector_registry,
        capture_observation=OBSERVATION,
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={
            "call_id": "call-a",
            "negotiation_id": "neg-a",
            "media_index": 0,
            "offer_frame": 10,
            "answer_frame": 15,
        },
        dialog_state={
            "association_status": "DERIVED",
            "dialog_tags": ["from-a", "to-a"],
        },
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
    )
    assert provider.request is not None
    assert isinstance(provider.request, RtpStopTrustRequest)
    assert provider.request.timestamp_basis.basis_id == result["timestamp_basis"]["timestamp_basis_id"]
    assert provider.request.capture_scope == SCOPE
    assert result["trust_status"] == "incomplete"
    assert result["expected_media_policy"] is None
    assert "trusted_rtp_stop_records_missing_or_ambiguous" in result["reason_codes"]


def test_provider_records_are_authenticated_by_existing_verifier():
    policy_key = b"p" * 32
    continuity_key = b"c" * 32
    policy_scope = {"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"}
    now = 1_700_000_000.0
    basis, errors = derive_capture_timestamp_basis(OBSERVATION, SCOPE)
    assert basis is not None and errors == []

    def signed(record_type, issuer, key_id, secret, payload):
        envelope = {
            "schema_version": ENVELOPE_SCHEMA_VERSION,
            "record_type": record_type,
            "issuer_id": issuer,
            "key_id": key_id,
            "issued_at": now - 10,
            "expires_at": now + 100,
            "signature_algorithm": "hmac-sha256",
            "payload": payload,
        }
        raw = json.dumps(envelope,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
        envelope["signature"] = hmac.new(secret,raw,hashlib.sha256).hexdigest()
        return envelope

    policy = {
        "policy_id":"site-policy-a",
        "policy_version":"1",
        **policy_scope,
        "validation_status":"validated",
        "validation_reference":"CHG-100",
        "mode":"continuous_media",
        "max_silence_ms":2000,
        "vad_silence_suppression":False,
        "dtx_silence_suppression":False,
        "rtp_direction":"offerer_to_answerer",
        "valid_from":"2023-11-14T22:00:00Z",
        "valid_until":"2023-11-15T22:00:00Z",
    }
    continuity = {
        "manifest_id":"manifest-a",
        "collector_id":"collector-a",
        "sensor_id":"sensor-a",
        "integrity_reference":"collector-audit/100",
        "scope":SCOPE,
        "continuous":True,
        "direction":"source_to_destination",
        "direction_visibility_verified":True,
        "dropped_packet_count":0,
        "truncated_packet_count":0,
        "filter_applied":False,
        "timestamp_completeness":"complete",
        "timestamp_basis_id":basis.basis_id,
        "timestamp_resolution_seconds":basis.resolution_seconds,
        "timestamp_non_monotonic_count":0,
        "coverage_start_timestamp":90.0,
        "coverage_end_timestamp":103.0,
    }
    records = SignedRtpStopTrustRecords(
        media_policy_envelope=signed("media_policy","policy-admin","policy-1",policy_key,policy),
        continuity_envelope=signed("capture_continuity","collector-a","collector-1",continuity_key,continuity),
    )
    assert "secret_reference" not in records.media_policy_envelope
    assert "secret_reference" not in records.continuity_envelope
    class TestSecretSource:
        def __init__(self):
            self.values = {
                "secret://site-a/policy-1": policy_key,
                "secret://site-a/collector-1": continuity_key,
            }
            self.calls = []

        def read_secret(self, *, secret_reference):
            self.calls.append(secret_reference)
            return self.values.get(secret_reference)

    secret_source = TestSecretSource()
    key_resolver = AllowlistedRtpStopTrustKeyResolver(
        (
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="policy-1",
                secret_reference="secret://site-a/policy-1",
                not_before_timestamp=now - 100,
                not_after_timestamp=now + 100,
            ),
            RtpStopTrustKeyBinding(
                record_type="capture_continuity",
                issuer_id="collector-a",
                key_id="collector-1",
                secret_reference="secret://site-a/collector-1",
                not_before_timestamp=now - 100,
                not_after_timestamp=now + 100,
            ),
        ),
        secret_source=secret_source,
    )

    collector_registry = RtpStopCollectorRegistry((
        RtpStopCollectorBinding(
            issuer_id="collector-a",
            collector_id="collector-a",
            sensor_id="sensor-a",
            site_id="site-a",
            not_before_timestamp=now - 100,
            not_after_timestamp=now + 100,
        ),
    ))

    class TestProvider:
        def get_signed_records(self, request):
            assert request.timestamp_basis.basis_id == basis.basis_id
            return records

    result = resolve_rtp_stop_trust_inputs(
        provider=TestProvider(),
        key_resolver=key_resolver,
        capture_observation=OBSERVATION,
        policy_scope=policy_scope,
        capture_scope=SCOPE,
        media_leg_identity={"call_id":"call-a","negotiation_id":"neg-a","media_index":0,"offer_frame":10,"answer_frame":15},
        dialog_state={"association_status":"DERIVED","dialog_tags":["from-a","to-a"]},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=now,
        collector_registry=collector_registry,
    )
    assert result["trust_status"] == "verified"
    assert result["reason_codes"] == []
    assert result["expected_media_policy"]["dtx_silence_suppression"] is False
    assert result["continuity_evidence"]["trust_provenance"]["issuer_id"] == "collector-a"
    assert result["continuity_evidence"]["scope"] == SCOPE
    assert set(secret_source.calls) == {
        "secret://site-a/policy-1",
        "secret://site-a/collector-1",
    }
    assert "p" * 32 not in repr(result)
    assert "c" * 32 not in repr(result)



def test_keyring_enforces_purpose_rotation_revocation_and_validity_window():
    now = 1_700_000_000.0
    old_key = RtpStopTrustKey(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-old",
        secret=b"o" * 32,
        not_before_timestamp=now - 100,
        not_after_timestamp=now + 100,
    )
    rotated_key = RtpStopTrustKey(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-new",
        secret=b"n" * 32,
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 500,
    )
    revoked_key = RtpStopTrustKey(
        record_type="capture_continuity",
        issuer_id="collector-a",
        key_id="collector-revoked",
        secret=b"r" * 32,
        not_before_timestamp=now - 100,
        not_after_timestamp=now + 100,
        status="revoked",
    )
    future_key = RtpStopTrustKey(
        record_type="capture_continuity",
        issuer_id="collector-a",
        key_id="collector-future",
        secret=b"f" * 32,
        not_before_timestamp=now + 10,
        not_after_timestamp=now + 100,
    )
    expired_key = RtpStopTrustKey(
        record_type="capture_continuity",
        issuer_id="collector-a",
        key_id="collector-expired",
        secret=b"e" * 32,
        not_before_timestamp=now - 100,
        not_after_timestamp=now - 10,
    )
    before_rotation = BootstrapRtpStopTrustKeyring((old_key, rotated_key, revoked_key, future_key, expired_key))

    assert before_rotation.resolve_key(
        record_type="media_policy", issuer_id="policy-admin", key_id="policy-old", now_timestamp=now
    ) == b"o" * 32
    assert before_rotation.resolve_key(
        record_type="capture_continuity", issuer_id="policy-admin", key_id="policy-old", now_timestamp=now
    ) is None
    assert before_rotation.resolve_key(
        record_type="capture_continuity", issuer_id="collector-a", key_id="collector-revoked", now_timestamp=now
    ) is None
    assert before_rotation.resolve_key(
        record_type="capture_continuity", issuer_id="collector-a", key_id="collector-future", now_timestamp=now
    ) is None
    assert before_rotation.resolve_key(
        record_type="capture_continuity", issuer_id="collector-a", key_id="collector-expired", now_timestamp=now
    ) is None
    assert b"o" * 32 not in repr(before_rotation).encode()
    assert b"n" * 32 not in repr(before_rotation).encode()

    # Rotation/revocation is an immutable snapshot replacement: activate the
    # new key ID and revoke the old ID without changing existing snapshots.
    after_rotation = BootstrapRtpStopTrustKeyring((
        RtpStopTrustKey(
            record_type="media_policy", issuer_id="policy-admin", key_id="policy-old",
            secret=b"o" * 32, not_before_timestamp=now - 100,
            not_after_timestamp=now + 100, status="revoked",
        ),
        rotated_key,
    ))
    assert after_rotation.resolve_key(
        record_type="media_policy", issuer_id="policy-admin", key_id="policy-old", now_timestamp=now
    ) is None
    assert after_rotation.resolve_key(
        record_type="media_policy", issuer_id="policy-admin", key_id="policy-new", now_timestamp=now
    ) == b"n" * 32


def test_keyring_rejects_weak_duplicate_and_invalid_key_records():
    now = 1_700_000_000.0
    weak = RtpStopTrustKey(
        record_type="media_policy", issuer_id="policy-admin", key_id="weak",
        secret=b"short", not_before_timestamp=now - 10, not_after_timestamp=now + 10,
    )
    try:
        BootstrapRtpStopTrustKeyring((weak,))
    except ValueError as exc:
        assert "32 secret bytes" in str(exc)
    else:
        raise AssertionError("weak key material must be rejected")

    valid = RtpStopTrustKey(
        record_type="media_policy", issuer_id="policy-admin", key_id="same",
        secret=b"s" * 32, not_before_timestamp=now - 10, not_after_timestamp=now + 10,
    )
    duplicate = RtpStopTrustKey(
        record_type="media_policy", issuer_id="policy-admin", key_id="same",
        secret=b"d" * 32, not_before_timestamp=now - 10, not_after_timestamp=now + 10,
    )
    try:
        BootstrapRtpStopTrustKeyring((valid, duplicate))
    except ValueError as exc:
        assert "duplicate" in str(exc)
    else:
        raise AssertionError("duplicate key identities must be rejected")


def test_signed_record_provider_cannot_supply_its_own_trust_keys():
    records = SignedRtpStopTrustRecords(
        media_policy_envelope={"record_type": "media_policy"},
        continuity_envelope={"record_type": "capture_continuity"},
    )
    assert not hasattr(records, "trusted_keys")



def test_missing_key_resolver_fails_closed_after_record_lookup():
    class TestProvider:
        def get_signed_records(self, request):
            return SignedRtpStopTrustRecords(
                media_policy_envelope={"record_type": "media_policy"},
                continuity_envelope={"record_type": "capture_continuity"},
            )

    collector_registry = RtpStopCollectorRegistry(())
    result = resolve_rtp_stop_trust_inputs(
        provider=TestProvider(),
        collector_registry=collector_registry,
        capture_observation=OBSERVATION,
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={
            "call_id": "call-a", "negotiation_id": "neg-a",
            "media_index": 0, "offer_frame": 10, "answer_frame": 15,
        },
        dialog_state={"association_status": "DERIVED", "dialog_tags": ["from-a", "to-a"]},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
        key_resolver=None,
    )
    assert result["trust_status"] == "incomplete"
    assert result["expected_media_policy"] is None
    assert result["continuity_evidence"] is None
    assert result["reason_codes"] == ["trusted_rtp_stop_key_resolver_not_configured"]


def test_key_resolver_exceptions_do_not_leak_provider_or_secret_details():
    class TestProvider:
        def get_signed_records(self, request):
            return SignedRtpStopTrustRecords(
                media_policy_envelope={"record_type": "media_policy", "issuer_id": "policy-a", "key_id": "key-a"},
                continuity_envelope={"record_type": "capture_continuity", "issuer_id": "collector-a", "key_id": "key-b"},
            )

    class BrokenResolver:
        def resolve_key(self, **kwargs):
            raise RuntimeError("secret-store backend token must not be returned")

    collector_registry = RtpStopCollectorRegistry(())
    result = resolve_rtp_stop_trust_inputs(
        provider=TestProvider(),
        collector_registry=collector_registry,
        capture_observation=OBSERVATION,
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={
            "call_id": "call-a", "negotiation_id": "neg-a",
            "media_index": 0, "offer_frame": 10, "answer_frame": 15,
        },
        dialog_state={"association_status": "DERIVED", "dialog_tags": ["from-a", "to-a"]},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
        key_resolver=BrokenResolver(),
    )
    assert result["trust_status"] == "incomplete"
    assert result["reason_codes"] == ["trusted_rtp_stop_key_resolution_failed"]
    assert "secret-store backend token" not in repr(result)



def test_keyring_snapshot_cannot_be_mutated_reassigned_or_deleted():
    now = 1_700_000_000.0
    key = RtpStopTrustKey(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-immutable",
        secret=b"i" * 32,
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 10,
    )
    keyring = BootstrapRtpStopTrustKeyring((key,))

    assert not hasattr(keyring, "__dict__")
    try:
        keyring._keys = {}
    except AttributeError as exc:
        assert "immutable" in str(exc)
    else:
        raise AssertionError("keyring mapping must not be replaceable")

    try:
        del keyring._keys
    except AttributeError as exc:
        assert "immutable" in str(exc)
    else:
        raise AssertionError("keyring mapping must not be deletable")

    try:
        keyring._keys[("media_policy", "policy-admin", "policy-immutable")] = key
    except TypeError:
        pass
    else:
        raise AssertionError("keyring mapping contents must be read-only")

    assert keyring.resolve_key(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-immutable",
        now_timestamp=now,
    ) == b"i" * 32
    assert "i" * 32 not in repr(keyring)



def test_allowlisted_rtp_secret_resolver_denies_unregistered_and_cross_purpose_keys():
    class Source:
        def __init__(self):
            self.calls = []

        def read_secret(self, *, secret_reference):
            self.calls.append(secret_reference)
            return b"k" * 32

    now = 1_700_000_000.0
    source = Source()
    resolver = AllowlistedRtpStopTrustKeyResolver(
        (
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="policy-1",
                secret_reference="secret://policy/1",
                not_before_timestamp=now - 10,
                not_after_timestamp=now + 10,
            ),
        ),
        secret_source=source,
    )

    assert resolver.resolve_key(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        now_timestamp=now,
    ) == b"k" * 32

    assert resolver.resolve_key(
        record_type="media_policy",
        issuer_id="rogue-issuer",
        key_id="policy-1",
        now_timestamp=now,
    ) is None
    assert resolver.resolve_key(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="unknown-key",
        now_timestamp=now,
    ) is None
    assert resolver.resolve_key(
        record_type="capture_continuity",
        issuer_id="policy-admin",
        key_id="policy-1",
        now_timestamp=now,
    ) is None
    assert source.calls == ["secret://policy/1"]


def test_allowlisted_rtp_secret_resolver_honors_revocation_and_validity_windows():
    class Source:
        def read_secret(self, *, secret_reference):
            return b"z" * 32

    now = 1_700_000_000.0
    resolver = AllowlistedRtpStopTrustKeyResolver(
        (
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="revoked",
                secret_reference="secret://policy/revoked",
                not_before_timestamp=now - 10,
                not_after_timestamp=now + 10,
                status="revoked",
            ),
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="future",
                secret_reference="secret://policy/future",
                not_before_timestamp=now + 10,
                not_after_timestamp=now + 20,
            ),
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="expired",
                secret_reference="secret://policy/expired",
                not_before_timestamp=now - 20,
                not_after_timestamp=now - 10,
            ),
        ),
        secret_source=Source(),
    )

    for key_id in ("revoked", "future", "expired"):
        assert resolver.resolve_key(
            record_type="media_policy",
            issuer_id="policy-admin",
            key_id=key_id,
            now_timestamp=now,
        ) is None


def test_allowlisted_rtp_secret_resolver_rejects_missing_or_weak_material():
    class Source:
        def __init__(self, value):
            self.value = value

        def read_secret(self, *, secret_reference):
            return self.value

    now = 1_700_000_000.0
    binding = RtpStopTrustKeyBinding(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        secret_reference="secret://policy/1",
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 10,
    )
    for value in (None, b"short", bytearray(b"x" * 32)):
        resolver = AllowlistedRtpStopTrustKeyResolver((binding,), Source(value))
        assert resolver.resolve_key(
            record_type="media_policy",
            issuer_id="policy-admin",
            key_id="policy-1",
            now_timestamp=now,
        ) is None


def test_allowlisted_rtp_secret_resolver_sanitizes_secret_source_failures():
    class BrokenSource:
        def read_secret(self, *, secret_reference):
            raise RuntimeError("private vault path and bearer token")

    now = 1_700_000_000.0
    resolver = AllowlistedRtpStopTrustKeyResolver(
        (
            RtpStopTrustKeyBinding(
                record_type="media_policy",
                issuer_id="policy-admin",
                key_id="policy-1",
                secret_reference="vault://private/production/path",
                not_before_timestamp=now - 10,
                not_after_timestamp=now + 10,
            ),
        ),
        BrokenSource(),
    )
    try:
        resolver.resolve_key(
            record_type="media_policy",
            issuer_id="policy-admin",
            key_id="policy-1",
            now_timestamp=now,
        )
    except RtpStopSecretSourceUnavailable as exc:
        assert "private vault path" not in str(exc)
        assert "bearer token" not in str(exc)
    else:
        raise AssertionError("secret source errors must fail closed")


def test_allowlisted_rtp_secret_resolver_snapshot_is_sealed_and_duplicate_safe():
    class Source:
        def read_secret(self, *, secret_reference):
            return b"q" * 32

    now = 1_700_000_000.0
    binding = RtpStopTrustKeyBinding(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        secret_reference="secret://policy/1",
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 10,
    )
    resolver = AllowlistedRtpStopTrustKeyResolver((binding,), Source())
    assert "secret://policy/1" not in repr(binding)
    assert "secret://policy/1" not in repr(resolver)
    assert "q" * 32 not in repr(resolver)

    try:
        resolver._bindings = {}
    except AttributeError as exc:
        assert "immutable" in str(exc)
    else:
        raise AssertionError("secret resolver snapshot must not be replaceable")

    try:
        resolver._bindings[("media_policy", "policy-admin", "policy-1")] = binding
    except TypeError:
        pass
    else:
        raise AssertionError("secret resolver allowlist must be read-only")

    duplicate = RtpStopTrustKeyBinding(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        secret_reference="secret://policy/duplicate",
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 10,
    )
    try:
        AllowlistedRtpStopTrustKeyResolver((binding, duplicate), Source())
    except ValueError as exc:
        assert "duplicate" in str(exc)
    else:
        raise AssertionError("duplicate allowlist identities must be rejected")


def test_allowlisted_rtp_secret_resolver_rejects_invalid_bootstrap_bindings():
    class Source:
        def read_secret(self, *, secret_reference):
            return b"x" * 32

    now = 1_700_000_000.0
    invalid_bindings = (
        RtpStopTrustKeyBinding(
            record_type="unknown",
            issuer_id="issuer",
            key_id="key",
            secret_reference="secret://key",
            not_before_timestamp=now - 1,
            not_after_timestamp=now + 1,
        ),
        RtpStopTrustKeyBinding(
            record_type="media_policy",
            issuer_id=" ",
            key_id="key",
            secret_reference="secret://key",
            not_before_timestamp=now - 1,
            not_after_timestamp=now + 1,
        ),
        RtpStopTrustKeyBinding(
            record_type="media_policy",
            issuer_id="issuer",
            key_id="key",
            secret_reference="secret://key\n",
            not_before_timestamp=now - 1,
            not_after_timestamp=now + 1,
        ),
        RtpStopTrustKeyBinding(
            record_type="media_policy",
            issuer_id="issuer",
            key_id="key",
            secret_reference="secret://key",
            not_before_timestamp=now + 1,
            not_after_timestamp=now - 1,
        ),
    )
    for binding in invalid_bindings:
        try:
            AllowlistedRtpStopTrustKeyResolver((binding,), Source())
        except ValueError:
            pass
        else:
            raise AssertionError("invalid bootstrap allowlist binding must be rejected")



def test_allowlisted_rtp_secret_resolver_caps_secret_size_and_rejects_non_string_purpose():
    class Source:
        def __init__(self, value):
            self.value = value
            self.calls = []

        def read_secret(self, *, secret_reference):
            self.calls.append(secret_reference)
            return self.value

    now = 1_700_000_000.0
    binding = RtpStopTrustKeyBinding(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        secret_reference="secret://policy/1",
        not_before_timestamp=now - 10,
        not_after_timestamp=now + 10,
    )
    source = Source(b"x" * 4097)
    resolver = AllowlistedRtpStopTrustKeyResolver((binding,), source)
    assert resolver.resolve_key(
        record_type="media_policy",
        issuer_id="policy-admin",
        key_id="policy-1",
        now_timestamp=now,
    ) is None
    assert source.calls == ["secret://policy/1"]

    assert resolver.resolve_key(
        record_type=["media_policy"],
        issuer_id="policy-admin",
        key_id="policy-1",
        now_timestamp=now,
    ) is None
    assert source.calls == ["secret://policy/1"]

    try:
        AllowlistedRtpStopTrustKeyResolver(
            (
                RtpStopTrustKeyBinding(
                    record_type=["media_policy"],
                    issuer_id="policy-admin",
                    key_id="policy-1",
                    secret_reference="secret://policy/1",
                    not_before_timestamp=now - 10,
                    not_after_timestamp=now + 10,
                ),
            ),
            source,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("non-string record type must be rejected at bootstrap")


def test_missing_collector_registry_fails_closed_before_provider_lookup():
    class MustNotBeCalled:
        def get_signed_records(self, request):
            raise AssertionError("provider must not be called without trusted collector registry")

    result = resolve_rtp_stop_trust_inputs(
        provider=MustNotBeCalled(),
        capture_observation=OBSERVATION,
        policy_scope={"site_id": "site-a", "service_id": "voice", "device_profile_id": "terminal-a"},
        capture_scope=SCOPE,
        media_leg_identity={
            "call_id": "call-a",
            "negotiation_id": "neg-a",
            "media_index": 0,
            "offer_frame": 10,
            "answer_frame": 15,
        },
        dialog_state={"association_status": "DERIVED", "dialog_tags": ["from-a", "to-a"]},
        expected_rtp_direction="offerer_to_answerer",
        expected_packet_direction="source_to_destination",
        assessment_time_utc="2023-11-14T22:13:20Z",
        last_rtp_timestamp=100.0,
        observation_end_timestamp=103.0,
        now_timestamp=1_700_000_000.0,
    )

    assert result["trust_status"] == "incomplete"
    assert result["reason_codes"] == ["trusted_rtp_stop_collector_registry_not_configured"]


def test_host_runtime_freezes_policy_scope_and_requires_trusted_site_binding():
    scope = {
        "site_id": "site-a",
        "service_id": "voice",
        "device_profile_id": "terminal-a",
    }
    runtime = RtpStopTrustRuntime(
        provider=object(),
        time_source=object(),
        clock_provider=object(),
        key_resolver=object(),
        collector_registry=RtpStopCollectorRegistry(()),
        trusted_site_id="site-a",
        policy_scope=scope,
    )
    scope["service_id"] = "tampered"
    assert runtime.policy_scope["service_id"] == "voice"
    try:
        runtime.policy_scope["site_id"] = "site-b"
    except TypeError:
        pass
    else:
        raise AssertionError("runtime policy scope must be immutable")

    try:
        RtpStopTrustRuntime(
            provider=object(),
            time_source=object(),
            clock_provider=object(),
            key_resolver=object(),
            collector_registry=RtpStopCollectorRegistry(()),
            trusted_site_id="site-b",
            policy_scope={
                "site_id": "site-a",
                "service_id": "voice",
                "device_profile_id": "terminal-a",
            },
        )
    except ValueError:
        pass
    else:
        raise AssertionError("runtime site must match policy site")


def test_fastapi_runtime_is_configured_only_through_host_bootstrap():
    from netparse.api import app, configure_rtp_stop_trust_runtime

    scope = {
        "site_id": "site-a",
        "service_id": "voice",
        "device_profile_id": "terminal-a",
    }
    runtime = RtpStopTrustRuntime(
        provider=object(),
        time_source=object(),
        clock_provider=object(),
        key_resolver=object(),
        collector_registry=RtpStopCollectorRegistry(()),
        trusted_site_id="site-a",
        policy_scope=scope,
    )
    configure_rtp_stop_trust_runtime(runtime)
    assert app.state.rtp_stop_trust_runtime is runtime
    configure_rtp_stop_trust_runtime(None)
    assert app.state.rtp_stop_trust_runtime is None

    try:
        configure_rtp_stop_trust_runtime({"provider": "request-data"})
    except TypeError:
        pass
    else:
        raise AssertionError("request-shaped mappings must not be accepted as trusted runtime")
    assert app.state.rtp_stop_trust_runtime is None
