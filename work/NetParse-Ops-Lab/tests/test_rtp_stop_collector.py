import pytest

from netparse.rtp_stop_collector import (
    RtpStopCollectorBinding,
    RtpStopCollectorRegistry,
)


NOW = 1_700_000_000.0


def _binding(**changes):
    values = {
        "issuer_id": "collector-a",
        "collector_id": "collector-a",
        "sensor_id": "sensor-a",
        "site_id": "site-west",
        "not_before_timestamp": NOW - 100,
        "not_after_timestamp": NOW + 100,
        "status": "active",
    }
    values.update(changes)
    return RtpStopCollectorBinding(**values)


def _authorize(registry, **changes):
    values = {
        "issuer_id": "collector-a",
        "collector_id": "collector-a",
        "sensor_id": "sensor-a",
        "site_id": "site-west",
        "now_timestamp": NOW,
    }
    values.update(changes)
    return registry.authorization_errors(**values)


def test_registered_collector_sensor_site_is_authorized():
    registry = RtpStopCollectorRegistry((_binding(),))

    assert _authorize(registry) == []
    assert "RtpStopCollectorRegistry" in repr(registry)
    assert "sensor-a" not in repr(registry)


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"issuer_id": "unknown", "collector_id": "unknown"}, "capture_continuity_collector_unregistered"),
        ({"collector_id": "other-collector"}, "capture_continuity_issuer_mismatch"),
        ({"sensor_id": "sensor-other"}, "capture_continuity_collector_sensor_mismatch"),
        ({"site_id": "site-east"}, "capture_continuity_collector_site_mismatch"),
        ({"issuer_id": ""}, "capture_continuity_collector_identity_missing"),
        ({"sensor_id": ""}, "capture_continuity_collector_identity_missing"),
        ({"site_id": ""}, "capture_continuity_collector_site_identity_missing"),
        ({"now_timestamp": float("nan")}, "capture_continuity_collector_registry_time_invalid"),
        ({"now_timestamp": True}, "capture_continuity_collector_registry_time_invalid"),
    ],
)
def test_collector_registry_rejects_unknown_or_mismatched_identity(changes, expected):
    registry = RtpStopCollectorRegistry((_binding(),))

    assert expected in _authorize(registry, **changes)


@pytest.mark.parametrize(
    ("binding_changes", "expected"),
    [
        ({"status": "revoked"}, "capture_continuity_collector_revoked"),
        (
            {"not_before_timestamp": NOW + 10, "not_after_timestamp": NOW + 100},
            "capture_continuity_collector_registration_not_yet_valid",
        ),
        (
            {"not_before_timestamp": NOW - 100, "not_after_timestamp": NOW - 10},
            "capture_continuity_collector_registration_expired",
        ),
    ],
)
def test_collector_registry_enforces_revocation_and_validity(binding_changes, expected):
    registry = RtpStopCollectorRegistry((_binding(**binding_changes),))

    assert expected in _authorize(registry)


def test_collector_registry_rejects_duplicate_and_invalid_bootstrap_entries():
    valid = _binding()
    duplicate = _binding()
    with pytest.raises(ValueError, match="duplicate"):
        RtpStopCollectorRegistry((valid, duplicate))

    invalid = (
        _binding(issuer_id=" issuer-a"),
        _binding(collector_id="different-collector"),
        _binding(sensor_id=""),
        _binding(site_id=""),
        _binding(not_before_timestamp=float("nan")),
        _binding(not_after_timestamp=NOW - 100),
        _binding(status="pending"),
    )
    for binding in invalid:
        with pytest.raises(ValueError):
            RtpStopCollectorRegistry((binding,))


def test_collector_registry_snapshot_is_immutable_and_replacement_based():
    first = RtpStopCollectorRegistry((_binding(),))
    revoked = RtpStopCollectorRegistry((_binding(status="revoked"),))

    assert not hasattr(first, "__dict__")
    with pytest.raises(AttributeError, match="immutable"):
        first._bindings = {}
    with pytest.raises(AttributeError, match="immutable"):
        del first._bindings

    assert _authorize(first) == []
    assert "capture_continuity_collector_revoked" in _authorize(revoked)
