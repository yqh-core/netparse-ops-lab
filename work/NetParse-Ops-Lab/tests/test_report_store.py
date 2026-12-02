from __future__ import annotations

import json
import time

from netparse.report_store import PacketReportStore


def test_streaming_export_coalesces_chunks_and_preserves_multi_capture_packet_order(tmp_path):
    store = PacketReportStore(root=tmp_path)
    analysis_id = store.create()
    packet_counts = (5000, 17)
    try:
        for capture_index, count in enumerate(packet_counts):
            for packet_index in range(1, count + 1):
                store.append_packet(
                    analysis_id, capture_index,
                    {
                        "index": packet_index,
                        "summary": f"TCP packet {packet_index} from capture {capture_index} — 网络报文",
                        "protocol_stack": ["Ethernet", "IPv4", "TCP"],
                        "tcp": {"src_port": 49152 + capture_index, "dst_port": 443, "flags": ["ACK"]},
                    },
                )
        store.save_report(
            analysis_id,
            {
                "packet_detail_mode": "on_demand",
                "file_count": len(packet_counts),
                "captures": [
                    {"filename": f"capture-{i}.pcap", "packet_count": count, "packets": []}
                    for i, count in enumerate(packet_counts)
                ],
                "sessions": [], "findings": [], "correlated_flows": [],
            },
        )
        chunks = list(store.iter_export(analysis_id))
        payload = b"".join(chunks)
        report = json.loads(payload)
        assert [len(capture["packets"]) for capture in report["captures"]] == list(packet_counts)
        for capture in report["captures"]:
            assert [packet["index"] for packet in capture["packets"]] == list(range(1, len(capture["packets"]) + 1))
            assert all("网络报文" in packet["summary"] for packet in capture["packets"])
        assert len(chunks) <= (len(payload) // (64 * 1024)) + 3
        assert len(chunks) < sum(packet_counts) // 10
    finally:
        store.delete(analysis_id)


def test_export_pins_report_against_ttl_and_defers_delete_until_complete(tmp_path):
    from netparse.report_store import ANALYSIS_TTL_SECONDS

    store = PacketReportStore(root=tmp_path)
    analysis_id = store.create()
    try:
        for packet_index in range(1, 4001):
            store.append_packet(
                analysis_id, 0,
                {
                    "index": packet_index,
                    "summary": f"TCP packet {packet_index}",
                    "protocol_stack": ["Ethernet", "IPv4", "TCP"],
                },
            )
        store.save_report(
            analysis_id,
            {
                "packet_detail_mode": "on_demand",
                "packet_count": 4000,
                "packets": [],
                "sessions": [],
                "findings": [],
                "correlated_flows": [],
            },
        )
        entry = store._entries[analysis_id]
        db_path = entry.path
        export = store.iter_export(analysis_id)
        first_chunk = next(export)
        assert first_chunk

        # Simulate a TTL expiry while the HTTP client is paused between chunks.
        entry.last_access = time.time() - ANALYSIS_TTL_SECONDS - 1
        store.cleanup()
        assert db_path.exists()
        assert store.delete(analysis_id) is True
        assert db_path.exists()

        # The ID is closed to new requests, while the already-started export
        # continues reading its pinned connection and emits valid full JSON.
        try:
            store.validate(analysis_id)
        except KeyError:
            pass
        else:
            raise AssertionError("delete-requested analysis must reject new requests")

        payload = first_chunk + b"".join(export)
        report = json.loads(payload)
        assert len(report["packets"]) == 200
        assert report["packet_paging"]["total_count"] == 4000
        assert not db_path.exists()
    finally:
        try:
            export.close()
        except (UnboundLocalError, Exception):
            pass
        store.delete(analysis_id)
