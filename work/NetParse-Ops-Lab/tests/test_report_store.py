from __future__ import annotations

import json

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
