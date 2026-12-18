from pathlib import Path

from fastapi import Form
from fastapi.testclient import TestClient
from netparse.api import app, _parse_capture_context_field, _parse_capture_contexts_field, _parse_include_observation_timeline, _parse_include_sip_correlations

ROOT=Path(__file__).resolve().parents[1]


def test_local_api_health_sample_and_uploaded_capture():
    with TestClient(app) as client:
        health=client.get('/api/health')
        assert health.status_code==200
        assert health.json()['status']=='ok'
        assert health.json()['version']=='0.3.1'
        assert health.json()['communication_analysis'] is True
        assert 'SIP/UDP' in health.json()['communication_protocols']
        assert 'SIP/TCP (bounded stream framing)' in health.json()['communication_protocols']

        sample=client.get('/api/sample')
        assert sample.status_code==200
        assert sample.json()['packet_count']==10
        assert sample.json()['field_schema_version']=='1.0.0'
        sample_tcp_fields=[f for pkt in sample.json()['packets'] for f in pkt['fields'] if f['layer']=='TCP']
        assert sample_tcp_fields and all(f['schema_version']=='1.0.0' for f in sample_tcp_fields)
        assert sample.json()['session_count']==1
        stream_capability=sample.json()['capabilities']['tcp_stream_reassembly']
        assert stream_capability['status']=='phase_1'
        assert 'first-captured overlap preservation' in stream_capability['features']
        assert 'full TCP stream reassembly' not in sample.json()['capabilities']['not_implemented']

        data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
        uploaded=client.post('/api/analyze',files={'file':('field-test.pcap',data,'application/octet-stream')})
        assert uploaded.status_code==200
        assert uploaded.json()['filename']=='field-test.pcap'
        assert uploaded.json()['packet_count']==10
        capture_observation=uploaded.json()['capture_observation']
        assert capture_observation['schema_version']=='capture-observation-1'
        assert capture_observation['packet_statistics']['packet_count']==10
        assert 'interface_drop_counters' in capture_observation['metadata_availability']
        assert 'packet_direction' in capture_observation['metadata_availability']
        assert 'unknown, not zero' in capture_observation['quality_scope_note']
        # The default remains full byte-stream analysis and keeps the original schema.
        default_session=uploaded.json()['sessions'][0]
        assert 'summary' in default_session['stream_analysis']
        assert 'directions' in default_session['stream_analysis']
        assert 'status' not in default_session['stream_analysis']

        diagnostics=client.post('/api/analyze',
            data={'tcp_mode':'diagnostics_only'},
            files={'file':('field-test.pcap',data,'application/octet-stream')})
        assert diagnostics.status_code==200
        diag_report=diagnostics.json()
        assert diag_report['tcp_analysis_mode']=='diagnostics_only'
        assert diag_report['packet_count']==uploaded.json()['packet_count']
        assert diag_report['session_count']==uploaded.json()['session_count']
        diag_session=diag_report['sessions'][0]
        assert diag_session['handshake']==default_session['handshake']
        assert diag_session['duplicate_ack_events']==default_session['duplicate_ack_events']
        assert diag_session['stream_analysis']['status']=='sequence_diagnostics_only'
        assert diag_session['stream_analysis']['directions']
        assert all(d['payload_retained'] is False for d in diag_session['stream_analysis']['directions'].values())
        assert 'without retaining or comparing payload bytes' in diag_session['stream_analysis']['reason'].lower()
        assert isinstance(diag_report['packets'][0]['frame_hex_truncated'], bool)
        assert len(diag_report['packets'][0]['frame_hex'].split())<=256

        batch=client.post('/api/analyze-batch',
            data={
                'capture_points':'["Client","Server"]',
                'capture_roles':'["client","server"]',
            },
            files=[
                ('files',('client.pcap',data,'application/octet-stream')),
                ('files',('server.pcap',data,'application/octet-stream')),
            ])
        assert batch.status_code==200
        assert batch.json()['file_count']==2
        assert batch.json()['total_packets']==20
        assert batch.json()['multi_point_flow_count']==1

        batch_diagnostics=client.post('/api/analyze-batch',
            data={
                'capture_points':'["Client","Server"]',
                'capture_roles':'["client","server"]',
                'tcp_mode':'diagnostics_only',
            },
            files=[
                ('files',('client.pcap',data,'application/octet-stream')),
                ('files',('server.pcap',data,'application/octet-stream')),
            ])
        assert batch_diagnostics.status_code==200
        assert batch_diagnostics.json()['multi_point_flow_count']==1
        assert all(
            session['stream_analysis']['status']=='sequence_diagnostics_only'
            for capture in batch_diagnostics.json()['captures']
            for session in capture['sessions']
        )

        page=client.get('/')
        assert page.status_code==200
        assert 'NetParse' in page.text
        assert 'TCP Operations Analyzer' in page.text
        assert 'id="captureQualityPanel"' in page.text
        assert 'id="captureQualityList"' in page.text
        assert 'function renderCaptureQuality()' in page.text
        assert 'data-quality-frame' in page.text
        assert 'quality-caveat' in page.text
        assert 'Confidence:' in page.text
        assert '未报告（不等于 0）' in page.text
        assert 'id="communicationPanel"' in page.text
        assert 'commSipTcpIncomplete' in page.text
        assert 'commInitiatorDirection' in page.text
        assert 'commReliable100rel' in page.text
        assert 'communicationPrackState' in page.text
        assert 'dialog_direction' in page.text
        assert 'rtp_unlinked_candidate_flows' in page.text
        assert 'commRtpUnlinked' in page.text
        assert 'commRtpUnlinkedNote' in page.text
        assert 'commNon2xxAck' in page.text
        assert 'commNon2xxAckObserved' in page.text
        assert 'commNon2xxAckMissing' in page.text
        assert 'non_2xx_ack' in page.text
        assert '100rel' in page.text
        assert 'id="communicationScenarioFilter"' in page.text
        assert 'renderCommunication' in page.text
        assert 'renderCommunicationLifecycleNotice' in page.text
        assert 'Call lifecycle preview is incomplete' in page.text
        assert '通话生命周期预览不完整' in page.text
        assert 'id="tcpMode"' in page.text
        assert 'diagnostics_only' in page.text
        assert 'Full byte-stream reconstruction (default)' in page.text
        assert 'id="packetPager"' in page.text
        assert 'const PACKET_PAGE_SIZE=200' in page.text
        assert 'rows.slice(start,end)' in page.text



def test_cli_accepts_explicit_tcp_diagnostics_only_mode(tmp_path, monkeypatch, capsys):
    import sys
    from netparse import cli

    capture = tmp_path / "tiny.pcap"
    capture.write_bytes(b"pcap-placeholder")
    seen = {}

    def fake_analyze(data, filename, tcp_mode="full"):
        seen["data"] = data
        seen["filename"] = filename
        seen["tcp_mode"] = tcp_mode
        return {"ok": True}

    monkeypatch.setattr(cli, "analyze_capture", fake_analyze)
    monkeypatch.setattr(
        sys, "argv",
        ["netparse", "analyze", str(capture), "--tcp-mode", "diagnostics_only"],
    )
    cli.main()

    assert seen["data"] == b"pcap-placeholder"
    assert seen["filename"] == "tiny.pcap"
    assert seen["tcp_mode"] == "diagnostics_only"
    assert capsys.readouterr().out.strip() == '{"ok": true}'



def test_service_diagnostics_mode_drops_payload_byte_buffers_but_full_mode_keeps_them(monkeypatch):
    import netparse.service as service

    sample = ROOT / "samples" / "tcp_ops_lab.pcap"
    capture_bytes = sample.read_bytes()
    observed = []

    def inspect_before_sessions(parsed, **kwargs):
        observed.append({
            "mode": kwargs.get("stream_mode", "full"),
            "payload_bytes": [len(packet.payload_bytes) for packet in parsed if packet.tcp],
            "frame_hex_bytes": [len(packet.frame_hex.split()) for packet in parsed],
        })
        return []

    monkeypatch.setattr(service, "analyze_sessions", inspect_before_sessions)

    full = service.analyze_capture(capture_bytes, tcp_mode="full")
    diagnostics = service.analyze_capture(capture_bytes, tcp_mode="diagnostics_only")

    assert full["packet_count"] == diagnostics["packet_count"] == 10
    assert observed[0]["mode"] == "full"
    assert any(n > 0 for n in observed[0]["payload_bytes"])
    assert max(observed[0]["frame_hex_bytes"]) <= 4096
    assert observed[1]["mode"] == "diagnostics_only"
    assert all(n == 0 for n in observed[1]["payload_bytes"])
    assert max(observed[1]["frame_hex_bytes"]) <= 256



def test_on_demand_packet_summary_and_selected_frame_detail_round_trip():
    with TestClient(app) as client:
        data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
        inline=client.get('/api/sample').json()
        full_pos=next(i for i,p in enumerate(inline['packets'])
                      if p.get('tcp') and p['tcp'].get('window_effective') is not None)
        full_packet=inline['packets'][full_pos]
        session=next(s for s in inline['sessions']
                     if s['first_packet']<=full_packet['index']<=s['last_packet'])
        sender=f"{full_packet['ip']['src']}:{full_packet['tcp']['src_port']}"
        shift=session['window_scale_by_sender'][sender]

        response=client.post('/api/analyze-batch',
            data={
                'capture_points':'["Client"]',
                'capture_roles':'["client"]',
                'packet_detail_mode':'on_demand',
            },
            files=[('files',('client.pcap',data,'application/octet-stream'))])
        assert response.status_code==200, response.text
        report=response.json()
        assert report['packet_detail_mode']=='on_demand'
        capture=report['captures'][0]
        assert capture['packet_detail_mode']=='on_demand'
        assert len(capture['packets'])==inline['packet_count']
        summary=capture['packets'][full_pos]
        assert summary['detail_available'] is True
        assert summary['details_loaded'] is False
        assert summary['fields']==[]
        assert summary['diagnostics']==[]
        assert summary['frame_hex']==''
        assert summary['payload_hex']==''
        assert summary['data_offset'] is not None
        frame=data[summary['data_offset']:summary['data_offset']+summary['captured_len']]
        assert len(frame)==summary['captured_len']

        detail=client.post('/api/packet-detail',
            data={
                'packet_index':str(summary['index']),
                'timestamp':str(summary['timestamp']),
                'original_len':str(summary['original_len']),
                'link_type':str(summary['link_type']),
                'window_scale_shift':str(shift),
                'tcp_mode':'full',
            },
            files={'frame':(f"packet-{summary['index']}.frame",frame,'application/octet-stream')})
        assert detail.status_code==200, detail.text
        decoded=detail.json()
        assert decoded['index']==full_packet['index']
        assert decoded['frame_hex']==full_packet['frame_hex']
        assert [field['id'] for field in decoded['fields']]==[field['id'] for field in full_packet['fields']]
        assert [field['raw_hex'] for field in decoded['fields']]==[field['raw_hex'] for field in full_packet['fields']]
        assert decoded['tcp']['window_effective']==full_packet['tcp']['window_effective']


def test_on_demand_uses_compact_session_facts_and_preserves_session_parity(monkeypatch):
    import netparse.service as service
    from netparse.models import PacketSessionFact

    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    inline=service.analyze_capture(data,packet_detail_mode='inline')
    observed={}
    original=service.analyze_sessions

    def inspect(parsed, **kwargs):
        observed['facts']=parsed
        observed['is_fact']=[isinstance(packet,PacketSessionFact) for packet in parsed]
        observed['has_field_tree']=[hasattr(packet,'fields') for packet in parsed]
        observed['payload_lengths']=[len(packet.payload_bytes) for packet in parsed if packet.tcp]
        return original(parsed, **kwargs)

    monkeypatch.setattr(service,'analyze_sessions',inspect)
    report=service.analyze_capture(data,packet_detail_mode='on_demand')

    assert report['packet_detail_mode']=='on_demand'
    assert all(observed['is_fact'])
    assert not any(observed['has_field_tree'])
    assert any(length>0 for length in observed['payload_lengths'])
    assert report['sessions']==inline['sessions']

    tcp_keys=('src_port','dst_port','seq','ack','flags','window_raw','window_effective',
              'window_scale_shift','payload_length','checksum_status','header_length')
    ip_keys=('src','dst','version','ttl','protocol','total_length','header_length',
             'identification','flags','fragment_offset')
    transport_keys=('src_port','dst_port','length','payload_length','checksum_status')
    for summary,full_packet in zip(report['packets'],inline['packets']):
        assert summary['index']==full_packet['index']
        assert summary['timestamp']==full_packet['timestamp']
        assert summary['captured_len']==full_packet['captured_len']
        assert summary['original_len']==full_packet['original_len']
        assert summary['link_type']==full_packet['link_type']
        assert summary['interface_id']==full_packet['interface_id']
        assert summary['data_offset']==full_packet['data_offset']
        assert summary['protocol_stack']==full_packet['protocol_stack']
        assert summary['summary']==full_packet['summary']
        assert summary['tcp']==({k:v for k,v in full_packet['tcp'].items() if k in tcp_keys}
                                if full_packet['tcp'] else None)
        assert summary['ip']==({k:v for k,v in full_packet['ip'].items() if k in ip_keys}
                               if full_packet['ip'] else None)
        assert summary['transport']==({k:v for k,v in full_packet['transport'].items() if k in transport_keys}
                                      if full_packet['transport'] else None)
        expected_counts={}
        capture_warnings=[]
        for diagnostic in full_packet['diagnostics']:
            severity=diagnostic['severity']
            expected_counts[severity]=expected_counts.get(severity,0)+1
            if diagnostic['code']=='CAPTURE_METADATA':
                capture_warnings.append(diagnostic['detail'])
        assert summary['diagnostics_count']==len(full_packet['diagnostics'])
        assert summary['diagnostics_by_severity']==expected_counts
        assert summary['capture_warnings']==capture_warnings
        assert summary['error']==full_packet['error']
    assert all(packet['fields']==[] and packet['frame_hex']=='' and packet['payload_hex']==''
               for packet in report['packets'])
    assert all(packet['detail_available'] and not packet['details_loaded']
               for packet in report['packets'])

    # The list response reuses each fact's already-decoded metadata dicts/layer list
    # after session analysis, rather than allocating a second projected copy.
    tcp_index=next(i for i,packet in enumerate(observed['facts']) if packet.tcp)
    fact=observed['facts'][tcp_index]
    summary=report['packets'][tcp_index]
    assert summary['tcp'] is fact.tcp
    assert summary['ip'] is fact.ip
    assert summary['transport'] == {key: value for key, value in fact.transport.items()
                                    if key in transport_keys}
    assert summary['transport'] is not fact.transport
    assert fact.tcp is fact.transport  # decoder's TCP transport metadata is intentionally aliased
    assert summary['protocol_stack'] is fact.protocol_stack
    assert fact.payload_bytes==b''  # released only after stream analysis finished


def test_pcapng_frame_offsets_point_to_original_epb_and_spb_bytes():
    import struct
    from netparse.pcap import iter_capture

    def block(block_type, body):
        length=12+len(body)
        return struct.pack('<II',block_type,length)+body+struct.pack('<I',length)

    shb=block(0x0A0D0D0A,struct.pack('<IHHq',0x1A2B3C4D,1,0,-1))
    idb=block(1,struct.pack('<HHI',1,0,65535))
    epb_frame=bytes.fromhex('00112233445566778899aabb0800')
    epb_padded=epb_frame+bytes((-len(epb_frame))%4)
    epb=block(6,struct.pack('<IIIII',0,0,1234567,len(epb_frame),len(epb_frame))+epb_padded)
    spb_frame=bytes.fromhex('aabbccddeeff0011223344550800')
    spb_padded=spb_frame+bytes((-len(spb_frame))%4)
    spb=block(3,struct.pack('<I',len(spb_frame))+spb_padded)
    data=shb+idb+epb+spb
    packets=list(iter_capture(data))
    assert len(packets)==2
    assert data[packets[0].data_offset:packets[0].data_offset+packets[0].captured_len]==epb_frame
    assert data[packets[1].data_offset:packets[1].data_offset+packets[1].captured_len]==spb_frame



def test_on_demand_compacts_packet_signatures_only_after_multi_point_correlation():
    with TestClient(app) as client:
        data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
        files=[
            ('files',('client.pcap',data,'application/octet-stream')),
            ('files',('server.pcap',data,'application/octet-stream')),
        ]
        metadata={
            'capture_points':'["Client","Server"]',
            'capture_roles':'["client","server"]',
        }
        inline=client.post('/api/analyze-batch',data=metadata,files=files)
        assert inline.status_code==200, inline.text
        on_demand=client.post('/api/analyze-batch',
            data={**metadata,'packet_detail_mode':'on_demand'},
            files=files)
        assert on_demand.status_code==200, on_demand.text

        full=inline.json()
        compact=on_demand.json()
        assert compact['packet_detail_mode']=='on_demand'
        assert compact['correlated_flow_count']==full['correlated_flow_count']
        assert compact['multi_point_flow_count']==full['multi_point_flow_count']
        assert compact['correlation_warnings']==full['correlation_warnings']

        for full_capture,compact_capture in zip(full['captures'],compact['captures']):
            assert len(full_capture['sessions'])==len(compact_capture['sessions'])
            for full_session,compact_session in zip(full_capture['sessions'],compact_capture['sessions']):
                assert full_session['findings']==compact_session['findings']
                assert full_session['connection_fingerprint']==compact_session['connection_fingerprint']
                assert full_session['packet_signatures']
                assert 'packet_signatures' not in compact_session

        assert full['correlated_flows']
        for full_flow,compact_flow in zip(full['correlated_flows'],compact['correlated_flows']):
            assert full_flow['flow_key']==compact_flow['flow_key']
            assert full_flow['segment_visibility']==compact_flow['segment_visibility']
            assert full_flow['common_segment_count']==compact_flow['common_segment_count']
            assert len(full_flow['observations'])==len(compact_flow['observations'])
            for full_observation,compact_observation in zip(full_flow['observations'],compact_flow['observations']):
                assert full_observation['packet_signatures']
                assert 'packet_signatures' not in compact_observation
                assert {
                    key:value for key,value in full_observation.items()
                    if key!='packet_signatures'
                }==compact_observation

        assert len(__import__('json').dumps(compact)) < len(__import__('json').dumps(full))




def test_on_demand_batch_uses_server_pages_and_streaming_full_export():
    import json

    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    files=[
        ('files',('client.pcap',data,'application/octet-stream')),
        ('files',('server.pcap',data,'application/octet-stream')),
    ]
    metadata={
        'capture_points':'["Client","Server"]',
        'capture_roles':'["client","server"]',
        'packet_detail_mode':'on_demand',
    }
    with TestClient(app) as client:
        response=client.post('/api/analyze-batch',data=metadata,files=files)
        assert response.status_code==200, response.text
        report=response.json()
        analysis_id=report['analysis_id']
        assert report['total_packets']==20
        assert report['file_count']==2
        assert report['multi_point_flow_count']==1

        for capture in report['captures']:
            paging=capture['packet_paging']
            assert paging['server_side'] is True
            assert paging['total_count']==capture['packet_count']==10
            assert len(capture['packets'])==10
            assert all(packet['detail_available'] for packet in capture['packets'])

        first=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':0,'limit':3,'protocol':'TCP'},
        )
        assert first.status_code==200, first.text
        first_page=first.json()
        assert first_page['total_count']==10
        assert first_page['filtered_count']>0
        assert len(first_page['packets'])==3
        assert all(packet['tcp'] for packet in first_page['packets'])

        second=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':3,'limit':3,'protocol':'TCP'},
        )
        assert second.status_code==200, second.text
        second_page=second.json()
        assert second_page['packets'][0]['index']>first_page['packets'][-1]['index']
        assert second_page['has_previous'] is True

        tcp_all=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':0,'limit':200,'protocol':'TCP'},
        ).json()['packets']
        ipv4_all=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':0,'limit':200,'protocol':'IPv4'},
        ).json()['packets']
        assert tcp_all and ipv4_all
        ipv4_indexes={packet['index'] for packet in ipv4_all}
        assert all(packet['index'] in ipv4_indexes for packet in tcp_all)
        assert all(any(layer.startswith('IPv4') for layer in packet['protocol_stack'])
                   for packet in ipv4_all)

        searched=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':0,'limit':20,'search':'SYN','protocol':'TCP'},
        )
        assert searched.status_code==200, searched.text
        assert all('SYN' in packet['tcp']['flags'] for packet in searched.json()['packets'])

        too_many=client.get(
            f"/api/analysis/{analysis_id}/captures/0/packets",
            params={'offset':0,'limit':201},
        )
        assert too_many.status_code==400
        invalid=client.get('/api/analysis/not-a-valid-analysis/captures/0/packets')
        assert invalid.status_code==404

        exported=client.get(f'/api/analysis/{analysis_id}/export')
        assert exported.status_code==200, exported.text[:500]
        full=json.loads(exported.content)
        assert len(full['captures'])==2
        for capture_index,capture in enumerate(full['captures']):
            assert len(capture['packets'])==10
            assert [p['index'] for p in capture['packets']]==list(range(1,11))
            page=client.get(
                f"/api/analysis/{analysis_id}/captures/{capture_index}/packets",
                params={'offset':0,'limit':200},
            ).json()
            assert page['packets']==capture['packets']
        assert full['correlated_flow_count']==report['correlated_flow_count']
        assert full['correlated_flows']==report['correlated_flows']

        closed=client.delete(f'/api/analysis/{analysis_id}')
        assert closed.status_code==200 and closed.json()['closed'] is True
        missing=client.get(f'/api/analysis/{analysis_id}/captures/0/packets')
        assert missing.status_code==404


def test_on_demand_single_capture_uses_report_store_and_exports_all_summaries():
    import json

    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        response=client.post(
            '/api/analyze',
            data={'packet_detail_mode':'on_demand'},
            files={'file':('single.pcap',data,'application/octet-stream')},
        )
        assert response.status_code==200, response.text
        report=response.json()
        analysis_id=report['analysis_id']
        assert report['packet_paging']['server_side'] is True
        assert len(report['packets'])==report['packet_count']==10

        page=client.get(
            f'/api/analysis/{analysis_id}/captures/0/packets',
            params={'offset':0,'limit':4},
        )
        assert page.status_code==200, page.text
        assert len(page.json()['packets'])==4

        exported=client.get(f'/api/analysis/{analysis_id}/export')
        assert exported.status_code==200
        complete=json.loads(exported.content)
        assert len(complete['packets'])==10
        assert complete['packets'][:4]==page.json()['packets']
        client.delete(f'/api/analysis/{analysis_id}')


def test_transport_finding_budget_matches_api_export_and_batch_capture_scopes(monkeypatch):
    import json
    import netparse.service as service
    from netparse.transport_findings import apply_transport_finding_budget as apply_budget

    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()

    def finding(code, frames):
        return {
            "schema_version": "transport-finding.v1",
            "finding_id": code.lower(),
            "rule_id": code,
            "protocol": "TCP",
            "evidence_refs": [{"type": "frame", "frame": frame} for frame in frames],
            "evidence_total_count": len(frames),
            "evidence_truncated": False,
        }

    monkeypatch.setattr(
        service,
        "project_tcp_session_findings",
        lambda session, capture_completeness="UNKNOWN": [
            finding("TCP_TEST_FIRST", [1, 2]),
            finding("TCP_TEST_SECOND", [3]),
        ],
    )

    def constrained_budget(report, packet_findings_by_frame=None):
        return apply_budget(
            report,
            packet_findings_by_frame,
            finding_limit=1,
            evidence_ref_limit=1,
        )

    monkeypatch.setattr(service, "apply_transport_finding_budget", constrained_budget)

    with TestClient(app) as client:
        inline = client.post(
            "/api/analyze",
            files={"file": ("budget-inline.pcap", data, "application/octet-stream")},
        )
        assert inline.status_code == 200, inline.text
        inline_report = inline.json()
        inline_budget = inline_report["transport_finding_budget"]
        assert inline_budget["status"] == "truncated"
        assert inline_budget["findings"] == {
            "discovered": 2, "emitted": 1, "omitted": 1,
        }
        assert inline_budget["evidence_refs"] == {
            "discovered": 3, "emitted": 1, "omitted": 2,
        }
        assert len(inline_report["sessions"][0]["transport_findings"]) == 1
        inline_finding = inline_report["sessions"][0]["transport_findings"][0]
        assert inline_finding["evidence_refs"] == [{"type": "frame", "frame": 1}]
        assert inline_finding["evidence_truncated"] is True
        assert inline_finding["evidence_omitted_count"] == 1

        on_demand = client.post(
            "/api/analyze",
            data={"packet_detail_mode": "on_demand"},
            files={"file": ("budget-on-demand.pcap", data, "application/octet-stream")},
        )
        assert on_demand.status_code == 200, on_demand.text
        on_demand_report = on_demand.json()
        analysis_id = on_demand_report["analysis_id"]
        assert on_demand_report["transport_finding_budget"] == inline_budget
        assert on_demand_report["sessions"][0]["transport_findings"] == inline_report["sessions"][0]["transport_findings"]

        exported = client.get(f"/api/analysis/{analysis_id}/export")
        assert exported.status_code == 200
        exported_report = json.loads(exported.content)
        assert exported_report["transport_finding_budget"] == on_demand_report["transport_finding_budget"]
        assert exported_report["sessions"][0]["transport_findings"] == on_demand_report["sessions"][0]["transport_findings"]
        client.delete(f"/api/analysis/{analysis_id}")

        batch = client.post(
            "/api/analyze-batch",
            data={
                "capture_points": '["Capture A","Capture B"]',
                "capture_roles": '["client","server"]',
            },
            files=[
                ("files", ("capture-a.pcap", data, "application/octet-stream")),
                ("files", ("capture-b.pcap", data, "application/octet-stream")),
            ],
        )
        assert batch.status_code == 200, batch.text
        batch_report = batch.json()
        assert batch_report["transport_finding_budget"]["status"] == "truncated"
        assert batch_report["transport_finding_budget"]["budget_model"] == "independent_per_capture_no_shared_finding_allowance"
        assert batch_report["transport_finding_budget"]["findings"] == {
            "discovered": 4, "emitted": 2, "omitted": 2,
        }
        assert batch_report["transport_finding_budget"]["evidence_refs"] == {
            "discovered": 6, "emitted": 2, "omitted": 4,
        }
        for capture in batch_report["captures"]:
            assert capture["transport_finding_budget"]["findings"] == {
                "discovered": 2, "emitted": 1, "omitted": 1,
            }
            assert len(capture["sessions"][0]["transport_findings"]) == 1


def test_upload_size_limits_return_413_without_materializing_full_upload(monkeypatch):
    from fastapi.testclient import TestClient
    import netparse.api as api_module

    monkeypatch.setattr(api_module, "MAX_CAPTURE_BYTES", 4)
    with TestClient(app) as client:
        single = client.post(
            "/api/analyze",
            files={"file": ("too-large.pcap", b"12345", "application/octet-stream")},
        )
        assert single.status_code == 413

        monkeypatch.setattr(api_module, "MAX_CAPTURE_BYTES", 3)
        private_name = "customer-555-PRIVATE-IDENTIFIER.pcap"
        oversized_batch_file = client.post(
            "/api/analyze-batch",
            data={"capture_points": "[]", "capture_roles": "[]"},
            files=[("files", (private_name, b"1234", "application/octet-stream"))],
        )
        assert oversized_batch_file.status_code == 413
        assert private_name not in oversized_batch_file.text
        assert "per-file upload limit" in oversized_batch_file.text

        monkeypatch.setattr(api_module, "MAX_CAPTURE_BYTES", 100)
        monkeypatch.setattr(api_module, "MAX_BATCH_BYTES", 7)
        batch = client.post(
            "/api/analyze-batch",
            data={"capture_points": "[]", "capture_roles": "[]"},
            files=[
                ("files", ("a.pcap", b"1234", "application/octet-stream")),
                ("files", ("b.pcap", b"5678", "application/octet-stream")),
            ],
        )
        assert batch.status_code == 413



def test_server_report_store_enforces_ttl_and_per_analysis_storage_limit(monkeypatch):
    import time
    import netparse.api as api_module
    import netparse.report_store as store_module

    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        # A deliberately tiny report quota must fail explicitly, not return a
        # silently truncated packet list or keep an orphaned temporary database.
        monkeypatch.setattr(store_module,'ANALYSIS_MAX_BYTES',1)
        limited=client.post(
            '/api/analyze-batch',
            data={'packet_detail_mode':'on_demand'},
            files=[('files',('too-large-report.pcap',data,'application/octet-stream'))],
        )
        assert limited.status_code==507, limited.text

        monkeypatch.setattr(store_module,'ANALYSIS_MAX_BYTES',256*1024*1024)
        monkeypatch.setattr(store_module,'ANALYSIS_TTL_SECONDS',1)
        created=client.post(
            '/api/analyze-batch',
            data={'packet_detail_mode':'on_demand'},
            files=[('files',('expiring.pcap',data,'application/octet-stream'))],
        )
        assert created.status_code==200, created.text
        analysis_id=created.json()['analysis_id']
        with api_module.packet_report_store._lock:
            api_module.packet_report_store._entries[analysis_id].last_access=time.time()-10
        expired=client.get(f'/api/analysis/{analysis_id}/captures/0/packets')
        assert expired.status_code==404


def test_single_capture_api_preserves_legacy_shape_and_accepts_explicit_context():
    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        legacy=client.post('/api/analyze',files={'file':('legacy.pcap',data,'application/octet-stream')})
        assert legacy.status_code==200, legacy.text
        legacy_context=legacy.json()['capture_observation']['observation_context']
        assert legacy_context == {
            'capture_point':'Unspecified observation point',
            'capture_point_source':'default_unknown',
            'capture_role':'unknown',
            'capture_role_source':'default_unknown',
        }
        assert 'capture_context' not in legacy_context

        enriched=client.post('/api/analyze',
            data={
                'capture_point':'Client-side TAP',
                'capture_role':'client',
                'capture_context':'{"observation_id":"obs-1","sensor_id":"sensor-1","interface_scopes":["section:0/interface:0"],"clock":{"validity":"unknown"}}',
            },
            files={'file':('context.pcap',data,'application/octet-stream')})
        assert enriched.status_code==200, enriched.text
        observation=enriched.json()['capture_observation']
        context=observation['observation_context']['capture_context']
        assert context['capture_id']==observation['capture_id']
        assert context['sensor_id']=='sensor-1'
        assert context['observation_id']=='obs-1'
        assert context['interface_scopes']==['section:0/interface:0']
        assert context['clock']['validity']=='unknown'
        assert context['clock']['offset_seconds'] is None

        invalid=client.post('/api/analyze',
            data={'capture_context':'["not-an-object"]'},
            files={'file':('invalid-context.pcap',data,'application/octet-stream')})
        assert invalid.status_code==400


def test_batch_api_keeps_optional_context_bound_to_each_capture():
    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        response=client.post('/api/analyze-batch',
            data={
                'capture_points':'["Client","SBC"]',
                'capture_roles':'["client","sbc"]',
                'capture_contexts':'[{"sensor_id":"sensor-client"},{"sensor_id":"sensor-sbc"}]',
            },
            files=[
                ('files',('client.pcap',data,'application/octet-stream')),
                ('files',('sbc.pcap',data,'application/octet-stream')),
            ])
        assert response.status_code==200, response.text
        captures=response.json()['captures']
        assert len(captures)==2
        contexts=[item['capture_observation']['observation_context']['capture_context'] for item in captures]
        assert [item['sensor_id'] for item in contexts]==['sensor-client','sensor-sbc']
        assert [item['capture_id'] for item in contexts]==[item['capture_observation']['capture_id'] for item in captures]
        assert all(item['clock']['validity']=='unknown' for item in contexts)


def test_optional_context_form_defaults_work_for_direct_endpoint_callers():
    # The TCP paging/scale tools call endpoint functions directly rather than
    # through ASGI, so FastAPI's Form marker is not replaced with its default.
    assert _parse_capture_context_field(Form("") ) is None
    assert _parse_capture_contexts_field(Form("[]")) == []


def test_timeline_form_flag_omitted_defaults_false_for_http_and_direct_callers():
    assert _parse_include_observation_timeline(Form(False)) is False
    assert _parse_include_observation_timeline(False) is False
    assert _parse_include_observation_timeline("true") is True
    assert _parse_include_observation_timeline("1") is True
    assert _parse_include_observation_timeline("false") is False


def test_single_capture_timeline_is_opt_in_and_links_original_frames():
    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        legacy=client.post('/api/analyze',
            files={'file':('legacy-timeline.pcap',data,'application/octet-stream')})
        assert legacy.status_code==200, legacy.text
        legacy_observation=legacy.json()['capture_observation']
        assert 'observation_timeline' not in legacy_observation
        assert all('first_frame_number' not in row for row in legacy_observation['interfaces'])

        enabled=client.post('/api/analyze',
            data={'include_observation_timeline':'true'},
            files={'file':('timeline.pcap',data,'application/octet-stream')})
        assert enabled.status_code==200, enabled.text
        observation=enabled.json()['capture_observation']
        timeline=observation['observation_timeline']
        assert timeline['cross_capture_comparison']=='not_performed'
        assert timeline['normalization_applied'] is False
        assert timeline['tracks']
        track=timeline['tracks'][0]
        assert track['capture_id']==observation['capture_id']
        assert track['first_frame_number']==1
        assert track['last_frame_number']==observation['packet_statistics']['packet_count']
        assert track['scope_key'].startswith('section:0/interface:')
        assert track['clock_validity']=='unknown'
        assert track['time_alignment']=='independent_raw'


def test_batch_timeline_keeps_each_capture_track_identity_separate():
    data=(ROOT/'samples'/'tcp_ops_lab.pcap').read_bytes()
    with TestClient(app) as client:
        response=client.post('/api/analyze-batch',
            data={
                'capture_points':'["Client TAP","SBC mirror"]',
                'capture_roles':'["client","sbc"]',
                'include_observation_timeline':'true',
            },
            files=[
                ('files',('client.pcap',data,'application/octet-stream')),
                ('files',('sbc.pcap',data,'application/octet-stream')),
            ])
        assert response.status_code==200, response.text
        captures=response.json()['captures']
        assert len(captures)==2
        tracks=[item['capture_observation']['observation_timeline']['tracks'] for item in captures]
        assert all(items for items in tracks)
        # Identical bytes retain the same content identity, while the timeline
        # track ID includes the upload instance index so both observations stay separate.
        assert tracks[0][0]['capture_id'] == tracks[1][0]['capture_id']
        assert tracks[0][0]['observation_index'] == 0
        assert tracks[1][0]['observation_index'] == 1
        assert tracks[0][0]['track_id'] != tracks[1][0]['track_id']
        assert tracks[0][0]['capture_point']=='Client TAP'
        assert tracks[1][0]['capture_point']=='SBC mirror'
        assert all(item['cross_capture_comparison']=='not_performed' for item in [
            capture['capture_observation']['observation_timeline'] for capture in captures
        ])



def test_sip_correlation_form_flag_defaults_false_and_batch_api_is_opt_in():
    assert _parse_include_sip_correlations(Form(False)) is False
    assert _parse_include_sip_correlations(False) is False
    assert _parse_include_sip_correlations("true") is True
    assert _parse_include_sip_correlations("1") is True
    assert _parse_include_sip_correlations("false") is False

    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(app) as client:
        legacy = client.post(
            "/api/analyze-batch",
            files=[
                ("files", ("left.pcap", data, "application/octet-stream")),
                ("files", ("right.pcap", data, "application/octet-stream")),
            ],
        )
        assert legacy.status_code == 200, legacy.text
        assert "sip_transaction_correlations" not in legacy.json()

        enabled = client.post(
            "/api/analyze-batch",
            data={"include_sip_correlations": "true"},
            files=[
                ("files", ("left.pcap", data, "application/octet-stream")),
                ("files", ("right.pcap", data, "application/octet-stream")),
            ],
        )
        assert enabled.status_code == 200, enabled.text
        assert enabled.json()["sip_transaction_correlations"]["status"] == "candidate_edges_only"
        assert enabled.json()["sip_transaction_correlations"]["edge_count"] == 0



def test_sip_dialog_correlation_flag_defaults_false_and_operator_view_is_opt_in():
    assert _parse_include_sip_correlations(Form(False)) is False
    assert _parse_include_sip_correlations(False) is False
    assert _parse_include_sip_correlations("true") is True
    assert _parse_include_sip_correlations("false") is False

    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(app) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert '<input id="includeSipDialogCorrelations" type="checkbox">' in page.text
        assert 'id="sipDialogCorrelationPanel"' in page.text
        assert "function renderSipDialogCorrelations()" in page.text
        assert "include_sip_dialog_correlations" in page.text

        legacy = client.post(
            "/api/analyze-batch",
            files=[
                ("files", ("left.pcap", data, "application/octet-stream")),
                ("files", ("right.pcap", data, "application/octet-stream")),
            ],
        )
        assert legacy.status_code == 200, legacy.text
        assert "sip_dialog_correlations" not in legacy.json()

        enabled = client.post(
            "/api/analyze-batch",
            data={"include_sip_dialog_correlations": "true"},
            files=[
                ("files", ("left.pcap", data, "application/octet-stream")),
                ("files", ("right.pcap", data, "application/octet-stream")),
            ],
        )
        assert enabled.status_code == 200, enabled.text
        assert enabled.json()["sip_dialog_correlations"]["status"] == "candidate_edges_only"
        assert enabled.json()["sip_dialog_correlations"]["edge_count"] == 0
        assert "sip_transaction_correlations" not in enabled.json()


def test_unexpected_analysis_exceptions_are_redacted_from_api_responses(monkeypatch):
    """Unexpected parser/provider failures must not disclose exception text to clients."""
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret_marker = "rtp-record-provider-private-secret-do-not-leak"

    def fail_with_private_detail(*args, **kwargs):
        raise RuntimeError(secret_marker)

    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(api_module.app) as client:
        monkeypatch.setattr(api_module, "analyze_capture", fail_with_private_detail)
        single = client.post(
            "/api/analyze",
            files={"file": ("private-error.pcap", data, "application/octet-stream")},
        )
        assert single.status_code == 400
        assert single.json()["detail"] == (
            "Could not analyze capture. Internal error details are withheld."
        )
        assert secret_marker not in single.text

        monkeypatch.setattr(api_module, "analyze_capture_batch", fail_with_private_detail)
        batch = client.post(
            "/api/analyze-batch",
            files=[("files", ("private-error.pcap", data, "application/octet-stream"))],
        )
        assert batch.status_code == 400
        assert batch.json()["detail"] == (
            "Could not compare captures. Internal error details are withheld."
        )
        assert secret_marker not in batch.text

        monkeypatch.setattr(api_module, "analyze_packet_frame", fail_with_private_detail)
        detail = client.post(
            "/api/packet-detail",
            data={"packet_index": "1", "original_len": "64", "link_type": "1"},
            files={"frame": ("private-frame.bin", bytes(64), "application/octet-stream")},
        )
        assert detail.status_code == 400
        assert detail.json()["detail"] == (
            "Could not decode selected frame. Internal error details are withheld."
        )
        assert secret_marker not in detail.text

        sample = client.get("/api/sample")
        assert sample.status_code == 500
        assert sample.json()["detail"] == (
            "Sample capture could not be analyzed. Internal error details are withheld."
        )
        assert secret_marker not in sample.text

def test_unexpected_value_errors_are_redacted_from_api_responses(monkeypatch):
    """Internal ValueError messages are no safer to expose than other exceptions."""
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret_marker = "decoder-private-value-error-secret-do-not-leak"

    def fail_with_private_value_error(*args, **kwargs):
        raise ValueError(secret_marker)

    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(api_module.app) as client:
        monkeypatch.setattr(api_module, "analyze_capture", fail_with_private_value_error)
        single = client.post(
            "/api/analyze",
            files={"file": ("value-error.pcap", data, "application/octet-stream")},
        )
        assert single.status_code == 400
        assert "Could not analyze capture." in single.json()["detail"]
        assert secret_marker not in single.text

        monkeypatch.setattr(api_module, "analyze_capture_batch", fail_with_private_value_error)
        batch = client.post(
            "/api/analyze-batch",
            files=[("files", ("value-error.pcap", data, "application/octet-stream"))],
        )
        assert batch.status_code == 400
        assert "Could not compare captures." in batch.json()["detail"]
        assert secret_marker not in batch.text

        monkeypatch.setattr(api_module, "analyze_packet_frame", fail_with_private_value_error)
        detail = client.post(
            "/api/packet-detail",
            data={"packet_index": "1", "original_len": "64", "link_type": "1"},
            files={"frame": ("frame.bin", bytes(64), "application/octet-stream")},
        )
        assert detail.status_code == 400
        assert "Could not decode selected frame." in detail.json()["detail"]
        assert secret_marker not in detail.text

        sample = client.get("/api/sample")
        assert sample.status_code == 500
        assert "Sample capture could not be analyzed." in sample.json()["detail"]
        assert secret_marker not in sample.text

def test_malformed_request_json_is_redacted_from_api_responses():
    """Malformed client JSON must not be echoed through JSONDecodeError text."""
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret_marker = "client-json-private-marker-do-not-echo"
    data = (ROOT / "samples" / "tcp_ops_lab.pcap").read_bytes()
    with TestClient(api_module.app) as client:
        single = client.post(
            "/api/analyze",
            data={"capture_context": f"{{{secret_marker}"},
            files={"file": ("bad-context.pcap", data, "application/octet-stream")},
        )
        assert single.status_code == 400
        assert secret_marker not in single.text

        batch = client.post(
            "/api/analyze-batch",
            data={"capture_points": f"not-json-{secret_marker}"},
            files=[("files", ("bad-metadata.pcap", data, "application/octet-stream"))],
        )
        assert batch.status_code == 400
        assert "Invalid capture-point metadata." in batch.json()["detail"]
        assert secret_marker not in batch.text

        detail = client.post(
            "/api/packet-detail",
            data={
                "packet_index": "1",
                "original_len": "64",
                "link_type": "1",
                "capture_warnings": f"[{secret_marker}",
            },
            files={"frame": ("frame.bin", bytes(64), "application/octet-stream")},
        )
        assert detail.status_code == 400
        assert secret_marker not in detail.text



def test_report_store_packet_page_sqlite_errors_are_redacted(monkeypatch):
    import sqlite3
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret = "/srv/private/customer-incident/report-store.sqlite3: disk I/O error"

    def fail_page(*args, **kwargs):
        raise sqlite3.OperationalError(secret)

    monkeypatch.setattr(api_module.packet_report_store, "get_page", fail_page)
    with TestClient(api_module.app) as client:
        response = client.get("/api/analysis/private-id/captures/0/packets")
    assert response.status_code == 500
    assert response.json()["detail"] == "Packet page could not be read. Internal error details are withheld."
    assert secret not in response.text


def test_report_export_start_sqlite_errors_are_redacted(monkeypatch):
    import sqlite3
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret = "/srv/private/customer-incident/export.sqlite3: database is malformed"

    def fail_validate(*args, **kwargs):
        raise sqlite3.DatabaseError(secret)

    monkeypatch.setattr(api_module.packet_report_store, "validate", fail_validate)
    with TestClient(api_module.app) as client:
        response = client.get("/api/analysis/private-id/export")
    assert response.status_code == 500
    assert response.json()["detail"] == "Report export could not be started. Internal error details are withheld."
    assert secret not in response.text


def test_streaming_export_runtime_errors_do_not_echo_exception_or_traceback(monkeypatch, caplog):
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret = "/srv/private/customer-incident/export.sqlite3: internal iterator failure"

    def broken_export(*args, **kwargs):
        yield b'{"partial":'
        raise RuntimeError(secret)

    monkeypatch.setattr(api_module.packet_report_store, "validate", lambda *args, **kwargs: None)
    monkeypatch.setattr(api_module.packet_report_store, "iter_export", broken_export)
    with TestClient(api_module.app) as client:
        response = client.get("/api/analysis/private-id/export")
    assert response.status_code == 200
    assert response.content == b'{"partial":'
    assert secret not in response.text
    assert secret not in caplog.text
    assert "internal details withheld" in caplog.text.lower()


def test_report_export_first_stream_read_sqlite_errors_are_redacted(monkeypatch):
    import sqlite3
    from fastapi.testclient import TestClient
    from netparse import api as api_module

    secret = "/srv/private/customer-incident/export.sqlite3: first iterator read failed"

    def fail_before_first_chunk(*args, **kwargs):
        raise sqlite3.OperationalError(secret)
        yield b""

    monkeypatch.setattr(api_module.packet_report_store, "validate", lambda *args, **kwargs: None)
    monkeypatch.setattr(api_module.packet_report_store, "iter_export", fail_before_first_chunk)
    with TestClient(api_module.app) as client:
        response = client.get("/api/analysis/private-id/export")
    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Report export could not be started. Internal error details are withheld."
    )
    assert secret not in response.text
