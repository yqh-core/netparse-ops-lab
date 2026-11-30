from pathlib import Path
from fastapi.testclient import TestClient
from netparse.api import app

ROOT=Path(__file__).resolve().parents[1]


def test_local_api_health_sample_and_uploaded_capture():
    with TestClient(app) as client:
        health=client.get('/api/health')
        assert health.status_code==200
        assert health.json()['status']=='ok'
        assert health.json()['version']=='0.3.1'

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

        page=client.get('/')
        assert page.status_code==200
        assert 'NetParse' in page.text
        assert 'TCP Operations Analyzer' in page.text
