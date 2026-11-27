from netparse.engines.tshark import available, TSharkUnavailable, parse_pdml
import pytest

def test_tshark_adapter_reports_missing_dependency_cleanly():
    if not available():
        with pytest.raises(TSharkUnavailable):
            parse_pdml("missing.pcap")
