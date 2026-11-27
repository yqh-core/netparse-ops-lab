from types import SimpleNamespace

import pytest

import netparse.engines.tshark as adapter
from netparse.engines.tshark import available, TSharkUnavailable, parse_pdml


def test_tshark_adapter_reports_missing_dependency_cleanly(monkeypatch):
    monkeypatch.setattr(adapter, "find_executable", lambda: None)
    assert available() is False
    with pytest.raises(TSharkUnavailable):
        parse_pdml("missing.pcap")


def test_tshark_adapter_flattens_nested_pdml_and_pins_utf8(monkeypatch):
    xml = (
        '<pdml><packet><proto name="frame"><field name="frame.number" show="1"/></proto>'
        '<proto name="tcp"><field name="tcp.flags" show="0x0100">'
        '<field name="tcp.flags.ae" show="True" value="1"/></field></proto></packet></pdml>'
    )
    calls = iter([
        SimpleNamespace(returncode=0, stdout=xml, stderr=""),
        SimpleNamespace(returncode=0, stdout="TShark (Wireshark) 4.6.6\n", stderr=""),
    ])
    observed = []

    def fake_run(*args, **kwargs):
        observed.append(kwargs)
        return next(calls)

    monkeypatch.setattr(adapter, "find_executable", lambda: "C:/Program Files/Wireshark/tshark.exe")
    monkeypatch.setattr(adapter.subprocess, "run", fake_run)

    result = parse_pdml("sample.pcap")
    assert result["packets"][0]["fields"][-1]["name"] == "tcp.flags.ae"
    assert result["packets"][0]["fields"][-1]["show"] == "True"
    assert "4.6.6" in result["tshark_version"]
    assert observed[0]["encoding"] == "utf-8"
    assert observed[0]["errors"] == "replace"


def test_tshark_adapter_searches_standard_windows_install_path(monkeypatch):
    monkeypatch.setattr(adapter.shutil, "which", lambda name: None)
    monkeypatch.setattr(adapter.os.path, "exists", lambda path: path == r"C:\Program Files\Wireshark\tshark.exe")
    assert adapter.find_executable() == r"C:\Program Files\Wireshark\tshark.exe"
