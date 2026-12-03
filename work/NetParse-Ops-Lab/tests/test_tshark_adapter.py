from types import SimpleNamespace

import pytest

import netparse.engines.tshark as adapter
from netparse.engines.tshark import (
    available, TSharkUnavailable, TSharkExecutionTimeout, parse_pdml,
)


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


def test_tshark_pdml_timeout_is_a_readable_domain_error(monkeypatch):
    import subprocess

    monkeypatch.setattr(adapter, "find_executable", lambda: "tshark")

    def timed_out(*args, **kwargs):
        assert kwargs["timeout"] == 3
        raise subprocess.TimeoutExpired(args[0], timeout=3)

    monkeypatch.setattr(adapter.subprocess, "run", timed_out)
    with pytest.raises(TSharkExecutionTimeout, match="PDML decode exceeded 3 seconds"):
        parse_pdml("long-capture.pcap", timeout=3)


def test_tshark_version_timeout_keeps_successful_pdml_result(monkeypatch):
    import subprocess

    xml = '<pdml><packet><proto name="frame"><field name="frame.number" show="1"/></proto></packet></pdml>'
    calls = iter([
        SimpleNamespace(returncode=0, stdout=xml, stderr=""),
        subprocess.TimeoutExpired(["tshark", "--version"], timeout=10),
    ])

    def fake_run(*args, **kwargs):
        result = next(calls)
        if isinstance(result, subprocess.TimeoutExpired):
            raise result
        return result

    monkeypatch.setattr(adapter, "find_executable", lambda: "tshark")
    monkeypatch.setattr(adapter.subprocess, "run", fake_run)

    result = parse_pdml("sample.pcap")
    assert len(result["packets"]) == 1
    assert "version query timed out after 10 seconds" in result["tshark_version"]


def test_cli_converts_tshark_timeout_to_concise_usage_error(monkeypatch, capsys):
    import sys
    import netparse.cli as cli

    def raise_timeout(*_args, **_kwargs):
        raise TSharkExecutionTimeout("TShark PDML decode exceeded 3 seconds for slow.pcap")

    monkeypatch.setattr(cli, "parse_pdml", raise_timeout)
    monkeypatch.setattr(sys, "argv", ["netparse", "tshark", "slow.pcap"])

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 2
    assert "PDML decode exceeded 3 seconds" in capsys.readouterr().err
