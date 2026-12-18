from pathlib import Path


def test_streamed_export_is_validated_before_download():
    html = (Path(__file__).parents[1] / "web" / "index.html").read_text(encoding="utf-8")
    start = html.index("async function exportReport()")
    end = html.index("\n$('langToggle')", start)
    export_function = html[start:end]

    assert "await response.text()" in export_function
    assert "JSON.parse(exportText)" in export_function
    assert "exported.analysis_id!==analysis.analysis_id" in export_function
    assert "exported=null" in export_function
    assert "new Blob([exportText]" in export_function
    assert "await response.blob()" not in export_function
    assert "exportIntegrityError" in html
