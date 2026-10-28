import pytest

from scsi.audit import pdf


def test_html_renders_tables_and_escapes_title():
    html = pdf.to_html("# R\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n`code`", "x<y", "run 1")
    assert "<table>" in html and "<code>code</code>" in html
    assert "<title>x&lt;y</title>" in html and "run 1" in html


def test_missing_browser_is_reported(monkeypatch):
    monkeypatch.setattr(pdf, "find_browser", lambda: None)
    with pytest.raises(pdf.PdfUnavailable):
        pdf.to_pdf("<p>x</p>")


@pytest.mark.skipif(pdf.find_browser() is None, reason="no headless Chrome")
def test_pdf_is_produced():
    data = pdf.to_pdf(pdf.to_html("# Report\n\nBody", "t"))
    assert data.startswith(b"%PDF")


def test_report_html_never_renders_raw_html_or_loads_files():
    from scsi.audit import pdf

    html = pdf.to_html('<iframe src="file:///etc/passwd"></iframe>\n\n![x](https://evil.example/b.png)', "R")
    assert "<iframe" not in html and "&lt;iframe" in html
    assert "default-src 'none'" in html   # the remote image is blocked by the CSP
