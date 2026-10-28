"""
Report -> PDF.

The Markdown report is rendered to print-styled HTML (markdown-it) and printed
by a local headless Chrome/Chromium, the same engine a reader would use to
"Save as PDF". No browser, no PDF: callers get PdfUnavailable and should offer
the Markdown/HTML instead. SCSI_CHROME points at a browser binary explicitly.
"""

import os
import shutil
import subprocess
import tempfile
from html import escape
from pathlib import Path

from markdown_it import MarkdownIt


CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome",
]

PRINT_CSS = """
@page { size: A4; margin: 18mm 16mm; }
body { font: 10.5pt/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: #111827; }
h1 { font-size: 20pt; margin: 0 0 6pt; } h2 { font-size: 14pt; margin: 18pt 0 6pt; border-bottom: 1px solid #d1d5db; padding-bottom: 3pt; }
h3 { font-size: 11.5pt; margin: 14pt 0 4pt; break-after: avoid; }
code, pre { font: 9pt/1.4 ui-monospace, Menlo, Consolas, monospace; } code { background: #f3f4f6; padding: 0 2px; border-radius: 2px; }
pre { background: #f3f4f6; padding: 6pt; white-space: pre-wrap; word-break: break-word; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0; font-size: 9.5pt; } th, td { border: 1px solid #d1d5db; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #f3f4f6; } a { color: #1d4ed8; text-decoration: none; }
.meta { color: #6b7280; font-size: 9pt; margin-bottom: 12pt; }
"""


class PdfUnavailable(RuntimeError):
    pass


# Chrome renders the page from a file:// URL: it may load nothing (no local files, no remote beacons).
CSP = """<meta http-equiv='Content-Security-Policy' content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">"""


def to_html(markdown: str, title: str, subtitle: str = "") -> str:
    # Report text quotes untrusted code and agent output: raw HTML is shown as text, never rendered.
    body = MarkdownIt("commonmark", {"html": False}).enable("table").render(markdown)
    meta = f'<div class="meta">{escape(subtitle)}</div>' if subtitle else ""
    return (f"<!doctype html><html><head><meta charset='utf-8'>{CSP}<title>{escape(title)}</title>"
            f"<style>{PRINT_CSS}</style></head><body>{meta}{body}</body></html>")


def find_browser() -> str | None:
    override = os.environ.get("SCSI_CHROME")
    for candidate in ([override] if override else []) + CHROME_CANDIDATES:
        path = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if path and os.path.exists(path):
            return path
    return None


def to_pdf(html: str, timeout: int = 120) -> bytes:
    browser = find_browser()
    if browser is None:
        raise PdfUnavailable("no headless Chrome/Chromium found (set SCSI_CHROME)")
    with tempfile.TemporaryDirectory(prefix="scsi-pdf-") as tmp:
        source, target = Path(tmp) / "report.html", Path(tmp) / "report.pdf"
        source.write_text(html, encoding="utf-8")
        command = [browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                   f"--user-data-dir={tmp}/profile", f"--print-to-pdf={target}", source.as_uri()]
        try:
            subprocess.run(command, capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PdfUnavailable(f"browser failed: {exc}") from exc
        if not target.exists() or target.stat().st_size == 0:
            raise PdfUnavailable("browser produced no PDF")
        return target.read_bytes()
