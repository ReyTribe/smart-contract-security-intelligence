"""
Text from audit-report PDFs, with repairs for two layouts pypdf reads badly:

- glued words: older LaTeX reports (Zellic 2022-23) space words with TJ kerning
  smaller than pypdf's half-space threshold, so "It is possible" comes out as
  "Itispossible". Re-extracted with a tighter threshold.
- one word per line: Google-Docs exports (Trail of Bits 2022+) draw each word in
  its own text object, and pypdf breaks the line after every word. Rebuilt by
  grouping the drawn fragments by baseline.
"""

import io
import logging
import re
import threading
import unicodedata

_local = threading.local()
_patched = False
_lock = threading.Lock()


def _install_space_patch() -> None:
    """Let a thread scale pypdf's word-gap threshold (thread-local, default unchanged)."""
    global _patched
    with _lock:
        if _patched:
            return
        try:
            from pypdf._text_extraction._text_extractor import TextExtraction
        except ImportError:  # pypdf internals moved: keep plain extraction
            _patched = True
            return
        original = TextExtraction._handle_tf

        def handle_tf(self, operands):
            original(self, operands)
            self._space_width *= getattr(_local, "space_factor", 1.0)

        TextExtraction._handle_tf = handle_tf
        _patched = True


def space_ratio(text: str) -> float:
    letters = sum(1 for ch in text if not ch.isspace())
    return text.count(" ") / max(letters, 1)


def single_word_line_ratio(text: str) -> float:
    lines = [line for line in text.splitlines() if line.strip()]
    return sum(1 for line in lines if len(line.split()) == 1) / max(len(lines), 1)


def _page_lines(page) -> str:
    """Rebuild lines from the positions of the drawn text fragments."""
    fragments: list[tuple[float, float, str]] = []

    def visit(text, cm, tm, _font, _size):
        text = text.replace("\n", " ").strip()
        if not text:
            return
        x, y = tm[4], tm[5]
        fragments.append((x * cm[1] + y * cm[3] + cm[5], x * cm[0] + y * cm[2] + cm[4], text))

    page.extract_text(visitor_text=visit)
    lines: list[list[tuple[float, str]]] = []
    baseline = None
    for y, x, text in sorted(fragments, key=lambda f: (-round(f[0], 1), f[1])):
        if baseline is None or abs(y - baseline) > 2.0:
            lines.append([])
            baseline = y
        lines[-1].append((x, text))
    return "\n".join(" ".join(text for _, text in sorted(line)) for line in lines)


def pdf_text(data: bytes) -> str:
    from pypdf import PdfReader

    logging.getLogger("pypdf").setLevel(logging.ERROR)
    reader = PdfReader(io.BytesIO(data))
    text = "\n".join(page.extract_text() or "" for page in reader.pages)

    if space_ratio(text) < 0.08:
        _install_space_patch()
        _local.space_factor = 0.4
        try:
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
        finally:
            _local.space_factor = 1.0

    if single_word_line_ratio(text) > 0.5:
        text = "\n".join(_page_lines(page) for page in reader.pages)

    return normalize(text)


def normalize(text: str) -> str:
    """Ligatures (ﬁ, ﬃ) and odd spaces folded so labels like "Difficulty:" match; control characters dropped."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)
    return re.sub(r"[ \t ]+", " ", text)
