"""Render docs/whitepaper.md to docs/flagtrail-whitepaper.pdf.

    uv run --with markdown python scripts/whitepaper_pdf.py   # needs weasyprint on PATH
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import markdown  # type: ignore[import-not-found]

ROOT = Path(__file__).resolve().parents[1]
CSS = """
@page { size: A4; margin: 22mm 20mm 22mm 20mm;
  @bottom-center { content: "flagtrail whitepaper · " counter(page);
                   font: 8.5pt Helvetica, Arial, sans-serif; color: #5F6B7A; } }
@page :first { @bottom-center { content: none; } }
body { font: 10.5pt/1.55 "Helvetica Neue", Helvetica, Arial, sans-serif; color: #0E1726; }
h1 { font-size: 26pt; line-height: 1.1; letter-spacing: -0.02em; margin: 0 0 6pt; }
h1 + p em { color: #5F6B7A; }
h2 { font-size: 15pt; margin: 22pt 0 6pt; padding-top: 8pt; border-top: 1px solid #E3E6EA;
     break-after: avoid; }
h3 { font-size: 11.5pt; margin: 14pt 0 4pt; break-after: avoid; }
p, li { orphans: 3; widows: 3; }
ul { padding-left: 16pt; } li { margin: 2pt 0; }
code { font: 9pt Menlo, "DejaVu Sans Mono", monospace; background: #F1F3F6;
       padding: 0 2pt; border-radius: 2pt; }
table { width: 100%; border-collapse: collapse; margin: 8pt 0 10pt; font-size: 9pt;
        break-inside: avoid; }
th, td { text-align: left; vertical-align: top; padding: 4pt 6pt; border-bottom: 1px solid #E3E6EA; }
th { color: #4A5568; font-weight: 600; border-bottom: 1px solid #0E1726; }
a { color: #0E1726; text-decoration: none; }
"""


def main() -> None:
    text = (ROOT / "docs/whitepaper.md").read_text(encoding="utf-8")
    body = markdown.markdown(text, extensions=["tables", "sane_lists"])
    html = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>flagtrail whitepaper</title>'
            f"<style>{CSS}</style></head><body>{body}</body></html>")
    out = ROOT / "docs/flagtrail-whitepaper.pdf"
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "whitepaper.html"
        src.write_text(html, encoding="utf-8")
        subprocess.run(["weasyprint", str(src), str(out)], check=True)
    print(f"wrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
