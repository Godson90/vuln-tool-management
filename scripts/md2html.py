"""Convert a Markdown doc to print-styled HTML for Chrome -> PDF.

Usage: python scripts/md2html.py <in.md> <out.html>
Used by `make runbook-pdf`.
"""
import datetime
import re
import sys

import markdown

src, out = sys.argv[1], sys.argv[2]
text = open(src).read()

# Render GFM task-list checkboxes as glyphs (python-markdown has no task-list ext by default).
text = re.sub(r"- \[ \] ", "- ☐ ", text)
text = re.sub(r"- \[[xX]\] ", "- ☑ ", text)

body = markdown.markdown(
    text, extensions=["tables", "fenced_code", "toc", "sane_lists", "attr_list"]
)

CSS = """
@page { size: A4; margin: 16mm 15mm 18mm 15mm; }
* { box-sizing: border-box; }
body { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
  font-size: 10.3pt; line-height: 1.46; color: #14181c; margin: 0;
  -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.cover { border-bottom: 3px solid #0f8a7e; padding-bottom: 10px; margin-bottom: 20px; }
.cover .kicker { font: 600 8.5pt "SF Mono", ui-monospace, Menlo, monospace;
  letter-spacing: .14em; text-transform: uppercase; color: #0a5f57; }
.cover .meta { color: #55636c; font-size: 8.7pt; margin-top: 4px; }
h1 { font-size: 21pt; color: #0e1519; margin: 4px 0 2px; letter-spacing: -.01em; }
h2 { font-size: 14pt; color: #0e1519; margin: 20px 0 8px; padding-bottom: 4px;
  border-bottom: 1px solid #dce2e6; break-after: avoid; }
h3 { font-size: 11.5pt; color: #0a5f57; margin: 14px 0 5px; break-after: avoid; }
p { margin: 6px 0; }
a { color: #0a5f57; text-decoration: none; }
ul, ol { margin: 6px 0; padding-left: 20px; }
li { margin: 2px 0; }
strong { color: #0e1519; }
hr { border: none; border-top: 1px solid #dce2e6; margin: 18px 0; }
blockquote { margin: 10px 0; padding: 8px 14px; border-left: 3px solid #0f8a7e;
  background: #f2f8f7; color: #33424b; border-radius: 0 6px 6px 0; }
blockquote p { margin: 3px 0; }
code { font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; font-size: 8.9pt;
  background: #eef1f3; padding: 1px 5px; border-radius: 4px; color: #0e1519; }
pre { background: #0e141a; color: #e6ebf1; padding: 11px 13px; border-radius: 8px;
  font-size: 8.4pt; line-height: 1.4; overflow-x: hidden; white-space: pre-wrap;
  word-break: break-word; break-inside: avoid; margin: 8px 0; }
pre code { background: none; padding: 0; color: inherit; font-size: 8.4pt; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 8.9pt; }
th, td { border: 1px solid #d7dde2; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #eef1f3; font-weight: 600; color: #0e1519; font-size: 8.3pt;
  text-transform: uppercase; letter-spacing: .03em; }
tr { break-inside: avoid; }
tbody tr:nth-child(even) { background: #f7f9fa; }
h2, h3 { break-inside: avoid; }
"""

today = datetime.date.today().isoformat()
html = f"""<!doctype html><html><head><meta charset="utf-8">
<style>{CSS}</style></head><body>
<div class="cover">
  <div class="kicker">Vulnerability Management &middot; Operations</div>
  <div class="meta">Scanner Fleet Automation &middot; Generated {today} &middot; Internal use</div>
</div>
{body}
</body></html>"""

open(out, "w").write(html)
print(f"wrote {out} ({len(html)} bytes)")
