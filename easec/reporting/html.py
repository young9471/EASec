"""Minimal Markdown -> standalone HTML converter for EASec reports."""

from __future__ import annotations

import html
import re
from typing import List

CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #f5f6f8; color: #1d232b;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
  line-height: 1.68; }
main { max-width: 1120px; margin: 0 auto; padding: 48px 32px 80px; background: #fff;
  box-shadow: 0 0 0 1px #e5e8ee; }
h1, h2, h3, h4 { line-height: 1.3; color: #111827; }
h1 { font-size: 30px; border-bottom: 3px solid #c0392b; padding-bottom: 14px; }
h2 { font-size: 22px; margin-top: 42px; border-bottom: 1px solid #e5e8ee; padding-bottom: 8px; }
h3 { font-size: 18px; margin-top: 28px; }
p, li { font-size: 14.5px; }
blockquote { margin: 18px 0; padding: 12px 18px; background: #fff7ed; border-left: 4px solid #d97706; color: #6b4e16; }
blockquote p { margin: 4px 0; }
table { border-collapse: collapse; width: 100%; margin: 16px 0; font-size: 13.5px; }
th, td { border: 1px solid #dfe3ea; padding: 8px 10px; text-align: left; vertical-align: top; }
th { background: #f1f3f7; font-weight: 600; }
tr:nth-child(even) td { background: #fafbfc; }
code { background: #f1f3f7; padding: 1px 5px; border-radius: 4px; font-size: 0.92em;
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace; }
pre { background: #0f172a; color: #e6edf7; padding: 16px; border-radius: 8px; overflow: auto; }
pre code { background: none; color: inherit; padding: 0; font-size: 12.5px; line-height: 1.55; }
ul { padding-left: 22px; }
hr { border: none; border-top: 1px solid #e5e8ee; margin: 36px 0; }
a { color: #0b63ce; }
.meta { color: #6b7280; font-size: 13px; }
"""


def _inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return escaped


def markdown_to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    out: List[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        if stripped.startswith("```"):
            language = stripped[3:].strip()
            index += 1
            code_lines: List[str] = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code_lines.append(lines[index])
                index += 1
            index += 1
            klass = f' class="language-{html.escape(language)}"' if language else ""
            out.append(f"<pre><code{klass}>{html.escape(chr(10).join(code_lines))}</code></pre>")
            continue

        if stripped.startswith("|") and index + 1 < len(lines) and "---" in lines[index + 1]:
            header_cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            index += 2
            rows: List[List[str]] = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                cells = [cell.strip() for cell in lines[index].strip().strip("|").split("|")]
                rows.append(cells)
                index += 1
            table = ["<table><thead><tr>"]
            table.extend(f"<th>{_inline(cell)}</th>" for cell in header_cells)
            table.append("</tr></thead><tbody>")
            for row in rows:
                table.append("<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in row) + "</tr>")
            table.append("</tbody></table>")
            out.append("".join(table))
            continue

        heading = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            index += 1
            continue

        if stripped == "---":
            out.append("<hr>")
            index += 1
            continue

        if stripped.startswith("> "):
            quote_lines = []
            while index < len(lines) and lines[index].strip().startswith("> "):
                quote_lines.append(lines[index].strip()[2:])
                index += 1
            out.append("<blockquote>" + "".join(f"<p>{_inline(item)}</p>" for item in quote_lines) + "</blockquote>")
            continue

        if stripped.startswith("- "):
            items = []
            while index < len(lines) and lines[index].strip().startswith("- "):
                items.append(lines[index].strip()[2:])
                index += 1
            out.append("<ul>" + "".join(f"<li>{_inline(item)}</li>" for item in items) + "</ul>")
            continue

        if not stripped:
            index += 1
            continue

        paragraph = [stripped]
        index += 1
        while index < len(lines):
            candidate = lines[index].strip()
            if (
                not candidate
                or candidate.startswith(("#", "|", "```", "> ", "- "))
                or candidate == "---"
            ):
                break
            paragraph.append(candidate)
            index += 1
        out.append("<p>" + "<br>".join(_inline(item) for item in paragraph) + "</p>")

    return "\n".join(out)


def render_html(markdown: str, title: str = "EASec 安全评估报告") -> str:
    body = markdown_to_html(markdown)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
{body}
</main>
</body>
</html>
"""