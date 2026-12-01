from __future__ import annotations

from easec.reporting.html import markdown_to_html


def test_markdown_to_html_basic():
    markdown = """# Title

> note

| A | B |
| --- | --- |
| 1 | 2 |

```json
{"ok": true}
```

- one
- two
"""
    html = markdown_to_html(markdown)
    assert "<h1>Title</h1>" in html
    assert "<blockquote>" in html
    assert "<table>" in html
    assert "<pre><code" in html
    assert "<li>one</li>" in html
    assert "&quot;ok&quot;" in html or '{"ok": true}' in html