"""Every POST the Desk page makes must carry the CSRF header (regression: /api/desk/act and push subscribe sent none)."""
import re
from pathlib import Path

HTML = Path(__file__).resolve().parents[1] / "src/focc_core/web/static/desk.html"


def test_every_post_fetch_sends_csrf():
    src = HTML.read_text()
    posts = re.findall(r"fetch\([^;]*?method:'POST'[^;]*?\)", src)
    helper = re.findall(r"function post\(u,b\)\{[^}]*\}", src)
    assert posts or helper
    for call in posts + helper:
        assert "X-CSRF-Token" in call, call[:120]
