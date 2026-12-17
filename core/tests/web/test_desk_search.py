"""Desk search box: client-side filter by short id, ask id, title and sender, with ?q= pre-fill."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = Path(__file__).resolve().parents[2] / "src/focc_core/web/static/desk.html"
SRC = HTML.read_text()


def test_markup_and_script_are_present():
    assert 'id="q"' in SRC and 'type="search"' in SRC and 'id="qclear"' in SRC and 'id="qcount"' in SRC
    assert "' of '+" in SRC and "' cards'" in SRC
    assert "applyUrl(location.search)" in SRC and "o.q=" in SRC or "['card','q'" in SRC
    assert "scrollIntoView" in SRC and "classList.add('hit')" in SRC
    assert "function matchQ(" in SRC and "scoped(S.answered).filter(pass)" in SRC


def test_search_uses_theme_variables_and_is_phone_friendly():
    css = re.search(r"#search\{.*?\.ft\{[^}]*\}", SRC, re.S).group(0)
    assert "var(--card)" in css and "var(--border)" in css and "var(--accent)" in css
    assert "font-size:16px" in css  # no iOS zoom on focus
    assert not re.search(r"#q\{[^}]*#[0-9a-fA-F]{3,6}", css)  # no hard-coded colours


def test_identical_open_titles_show_their_filed_time():
    assert "function titleDups(" in SRC and "function filedTag(" in SRC
    assert SRC.count("filedTag(") >= 3  # definition + list row + card title


def test_withdrawn_cards_are_listed_in_history():
    assert "withdrawn_recent" not in SRC and "last 7 days)" not in SRC.split("function withdrawnRow")[1].split("function renderAnswered")[0].replace("Answered, last 7 days", "")
    assert ">withdrawn</span>" in SRC and "superseded by " in SRC and "?q='+encodeURIComponent(" in SRC


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_match_rules_in_node():
    fns = "\n".join(re.search(rf"function {n}\(.*?\n}}", SRC, re.S).group(0) for n in ("normQ", "matchQ"))
    cards = [{"ask_id": "ask-20261215T143624Z-2fea5d", "short_id": "2fea5d", "title": "Rotate Keys", "from_handle": "team/Alpha"},
             {"ask_id": "ask-20261215T150000Z-9b01c4", "title": "Other", "from_handle": "team/beta"}]
    script = fns + f"\nvar C={json.dumps(cards)};\nvar sid=function(a){{return a.short_id||String(a.ask_id).slice(-6);}};\n" \
        "console.log(JSON.stringify(['2fea5d','#2FEA5D','20261215T14','rotate','ALPHA','beta','','  ','zzz'].map(function(q){return C.filter(function(a){return matchQ(a,q);}).length;})));"
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == [1, 1, 1, 1, 1, 1, 2, 2, 0]
