"""The published-pages index: shelves, stars, archive, search, recently changed."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from focc_core import config
from focc_core.auth.store import AuthStore
from focc_core.web import pub_lib
from focc_core.web.app import create_app

PW = "correct horse battery"
XSS = "<img src=x onerror=alert(1)>"
REV = "20261201T000000Z-r1"
STAR = "class=star"


@pytest.fixture
def env(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    for h, role in (("olive", "admin"), ("ann", "core")):
        auth.add_user(h, h.title(), role, PW)
    auth.add_user("vic", "Vic", "viewer", PW, ["/pub/agent-a/"])
    return type("E", (), {"auth": auth, "app": create_app(s, auth=auth), "root": tmp_path / "pub" / "promoted"})


def page(env, agent, name, day=1, **kw):
    d = env.root / agent / name
    (d / REV).mkdir(parents=True, exist_ok=True)
    (d / REV / "index.html").write_text(f"<title>{name.replace('<', '')}</title>")
    if "title" in kw:
        (d / REV / "pub.yaml").write_text(json.dumps({"title": kw.pop("title")}))
    (d / "bundle.json").write_text(json.dumps({
        "current": REV, "entry": "index.html", "kind": "report", "published_at": f"2026-12-{day:02d}T00:00:00+00:00",
        "authored_at": f"2026-12-{day:02d}T00:00:00+00:00", "history": [{"folder": REV}], **kw}))
    return f"/pub/{agent}/{name}/"


@pytest.fixture
def library(env):
    page(env, "agent-a", "svc", 1, shelf="service", summary="Where the bus lives", owner="team/ops")
    page(env, "agent-a", "run", 2, shelf="runbook")
    page(env, "agent-b", "rep", 3, shelf="report", title="Quarterly NUMBERS")
    page(env, "agent-b", "guess", 4)                                    # no shelf set: placed by its kind
    page(env, "agent-b", "odd", 5, kind="mystery")
    page(env, "agent-b", "junk", 6, kind="scratch")                      # scratch by kind alone stays hidden too
    page(env, "agent-a", "old", 7, shelf="report", archived=True)
    return env


def login(env, handle):
    c = TestClient(env.app, follow_redirects=False)
    assert c.post("/login", data={"handle": handle, "password": PW}).status_code == 303
    c.headers["X-CSRF-Token"] = c.get("/api/me").json()["csrf"]
    return c


def sections(html):
    out = {}
    for block in html.split("<section")[1:]:
        name = re.search(r"<h2>([\w ]+?) <small>\(<span class=n>(\d+)</span>", block)
        urls = re.findall(r'<a href="(/pub/[^"]+)"', block)
        assert int(name[2]) == len(urls)
        out[name[1]] = [u.split("/")[3] for u in urls]
    return out


def show(c, query=""):
    r = c.get("/pub/" + query)
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    return sections(r.text)


def star(c, url, action="star"):
    return c.post(f"/api/pub/{action}", json={"url": url})


def test_index_groups_by_shelf_in_order(library):
    s = show(login(library, "ann"), "?scratch=1&archived=1")
    assert list(s) == ["Recently changed", "Service", "Runbook", "Report", "Scratch", "Unsorted", "Archived"]
    assert s["Service"] == ["svc"] and s["Runbook"] == ["run"] and s["Report"] == ["guess", "rep"]


def test_unsorted_group_for_missing_shelf(library):
    c = login(library, "ann")
    assert show(c)["Unsorted"] == ["odd"]                                # its kind maps to no shelf


def test_page_without_a_shelf_goes_where_its_kind_maps_to(library):
    page(library, "agent-a", "ref", 8, kind="reference")
    c = login(library, "ann")
    s, t = show(c), c.get("/pub/").text
    assert s["Runbook"] == ["ref", "run"] and s["Report"] == ["guess", "rep"]
    note = {u: "placed by kind" in li for u, li in re.findall(r'<a href="/pub/[^/]+/([^/]+)/">(.*?)</li>', t.split("<h2>Service")[1])}
    assert note == {"svc": False, "run": False, "rep": False, "ref": True, "guess": True, "odd": False}


def test_scratch_hidden_by_default_and_toggle_shows_it(library):
    c = login(library, "ann")
    assert "Scratch" not in show(c) and "junk" not in show(c)["Recently changed"]
    assert '<a href="/pub/?scratch=1">Show scratch</a> (1)' in c.get("/pub/").text
    assert show(c, "?scratch=1")["Scratch"] == ["junk"] and "Hide scratch" in c.get("/pub/?scratch=1").text


def test_archived_hidden_by_default_and_shown_with_toggle(library):
    c = login(library, "ann")
    assert "Archived" not in show(c) and "old" not in show(c)["Recently changed"]
    assert '<a href="/pub/?archived=1">Show archived</a> (1)' in c.get("/pub/").text
    s, t = show(c, "?archived=1"), c.get("/pub/?archived=1").text
    assert s["Archived"] == ["old"] and s["Report"] == ["guess", "rep"] and s["Recently changed"][0] == "old"
    old = t.split("<section class=old>")[1]
    assert STAR not in old and "Hide archived" in t


def test_toggles_and_search_keep_each_other(library):
    t = login(library, "ann").get("/pub/?q=a%26b&archived=1").text
    assert "<input type=hidden name=archived value=1>" in t and 'value="a&amp;b"' in t
    assert '<a href="/pub/?q=a%26b">Hide archived</a>' in t and '<a href="/pub/?archived=1">Clear search</a>' in t


def test_star_and_unstar_roundtrip_per_person(library):
    ann, olive = login(library, "ann"), login(library, "olive")
    assert star(ann, "/pub/agent-b/rep/").json() == {"ok": True, "starred": True}
    assert star(ann, "/pub/agent-b/rep/").status_code == 200 and star(ann, "/pub/agent-b/junk/").status_code == 200
    s = show(ann)
    assert list(s)[0] == "Starred" and s["Starred"] == ["junk", "rep"] and s["Report"] == ["guess", "rep"]      # a starred scratch page shows
    assert "Starred" not in show(olive) and "aria-pressed=true" not in olive.get("/pub/").text
    assert "aria-pressed=true" in ann.get("/pub/").text
    assert star(olive, "/pub/agent-b/rep/", "unstar").status_code == 200 and "rep" in show(ann)["Starred"]
    assert star(ann, "/pub/agent-b/rep/", "unstar").json()["starred"] is False
    assert show(ann)["Starred"] == ["junk"]


def test_starred_lists_only_pages_that_still_exist(library):
    c = login(library, "ann")
    for u in ("svc", "run"):
        star(c, f"/pub/agent-a/{u}/")
    page(library, "agent-a", "svc", shelf="service", archived=True)
    (library.root / "agent-a" / "run" / "bundle.json").unlink()
    assert "Starred" not in show(c, "?archived=1")
    assert star(c, "/pub/agent-a/run/", "unstar").status_code == 200 and library.auth.stars("ann") == {"/pub/agent-a/svc/"}


def test_star_requires_csrf(library):
    c = login(library, "ann")
    for bad in ("", "wrong"):
        c.headers["X-CSRF-Token"] = bad
        assert star(c, "/pub/agent-a/svc/").status_code == 403 and star(c, "/pub/agent-a/svc/", "unstar").status_code == 403
    assert library.auth.stars("ann") == set()
    assert star(TestClient(library.app, follow_redirects=False), "/pub/agent-a/svc/").status_code == 401


def test_star_refuses_unknown_or_out_of_scope_url(library):
    c = login(library, "ann")
    for url in ("/pub/agent-a/nope/", "/pub/agent-a/svc", "/desk", "https://example.org/", "/pub/agent-a/old/", "\ud800"):
        assert c.post("/api/pub/star", content=json.dumps({"url": url})).status_code == 404, url
    assert c.post("/api/pub/unstar", content=json.dumps({"url": "\ud800"})).status_code == 200
    for body in ({}, {"url": 5}, {"url": ""}, [], "x"):
        assert c.post("/api/pub/star", json=body).status_code == 400
    assert star(c, "/pub/agent-a/svc/", "steal").status_code == 404
    vic = login(library, "vic")             # viewers cannot write: the same 404 inside and outside their scope, so nothing leaks
    answers = {(r.status_code, r.text) for r in (star(vic, u) for u in ("/pub/agent-a/svc/", "/pub/agent-b/rep/", "/pub/agent-b/nope/"))}
    assert len(answers) == 1 and answers.pop()[0] == 404
    assert library.auth.stars("ann") == library.auth.stars("vic") == set()


def test_starring_accepts_exactly_the_pages_the_index_lists(library):
    (library.root / "agent-a" / "link").symlink_to(library.root / "agent-a" / "svc", target_is_directory=True)
    (library.root / "linked").symlink_to(library.root / "agent-b", target_is_directory=True)
    page(library, ".hidden", "p")
    page(library, "agent-a", "draft", current=None)
    listed = {i["url"] for i in pub_lib.scan(include_archived=True) if not i["archived"]}
    assert len(listed) == 6
    tried = listed | {f"/pub/{a}/{b}/" for a in ("agent-a", "agent-b", ".hidden", "linked", "..", ".", "") for b in
                      ("svc", "rep", "old", "link", "draft", "p", "..", ".", "")} | {
        "/pub/agent-a/svc", "/pub/agent-a/svc/x/", "//pub/agent-a/svc/", "/pub/agent-a/../agent-a/svc/", "/PUB/agent-a/svc/", "/pub/agent-a/svc/?a=1"}
    assert {u for u in tried if pub_lib.is_current(u)} == listed


def test_a_star_reads_one_page_not_the_whole_library(library, monkeypatch):
    c = login(library, "ann")
    monkeypatch.setattr(pub_lib, "scan", lambda *a, **k: pytest.fail("read the whole library"))
    assert star(c, "/pub/agent-b/junk/").status_code == 200 and star(c, "/pub/agent-b/nope/").status_code == 404


def test_a_viewer_never_sees_stars_even_from_an_earlier_role(library):
    for u in ("agent-a/svc", "agent-b/rep"):
        library.auth.star("vic", f"/pub/{u}/")                    # e.g. a core user who became a viewer
    s = show(login(library, "vic"), "?archived=1&scratch=1")
    assert "Starred" not in s and s["Recently changed"] == ["old", "run", "svc"]


@pytest.mark.parametrize("q, found", [("numbers", {"rep"}), ("BUS LIVES", {"svc"}), ("Team/Ops", {"svc"}), ("agent-a", {"svc", "run"}),
                                      ("guess", {"guess"}), ("quarterly agent-b", {"rep"}), ("quarterly agent-a", set()), ("%", set())])
def test_search_filters_title_summary_owner_case_insensitive(library, q, found):
    c = login(library, "ann")
    r = c.get("/pub/", params={"q": q})
    s = sections(r.text)
    assert {n for v in s.values() for n in v} == found and f"{len(found)} page" in r.text


def test_search_respects_viewer_scope(library):
    vic = login(library, "vic")
    for query in ("", "?q=agent", "?q=rep", "?q=quarterly", "?archived=1&scratch=1"):
        t = vic.get("/pub/" + query).text
        assert "/pub/agent-b/" not in t and "Quarterly" not in t and "junk" not in t
    t = vic.get("/pub/").text
    assert "Show archived</a> (1)" in t and "Show scratch" not in t          # counts cover only what this viewer may see
    assert STAR not in t and "csrf" not in t and "/desk" not in t
    assert show(vic)["Recently changed"] == ["run", "svc"]


def test_recently_changed_orders_by_published_at_and_caps_at_10(env):
    for i in range(1, 13):
        page(env, "agent-a", f"p{i:02d}", i, shelf="report")
    page(env, "agent-a", "checked", shelf="report", published_at=None, last_checked_at="2026-12-20T00:00:00Z")
    page(env, "agent-a", "undated", shelf="report", published_at=None)
    assert show(login(env, "ann"))["Recently changed"] == ["checked"] + [f"p{i:02d}" for i in range(12, 3, -1)]


def test_every_value_is_escaped_and_no_external_assets(env):
    page(env, "agent-a", "evil", shelf="report", title=XSS, summary='"><script>x</script>', owner=XSS)
    r = login(env, "ann").get("/pub/", params={"q": "img"})
    assert XSS not in r.text and "&lt;img src=x onerror=alert(1)&gt;" in r.text and "<script>x" not in r.text
    assert "http://" not in r.text and "https://" not in r.text and "width=device-width" in r.text
    assert XSS not in login(env, "ann").get("/pub/", params={"q": XSS}).text


def test_an_empty_library(env):
    t = login(env, "ann").get("/pub/").text
    assert "Nothing published yet." in t and "<section" not in t


def test_index_json_unchanged_shape(library):
    c = login(library, "ann")
    star(c, "/pub/agent-b/rep/")
    rows = {r["bundle"]: r for r in c.get("/pub/index.json").json()}
    assert set(rows) == {"svc", "run", "rep", "guess", "odd"}
    assert set(rows["rep"]) == {"agent_dir", "bundle", "title", "shelf", "unsorted", "kind", "summary", "owner", "current_rev",
                                "published_at", "recheck_by", "last_checked_at", "last_checked", "freshness", "days_left", "archived", "url"}
    assert {r["bundle"] for r in c.get("/pub/index.json?include=archived,scratch").json()} == set(rows) | {"junk", "old"}


def test_read_only_token_sees_the_list_but_no_stars(library):
    h = {"Authorization": "Bearer " + library.auth.issue_read_token("partner")}
    c = TestClient(library.app, follow_redirects=False)
    t = c.get("/pub/", headers=h)
    assert t.status_code == 200 and "Quarterly" in t.text and STAR not in t.text
    assert c.post("/api/pub/star", json={"url": "/pub/agent-b/rep/"}, headers=h).status_code == 403
