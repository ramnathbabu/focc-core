from focc_core.bus.app import _admin_layout, _admin_nav, _numbered_asc


def test_layout_wraps_body_and_marks_active_nav():
    html = _admin_layout(title="Sessions", active="sessions", stats="S", body="<p>x</p>")
    assert "<p>x</p>" in html and "busd admin" in html
    for label in ("Health", "Sessions", "Groups", "Archived", "Messages", "Stats"):
        assert label in html
    assert 'aria-current="page"' in html


def test_layout_has_viewport_meta():
    html = _admin_layout(title="Sessions", active="sessions", stats="S", body="<p>x</p>")
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in html


def test_nav_has_logout_link():
    nav = _admin_nav("sessions")
    assert '<a href="/admin/logout"' in nav and "Logout" in nav
    html = _admin_layout(title="Sessions", active="sessions", stats="S", body="<p>x</p>")
    assert '/admin/logout' in html and "Logout" in html


def test_layout_includes_datatable_script():
    from focc_core.bus.app import _DATATABLE_JS
    html = _admin_layout(title="Sessions", active="sessions", stats="S", body="<p>x</p>")
    assert _DATATABLE_JS in html
    assert "table.dt" in html and "_dtReinit" in html


def test_sno_oldest_is_one():
    rows = [{"registered_at": "2026-06-03"}, {"registered_at": "2026-06-01"}, {"registered_at": "2026-06-02"}]
    out = _numbered_asc(rows, key="registered_at")
    assert [r["sno"] for r in out] == [1, 2, 3]
    assert out[0]["registered_at"] == "2026-06-01"
