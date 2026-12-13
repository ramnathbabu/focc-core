def test_schema_creates_three_tables(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ).fetchall()
    names = {r["name"] for r in rows}
    assert {"messages", "receipts", "perspectives"} <= names


from datetime import datetime, timezone, timedelta
from focc_core.bus import directory

T0 = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)


def test_register_then_heartbeat_updates_last_seen(conn):
    directory.register(conn, handle="beads/review", project="beads",
                       perspective="review", launch_dir="/x", machine="host1",
                       actor="claude:operator-fleet-os", now=T0)
    row = conn.execute("SELECT * FROM perspectives WHERE handle=?",
                       ("beads/review",)).fetchone()
    assert row["project"] == "beads" and row["last_seen"] == T0.isoformat()

    later = T0 + timedelta(minutes=3)
    directory.heartbeat(conn, "beads/review", now=later)
    row = conn.execute("SELECT registered_at, last_seen FROM perspectives WHERE handle=?",
                       ("beads/review",)).fetchone()
    assert row["registered_at"] == T0.isoformat()      # unchanged
    assert row["last_seen"] == later.isoformat()        # bumped


def test_register_is_idempotent_upsert(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/2", machine="m", actor="x", now=T0)
    n = conn.execute("SELECT COUNT(*) c FROM perspectives").fetchone()["c"]
    assert n == 1
    assert conn.execute("SELECT launch_dir FROM perspectives WHERE handle='p/a'"
                        ).fetchone()["launch_dir"] == "/2"


def test_is_live_window(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    assert directory.is_live(conn, "p/a", now=T0 + timedelta(minutes=10)) is True
    assert directory.is_live(conn, "p/a", now=T0 + timedelta(minutes=20)) is False
    assert directory.is_live(conn, "missing", now=T0) is False


def test_register_defaults_disabled_and_toggle_sticks(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    assert directory.is_enabled(conn, "p/a") is False        # human-approval gate, default off
    directory.set_enabled(conn, "p/a", True)
    assert directory.is_enabled(conn, "p/a") is True
    # re-register must NOT clobber an already-approved agent
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/changed", machine="m", actor="x", now=T0)
    assert directory.is_enabled(conn, "p/a") is True
    assert directory.is_enabled(conn, "missing") is False


def _seed(conn, now=T0):
    directory.register(conn, handle="beads/review", project="beads",
                       perspective="review", launch_dir="/a", machine="host1", actor="x", now=now)
    directory.register(conn, handle="beads/build", project="beads",
                       perspective="build", launch_dir="/b", machine="host1", actor="x", now=now)
    directory.register(conn, handle="focc/ops", project="focc",
                       perspective="ops", launch_dir="/c", machine="host1", actor="x", now=now)
    # shared group so these resolution-mechanics tests run orthogonally to group scope
    for h in ("beads/review", "beads/build", "focc/ops"):
        directory.set_groups(conn, handle=h, groups=["all"])


def test_resolve_all_excludes_sender_and_dead(conn):
    _seed(conn)
    # focc/ops goes stale; "all" should fan only to live, minus the sender
    now = T0 + timedelta(minutes=10)
    directory.heartbeat(conn, "beads/review", now=now)
    directory.heartbeat(conn, "beads/build", now=now)
    # focc/ops last_seen stays at T0 -> stale at now+ (10 min ok) ... push it dead:
    later = T0 + timedelta(minutes=30)
    directory.heartbeat(conn, "beads/review", now=later)
    directory.heartbeat(conn, "beads/build", now=later)
    out = directory.resolve_recipients(conn, sender="beads/review",
                                       to=["all"], cc=[], now=later)
    assert out == [("beads/build", "to")]   # focc/ops dead, sender excluded


def test_resolve_project_fanout(conn):
    _seed(conn)
    out = directory.resolve_recipients(conn, sender="focc/ops",
                                       to=["project:beads"], cc=[], now=T0)
    assert sorted(h for h, _ in out) == ["beads/build", "beads/review"]


def test_resolve_direct_handle_queues_even_if_dead(conn):
    _seed(conn)
    dead = T0 + timedelta(minutes=30)
    out = directory.resolve_recipients(conn, sender="beads/build",
                                       to=["focc/ops"], cc=[], now=dead)
    assert out == [("focc/ops", "to")]      # direct send queues regardless of liveness


def test_resolve_to_wins_over_cc(conn):
    _seed(conn)
    out = directory.resolve_recipients(conn, sender="focc/ops",
                                       to=["beads/review"], cc=["beads/review"], now=T0)
    assert out == [("beads/review", "to")]


def test_list_directory_flags_live(conn):
    _seed(conn)
    late = T0 + timedelta(minutes=20)
    directory.heartbeat(conn, "beads/review", now=late)
    rows = {r["handle"]: r["live"] for r in directory.list_directory(conn, now=late)}
    assert rows["beads/review"] is True and rows["beads/build"] is False


def test_connect_refuses_prod_db_under_pytest():
    import pytest as _pt
    from focc_core.bus import db
    with _pt.raises(RuntimeError):
        db.connect(str(db.get_settings().paths.db))


def test_set_profile_partial_update_preserves_others(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    directory.set_profile(conn, "p/a", focus="reviewing beads")
    row = conn.execute("SELECT about, focus, model FROM perspectives WHERE handle='p/a'").fetchone()
    assert row["focus"] == "reviewing beads" and row["about"] is None and row["model"] is None
    directory.set_profile(conn, "p/a", about="fleet operator", model="opus")
    row = conn.execute("SELECT about, focus, model FROM perspectives WHERE handle='p/a'").fetchone()
    assert row["about"] == "fleet operator" and row["focus"] == "reviewing beads" and row["model"] == "opus"


def test_init_db_migrates_old_perspectives(tmp_path):
    import sqlite3
    from focc_core.bus import db
    p = str(tmp_path / "old.db")
    raw = sqlite3.connect(p)
    raw.execute("CREATE TABLE perspectives (handle TEXT PRIMARY KEY, project TEXT, perspective TEXT, "
                "folder TEXT, machine TEXT, actor TEXT, enabled INTEGER NOT NULL DEFAULT 0, "
                "registered_at TEXT NOT NULL, last_seen TEXT NOT NULL)")
    raw.commit(); raw.close()
    c = db.connect(p); db.init_db(c)
    cols = {r["name"] for r in c.execute("PRAGMA table_info(perspectives)")}
    assert "launch_dir" in cols
    assert "folder" not in cols
    assert {"work_dir", "resume_cmd", "tenant", "started_at", "reattach", "meta"} <= cols
    assert {"about", "focus", "model", "claim", "groups", "is_coordinator"} <= cols
    assert {"archived", "archived_at"} <= cols
    c.close()


def test_claim_same_session_rejoin_ok(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", claim="uuid-1", now=T0)
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/2", machine="m", actor="x", claim="uuid-1", now=T0)
    r = conn.execute("SELECT launch_dir, claim FROM perspectives WHERE handle='p/a'").fetchone()
    assert r["launch_dir"] == "/2" and r["claim"] == "uuid-1"


def test_claim_different_session_rejected(conn):
    import pytest as _pt
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", claim="uuid-1", now=T0)
    with _pt.raises(directory.ClaimConflict):
        directory.register(conn, handle="p/a", project="p", perspective="a",
                           launch_dir="/2", machine="m", actor="x", claim="uuid-2", now=T0)
    assert conn.execute("SELECT claim FROM perspectives WHERE handle='p/a'").fetchone()["claim"] == "uuid-1"


def test_claim_grandfathered_null_allows_and_sets(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)   # no claim -> NULL
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/2", machine="m", actor="x", claim="uuid-1", now=T0)
    assert conn.execute("SELECT claim FROM perspectives WHERE handle='p/a'").fetchone()["claim"] == "uuid-1"


def test_claim_incoming_null_does_not_wipe(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", claim="uuid-1", now=T0)
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/2", machine="m", actor="x", now=T0)   # no claim incoming
    assert conn.execute("SELECT claim FROM perspectives WHERE handle='p/a'").fetchone()["claim"] == "uuid-1"


def test_whoami_returns_handle(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", claim="uuid-1", now=T0)
    assert directory.whoami(conn, "uuid-1") == "p/a"
    assert directory.whoami(conn, "uuid-none") is None


def test_reassign_then_reregister_with_new_claim(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", claim="uuid-1", now=T0)
    directory.reassign(conn, handle="p/a", claim="uuid-2")
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/2", machine="m", actor="x", claim="uuid-2", now=T0)
    assert conn.execute("SELECT claim FROM perspectives WHERE handle='p/a'").fetchone()["claim"] == "uuid-2"


def _seed_live(conn, now=T0):
    """Two enabled+live sessions, no groups assigned (deny-by-default)."""
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=now)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=now)


def test_no_groups_reaches_no_one(conn):
    _seed_live(conn)
    out = directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0)
    assert out == []                              # deny-by-default: no shared group
    out = directory.resolve_recipients(conn, sender="a/x", to=["all"], cc=[], now=T0)
    assert out == []


def test_same_group_reachable(conn):
    _seed_live(conn)
    directory.set_groups(conn, handle="a/x", groups=["general"])
    directory.set_groups(conn, handle="b/y", groups=["general"])
    out = directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0)
    assert out == [("b/y", "to")]


def test_disjoint_groups_not_reachable(conn):
    _seed_live(conn)
    directory.set_groups(conn, handle="a/x", groups=["red"])
    directory.set_groups(conn, handle="b/y", groups=["blue"])
    out = directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0)
    assert out == []


def test_multi_group_overlap_reachable(conn):
    _seed_live(conn)
    directory.set_groups(conn, handle="a/x", groups=["red", "green"])
    directory.set_groups(conn, handle="b/y", groups=["blue", "green"])
    out = directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0)
    assert out == [("b/y", "to")]


def test_to_all_respects_groups(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.register(conn, handle="c/z", project="c", perspective="z",
                       launch_dir="/c", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["team"])
    directory.set_groups(conn, handle="b/y", groups=["team"])
    directory.set_groups(conn, handle="c/z", groups=["other"])
    out = directory.resolve_recipients(conn, sender="a/x", to=["all"], cc=[], now=T0)
    assert out == [("b/y", "to")]                 # c/z filtered out, sender excluded


def test_project_fanout_respects_groups(conn):
    directory.register(conn, handle="beads/review", project="beads", perspective="review",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="beads/build", project="beads", perspective="build",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.register(conn, handle="focc/ops", project="focc", perspective="ops",
                       launch_dir="/c", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="focc/ops", groups=["g"])
    directory.set_groups(conn, handle="beads/review", groups=["g"])
    # beads/build has no group -> not reachable even though in project
    out = directory.resolve_recipients(conn, sender="focc/ops",
                                       to=["project:beads"], cc=[], now=T0)
    assert out == [("beads/review", "to")]


def test_set_get_groups_normalize_and_roundtrip(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["  Alpha ", "beta", "ALPHA", "", "  "])
    assert directory.get_groups(conn, "a/x") == ["alpha", "beta"]   # lower/strip/dedupe/drop-empty
    directory.set_groups(conn, handle="a/x", groups=[])
    assert directory.get_groups(conn, "a/x") == []


def test_list_groups_groups_members(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.register(conn, handle="c/z", project="c", perspective="z",
                       launch_dir="/c", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["red", "shared"])
    directory.set_groups(conn, handle="b/y", groups=["shared"])
    # c/z group-less -> absent from the overview
    g = directory.list_groups(conn)
    assert g == {"red": ["a/x"], "shared": ["a/x", "b/y"]}


def test_coordinator_bypasses_disjoint_groups_both_ways(conn):
    _seed_live(conn)
    directory.set_groups(conn, handle="a/x", groups=["red"])
    directory.set_groups(conn, handle="b/y", groups=["blue"])
    # baseline: disjoint groups, no coordinator -> blocked
    assert directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0) == []
    # coordinator SENDER reaches the disjoint recipient
    directory.set_coordinator(conn, handle="a/x", value=True)
    assert directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0) == [("b/y", "to")]
    directory.set_coordinator(conn, handle="a/x", value=False)
    # coordinator RECIPIENT is reachable by a disjoint sender
    directory.set_coordinator(conn, handle="b/y", value=True)
    assert directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0) == [("b/y", "to")]


def test_two_non_coordinators_disjoint_still_blocked(conn):
    _seed_live(conn)
    directory.set_groups(conn, handle="a/x", groups=["red"])
    directory.set_groups(conn, handle="b/y", groups=["blue"])
    assert directory.resolve_recipients(conn, sender="a/x", to=["b/y"], cc=[], now=T0) == []


def test_coordinator_to_all_reaches_everyone_live(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.register(conn, handle="c/z", project="c", perspective="z",
                       launch_dir="/c", machine="m", actor="z", now=T0)
    # disjoint / group-less peers; coordinator sender still reaches all live, minus self
    directory.set_groups(conn, handle="b/y", groups=["blue"])
    directory.set_coordinator(conn, handle="a/x", value=True)
    out = directory.resolve_recipients(conn, sender="a/x", to=["all"], cc=[], now=T0)
    assert sorted(h for h, _ in out) == ["b/y", "c/z"]


def test_is_coordinator_flag_and_directory_exposes_bool(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    assert directory.is_coordinator(conn, "a/x") is False
    directory.set_coordinator(conn, handle="a/x", value=True)
    assert directory.is_coordinator(conn, "a/x") is True
    d = {r["handle"]: r for r in directory.list_directory(conn, now=T0)}
    assert d["a/x"]["is_coordinator"] is True


def test_create_group_including_empty_member_count(conn):
    directory.create_group(conn, name="  Ops ", description="the ops team")
    reg = {g["name"]: g for g in directory.list_group_registry(conn)}
    assert "ops" in reg                                   # normalized
    assert reg["ops"]["description"] == "the ops team"
    assert reg["ops"]["count"] == 0 and reg["ops"]["members"] == []


def test_list_group_registry_shows_zero_member_groups(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.create_group(conn, name="empty")
    directory.set_groups(conn, handle="a/x", groups=["staffed"])
    reg = {g["name"]: g for g in directory.list_group_registry(conn)}
    assert reg["empty"]["count"] == 0
    assert reg["staffed"]["members"] == ["a/x"]


def test_set_groups_auto_registers_unknown_names(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["Brand New"])
    names = {g["name"] for g in directory.list_group_registry(conn)}
    assert "brand new" in names


def test_rename_group_rewrites_memberships(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["old", "keep"])
    directory.set_groups(conn, handle="b/y", groups=["old"])
    directory.rename_group(conn, old="old", new="New Name")
    assert directory.get_groups(conn, "a/x") == ["keep", "new name"]
    assert directory.get_groups(conn, "b/y") == ["new name"]
    names = {g["name"] for g in directory.list_group_registry(conn)}
    assert "new name" in names and "old" not in names


def test_delete_group_strips_from_members(conn):
    directory.register(conn, handle="a/x", project="a", perspective="x",
                       launch_dir="/a", machine="m", actor="z", now=T0)
    directory.register(conn, handle="b/y", project="b", perspective="y",
                       launch_dir="/b", machine="m", actor="z", now=T0)
    directory.set_groups(conn, handle="a/x", groups=["doomed", "keep"])
    directory.set_groups(conn, handle="b/y", groups=["doomed"])
    directory.delete_group(conn, "doomed")
    assert directory.get_groups(conn, "a/x") == ["keep"]
    assert directory.get_groups(conn, "b/y") == []
    names = {g["name"] for g in directory.list_group_registry(conn)}
    assert "doomed" not in names


def test_archived_row_never_a_recipient(conn):
    _seed(conn)   # beads/review, beads/build, focc/ops all in group "all", all live at T0
    directory.set_archived(conn, handle="beads/build", archived=True, now=T0)
    # direct: archived target gets nothing
    assert directory.resolve_recipients(conn, sender="focc/ops",
                                        to=["beads/build"], cc=[], now=T0) == []
    # all fan-out: archived excluded
    out = directory.resolve_recipients(conn, sender="focc/ops", to=["all"], cc=[], now=T0)
    assert sorted(h for h, _ in out) == ["beads/review"]
    # project:* fan-out: archived excluded
    out = directory.resolve_recipients(conn, sender="focc/ops",
                                       to=["project:beads"], cc=[], now=T0)
    assert sorted(h for h, _ in out) == ["beads/review"]
    # un-archiving restores delivery everywhere
    directory.set_archived(conn, handle="beads/build", archived=False)
    assert directory.resolve_recipients(conn, sender="focc/ops",
                                        to=["beads/build"], cc=[], now=T0) == [("beads/build", "to")]
    out = directory.resolve_recipients(conn, sender="focc/ops",
                                       to=["project:beads"], cc=[], now=T0)
    assert sorted(h for h, _ in out) == ["beads/build", "beads/review"]


def test_list_directory_hides_archived_by_default(conn):
    _seed(conn)
    directory.set_archived(conn, handle="beads/build", archived=True, now=T0)
    handles = {r["handle"] for r in directory.list_directory(conn, now=T0)}
    assert "beads/build" not in handles                 # hidden by default
    assert {"beads/review", "focc/ops"} <= handles
    rows = {r["handle"]: r for r in directory.list_directory(conn, now=T0, include_archived=True)}
    assert "beads/build" in rows                         # shown when asked
    ar = rows["beads/build"]
    assert ar["archived"] is True and ar["live"] is False   # archived forces live=False
    assert ar["archived_at"] == T0.isoformat()
    # active rows carry the fields too
    assert rows["beads/review"]["archived"] is False
    assert rows["beads/review"]["archived_at"] is None


def test_set_archived_roundtrip_note_and_timestamp(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    directory.set_archived(conn, handle="p/a", archived=True, note="superseded by p/b", now=T0)
    assert directory.is_archived(conn, "p/a") is True
    r = conn.execute("SELECT archived, archived_at, about FROM perspectives WHERE handle='p/a'").fetchone()
    assert r["archived"] == 1 and r["archived_at"] == T0.isoformat()
    assert r["about"] == "superseded by p/b"
    directory.set_archived(conn, handle="p/a", archived=False)
    assert directory.is_archived(conn, "p/a") is False
    r = conn.execute("SELECT archived, archived_at, about FROM perspectives WHERE handle='p/a'").fetchone()
    assert r["archived"] == 0 and r["archived_at"] is None
    assert r["about"] == "superseded by p/b"            # about left as-is on un-archive


def test_register_stores_new_identity_fields(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/launch", work_dir="/work", machine="m", actor="x",
                       tenant="team-a", resume_cmd="cd /work && claude --resume X",
                       started_at="2026-06-02T10:00:00+00:00", reattach="screen -r p", now=T0)
    r = conn.execute("SELECT launch_dir,work_dir,tenant,resume_cmd,started_at,reattach FROM perspectives WHERE handle='p/a'").fetchone()
    assert r["launch_dir"] == "/launch" and r["work_dir"] == "/work" and r["tenant"] == "team-a"
    assert r["resume_cmd"].startswith("cd /work") and r["reattach"] == "screen -r p"


def test_session_detail_returns_profile_and_flags(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/x", work_dir="/x", machine="m", actor="z", claim="u1")
    directory.set_groups(conn, handle="p/a", groups=["g1"])
    d = directory.session_detail(conn, "p/a")
    assert d["handle"] == "p/a" and d["groups"] == ["g1"] and d["claim"] == "u1"
    assert "about" in d and "last_seen" in d and "is_coordinator" in d and "archived" in d
    assert directory.session_detail(conn, "nope/x") is None


def test_list_directory_includes_rowid(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/1", machine="m", actor="x", now=T0)
    directory.register(conn, handle="p/b", project="p", perspective="b",
                       launch_dir="/2", machine="m", actor="x", now=T0)
    rows = directory.list_directory(conn, now=T0)
    for r in rows:
        assert "rowid" in r and isinstance(r["rowid"], int)
    # rowid is the monotonic insert order
    by_handle = {r["handle"]: r["rowid"] for r in rows}
    assert by_handle["p/a"] < by_handle["p/b"]


def test_health_flags(conn):
    directory.register(conn, handle="p/a", project="p", perspective="a",
                       launch_dir="/x", work_dir="/x", machine="m", actor="z")
    directory.set_enabled(conn, "p/a", True)
    f = directory.health_flags(conn)
    keys = {x["handle"]: x for x in f}
    assert "p/a" in keys
    assert "half_onboarded" in keys["p/a"]["flags"]
    assert "group_less" in keys["p/a"]["flags"]
