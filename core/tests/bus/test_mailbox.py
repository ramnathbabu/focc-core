from datetime import datetime, timezone
from focc_core.bus import directory, mailbox

T0 = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)


def _seed(conn):
    for h, p, persp in [("beads/review", "beads", "review"),
                        ("beads/build", "beads", "build"),
                        ("focc/ops", "focc", "ops")]:
        directory.register(conn, handle=h, project=p, perspective=persp,
                           launch_dir="/x", machine="host1", actor="x", now=T0)
        # all seeded peers share one group so these mechanics tests (fan-out, roles,
        # sender-exclusion) exercise orthogonally to the deny-by-default group scope
        directory.set_groups(conn, handle=h, groups=["all"])


def test_send_creates_message_and_one_receipt_per_recipient(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["project:beads"], cc=[],
                       subject="hi", body="b", now=T0)
    msg = conn.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    assert msg["from_handle"] == "focc/ops" and msg["subject"] == "hi"
    handles = {r["handle"] for r in
               conn.execute("SELECT handle FROM receipts WHERE msg_id=?", (mid,))}
    assert handles == {"beads/review", "beads/build"}


def test_send_excludes_sender_on_broadcast(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="beads/review", to=["all"], cc=[],
                       subject="x", body="y", now=T0)
    handles = {r["handle"] for r in
               conn.execute("SELECT handle FROM receipts WHERE msg_id=?", (mid,))}
    assert "beads/review" not in handles


def test_inbox_returns_unread_for_handle(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=[],
                       subject="s", body="b", now=T0)
    inbox = mailbox.get_inbox(conn, "beads/review")
    assert len(inbox) == 1 and inbox[0]["id"] == mid
    assert inbox[0]["subject"] == "s" and inbox[0]["role"] == "to"
    assert mailbox.get_inbox(conn, "beads/build") == []


def test_broadcast_read_is_per_recipient_independent(conn):
    """Regression for the file-bus bug: one recipient reading a broadcast must
    NOT hide it from another recipient."""
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["project:beads"], cc=[],
                       subject="bc", body="b", now=T0)
    mailbox.mark_read(conn, "beads/review", [mid], now=T0)
    assert mailbox.get_inbox(conn, "beads/review") == []          # read for review
    still = mailbox.get_inbox(conn, "beads/build")
    assert len(still) == 1 and still[0]["id"] == mid               # STILL unread for build


def test_done_marks_receipt_done(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=[],
                       subject="s", body="b", now=T0)
    reply_id = mailbox.mark_done(conn, "beads/review", mid, reply=None, now=T0)
    assert reply_id is None
    state = conn.execute("SELECT state FROM receipts WHERE msg_id=? AND handle=?",
                         (mid, "beads/review")).fetchone()["state"]
    assert state == "done"


def test_done_with_reply_threads_back_to_sender(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=[],
                       subject="question", body="?", now=T0)
    reply_id = mailbox.mark_done(conn, "beads/review", mid, reply="answer", now=T0)
    assert reply_id is not None
    reply = conn.execute("SELECT * FROM messages WHERE id=?", (reply_id,)).fetchone()
    assert reply["from_handle"] == "beads/review"
    assert reply["in_reply_to"] == mid
    assert reply["body"] == "answer"
    # the reply lands in the original sender's inbox
    assert mailbox.get_inbox(conn, "focc/ops")[0]["id"] == reply_id


def test_done_by_non_recipient_sends_no_reply(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=[],
                       subject="q", body="?", now=T0)
    before = conn.execute("SELECT COUNT(*) c FROM messages").fetchone()["c"]
    # beads/build is NOT a recipient of this message
    rid = mailbox.mark_done(conn, "beads/build", mid, reply="sneaky", now=T0)
    assert rid is None
    after = conn.execute("SELECT COUNT(*) c FROM messages").fetchone()["c"]
    assert after == before                      # no spoofed reply message created


def test_send_assigns_to_and_cc_roles(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=["beads/build"],
                       subject="s", body="b", now=T0)
    roles = {r["handle"]: r["role"] for r in
             conn.execute("SELECT handle, role FROM receipts WHERE msg_id=?", (mid,))}
    assert roles == {"beads/review": "to", "beads/build": "cc"}


def test_list_interactions_filters(conn):
    _seed(conn)
    mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=["beads/build"],
                 subject="s1", body="b", project="beads", now=T0)
    mailbox.send(conn, frm="beads/review", to=["focc/ops"], cc=[],
                 subject="s2", body="b", project="focc", now=T0)
    allrows = mailbox.list_interactions(conn)
    assert len(allrows) >= 3                      # 2 receipts for msg1 + 1 for msg2
    only_ops = mailbox.list_interactions(conn, handle="focc/ops")
    assert all("focc/ops" in (r["from_handle"], r["recipient"]) for r in only_ops)
    only_beads = mailbox.list_interactions(conn, project="beads")
    assert {r["project"] for r in only_beads} == {"beads"}


def test_list_interactions_includes_rowid(conn):
    _seed(conn)
    mailbox.send(conn, frm="focc/ops", to=["beads/review"], cc=[],
                 subject="s1", body="b", now=T0)
    mailbox.send(conn, frm="focc/ops", to=["beads/build"], cc=[],
                 subject="s2", body="b", now=T0)
    rows = mailbox.list_interactions(conn)
    for r in rows:
        assert "rowid" in r and isinstance(r["rowid"], int)
    # the later message has the higher rowid
    by_subj = {r["subject"]: r["rowid"] for r in rows}
    assert by_subj["s1"] < by_subj["s2"]


def test_sent_receipts_shows_state_and_reply(conn):
    _seed(conn)
    mid = mailbox.send(conn, frm="focc/ops", to=["beads/review", "beads/build"], cc=[],
                       subject="ask", body="b", now=T0)
    mailbox.mark_read(conn, "beads/review", [mid], now=T0)
    mailbox.mark_done(conn, "beads/build", mid, reply="ok", now=T0)
    out = mailbox.sent_receipts(conn, "focc/ops")
    assert len(out) == 1 and out[0]["id"] == mid
    by = {r["handle"]: r for r in out[0]["recipients"]}
    assert by["beads/review"]["state"] == "read" and by["beads/review"]["replied_at"] is None
    assert by["beads/build"]["state"] == "done" and by["beads/build"]["replied_at"]
    assert mailbox.sent_receipts(conn, "beads/review") == [] or all(
        m["id"] != mid for m in mailbox.sent_receipts(conn, "beads/review"))
