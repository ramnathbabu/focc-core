"""core/scripts/focc-watch against a stub SSE server: line format, backlog prefix, revoke stop, reconnect, no token in argv."""
import json
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "focc-watch"
TOKEN = "fw_" + "stub-" + "0123456789"
pytestmark = pytest.mark.skipif(not (shutil.which("curl") and shutil.which("sh")), reason="needs curl and sh")


def sse(kind, eid, data):
    return f"event: {kind}\nid: {eid}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


class Stub:
    def __init__(self, plan):
        """plan: one entry per connection: an int status, or a list of SSE text chunks."""
        self.plan, self.hits, self.auth, self.paths, self.t = list(plan), 0, [], [], 1000
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.hits += 1
                outer.auth.append(self.headers.get("Authorization"))
                outer.paths.append(self.path)
                step = outer.plan.pop(0) if outer.plan else 401
                if isinstance(step, int):
                    body = b'{"error": "invalid, revoked or expired token"}'
                    self.send_response(step); self.send_header("Content-Length", str(len(body))); self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
                self.wfile.write(f": connected t={outer.t}\n\n".encode())
                hold = 0
                for chunk in step:
                    if isinstance(chunk, (int, float)):
                        hold = chunk
                        continue
                    self.wfile.write(chunk.encode()); self.wfile.flush()
                time.sleep(hold)                            # keep the connection open, like a quiet stream

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


def run(stub, tmp_path, timeout=30, extra=()):
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    p = subprocess.Popen(["sh", str(SCRIPT), "--url", stub.url, "--token-file", str(tf), "--backoff-min", "1", "--backoff-max", "2", *extra],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        t0 = time.monotonic()
        out, err = p.communicate(timeout=timeout)
        stub.elapsed = time.monotonic() - t0
    except subprocess.TimeoutExpired:
        p.kill()
        raise
    finally:
        stub.close()
    return p.returncode, out, err


def test_line_format_backlog_and_revoked_stop(tmp_path):
    long_subject = "x" * 150
    stub = Stub([[
        sse("message", "message:m1", {"type": "message", "id": "m1", "handle": "t/w", "from": "a/b", "subject": "old one", "backlog": True}),
        sse("mention", "mention:m2", {"type": "mention", "id": "m2", "handle": "t/w", "from": "c/d", "subject": 'say "hi" @t/w', "backlog": False}),
        sse("message", "message:m3", {"type": "message", "id": "m3", "handle": "t/w", "from": "e/f", "subject": long_subject, "backlog": False}),
        sse("answer", "answer:a1:answered", {"type": "answer", "id": "a1", "handle": "t/w", "title": "Pick one", "state": "answered", "answer": {"option": "A"}}),
        sse("message", "message:m1", {"type": "message", "id": "m1", "handle": "t/w", "from": "a/b", "subject": "old one", "backlog": True}),
        sse("error", "revoked", {"type": "error", "detail": "token revoked"}),
    ]])
    rc, out, err = run(stub, tmp_path)
    assert rc == 3, (out, err)
    assert out.splitlines() == [
        "FOCC backlog message from=a/b subject=old one id=m1",
        'FOCC mention from=c/d subject=say "hi" @t/w id=m2',
        f"FOCC message from=e/f subject={'x' * 100} id=m3",
        "FOCC answer from=desk subject=Pick one id=a1",
        "FOCC stopped: token revoked",
    ]
    assert stub.auth == [f"Bearer {TOKEN}"]
    assert TOKEN not in out + err


def test_refused_token_stops_nonzero(tmp_path):
    rc, out, err = run(Stub([401]), tmp_path)
    assert rc == 3 and out.strip() == "FOCC stopped: token revoked"


def test_reconnects_after_a_server_error_without_replaying_seen_ids(tmp_path):
    ev = sse("message", "message:m9", {"type": "message", "id": "m9", "from": "a/b", "subject": "once", "backlog": True})
    stub = Stub([500, [ev], [ev, sse("error", "revoked", {"type": "error", "detail": "token revoked"})]])
    rc, out, err = run(stub, tmp_path)
    assert rc == 3 and stub.hits == 3
    assert out.splitlines() == ["FOCC backlog message from=a/b subject=once id=m9", "FOCC stopped: token revoked"]


def test_token_never_on_a_command_line(tmp_path):
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    stub = Stub([[]])                                       # connects, then the stream closes; the script backs off
    p = subprocess.Popen(["sh", str(SCRIPT), "--url", stub.url, "--token-file", str(tf), "--backoff-min", "5"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(1.5)
        ps = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
        mine = [ln for ln in ps.splitlines() if "focc-watch" in ln or f":{stub.srv.server_port}" in ln]
        assert mine and not any(TOKEN in ln for ln in mine)
    finally:
        p.kill(); p.communicate(); stub.close()


# ---- --once: wake on the first real event, then exit 0

def msg(mid, kind=None, backlog=False, subject="do it"):
    d = {"type": "message", "id": mid, "handle": "t/w", "from": "a/b", "subject": subject, "backlog": backlog}
    if kind:
        d["kind"] = kind
    return sse("message", f"message:{mid}", d)


def once(stub, tmp_path, **kw):
    hb = tmp_path / "state" / "hb"
    rc, out, err = run(stub, tmp_path, extra=("--once", "--heartbeat-file", str(hb)), **kw)
    return rc, out, err, hb


def test_once_exits_zero_on_the_first_event_with_one_line(tmp_path):
    stub = Stub([[": keep-alive\n\n", msg("m1", "ask"), msg("m2", "ask")]])
    rc, out, err, hb = once(stub, tmp_path)
    assert rc == 0, (out, err)
    assert out.splitlines() == ["FOCC message from=a/b subject=do it id=m1"]
    assert stub.hits == 1


def test_once_counts_a_waiting_backlog_item(tmp_path):
    rc, out, err, _ = once(Stub([[msg("m1", "ask", backlog=True)]]), tmp_path)
    assert rc == 0 and out.splitlines() == ["FOCC backlog message from=a/b subject=do it id=m1"]


def test_once_ignores_fyi_but_wakes_on_the_next_real_event(tmp_path):
    stub = Stub([[msg("f1", "fyi"), sse("answer", "answer:a1:answered", {"type": "answer", "id": "a1", "title": "Pick", "state": "answered"})]])
    rc, out, err, _ = once(stub, tmp_path)
    assert rc == 0 and out.splitlines() == ["FOCC answer from=desk subject=Pick id=a1"]


def test_once_fyi_only_keeps_waiting(tmp_path):
    stub = Stub([[msg("f1", "fyi")], [msg("f1", "fyi")], [msg("f1", "fyi")]])
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    p = subprocess.Popen(["sh", str(SCRIPT), "--once", "--url", stub.url, "--token-file", str(tf), "--backoff-min", "1",
                          "--backoff-max", "1", "--heartbeat-file", str(tmp_path / "hb")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(3)
        assert p.poll() is None and stub.hits >= 2
    finally:
        p.kill(); out, _ = p.communicate(); stub.close()
    assert out == ""


@pytest.mark.parametrize("status", [401, 403])
def test_once_refused_token_exits_nonzero_with_a_clear_message(tmp_path, status):
    stub = Stub([status])
    rc, out, err, _ = once(stub, tmp_path)
    assert rc == 3 and f"token refused (HTTP {status})" in out and stub.hits == 1


def test_once_config_errors_exit_2(tmp_path):
    r = subprocess.run(["sh", str(SCRIPT), "--once", "--url", "http://127.0.0.1:1", "--token-file", str(tmp_path / "nope")],
                       capture_output=True, text=True)
    assert r.returncode == 2 and "cannot read" in r.stderr
    r = subprocess.run(["sh", str(SCRIPT), "--once", "--url", "http://127.0.0.1:1"], capture_output=True, text=True)
    assert r.returncode == 2 and "usage" in r.stderr


def test_once_retries_a_server_error_a_dropped_stream_and_a_truncated_event(tmp_path):
    truncated = "event: message\nid: message:zz\ndata: {\"type\": \"message\", \"id\": \"zz\", \"fro"      # cut mid-event, never completed
    stub = Stub([500, [], [truncated], [msg("m7", "ask")]])
    rc, out, err, _ = once(stub, tmp_path, timeout=60)
    assert rc == 0, (out, err)
    assert out.splitlines() == ["FOCC message from=a/b subject=do it id=m7"] and stub.hits == 4


def test_once_connection_refused_is_retried_not_fatal(tmp_path):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()     # nothing listens here
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    p = subprocess.Popen(["sh", str(SCRIPT), "--once", "--url", f"http://127.0.0.1:{port}", "--token-file", str(tf), "--backoff-min", "1",
                          "--backoff-max", "1", "--heartbeat-file", str(tmp_path / "hb")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(2.5)
        assert p.poll() is None
        assert (tmp_path / "hb").read_text().strip().isdigit()          # heartbeat still written while it cannot connect
    finally:
        p.kill(); p.communicate()


def test_once_writes_a_heartbeat_and_creates_its_directory(tmp_path):
    before = int(time.time()) - 1
    rc, out, err, hb = once(Stub([[msg("m1", "ask")]]), tmp_path)
    assert rc == 0 and int(hb.read_text()) >= before


def test_once_default_heartbeat_path_follows_state_dir(tmp_path):
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    stub = Stub([[msg("m1", "ask")]])
    env = {"PATH": __import__("os").environ["PATH"], "FOCC_STATE_DIR": str(tmp_path / "st"), "HOME": str(tmp_path)}
    r = subprocess.run(["sh", str(SCRIPT), "--once", "--url", stub.url, "--token-file", str(tf)], capture_output=True, text=True, env=env, timeout=30)
    stub.close()
    assert r.returncode == 0 and (tmp_path / "st" / "watch.heartbeat").read_text().strip().isdigit()


def test_once_keepalive_refreshes_the_heartbeat_while_waiting(tmp_path):
    hb = tmp_path / "hb"
    stub = Stub([[": keep-alive\n\n"]])
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    hb.write_text("1\n")
    p = subprocess.Popen(["sh", str(SCRIPT), "--once", "--url", stub.url, "--token-file", str(tf), "--backoff-min", "30",
                          "--heartbeat-file", str(hb)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(1.5)
        assert int(hb.read_text()) > 1000 and p.poll() is None
    finally:
        p.kill(); p.communicate(); stub.close()


def test_once_exits_at_once_even_when_the_stream_stays_open(tmp_path):
    stub = Stub([[msg("m1", "ask"), 12]])                   # the server holds the connection open for 12 s afterwards
    rc, out, err, _ = once(stub, tmp_path)
    assert rc == 0 and out.splitlines() == ["FOCC message from=a/b subject=do it id=m1"]
    assert stub.elapsed < 5, "must not wait for curl to notice the closed pipe"


def test_once_sends_and_saves_the_resume_point(tmp_path):
    hb = tmp_path / "state" / "hb"
    hb.parent.mkdir()
    (tmp_path / "state" / "hb.since").write_text("555\n")
    stub = Stub([[msg("m1", "ask")]])
    rc, out, err = run(stub, tmp_path, extra=("--once", "--heartbeat-file", str(hb)))
    assert rc == 0 and "since=555" in stub.paths[0]
    assert (tmp_path / "state" / "hb.since").read_text().strip() == "1000"      # server clock at connect


def test_once_an_answer_moves_the_resume_point_past_itself(tmp_path):
    ans = sse("answer", "answer:a1:answered", {"type": "answer", "id": "a1", "title": "Pick", "state": "answered", "at": "1234"})
    rc, out, err, hb = once(Stub([[ans]]), tmp_path)
    assert rc == 0 and (hb.parent / "hb.since").read_text().strip() == "1234"


def test_once_first_run_sends_no_resume_point(tmp_path):
    stub = Stub([[msg("m1", "ask")]])
    once(stub, tmp_path)
    assert "since" not in stub.paths[0]


def test_once_work_dir_lives_under_the_state_dir_and_is_removed(tmp_path):
    rc, out, err, hb = once(Stub([[msg("m1", "ask")]]), tmp_path)
    assert rc == 0 and not [p for p in hb.parent.iterdir() if p.name.startswith(".focc-watch.")]
