"""core/scripts/focc-watch against a stub SSE server: line format, backlog prefix, revoke stop, reconnect, no token in argv."""
import json
import shutil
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
        self.plan, self.hits, self.auth = list(plan), 0, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.hits += 1
                outer.auth.append(self.headers.get("Authorization"))
                step = outer.plan.pop(0) if outer.plan else 401
                if isinstance(step, int):
                    body = b'{"error": "invalid, revoked or expired token"}'
                    self.send_response(step); self.send_header("Content-Length", str(len(body))); self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
                self.wfile.write(b": connected\n\n")
                for chunk in step:
                    self.wfile.write(chunk.encode()); self.wfile.flush()

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


def run(stub, tmp_path, timeout=30):
    tf = tmp_path / "watch.tok"
    tf.write_text(TOKEN + "\n")
    p = subprocess.Popen(["sh", str(SCRIPT), "--url", stub.url, "--token-file", str(tf), "--backoff-min", "1", "--backoff-max", "2"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = p.communicate(timeout=timeout)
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
