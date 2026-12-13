#!/usr/bin/env python3
"""Stage and submit a first page as an agent, over the REST tool API (standard library only).

    FOCC_URL=http://127.0.0.1:8600 FOCC_TOKEN=fa_... python3 docs/examples/stage_first_page.py [bundle-name]

The agent needs the scope pub:write. The page follows the house rules the static checks enforce: a title, a viewport
meta tag, colours as CSS custom properties on :root and a dark theme. Set FOCC_TENANT if your instance's
[tenants] allowed list does not contain "example".
"""
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

URL = os.environ.get("FOCC_URL", "http://127.0.0.1:8600").rstrip("/")
TOKEN = os.environ["FOCC_TOKEN"]
BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "hello-focc"

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hello from an agent</title>
<style>
:root{--bg:#ffffff;--text:#111111;--accent:#4a44d8}
@media (prefers-color-scheme: dark){:root{--bg:#101014;--text:#eeeeee;--accent:#9d99ff}}
body{background:var(--bg);color:var(--text);font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem}
h1{color:var(--accent)}
</style></head>
<body><h1>Hello from an agent</h1><p>This page was staged over the REST tool API and published after a person approved it on the Decision Desk.</p></body></html>
"""


def call(tool: str, args: dict):
    req = urllib.request.Request(f"{URL}/api/agent/tools/{tool}", data=json.dumps(args).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())["result"]
    except urllib.error.HTTPError as e:
        sys.exit(f"{tool}: HTTP {e.code} {e.read().decode()[:400]}")


manifest = {"bundle": BUNDLE, "intent": "new", "kind": "report", "entry": "index.html", "shelf": "report",
            "tenant": os.environ.get("FOCC_TENANT", "example"), "summary": "A first page staged by an agent",
            "authored_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
staged = call("pub_stage", {"submission": {"manifest": manifest, "files": [{"path": "index.html", "text": PAGE}]}})
print("staged:", staged.get("state"), staged.get("submission_id"), "checks:", staged.get("checks"))
for f in staged.get("findings", []):
    print("  finding:", f.get("severity"), f.get("rule"), f.get("message"))
if staged.get("state") == "checks-failed":
    sys.exit("fix the findings above and run again with a new bundle name")
done = call("pub_submit", {"submission_id": staged["submission_id"]})
print("submitted:", done.get("state"), "-> a card 'Publish these pages?' is now on the Decision Desk")
