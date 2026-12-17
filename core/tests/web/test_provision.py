"""agent-provision: one step on the host, the token never leaves the private file."""
import asyncio
import json
import os
import stat
import subprocess
import sys

import pytest

from focc_core import config
from focc_core.auth.store import AuthStore


@pytest.fixture
def host(tmp_path):
    cfg = tmp_path / "t-os.toml"
    data = tmp_path / "data"
    cfg.write_text(f'[paths]\ndata_root = "{data}"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}

    def run(*a):
        return subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), *a], capture_output=True, text=True, env=clean)
    return type("H", (), {"run": staticmethod(run), "cfg": cfg, "data": data, "tmp": tmp_path, "clean": clean})


def store(h) -> AuthStore:
    return AuthStore(h.data / "auth.db")


def mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def test_writes_mcp_json_with_mode_600_and_never_echoes_the_token(host):
    d = host.tmp / "work"
    r = host.run("agent-provision", "team/scout", "--scopes", "bus:read,pub:read", "--write-claude-mcp", str(d))
    assert r.returncode == 0, r.stderr
    doc = json.loads((d / ".mcp.json").read_text())
    entry = doc["mcpServers"]["focc"]
    token = entry["env"]["FOCC_AGENT_TOKEN"]
    assert token.startswith("fa_") and mode(d / ".mcp.json") == 0o600
    assert token not in r.stdout and token not in r.stderr and "fa_" not in r.stdout + r.stderr
    assert entry["type"] == "stdio" and entry["args"][-1] == "mcp-serve" and str(host.cfg) in entry["args"]
    ag = store(host).agent_get("team/scout")
    assert ag.status == "active" and set(ag.scopes) == {"bus:read", "pub:read"}
    assert store(host).agent_by_token(token).handle == "team/scout"

    async def listed():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=entry["command"], args=entry["args"], env={**host.clean, **entry["env"]})
        async with stdio_client(params) as (rd, wr):
            async with ClientSession(rd, wr) as sess:
                await sess.initialize()
                return {t.name for t in (await sess.list_tools()).tools}
    assert asyncio.run(listed()) == {"bus_inbox", "bus_mark_done", "presence", "pub_list", "pub_read", "agent_status"}   # the file works as written


def test_merges_into_an_existing_mcp_json_and_guards_the_server_name(host):
    d = host.tmp / "proj"
    d.mkdir()
    (d / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": {"type": "http", "url": "https://x.example/mcp"}}, "keep": 1}))
    assert host.run("agent-provision", "team/a", "--scopes", "bus:read", "--write-claude-mcp", str(d)).returncode == 0
    doc = json.loads((d / ".mcp.json").read_text())
    assert set(doc["mcpServers"]) == {"other", "focc"} and doc["keep"] == 1 and mode(d / ".mcp.json") == 0o600
    r = host.run("agent-provision", "team/b", "--scopes", "bus:read", "--write-claude-mcp", str(d))
    assert r.returncode == 2 and "already has a server named" in r.stderr
    assert store(host).agent_get("team/b") is None                                   # nothing minted on refusal
    assert host.run("agent-provision", "team/b", "--scopes", "bus:read", "--write-claude-mcp", str(d), "--force").returncode == 0
    (d / ".mcp.json").write_text("not json")
    r = host.run("agent-provision", "team/c", "--scopes", "bus:read", "--write-claude-mcp", str(d), "--server-name", "c")
    assert r.returncode == 2 and (d / ".mcp.json").read_text() == "not json" and store(host).agent_get("team/c") is None


def test_token_file_variant_is_private_unechoed_and_not_overwritten(host):
    p = host.tmp / "secrets-dir" / "scout.token"
    r = host.run("agent-provision", "team/scout", "--scopes", "desk:file", "--token-file", str(p))
    assert r.returncode == 0, r.stderr
    token = p.read_text().strip()
    assert token.startswith("fa_") and mode(p) == 0o600 and token not in r.stdout + r.stderr
    assert store(host).agent_by_token(token).scopes == ("desk:file",)
    again = host.run("agent-provision", "team/other", "--scopes", "desk:file", "--token-file", str(p))
    assert again.returncode == 2 and p.read_text().strip() == token and store(host).agent_get("team/other") is None


def test_bad_input_creates_nothing(host):
    d = host.tmp / "w"
    assert host.run("agent-provision", "team/x", "--scopes", "bus:read").returncode == 2                    # no destination
    assert host.run("agent-provision", "team/x", "--scopes", "bus:read", "--write-claude-mcp", str(d), "--token-file", str(d / "t")).returncode == 2
    assert host.run("agent-provision", "team/x", "--scopes", "root:all", "--write-claude-mcp", str(d)).returncode == 2
    assert host.run("agent-provision", "not-a-handle", "--scopes", "bus:read", "--write-claude-mcp", str(d)).returncode == 2
    assert store(host).agent_list() == []
    assert host.run("agent-provision", "team/x", "--scopes", "bus:read", "--write-claude-mcp", str(d)).returncode == 0
    r = host.run("agent-provision", "team/x", "--scopes", "bus:read", "--write-claude-mcp", str(host.tmp / "w2"))
    assert r.returncode == 2 and "already exists" in r.stderr                                              # revoke first to re-provision


def test_an_unwritable_target_is_refused_before_any_token_exists(host):
    if os.geteuid() == 0:
        pytest.skip("root ignores directory permissions")
    d = host.tmp / "ro"
    d.mkdir()
    d.chmod(0o500)
    try:
        r = host.run("agent-provision", "team/x", "--scopes", "bus:read", "--write-claude-mcp", str(d))
        assert r.returncode == 2 and store(host).agent_list() == []
    finally:
        d.chmod(0o700)


def test_the_mcp_entry_works_from_the_project_directory_with_a_relative_data_root(tmp_path):
    """The client starts the server in its project directory; a relative data_root must not resolve there."""
    inst = tmp_path / "inst"
    inst.mkdir()
    cfg = inst / "t-os.toml"
    cfg.write_text('[paths]\ndata_root = "./data"\n')
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST", "BUSD_"))}
    work = tmp_path / "work"
    r = subprocess.run([sys.executable, "-m", "focc_core.cli", "--config", str(cfg), "agent-provision", "team/scout",
                        "--scopes", "bus:read,pub:read", "--write-claude-mcp", str(work)], capture_output=True, text=True, env=clean, cwd=inst)
    assert r.returncode == 0, r.stderr
    entry = json.loads((work / ".mcp.json").read_text())["mcpServers"]["focc"]
    assert entry["env"]["FOCC_PATHS_DATA_ROOT"] == str(inst / "data")

    async def listed():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=entry["command"], args=entry["args"], env={**clean, **entry["env"]}, cwd=str(work))
        async with stdio_client(params) as (rd, wr):
            async with ClientSession(rd, wr) as sess:
                await sess.initialize()
                return {t.name for t in (await sess.list_tools()).tools}
    assert "bus_inbox" in asyncio.run(listed())
    assert not (work / "data").exists()
