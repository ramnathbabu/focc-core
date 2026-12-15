import subprocess
import sys
from pathlib import Path

from focc_core import cli


def run(*args, cwd=None, env=None):
    import os
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("FOCC_", "PYTEST"))}
    return subprocess.run([sys.executable, "-m", "focc_core.cli", *args], capture_output=True, text=True,
                          cwd=cwd, env=env or clean)


def test_new_instance_creates_config_only_from_template(tmp_path):
    r = run("new-instance", "widgets", "--dest", str(tmp_path / "instances"), "--display", "Widgets Co")
    assert r.returncode == 0, r.stderr
    d = tmp_path / "instances" / "widgets"
    assert (d / "widgets-os.toml").is_file() and (d / "README.md").is_file()
    assert not list(d.rglob("*.py")), "instances hold configuration, never code"
    from focc_core import config
    s = config.load(d / "widgets-os.toml")
    assert s.org.name == "Widgets Co" and s.instance.core_requires == "0.9" and s.handles.coordinator == "widgets/coordinator"
    assert run("new-instance", "widgets", "--dest", str(tmp_path / "instances")).returncode == 2   # no overwrite


def test_new_instance_rejects_bad_names(tmp_path):
    assert run("new-instance", "../x", "--dest", str(tmp_path)).returncode == 2


def test_init_user_token_cycle(tmp_path):
    cfg = tmp_path / "t-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path / "data"}"\n')
    pwf = tmp_path / "pw"
    pwf.write_text("a-long-enough-password\n")
    assert run("--config", str(cfg), "init").returncode == 0
    assert (tmp_path / "data" / "secrets" / "vapid.json").is_file()
    assert oct((tmp_path / "data" / "secrets").stat().st_mode & 0o777) == "0o700"
    assert run("--config", str(cfg), "user-add", "olive", "Olive", "--role", "admin", "--password-file", str(pwf)).returncode == 0
    assert "olive" in run("--config", str(cfg), "user-list").stdout
    assert run("--config", str(cfg), "user-add", "olive", "Olive", "--role", "admin", "--password-file", str(pwf)).returncode == 2
    t = run("--config", str(cfg), "token-issue-readonly", "fleet")
    assert t.returncode == 0 and t.stdout.strip().startswith("ro_")
    assert run("--config", str(cfg), "migrate").returncode == 0


def test_core_never_imports_from_instances():
    core = Path(cli.__file__).parent
    for f in core.rglob("*.py"):
        text = f.read_text()
        assert "instances" not in text.replace("instances/<name>", "") or f.name == "cli.py", f
        assert "import instances" not in text and "from instances" not in text


def test_cli_refuses_to_start_on_a_missing_instance_config(tmp_path):
    r = run("--config", str(tmp_path / "missing-os.toml"), "user-list")
    assert r.returncode == 2 and "refusing to start on defaults" in r.stderr


def test_container_entrypoint_exits_fatally_without_a_readable_config(tmp_path):
    import os
    entry = Path(cli.__file__).parents[2] / "docker-entrypoint.sh"
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOCC_")}
    env["FOCC_CONFIG"] = str(tmp_path / "missing.toml")
    r = subprocess.run(["sh", str(entry), "serve"], capture_output=True, text=True, env=env)
    assert r.returncode == 78 and "FATAL" in r.stderr and "missing or not readable" in r.stderr


def test_roster_drives_user_add_and_guards_off_roster_users(tmp_path):
    cfg = tmp_path / "t-os.toml"
    cfg.write_text(f'[paths]\ndata_root = "{tmp_path / "data"}"\n[roster]\nusers = [\n'
                   '  {handle = "ada", role = "admin"},\n  {handle = "cy", role = "core"},\n'
                   '  {handle = "vera", role = "viewer", scopes = ["/pub/vera/"]},\n]\n')
    pwf = tmp_path / "pw"
    pwf.write_text("a-long-enough-password\n")
    base = ["--config", str(cfg)]
    assert run(*base, "init").returncode == 0
    assert "NOT CREATED YET" in run(*base, "roster").stdout
    assert run(*base, "user-add", "vera", "--password-file", str(pwf)).returncode == 0          # role+scope from the roster
    out = run(*base, "user-list").stdout
    assert "vera" in out and "viewer" in out and "/pub/vera/" in out
    assert run(*base, "user-add", "cy", "--role", "admin", "--password-file", str(pwf)).returncode == 2   # differs from roster
    assert run(*base, "user-add", "mallory", "--role", "admin", "--password-file", str(pwf)).returncode == 2  # off roster
    assert run(*base, "user-add", "mallory", "--role", "admin", "--off-roster", "--password-file", str(pwf)).returncode == 0
    assert run(*base, "user-add", "x", "--role", "viewer", "--off-roster", "--password-file", str(pwf)).returncode == 2  # no scope
