import os

import pytest

from focc_core import config, paths


def test_settings_loads_toml_and_env_override(tmp_path):
    f = tmp_path / "x.toml"
    f.write_text('[org]\nname = "Acme"\n[tenants]\nallowed = ["acme"]\n')
    import tomllib
    s = config.build(tomllib.loads(f.read_text()), env={})
    assert s.org.name == "Acme" and s.tenants.allowed == ["acme"]
    s2 = config.build({"org": {"name": "Acme"}}, env={"FOCC_ORG_NAME": "Other", "FOCC_AUTH_COOKIE_SECURE": "0",
                                                      "FOCC_TENANTS_ALLOWED": "a,b"})
    assert s2.org.name == "Other" and s2.auth.cookie_secure is False and s2.tenants.allowed == ["a", "b"]


def test_defaults_are_neutral_and_paths_derive_from_data_root(tmp_path):
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    assert s.org.name == "FOCC" and s.handles.coordinator == "focc/coordinator"
    assert s.paths.db == str(tmp_path / "bus.db") and s.push.vapid_file == str(tmp_path / "secrets" / "vapid.json")


@pytest.mark.parametrize("raw", [{"fleet": {"url": "x"}}, {"urls": {"fleet_url": "x"}}])
def test_unknown_sections_and_keys_are_rejected(raw):
    with pytest.raises(config.ConfigError):
        config.build(raw, env={})


def test_core_version_pin():
    s = config.build({"instance": {"core_requires": "0.1"}}, env={})
    config.check_core_version(s, "0.1.7")
    with pytest.raises(config.ConfigError):
        config.check_core_version(s, "0.2.0")
    with pytest.raises(config.ConfigError):
        config.check_core_version(s, "0.10.0")


def test_paths_refuse_outside_data_root_in_test_env(tmp_path, monkeypatch):
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    monkeypatch.setenv("FOCC_ENV", "test")
    assert paths.guard(s, tmp_path / "a" / "b")
    with pytest.raises(paths.PathOutsideRoot):
        paths.guard(s, "/etc/passwd")
    with pytest.raises(paths.PathOutsideRoot):
        paths.guard(s, tmp_path / ".." / "elsewhere")


def test_missing_or_unreadable_named_config_is_a_hard_error(tmp_path, monkeypatch):
    monkeypatch.delenv("FOCC_ALLOW_NO_CONFIG", raising=False)
    with pytest.raises(config.ConfigError, match="refusing to start on defaults"):
        config.load(tmp_path / "nope.toml")
    monkeypatch.setenv("FOCC_CONFIG", str(tmp_path / "nope.toml"))
    with pytest.raises(config.ConfigError):
        config.load()
    bad = tmp_path / "bad.toml"
    bad.write_text("[org\n")
    with pytest.raises(config.ConfigError, match="not valid TOML"):
        config.load(bad)
    unreadable = tmp_path / "locked.toml"
    unreadable.write_text("[org]\nname='x'\n")
    unreadable.chmod(0)
    if os.access(unreadable, os.R_OK):          # running as root: permissions do not bite
        unreadable.chmod(0o600)
    else:
        with pytest.raises(config.ConfigError, match="not readable"):
            config.load(unreadable)
        unreadable.chmod(0o600)
    monkeypatch.setenv("FOCC_ALLOW_NO_CONFIG", "1")
    assert config.load(tmp_path / "nope.toml").org.name == "FOCC"      # explicit opt-out


def test_no_config_named_anywhere_still_uses_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("FOCC_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    assert config.load().org.name == "FOCC"


def test_agent_auth_on_means_enforce_on_the_bus(monkeypatch, tmp_path):
    monkeypatch.delenv("BUSD_AGENT_AUTH", raising=False)
    s = config.build({"paths": {"data_root": str(tmp_path)}}, env={})
    assert s.auth.agent_auth == "on"
    config.apply_bus_env(s)
    assert os.environ["BUSD_AGENT_AUTH"] == "enforce"      # "on" must never silently degrade to audit-only
    with pytest.raises(config.ConfigError):
        config.build({"auth": {"agent_auth": "yes"}}, env={})


def test_an_empty_environment_variable_means_not_set(tmp_path):
    """docker compose passes unset optional variables as empty strings; they must not wipe the values in the instance file."""
    raw = {"urls": {"base_url": "https://focc.example.org"}, "auth": {"cookie_secure": False}, "push": {"subject": "mailto:a@example.org"}}
    s = config.build(raw, env={"FOCC_URLS_BASE_URL": "", "FOCC_AUTH_COOKIE_SECURE": "", "FOCC_PUSH_SUBJECT": ""})
    assert s.urls.base_url == "https://focc.example.org" and s.auth.cookie_secure is False and s.push.subject == "mailto:a@example.org"
    s = config.build(raw, env={"FOCC_URLS_BASE_URL": "http://127.0.0.1:8600", "FOCC_AUTH_COOKIE_SECURE": "true"})
    assert s.urls.base_url == "http://127.0.0.1:8600" and s.auth.cookie_secure is True
