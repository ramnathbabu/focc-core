"""Release gate. Fails if a private name, host, address or secret-shaped value appears anywhere in the tree (file names and
contents), in committed data files, or in the git history's messages and authors.

The denylist is stored reversed so this file never matches its own rules.
"""
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules", "build", "dist", "data"}
SKIP_SUFFIX = (".pyc", ".png", ".ico", ".woff", ".woff2")

_REVERSED = [
    "xelfdneb",
    "htanmar",
    "hsotnas",
    "sanamus",
    "jarus",
    "ikselhsyv",
    "300co",
    "100sfb",
    "spvfb",
    "1pbm",
    "rtlasivraj",
    "300coyfilooc",
    "xperpia",
    "rotcodteve",
    "tramskcip",
    "plehaent",
    "stluserikiw",
    "moc.liamg",
    "3764191vrs",
    "85.04.432.002",
    "49.11.76.251",
]
DENY_WORDS = [w[::-1] for w in _REVERSED]
DENY = [re.compile(re.escape(w), re.I) for w in DENY_WORDS] + [re.compile(r"\b10\.8\.0\.\d{1,3}\b")]
PUBLIC_URL = "github.com/" + "ram" + "nath" + "babu/focc-core"
URL_ALLOWED_IN = {"README.md", "core/pyproject.toml", "SECURITY.md"}

SECRETS = {
    "long hex string": re.compile(r"(?<!sha256:)\b[0-9a-fA-F]{40,}\b"),
    "private key": re.compile("-----BEGIN [A-Z ]*PRIVATE" + " KEY-----"),
    "bearer value": re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{24,}"),
    "token value": re.compile(r"\b(?:ro|fa|fo|fr|fj)_[A-Za-z0-9_\-]{30,}"),
    "aws key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "assigned secret": re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*[\"'][A-Za-z0-9+/_\-]{20,}[\"']"),
}
FORBIDDEN_FILES = re.compile(r"(\.db(-wal|-shm)?|\.jsonl|\.bak[^/]*|\.env|vapid\.json|desk-secret|admin-secret|webhook-key|token-hashes\.json|id_(rsa|ed25519))$")


def repo_files():
    for p in sorted(REPO.rglob("*")):
        rel = p.relative_to(REPO)
        if p.is_dir() or any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel.parts):
            continue
        yield p, rel


def _text(p: Path, rel: Path) -> str:
    t = p.read_text(errors="ignore") if p.suffix not in SKIP_SUFFIX else ""
    return t.replace(PUBLIC_URL, "") if str(rel) in URL_ALLOWED_IN else t


def test_release_gate_no_private_names_hosts_or_addresses_anywhere_in_the_tree():
    hits = []
    for p, rel in repo_files():
        for label, text in (("path", str(rel)), ("content", _text(p, rel))):
            for rx in DENY:
                m = rx.search(text)
                if m:
                    hits.append(f"{rel}: {label}: match #{DENY.index(rx)}")
    assert not hits, "\n".join(hits)


def test_the_public_repo_url_appears_only_in_readme_pyproject_and_security_md():
    where = {str(rel) for p, rel in repo_files() if PUBLIC_URL in p.read_text(errors="ignore")}
    assert where <= URL_ALLOWED_IN, where - URL_ALLOWED_IN
    assert where == URL_ALLOWED_IN, f"expected the URL in {URL_ALLOWED_IN}, found {where}"


def test_the_denylist_itself_works():
    probe = "x " + DENY_WORDS[0] + " y"
    assert any(rx.search(probe) for rx in DENY) and any(rx.search("host 1" + "0.8.0.5 up") for rx in DENY)
    assert not any(rx.search("an ordinary sentence about example.org") for rx in DENY)


def test_repo_has_no_secret_values():
    hits = []
    for p, rel in repo_files():
        text = _text(p, rel)
        for label, rx in SECRETS.items():
            if rx.search(text):
                hits.append(f"{rel}: {label}")
    assert not hits, "\n".join(hits)


def test_no_databases_audit_logs_backups_or_secret_files_in_the_repo():
    bad = [str(rel) for p, rel in repo_files() if FORBIDDEN_FILES.search(p.name)]
    assert not bad, bad


def test_git_tracked_files_never_include_data_or_secrets():
    r = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True)
    if r.returncode:
        pytest.skip("not a git checkout")
    bad = [f for f in r.stdout.split() if FORBIDDEN_FILES.search(f) or "/data/" in f or "/secrets/" in f or f.startswith(("core/build/", "core/dist/"))]
    assert not bad, bad


def test_git_history_messages_and_authors_are_clean():
    r = subprocess.run(["git", "log", "--all", "--format=%an <%ae>%n%cn <%ce>%n%B"], cwd=REPO, capture_output=True, text=True)
    if r.returncode:
        pytest.skip("not a git checkout")
    text = r.stdout.replace(PUBLIC_URL, "")
    assert not [i for i, rx in enumerate(DENY) if rx.search(text)]


def test_container_deploy_and_docs_files_are_covered_by_the_scan():
    scanned = {str(rel) for _, rel in repo_files()}
    for must in ("core/Dockerfile", "core/docker-entrypoint.sh", "compose.yaml", "docs/DEPLOY.md", "core/tests/docker/smoke.sh",
                 "core/requirements.lock", "LICENSE", "NOTICE", "README.md", "SECURITY.md", "CONTRIBUTING.md",
                 ".github/workflows/tests.yml", "instances/example/example-os.toml"):
        assert must in scanned, must


def test_rendered_pages_are_clean(tmp_path):
    from fastapi.testclient import TestClient

    from focc_core import config
    from focc_core.auth.store import AuthStore
    from focc_core.web.app import create_app
    s = config.build({"paths": {"data_root": str(tmp_path)}, "auth": {"cookie_secure": False}}, env={})
    auth = AuthStore(tmp_path / "auth.db")
    auth.add_user("tester", "Tester", "admin", "a-long-enough-password")
    c = TestClient(create_app(s, auth=auth), follow_redirects=False)
    pages = [c.get("/login").text]
    c.post("/login", data={"handle": "tester", "password": "a-long-enough-password"})
    pages += [c.get("/desk").text, c.get("/pub/").text, c.get("/desk-sw.js").text, c.get("/settings").text]
    for text in pages:
        for rx in DENY:
            assert not rx.search(text), "a denylisted word is in a rendered page"
        for label, rx in SECRETS.items():
            assert not rx.search(text), label
