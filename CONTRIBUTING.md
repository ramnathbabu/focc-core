# Contributing

Issues and pull requests are welcome while the project is early. Before a large change, open an issue to talk it through.

- Set up: `uv venv --python 3.13 .venv && uv pip install -e "core[dev]"`, then `.venv/bin/python -m pytest core/tests -q`. CI runs the same on Python 3.12.
- Keep `core/` organisation-neutral: no names, hosts or addresses of any real organisation. `core/tests/leak` is a release gate that fails the build on private names, addresses, secrets and committed data files.
- Add a test with each change; for a bug, a test that fails first. Update `core/CHANGELOG.md` and bump the version in `core/VERSION`, `core/pyproject.toml`, `core/src/focc_core/__init__.py`, `core/Dockerfile` and `compose.yaml` (a test checks they agree).
- Conventional commit messages (`feat(scope): ...`, `fix: ...`). Do not commit secrets, databases or build output.
- Security problems: do not open an issue; see [SECURITY.md](SECURITY.md).

By contributing you agree your contribution is licensed under Apache-2.0.
