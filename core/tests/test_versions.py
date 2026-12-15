"""The version is written in four places; a release that misses one is a bug (0.6.0 shipped with a stale __version__)."""
import re
from pathlib import Path

import focc_core

CORE = Path(__file__).resolve().parents[1]


def test_version_files_agree():
    v = (CORE / "VERSION").read_text().strip()
    assert focc_core.__version__ == v
    assert re.search(rf'^version = "{re.escape(v)}"', (CORE / "pyproject.toml").read_text(), re.M)
    assert f"FOCC_CORE_VERSION:-{v}}}" in (CORE.parent / "compose.yaml").read_text()
    assert f"focc-core:{v}" in (CORE / "Dockerfile").read_text()


def test_example_instance_pins_current_line():
    """0.9.0 shipped with the example and smoke instances still pinned to 0.8, so the stack refused to start."""
    v = (CORE / "VERSION").read_text().strip()
    line = v.rsplit(".", 1)[0]
    assert f'core_requires = "{line}"' in (CORE.parent / "instances" / "example" / "example-os.toml").read_text()
    smoke = (CORE / "tests" / "docker" / "smoke.sh").read_text()
    assert 'core_requires = "0.' not in smoke, "smoke.sh must derive core_requires from VERSION"
