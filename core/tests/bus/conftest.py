import sqlite3
import pytest
from focc_core.bus import db


@pytest.fixture(autouse=True)
def _isolate_busd_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BUSD_DB", str(tmp_path / "auto.db"))
    import importlib
    from focc_core.bus import db as _dbmod
    importlib.reload(_dbmod)
    yield


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / "bus.db"
    c = db.connect(str(path))
    db.init_db(c)
    yield c
    c.close()
