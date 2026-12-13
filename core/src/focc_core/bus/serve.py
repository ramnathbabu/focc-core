"""Process entry for the bus: ``uvicorn --factory focc_core.bus.serve:make_app``."""
from focc_core import __version__
from focc_core.config import apply_bus_env, check_core_version, get_settings


def make_app():
    s = get_settings()
    check_core_version(s, __version__)
    apply_bus_env(s)
    from focc_core.bus.app import app
    return app
