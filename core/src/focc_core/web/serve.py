"""Process entry for the Desk/pub app: ``uvicorn --factory focc_core.web.serve:make_app``."""
from focc_core import __version__
from focc_core.config import check_core_version, get_settings


def make_app():
    s = get_settings()
    check_core_version(s, __version__)
    from focc_core.web.app import create_app
    return create_app(s)
