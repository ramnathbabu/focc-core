"""Test-wide settings. Applied before any focc_core module is imported, so import-time reads see them."""
import os
import tempfile

_ROOT = tempfile.mkdtemp(prefix="focc-test-")
os.environ["FOCC_ENV"] = "test"
os.environ["FOCC_PATHS_DATA_ROOT"] = _ROOT
os.environ["FOCC_TENANTS_ALLOWED"] = "acme,team-a"
os.environ["FOCC_TENANTS_HIDDEN"] = "secret-venture"
os.environ["FOCC_TENANTS_DEFAULT"] = "acme"
os.environ.pop("FOCC_CONFIG", None)
os.environ["FOCC_ORG_TIMEZONE"] = "Asia/Kolkata"
os.environ["FOCC_URLS_BASE_URL"] = "https://focc.example.invalid"
