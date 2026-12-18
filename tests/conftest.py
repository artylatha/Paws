import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.lab import PasskeyBankServer  # noqa: E402
from paws.runner import load_profile  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line("markers", "browser: needs Playwright Chromium (slow)")


@pytest.fixture(scope="session")
def secure_bank():
    with PasskeyBankServer([]) as srv:
        yield srv


@pytest.fixture
def bank_factory():
    servers = []

    def make(flags):
        srv = PasskeyBankServer(flags).__enter__()
        servers.append(srv)
        return srv
    yield make
    for s in servers:
        s.__exit__(None, None, None)


@pytest.fixture
def profile_for():
    def make(srv, name="passkeybank.yaml"):
        return load_profile(ROOT / "targets" / name, srv.base_url)
    return make


def playwright_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            pw.chromium.launch().close()
        return True
    except Exception:
        return False
