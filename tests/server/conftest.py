import atexit
import base64
import os
import shutil
import tempfile

_TMP = tempfile.mkdtemp(prefix="ogk_tests_")
atexit.register(shutil.rmtree, _TMP, ignore_errors=True)

def _key(label: str) -> str:
    return base64.b64encode(label.encode().ljust(32, b"_")[:32]).decode()

os.environ["OGK_DB_URL"] = "sqlite:///" + os.path.join(_TMP, "test.db").replace("\\", "/")
os.environ["OGK_PURGE_INTERVAL_SEC"] = "0"
os.environ["OGK_COOKIE_SECURE"] = "1"
os.environ["OGK_DATA_KEY"] = _key("test-data-key")
os.environ["OGK_JWT_SECRET"] = _key("test-jwt-secret")
os.environ["OGK_POLICY_MASTER"] = _key("test-policy-master")

import pytest
from fastapi.testclient import TestClient

from server.app import ratelimit
from server.app.db import engine
from server.app.main import app
from server.app.models import Base
from server.app.triggers import install_triggers

URL = "https://testserver"

@pytest.fixture(autouse=True)
def fresh_db():
    """Mỗi test bắt đầu với DB trống và bộ đếm rate limit sạch."""
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    install_triggers(engine)
    for lim in (ratelimit.login_limiter, ratelimit.register_limiter,
                ratelimit.redeem_limiter, ratelimit.refresh_limiter,
                ratelimit.sensitive_limiter):
        lim.hits.clear()
    yield

@pytest.fixture
def new_client():
    """Trả về hàm tạo client mới (mỗi client có cookie riêng, như một người dùng riêng)."""
    clients = []
    def make() -> TestClient:
        c = TestClient(app, base_url=URL)
        c.__enter__()
        clients.append(c)
        return c
    yield make
    for c in clients:
        c.__exit__(None, None, None)

@pytest.fixture(autouse=True)
def protected_test_storage(monkeypatch):
    # Trên máy không có DPAPI, dùng khóa AES-GCM tạm riêng cho từng ca.
    if os.name != "nt":
        monkeypatch.setenv("OPENGUARD_STORAGE_KEY", os.urandom(32).hex())
