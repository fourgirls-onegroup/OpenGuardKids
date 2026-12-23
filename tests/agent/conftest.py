import os

import pytest


@pytest.fixture(autouse=True)
def protected_test_storage(monkeypatch):
    # Trên máy không có DPAPI, dùng khóa AES-GCM tạm riêng cho từng ca.
    if os.name != "nt":
        monkeypatch.setenv("OPENGUARD_STORAGE_KEY", os.urandom(32).hex())
