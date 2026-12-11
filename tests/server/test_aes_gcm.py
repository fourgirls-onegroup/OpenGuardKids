import base64

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import text

from server.app.db import SessionLocal
from server.app.models import Child, ChildRequest
from server.app.security import dec, enc
from tests.server.helpers import bearer, create_child, pair, register_login

def test_roundtrip_and_fresh_nonce_each_time():
    a, b = enc("bí mật"), enc("bí mật")
    assert dec(a) == dec(b) == "bí mật"
    assert a != b                                    # nonce mới mỗi lần mã hóa

def test_tampered_ciphertext_is_rejected():
    raw = bytearray(base64.b64decode(enc("bí mật")))
    raw[-1] ^= 1
    with pytest.raises(InvalidTag):
        dec(base64.b64encode(bytes(raw)).decode())

def test_wrong_aad_is_rejected():
    with pytest.raises(InvalidTag):
        dec(enc("x", b"A"), b"B")

def test_sensitive_model_columns_are_encrypted_at_rest(new_client):
    A, D = new_client(), new_client()
    ha = register_login(A, "enc@x.com")
    cid = create_child(A, ha, "Bé Bí Mật", 2016)
    tok = pair(A, ha, D, cid, "Máy Riêng Tư")
    r = D.post("/requests", json={"kind": "more_time", "minutes": 15, "note": "Ghi chú riêng tư"},
               headers=bearer(tok))
    assert r.status_code == 201

    with SessionLocal() as db:
        raw_name = db.execute(text("SELECT display_name FROM child WHERE id = :id"), {"id": cid}).scalar_one()
        raw_note = db.execute(text("SELECT note FROM child_request WHERE child_id = :id"), {"id": cid}).scalar_one()
        assert "Bé Bí Mật" not in raw_name
        assert "Ghi chú riêng tư" not in raw_note
        assert db.get(Child, cid).display_name == "Bé Bí Mật"
        req = db.query(ChildRequest).filter(ChildRequest.child_id == cid).one()
        assert req.note == "Ghi chú riêng tư"