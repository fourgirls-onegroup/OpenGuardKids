PW = "matkhau-manh-123"

def register_login(client, email, password=PW) -> dict:
    assert client.post("/auth/register", json={"email": email, "password": password}).status_code == 201
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    return {"x-csrf-token": r.json()["csrf"]}

def create_child(client, hdr, name="Bé An", year=2017) -> str:
    r = client.post("/children", json={"display_name": name, "birth_year": year}, headers=hdr)
    assert r.status_code == 201
    return r.json()["id"]

def pair(parent, hdr, device_client, child_id, name="PC") -> dict:
    code = parent.post("/enroll/codes", json={"child_id": child_id}, headers=hdr).json()["code"]
    r = device_client.post("/enroll/redeem", json={
        "code": code, "fingerprint": "fp-" + name, "device_name": name})
    assert r.status_code == 200
    return r.json()

def bearer(tok) -> dict:
    return {"authorization": "Bearer " + tok["access_token"]}