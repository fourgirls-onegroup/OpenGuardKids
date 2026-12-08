import os, base64
for name in ["OGK_DATA_KEY", "OGK_JWT_SECRET", "OGK_POLICY_MASTER"]:
    key = base64.b64encode(os.urandom(32)).decode()
    print('$env:' + name + '="' + key + '"')