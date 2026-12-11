import json, urllib.request, urllib.error
from agent.dns_proxy.ipc_server import IPCServer
from agent.dns_proxy.storage import SQLiteStore

def test_ipc_requires_token_and_serves_health(tmp_path):
    store=SQLiteStore(tmp_path/'ipc.sqlite3')
    server=IPCServer(store,'x'*40,port=0)
    server.start()
    try:
        url=f'http://127.0.0.1:{server.address[1]}/health'
        try:
            urllib.request.urlopen(url,timeout=2)
            assert False, 'unauthenticated request unexpectedly succeeded'
        except urllib.error.HTTPError as exc:
            assert exc.code==401
        req=urllib.request.Request(url,headers={'Authorization':'Bearer '+'x'*40})
        with urllib.request.urlopen(req,timeout=2) as response:
            assert json.loads(response.read())['status']=='ok'
    finally:
        server.stop(); store.close()
