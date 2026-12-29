import pytest,os,time,inspect
from tests.server.test_e2e_flow import live_server,live_rig
from agent.sync_client import SyncClient
from pathlib import Path
@pytest.mark.parametrize("sample",range(1,34))
def test_policy_control60(live_rig,sample):
    interval=inspect.signature(SyncClient.run).parameters["interval"].default
    assert Path(inspect.getfile(SyncClient)).resolve()==Path("agent/sync_client.py").resolve()
    assert interval==60
    rig=live_rig(heartbeat_sec=interval,ws=False)
    phase=(0,5,15)[(sample-1)%3]
    time.sleep(phase)
    start=time.monotonic()
    version=rig.put_policy(quota_weekday_min=13,quota_weekend_min=13)
    saved=time.monotonic()
    while True:
        status=rig.status()
        now=time.monotonic()
        ok=status["policy_version"]==version and 0<status["remaining_sec"]<=780
        if ok or now-start>70:break
        time.sleep(.025)
    elapsed=now-start
    passed=ok and elapsed<=60
    row=f"{sample},{phase},{interval},0,{version},{status['policy_version']},{status['remaining_sec']},{elapsed:.4f},{now-saved:.4f},{int(passed)}"
    print(row,flush=True)
    Path(os.environ["HB60_OUT"],f"trial-{sample}.csv").write_text(row)
    assert passed,rig.diag()
