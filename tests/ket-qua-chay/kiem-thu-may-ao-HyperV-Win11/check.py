from tests.agent.helpers import AgentCore,AgentConfig,DEV,CHILD,KEY,FakeActivity,FakeNotifier,FakeLocker,FakeSource,FakeTerminator,signed
from agent.process_manager import PsutilSource,sha256_file
from agent.app_controller import PsutilTerminator
from agent.ogk_common.schemas import AppRule
from pathlib import Path
from datetime import datetime,timezone,timedelta
import os,time,shutil,tempfile,subprocess as sp,json,traceback,threading
out=Path.cwd().parent
def core(folder,source,term,rules):
 c=AgentCore(AgentConfig(DEV,CHILD,KEY,folder),FakeActivity(),source,term,FakeNotifier(),FakeLocker())
 c.apply_policy(signed(rules=rules,expires=datetime.now(timezone.utc)+timedelta(days=2)))
 return c
def timer():
 c=core(tmp/'timer',FakeSource(),FakeTerminator(),[])
 c.tick()
 def usage():return sum(c.counter.to_state()['usage'].values())
 start=usage()
 t=time.perf_counter()
 for i in range(1,181):
  time.sleep(max(0,t+i-time.perf_counter()))
  c.tick()
  real=time.perf_counter()-t
  if i%30==0:
   d=usage()-start
   print('timer',i,real,d,d-real,flush=True)
   with (out/'timer.jsonl').open('a') as f:print(json.dumps(dict(tick=i,reference=real,usage=d,error=d-real)),file=f)
class OwnOnly:
 pid=None
 def list(self):return [p for p in PsutilSource().list() if p.pid==self.pid]
def test(folder,n):
 src=Path(os.environ['WINDIR'])/folder/'notepad.exe'
 cp=tmp/f'ogk-notes-{folder}-{n}.exe'
 shutil.copyfile(src,cp)
 h=sha256_file(str(src))
 assert h and h==sha256_file(str(cp))
 source=OwnOnly()
 c=core(tmp/cp.stem,source,PsutilTerminator(),[AppRule(name='Notepad',action='block',sha256=h)])
 t=time.perf_counter()
 p=sp.Popen([str(cp)],creationflags=sp.CREATE_NO_WINDOW)
 source.pid=p.pid
 try:
  time.sleep(1)
  before=p.poll()
  report=c.tick()
  time.sleep(.15)
  matched=[m.matched_by for m in report.killed if m.proc.pid==p.pid]
  row=dict(folder=folder,trial=n,pid=p.pid,sha256=h,exit_before=before,matched=matched,exit_after=p.poll(),elapsed=time.perf_counter()-t)
  print(row,flush=True)
  with (out/'notepad.jsonl').open('a') as f:print(json.dumps(row),file=f)
 finally:
  if p.poll() is None:p.terminate();p.wait(timeout=4)
tmp=Path(tempfile.mkdtemp(prefix='ogk-recheck-'))
thread=threading.Thread(target=timer)
thread.start()
for folder in ('SysWOW64','System32'):
 for i in range(1,4):
  try:test(folder,i)
  except Exception:traceback.print_exc();break
thread.join()
