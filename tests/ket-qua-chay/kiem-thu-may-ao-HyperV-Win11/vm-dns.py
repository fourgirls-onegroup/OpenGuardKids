from agent.net_guard import NetGuard,detect_safe_mode
from agent.win_dns import active_adapters,get_dns_servers
import subprocess,time,json
net=NetGuard(enforce_vpn_processes=False,enforce_disable_vpn_adapter=False)
print('Windows 11 / 313d20b / NetGuard.check_once() / private Hyper-V',flush=True)
for i in range(1,11):
 try:
  names=active_adapters()
  assert 'Ethernet' in names,names
  subprocess.run(['powershell','-NoProfile','-Command',"Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses ('192.0.2.53','2001:db8::53') -ErrorAction Stop"],check=True)
  before=get_dns_servers(names)['Ethernet']
  assert '192.0.2.53' in before['ipv4'],before
  start=time.perf_counter()
  rep=net.check_once()
  dt=time.perf_counter()-start
  after=get_dns_servers(names)['Ethernet']
  ok=after['ipv4']==['127.0.0.1'] and after['ipv6']==['::1']
  print(i,'PASS' if ok else 'FAIL',round(dt,3),'s',after,flush=True)
  row=dict(trial=i,before=before,after=after,check_sec=dt,passed=ok)
 except Exception as exc:
  print(i,'ERROR',str(exc)[:160],flush=True)
  row=dict(trial=i,passed=False,error=str(exc))
 with open('netguard.jsonl','a') as f:print(json.dumps(row),file=f)
 if i>=2 and 'error' in row:break

