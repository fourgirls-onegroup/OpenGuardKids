from agent.win_dns import active_adapters,get_dns_servers
from time import perf_counter
import csv
with open('../netguard-read.csv','w',newline='') as f:
 w=csv.writer(f)
 w.writerow(['trial','read_adapter_s','read_dns_s','adapters','with_dns','exception'])
 for i in range(1,11):
  t=perf_counter();a=None
  try:
   names=active_adapters();a=perf_counter()
   d=get_dns_servers(names)
   row=[i,round(a-t,3),round(perf_counter()-a,3),len(names),sum(bool(x['ipv4'] or x['ipv6']) for x in d.values()),'']
  except Exception as exc:row=[i,round((a or perf_counter())-t,3),round(perf_counter()-a,3) if a else '',0,0,type(exc).__name__]
  print(row,flush=True);w.writerow(row);f.flush()
