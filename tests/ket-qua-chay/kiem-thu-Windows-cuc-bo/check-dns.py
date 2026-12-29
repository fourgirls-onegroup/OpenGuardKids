from agent.dns_proxy.filter import DomainFilter
from agent.dns_proxy.policy import PolicyManager,PolicySnapshot
from agent.dns_proxy.seed_data import DEFAULT_SEED,load_seed
from agent.dns_proxy.storage import SQLiteStore
from pathlib import Path
import json,tempfile,csv
s=SQLiteStore(Path(tempfile.mkdtemp())/'dns.sqlite3')
load_seed(DEFAULT_SEED,s)
f=DomainFilter()
pm=PolicyManager(s,f,PolicySnapshot())
d=json.loads(Path('agent/data/public_test_domains.json').read_text('utf8'))
edu="hcmus.edu.vn uit.edu.vn hcmut.edu.vn hust.edu.vn neu.edu.vn hueuni.edu.vn ctu.edu.vn ueh.edu.vn vnu.edu.vn hnue.edu.vn hcmue.edu.vn udn.vn mit.edu stanford.edu harvard.edu yale.edu princeton.edu cornell.edu berkeley.edu ox.ac.uk cam.ac.uk ed.ac.uk ucl.ac.uk imperial.ac.uk toronto.edu ubc.ca uwaterloo.ca nus.edu.sg ntu.edu.sg unimelb.edu.au sydney.edu.au unsw.edu.au ucla.edu upenn.edu cmu.edu purdue.edu columbia.edu duke.edu brown.edu caltech.edu".split()
seen={x["domain"] for x in d["domains"]}|set(f.domain_categories)
extra=[n for n in edu if n not in seen][:20]
print('extra',len(extra))
with open('../dns.csv','w',newline='') as o:
 w=csv.writer(o)
 w.writerow(['set','domain','expected','blocked','www_blocked'])
 for label,items in [('public',d['domains']),('simulated',d['simulated_blocked']),('additional_edu',[dict(domain=n,expected_action='allow') for n in extra])]:
  for row in items:
   n=row['domain']
   w.writerow([label,n,row['expected_action'],int(f.is_blocked(n)),int(f.is_blocked('www.'+n))])
s.close()
