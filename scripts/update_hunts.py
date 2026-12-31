#!/usr/bin/env python3
"""Put a freshly collected hunt library on the threat hunting page.
Usage: update_hunts.py NEW_DIR   (made by hunt_collector.py)
Prints what changed, writes a pull request text to $PR_BODY and hold=yes/no to $GITHUB_OUTPUT.
hold=yes means the owner should look first: a source shrank or grew a lot, a licence text changed,
or a hunt behind one of the hand-written cards changed or disappeared."""
import base64,datetime as dt,gzip,json,os,re,shutil,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent;LIB=ROOT/'assets/hunt-library';PAGE=ROOT/'threat-hunting.html';NEW=Path(sys.argv[1])
unpack=lambda p:json.loads(gzip.decompress(base64.b64decode(p.read_text())))
def load(d):
 m=json.loads((d/'manifest.json').read_text());return m,unpack(d/m['index']),{r['id']:r for f in m['files'] for r in unpack(d/f)}
def done(hold,body):
 print(body);print('hold:',hold)
 for k,v in(('GITHUB_OUTPUT',f'hold={hold}\n'),):
  if os.environ.get(k): open(os.environ[k],'a').write(v)
 if os.environ.get('PR_BODY'): Path(os.environ['PR_BODY']).write_text(body+'\n')
om,oi,old=load(LIB);nm,ni,new=load(NEW);why=[]
if om['files']==nm['files'] and om['index']==nm['index']: done('no','No change in the hunt library.');sys.exit()
page=PAGE.read_text();added=[i for i in new if i not in old];gone=[i for i in old if i not in new];changed=[i for i in new if i in old and new[i]!=old[i]]
os_={s['id']:s for s in om['sources']};ns={s['id']:s for s in nm['sources']}
if set(os_)!=set(ns): why.append('the list of sources changed')
for k in set(os_)&set(ns):
 a,b=os_[k]['count'],ns[k]['count']
 if b<.9*a: why.append(f"{ns[k]['name']} fell from {a} to {b} hunts")
 if os_[k]['notice']!=ns[k]['notice']: why.append(f"{ns[k]['name']} changed its licence text")
if len(added)>300: why.append(f'{len(added)} new hunts is more than 300')
if len(changed)>1000: why.append(f'{len(changed)} changed hunts is more than 1,000')
for i in dict.fromkeys(re.findall(r'data-hunt="([^"]+)"',page)):
 if i not in new: why.append(f'{i} is on a card but no longer exists')
 elif i not in old or any(old[i].get(k)!=new[i].get(k) for k in('title','hyp','q','by')): why.append(f'{i} changed, so its card needs a check')
if sum(p.stat().st_size for p in NEW.glob('*.txt'))>10_000_000: why.append('the library is over 10 MB')
# page numbers and date
n=lambda x:f'{x:,}';ai=sum(x['z'] for x in ni);p=page
def sub(pat,rep,count=None):
 global p
 p,k=re.subn(pat,rep,p)
 if not k or(count and k!=count): raise SystemExit(f'Page text not found: {pat}')
sub(re.escape(n(om['count'])),n(nm['count']))
sub(r'AI attacks and AI tools \([\d,]+\)',f'AI attacks and AI tools ({n(ai)})',1)
for s in nm['sources']:
 sub(rf'(<option value="{s["id"]}">[^<]*?)\([\d,]+\)',rf'\g<1>({n(s["count"])})',1)
 sub(rf'({re.escape(s["repo"])}"[^\n]*?data-l="Hunts">)[\d,]+',rf'\g<1>{n(s["count"])}',1)
sub(r'Show the [\d,]+ Wazuh searches',f"Show the {n(ns['wazuh']['count'])} Wazuh searches",1)
t=dt.datetime.now(dt.timezone.utc).date();sub(r'last changed on \d+ \w+ \d{4}',f'last changed on {t.day} {t:%B %Y}',1)
PAGE.write_text(p)
for f in LIB.iterdir(): f.unlink()
for f in [nm['index'],'manifest.json',*nm['files']]: shutil.copy(NEW/f,LIB/f)
body=f"Weekly hunt library update: {len(added)} new, {len(changed)} changed, {len(gone)} removed. Total {n(nm['count'])}.\n\n"
if why: body+='**Please check first:** '+'; '.join(why)+'.\n\n'
body+='\n'.join('- '+re.sub(r'[`@<>\[\]|]','',new[i]['title'])[:140] for i in added[:60])+(f'\n- and {len(added)-60} more' if len(added)>60 else '')
done('yes' if why else 'no',body)
