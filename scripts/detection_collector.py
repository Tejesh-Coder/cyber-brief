#!/usr/bin/env python3
"""Refresh the detection library from the original rule projects. Nothing downloaded is executed.
Usage: detection_collector.py OUT [--previous DIR] [--input DIR]
OUT gets manifest.json, known.txt and one gzip/Base64 file per 100 rules, named by content.
A source that cannot be read, or that suddenly shrinks, keeps its previous files.
Requires PyYAML."""
import argparse, base64, collections, datetime as dt, gzip, hashlib, json, re, shutil, subprocess, sys, tempfile, tomllib, urllib.request, zipfile
from pathlib import Path
from urllib.parse import quote
import yaml
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build_detection_catalog as B

TODAY=dt.datetime.now(dt.timezone.utc).date()
B.SOURCES['aiattack']=('ThreatDefence AI Attack Detections','ThreatDefence/agentic-attack-detections','MIT','https://github.com/ThreatDefence/agentic-attack-detections/blob/main/LICENSE',0,600)
import detection_extra as X
LIMIT={'aiattack':600,'sigma':1000,'splunk':450,'sentinel':450,'elastic':450,**X.LIMIT}
ZIP={'sigma':('SigmaHQ/sigma','master',['LICENSE']),'splunk':('splunk/security_content','develop',['LICENSE']),'elastic':('elastic/detection-rules','main',['LICENSE.txt','NOTICE.txt']),'aiattack':('ThreatDefence/agentic-attack-detections','main',['LICENSE'])}
Loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader)

def get(url,p):
 req=urllib.request.Request(url,headers={'User-Agent':'CyberAIThreatDailyNews-DetectionLibrary'})
 with urllib.request.urlopen(req,timeout=120) as r,p.open('wb') as f: shutil.copyfileobj(r,f,1<<20)
 return p
def wanted(source,rel):
 if source=='sigma': return rel.startswith(('rules/','rules-emerging-threats/','rules-threat-hunting/')) and rel.endswith(('.yml','.yaml'))
 if source=='splunk': return rel.startswith('detections/') and '/deprecated/' not in rel and rel.endswith(('.yml','.yaml'))
 if source=='elastic': return rel.startswith('rules/') and '/_deprecated/' not in rel and rel.endswith('.toml')
 if source=='aiattack': return rel.startswith(('frameworks/','behaviors/','general/')) and '/sigma/' in '/'+rel and rel.endswith(('.yml','.yaml'))
def read(source,inp):
 """Returns revision, notice text and (path, text) pairs."""
 if source=='sentinel':
  d=inp/'sentinel'
  if not d.exists():
   subprocess.run(['git','clone','-q','--depth','1','--filter=blob:none','--no-checkout','https://github.com/Azure/Azure-Sentinel',str(d)],check=True,timeout=300)
   subprocess.run(['git','-C',str(d),'sparse-checkout','set','--no-cone','/Detections/**/*.yaml','/Detections/**/*.yml','/Solutions/*/Analytic Rules/**','/Solutions/*/Analytics Rules/**','/LICENSE'],check=True,timeout=60)
   subprocess.run(['git','-C',str(d),'checkout','-q'],check=True,timeout=400)
  rev=subprocess.run(['git','-C',str(d),'rev-parse','HEAD'],check=True,capture_output=True,text=True).stdout.strip()
  files=[(p.relative_to(d).as_posix(),p.read_text(encoding='utf-8-sig',errors='replace')) for p in sorted([*d.glob('Solutions/**/*.y*ml'),*d.glob('Detections/**/*.y*ml')]) if p.is_file() and not p.is_symlink()]
  return rev,(d/'LICENSE').read_text(errors='replace'),files
 repo,branch,notices=ZIP[source];p=inp/(source+'.zip')
 if not p.exists(): get(f'https://codeload.github.com/{repo}/zip/refs/heads/{branch}',p)
 z=zipfile.ZipFile(p);rev=z.comment.decode();root=z.namelist()[0]
 if not re.fullmatch(r'[a-f0-9]{40}',rev): raise ValueError('no commit pin')
 notice='\n\n'.join(z.read(root+n).decode('utf-8-sig',errors='replace') for n in notices)
 if source=='sigma':
  q=inp/'sigma-drl.txt'
  if not q.exists(): get('https://raw.githubusercontent.com/SigmaHQ/Detection-Rule-License/main/LICENSE.Detection.Rules.md',q)
  notice=q.read_text(errors='replace')+'\n\n'+notice
 return rev,notice,[(n[len(root):],z.read(n).decode('utf-8-sig',errors='replace')) for n in z.namelist() if wanted(source,n[len(root):]) and z.getinfo(n).file_size<200_000]
def day(x):
 m=re.match(r'(\d{4})[-/](\d{1,2})[-/](\d{1,2})',str(x or ''))
 if not m: return ''
 try: d=dt.date(*map(int,m.groups()))
 except ValueError: return ''
 return d.isoformat() if dt.date(2015,1,1)<=d<=TODAY else ''
def dates(source,d):
 if source=='elastic': m=d.get('metadata') or {}; return day(m.get('creation_date')),day(m.get('updated_date'))
 if source=='splunk': return day(d.get('creation_date')),day(d.get('modification_date') or d.get('date'))
 if source=='sentinel': return '',''
 return day(d.get('date')),day(d.get('modified'))
short=lambda i:hashlib.sha256(i.encode()).hexdigest()[:10]
def gather(source,inp):
 if source in X.GET:
  rev,notice,rows=X.GET[source]();one={r['id']:r for r in rows};print(f'{source}: {len(one)} usable rules, revision {rev[:10]}',flush=True);return rev,notice,list(one.values())
 rev,notice,files=read(source,inp);rows=[];bad=0;ids=set()
 for path,raw in files:
  try:
   d=tomllib.loads(raw) if source=='elastic' else yaml.load(raw,Loader=Loader)
   if not isinstance(d,dict): continue
   if source=='sigma' and str(d.get('status','')).lower() in('deprecated','unsupported'): continue
   r=B.normalize('sigma' if source=='aiattack' else source,path,rev,d,raw)
   if not r or len(r['id'])>120: continue
   if source=='aiattack':
    info=B.SOURCES[source];url='https://github.com/'+info[1]+'/blob/'+rev+'/'+quote(path)
    r.update(id='aiattack-'+str(d.get('id')),collection=info[0],license=info[2],licenseUrl=info[3],source=url);r['variants']['0']['ref']=url
    if path.startswith(('frameworks/','behaviors/')): r.update(category='AI attack tools',domain='ai')
   if r['id'] in ids: continue
   ids.add(r['id']);c,u=dates(source,d);r['created']=c;r['updated']=u if u>c else '';r['_hot']=path.startswith('rules-emerging-threats/');rows.append(r)
  except (ValueError,TypeError,yaml.YAMLError,AttributeError,KeyError): bad+=1
 print(f'{source}: {len(rows)} usable rules, {bad} unreadable, revision {rev[:10]}',flush=True)
 return rev,notice,rows
def choose(rows,limit,kept,titles,logic):
 """Newest first (up to half), then emerging threats, then rules already in the library, then an even mix of categories."""
 newest=sorted(rows,key=lambda r:(r['created'],r['id']),reverse=True);cut=(TODAY-dt.timedelta(days=365)).isoformat()
 groups=collections.defaultdict(list)
 for r in sorted(rows,key=lambda r:short(r['id'])): groups[r['category']].append(r)
 mix=[]
 while any(groups.values()):
  for k in sorted(groups):
   if groups[k]: mix.append(groups[k].pop(0))
 order=[r for r in newest if r['created']>=cut][:limit//2]+[r for r in newest if r['_hot']]+[r for r in mix if r['id'] in kept]+mix
 out=[];done=set()
 for r in order:
  if len(out)>=limit: break
  if r['id'] in done or r['_title'] in titles or r['_logic'] in logic: continue
  done.add(r['id']);titles.add(r['_title']);logic.add(r['_logic']);out.append({k:v for k,v in r.items() if not k.startswith('_') and v!=''})
 return sorted(out,key=lambda r:(r['category'],r['title'].lower()))
def unpack(p): return json.loads(gzip.decompress(base64.b64decode(p.read_text())))
def keep_list():
 """Older rules the site owner asked to keep every day (scripts/detection_keep.json), with a copy of each from the site's own library."""
 here=Path(__file__).resolve().parent;want=json.loads((here/'detection_keep.json').read_text());ids={i for v in want.values() for i in v};copy={}
 for p in sorted((here.parent/'assets/detection-library').glob('*-*-*.txt')):
  if p.name.split('-')[0] not in want: continue
  for r in unpack(p):
   if r['id'] in ids: copy[r['id']]=r
 return want,copy
def main():
 a=argparse.ArgumentParser();a.add_argument('out',type=Path);a.add_argument('--previous',type=Path);a.add_argument('--input',type=Path);v=a.parse_args()
 tmp=None
 if not v.input: tmp=tempfile.TemporaryDirectory();v.input=Path(tmp.name)
 v.out.mkdir(parents=True,exist_ok=True)
 old={};known={}
 try: old=json.loads((v.previous/'manifest.json').read_text())
 except Exception: pass
 try: known=json.loads(gzip.decompress(base64.b64decode((v.previous/'known.txt').read_text())))
 except Exception: pass
 oldsrc={s['id']:s for s in old.get('sources',[])}
 m={'schema':2,'generated':TODAY.isoformat(),'updated':dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z'),'sources':[],'files':[],'count':0,'new30':0,'categories':{},'stale':[]}
 want,copies=keep_list()
 titles=set();logic=set();cats=collections.Counter();fresh=0;month=(TODAY-dt.timedelta(days=30)).isoformat()
 for source in LIMIT:
  info=B.SOURCES[source];prev=[f for f in old.get('files',[]) if f['source']==source];kept=set()
  for f in prev:
   try: kept|={r['id'] for r in unpack(v.previous/f['path'])}
   except Exception: pass
  try:
   rev,notice,rows=gather(source,v.input)
   if not rows or not notice.strip(): raise ValueError('no usable rules')
   if len(rows)<0.6*oldsrc.get(source,{}).get('available',0): raise ValueError(f'only {len(rows)} rules, far fewer than before')
   seen=known.get(source);first=seen is None;seen=dict(seen or {})
   for r in rows:
    k=short(r['id'])
    if k not in seen: seen[k]='' if first else TODAY.isoformat()
    if not r['created'] and seen[k]: r['created']=seen[k]
   known[source]=seen
   picked=choose(rows,LIMIT[source],kept,titles,logic)
   have={r['id'] for r in picked};now={r['id']:{k:x for k,x in r.items() if not k.startswith('_') and x!=''} for r in rows if r['id'] in want.get(source,())};old_rules={}
   for f in prev:
    try: old_rules.update({r['id']:r for r in unpack(v.previous/f['path'])})
    except Exception: pass
   extra=[now.get(i) or old_rules.get(i) or copies.get(i) for i in want.get(source,()) if i not in have];extra=[r for r in extra if r];titles|={B.normalized(r['title']) for r in extra}
   if want.get(source): print(f"{source}: {len(extra)} older rules added, {sum(r['id'] in now for r in extra)} of them still published upstream",flush=True)
   picked+=extra
   for i in range(0,len(picked),100):
    g=picked[i:i+100];data=base64.b64encode(gzip.compress(json.dumps(g,ensure_ascii=False,separators=(',',':')).encode(),mtime=0)).decode()+'\n'
    name=f"{source}-{i//100+1:02}-{hashlib.sha256(data.encode()).hexdigest()[:10]}.txt";(v.out/name).write_text(data);m['files'].append({'path':name,'count':len(g),'source':source})
   info=B.SOURCES[source]
   m['sources'].append({'id':source,'name':info[0],'repo':info[1] if info[1].startswith('https://') else 'https://github.com/'+info[1],'revision':rev,'license':info[2],'licenseUrl':info[3],'count':len(picked),'available':len(rows),'checked':TODAY.isoformat(),'notice':notice});fresh+=1
  except Exception as e:
   print(f'{source}: not refreshed ({type(e).__name__}: {e}); previous files kept',flush=True)
   if source not in oldsrc or not prev: continue
   picked=[]
   for f in prev:
    shutil.copy(v.previous/f['path'],v.out/f['path']);m['files'].append(f);picked+=unpack(v.previous/f['path'])
   titles|={B.normalized(r['title']) for r in picked};m['sources'].append(oldsrc[source]);m['stale'].append(source)
  cats.update(r['category'] for r in picked);m['count']+=len(picked);m['new30']+=sum(r.get('created','')>=month for r in picked)
 if not fresh: sys.exit('No source could be read; nothing published')
 if m['count']<0.6*old.get('count',0): sys.exit('The new library is far smaller than the old one; nothing published')
 m['categories']=dict(sorted(cats.items()))
 (v.out/'known.txt').write_text(base64.b64encode(gzip.compress(json.dumps(known,sort_keys=True,separators=(',',':')).encode(),mtime=0)).decode()+'\n')
 (v.out/'manifest.json').write_text(json.dumps(m,indent=1,ensure_ascii=False)+'\n')
 print('TOTAL',m['count'],'new in 30 days',m['new30'],'stale',m['stale'],m['categories'])
if __name__=='__main__': main()
