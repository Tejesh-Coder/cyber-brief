#!/usr/bin/env python3
"""Collect threat hunts from openly licensed projects. Nothing downloaded is executed.
Usage: hunt_collector.py SRC OUT   (SRC holds one checkout per project)
OUT gets index.txt (short records) and full records in stable groups, so small updates change few files, all gzip/Base64 JSON,
plus manifest.json with each project's revision, licence and licence text. Requires PyYAML."""
import base64,collections,datetime as dt,gzip,hashlib,json,re,subprocess,sys
from pathlib import Path
from urllib.parse import quote
import yaml
SRC,OUT=Path(sys.argv[1]),Path(sys.argv[2]);OUT.mkdir(parents=True,exist_ok=True)
SOURCES={
 'hearth':('HEARTH by THOR Collective','THORCollective/HEARTH','MIT','LICENSE'),
 'playbook':('Threat Hunter Playbook','OTRF/ThreatHunter-Playbook','MIT','LICENSE'),
 'artex':('ARTEX hunting pack','SecureDataSolutions/artex-hunting-pack','MIT','LICENSE'),
 'bert':('Hunting Queries by Bert-Jan','Bert-JanP/Hunting-Queries-Detection-Rules','BSD-3-Clause','LICENSE'),
 'sentinel':('Microsoft Sentinel','Azure/Azure-Sentinel','MIT','LICENSE'),
 'wazuh':('Wazuh searches by SOCFortress','socfortress/CoPilot-Search-Queries','DRL-1.1','README.md'),
 'sigma':('Sigma threat hunting rules','SigmaHQ/sigma','DRL-1.1','LICENSE')}
AVOID=re.compile(r'gbhackers|deloitte',re.I)
TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Stealth','Defense Impairment','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact']
KEY={re.sub(r'[^a-z]','',t.lower()):t for t in TACTICS}
AIT=re.compile(r'\bartex\b|\bartx|\bai[ _-](?:agent|attack|cod|model|assist|power|generat|driven|tool)|\bllm|\bmcp\b|prompt.injection|agentic|copilot|chatgpt|openai|\bclaude\b|language model|deepfake|ollama',re.I)
skipped=collections.Counter()
def clean(x,n=0):
 x=re.sub(r'<br\s*/?>',' ',str(x or ''));x=re.sub(r'!\[[^\]]*\]\([^)]*\)','',x);x=re.sub(r'\[([^\]]*)\]\([^)]*\)',r'\1',x)
 x=re.sub(r'\[\[([^\]]+)\]\]',r'\1',x);x=re.sub(r'(\*\*|__|`)','',x);x=re.sub(r'\s+',' ',x).strip()
 return x if not n or len(x)<=n else x[:n].rsplit(' ',1)[0]+' …'
def lines(block,cap=12):
 out=[];
 for l in (block or '').splitlines():
  s=re.match(r'\s*(?:[-*+]|\d+\.)\s+(.*)',l)
  if s: out.append(s[1])
  elif l.strip() and out and not l.strip().startswith('#'): out[-1]+=' '+l.strip()
  elif l.strip() and not l.strip().startswith('#'): out.append(l.strip())
 return [clean(o) for o in out if clean(o)][:cap]
def refs(t): 
 u=[x.rstrip('.,;:)') for x in re.findall(r'https://[^\s<>"\'`\]|)]+',str(t or ''))]
 return [x for x in dict.fromkeys(u) if not AVOID.search(x)][:10]
def tac(v): return list(dict.fromkeys(KEY[k] for k in(re.sub(r'[^a-z]','',str(x).lower()) for x in(v if isinstance(v,list) else [v])) if k in KEY))
def tech(t): return sorted(set(re.findall(r'\bT\d{4}(?:\.\d{3})?\b',str(t or '').upper())))[:12]
def section(body,name):
 m=re.search(r'^#+\s*(?:'+name+r')\s*:?\s*$\n(.*?)(?=^#{1,4}\s|\Z)',body,re.I|re.M|re.S);return m[1].strip() if m else ''
def front(t):
 m=re.match(r'\ufeff?---\s*\n(.*?)\n---\s*\n?(.*)',t,re.S);return (yaml.safe_load(m[1]) or {},m[2]) if m else ({},t)
def rd(p): return p.read_text(encoding='utf-8-sig',errors='replace').replace('\r\n','\n')
def link(s,rel): return f"https://github.com/{SOURCES[s][1]}/blob/HEAD/{quote(rel)}"
def rec(s,i,title,rel,**k):
 return {'id':f'{s}-{i}','s':s,'title':clean(title,170),'url':link(s,rel),**{a:b for a,b in k.items() if b}}
def hearth(d):
 for p in sorted([*d.glob('Flames/*.md'),*d.glob('Embers/*.md'),*d.glob('Alchemy/*.md')]):
  m,b=front(rd(p))
  if not m.get('id'): continue
  if m.get('status')=='retired': skipped['hearth retired']+=1;continue
  hyp=clean(m.get('hypothesis'));t=clean(m.get('title'))
  if not t:
   h=re.search(r'^#\s+(.+)$',b,re.M);t=re.sub(r'^[HBM]\d+\s*[—–:-]*\s*','',clean(h[1])) if h else ''
  sub=m.get('submitter') or {};notes=clean(m.get('notes'))
  q=[{'p':clean(x.get('platform')),'c':str(x.get('query')).strip(),'n':clean(x.get('description'),300)} for x in(m.get('detection_queries') or []) if isinstance(x,dict) and x.get('query')]
  v=m.get('validation') or {}
  yield rec('hearth',m['id'],t or hyp,p.relative_to(d).as_posix(),hyp=hyp,kind={'Flames':'Idea to prove','Embers':'Baseline','Alchemy':'Model or data science'}.get(p.parent.name),
   tac=tac(m.get('tactics')),tech=tech(m.get('techniques')),tags=[str(x) for x in(m.get('tags') or [])][:12],need=[clean(x) for x in(m.get('required_data_sources') or [])][:10],
   cat=m.get('data_source_categories'),why=lines(section(b,r'why[^\n]*')),fp=clean(m.get('false_positive_notes'),900),notes='' if 'hearth-auto-intel' in notes else notes[:900],
   ai='auto-intel' in str(m.get('notes'))+str(sub.get('name'))+b,q=q,by=clean(sub.get('name')),date=str(m.get('created') or '')[:10],
   status='Rule replayed by HEARTH' if v.get('status')=='validated' else '',refs=refs(section(b,'references?')))
def playbook(d):
 for p in sorted(d.glob('docs/hunts/windows/*/metadata.yaml')):
  m=yaml.safe_load(rd(p)) or {};n=p.with_name('notebook.md');b=rd(n) if n.exists() else ''
  low={str(k).lower().replace(' ','_'):v for k,v in m.items()}
  for x,y in(('â€”','—'),('â€™','’'),('â€œ','“'),('â€\x9d','”'),('â€“','–')): b=b.replace(x,y)
  logic=[x.strip() for x in re.findall(r'```\{code-block\}[^\n]*\n(.*?)```',b,re.S) if re.search(r'\bselect\b',x,re.I)]
  sets=[x.get('dataset') for x in(low.get('datasets') or []) if isinstance(x,dict) and str(x.get('dataset','')).startswith('https://')]
  yield rec('playbook',p.parent.name.split('-')[0]+'-'+hashlib.sha256(p.parent.name.encode()).hexdigest()[:4],m.get('title') or p.parent.name,n.relative_to(d).as_posix(),hyp=clean(low.get('hypothesis') or section(b,'hypothesis')),kind='Step-by-step hunt',
   tac=tac([{'TA0002':'Execution','TA0003':'Persistence','TA0004':'Privilege Escalation','TA0005':'Defense Evasion','TA0006':'Credential Access','TA0007':'Discovery','TA0008':'Lateral Movement','TA0009':'Collection'}.get(x,'') for x in re.findall(r'TA\d{4}',json.dumps(m,default=str))]),
   tech=tech(json.dumps(m,default=str)+b[:3000]),why=[x for x in [clean(re.split(r'\n\s*\n|\n\|',section(b,'offensive tradecraft') or section(b,'technical context'))[0],600)] if x],data=sets[:4],
   q=[{'p':'SQL logic','c':x} for x in logic][:8],by=clean(', '.join(map(str,low.get('collaborators') or [])).replace('@','')),date=str(low.get('creation_date') or '')[:10].replace('/','-'),refs=refs(section(b,'references?')))
def artex(d):
 for f in('kql/03_behavior_hunts_defender.kql','kql/04_identity_and_dc_hunts_sentinel.kql'):
  t=rd(d/f)
  for m in re.finditer(r'^// --- ([BS]\d+)\. (.+?)\n(.*?)(?=^// --- |\Z)',t,re.M|re.S):
   body=m[3].strip();c=[]
   for l in body.splitlines():
    if l.startswith('//'): c.append(l.lstrip('/ '))
    else: break
   yield rec('artex',m[1],m[2].strip(' -'),f,hyp=clean(' '.join(c)),kind='AI attacker hunt',cat=['endpoint'] if m[1][0]=='B' else ['identity'],tags=['artex','ai_attacker'],q=[{'p':'Defender KQL' if m[1][0]=='B' else 'Sentinel KQL','c':'\n'.join(body.splitlines()[len(c):]).strip()}],by='Secure Data Solutions',status='Not run on a live system by its authors')
def bert(d):
 for p in sorted(d.rglob('*.md')):
  rel=p.relative_to(d).as_posix()
  if p.name.lower() in('readme.md','contributing.md') or rel.startswith(('MISP/','.github')) or 'template' in rel.lower() or 'Visualization' in rel: continue
  t=rd(p);h=re.search(r'^#\s+(.+)$',t,re.M);desc=clean(section(t,'description'),700);q=[]
  for x in re.finditer(r'^#+\s*([^\n]*)\n+```[^\n]*\n(.*?)```',t,re.M|re.S):
   nm=clean(x[1]);q.append({'p':'Sentinel KQL' if 'sentinel' in nm.lower() else 'Defender KQL' if 'defender' in nm.lower() else 'KQL','c':x[2].strip()})
  if not h or not q or len(desc)<40: skipped['bert no description or query']+=1;continue
  tt=section(t,'mitre[^\n]*')
  yield rec('bert',hashlib.sha256(rel.encode()).hexdigest()[:8],h[1],rel,hyp=desc,kind='Ready query',tech=tech(tt),why=lines(section(t,'risk'),4),q=q[:3],by='Bert-Jan and contributors',refs=refs(section(t,'references?')))
def sentinel(d):
 seen=set()
 for p in sorted([*d.glob('Hunting Queries/**/*.y*ml'),*d.glob('Solutions/*/Hunting Queries/**/*.y*ml')]):
  rel=p.relative_to(d).as_posix()
  try: m=yaml.safe_load(rd(p))
  except yaml.YAMLError: skipped['sentinel unreadable']+=1;continue
  if not isinstance(m,dict) or not m.get('query') or not m.get('name'): continue
  desc=clean(m.get('description'),700).strip("'\" ");k=clean(m['name']).lower()
  if k in seen: skipped['sentinel duplicate']+=1;continue
  if len(desc)<40 or 'deprecated' in k: skipped['sentinel no useful description']+=1;continue
  seen.add(k);need=[clean(c.get('connectorId')) for c in(m.get('requiredDataConnectors') or []) if isinstance(c,dict) and c.get('connectorId')]
  yield rec('sentinel',str(m.get('id') or hashlib.sha256(rel.encode()).hexdigest()[:8])[:40],m['name'],rel,hyp=desc,kind='Ready query',tac=tac(m.get('tactics') or []),tech=tech(json.dumps([m.get('relevantTechniques'),m.get('tags')],default=str)),need=need[:6],q=[{'p':'Defender KQL' if 'Defender' in rel else 'Sentinel KQL','c':str(m['query']).strip()}],by='Microsoft Sentinel contributors',refs=refs(m.get('description')))
def sigma(d):
 for p in sorted(d.glob('rules-threat-hunting/**/*.yml')):
  t=rd(p);m=next(iter(yaml.safe_load_all(t)))
  if str(m.get('status')) in('deprecated','unsupported'): continue
  tg=[str(x) for x in m.get('tags') or []];ls=m.get('logsource') or {}
  if not m.get('author'): skipped['sigma no author']+=1;continue
  yield rec('sigma',m['id'],m['title'],p.relative_to(d).as_posix(),hyp=clean(m.get('description'),700),kind='Ready query',tac=tac([x.split('.',1)[-1].replace('-','_') for x in tg]),tech=tech(' '.join(tg)),need=[clean(', '.join(f'{k}: {v}' for k,v in ls.items() if k!='definition'))],fp=clean('; '.join(map(str,m.get('falsepositives') or [])),500),q=[{'p':'Sigma','c':t.strip()}],by=clean(m['author']),date=str(m.get('date') or '').replace('/','-')[:10],refs=refs(' '.join(map(str,m.get('references') or []))))
FIELD=re.compile(r'^(?:data_win_(?:system|eventdata)_\w+|data_audit_(?:type|exe|command|file_name|key|execve_a\d)|full_log)$')
def wname(k):
 m=re.match(r'data_win_(system|eventdata)_(\w+)$',k)
 return f'data.win.{m[1]}.{m[2]}' if m else k.replace('_','.') if k.startswith('data_audit') else k
class Skip(Exception): pass
def wq(x):
 """Same search with standard Wazuh field names, without the host, customer and time placeholders."""
 if isinstance(x,list): return [y for y in map(wq,x) if y is not None]
 if not isinstance(x,dict): return x
 o={}
 for k,v in x.items():
  if k in('term','wildcard','match','match_phrase','prefix','regexp','terms','range'):
   f=next(iter(v))
   if '${' in json.dumps(v): return None
   if not FIELD.match(f): raise Skip
   o[k]={wname(f):v[f]}
  elif k=='exists':
   if not FIELD.match(v['field']): raise Skip
   o[k]={'field':wname(v['field'])}
  elif k in('bool','must','should','must_not','filter','minimum_should_match'): o[k]=wq(v)
  else: raise Skip
 return o
def wazuh(d):
 """Only searches converted from Sigma: the project says these keep the licence in their source block (DRL 1.1)."""
 for p in sorted(d.glob('detections/**/*.y*ml')):
  try: m=yaml.safe_load(rd(p))
  except yaml.YAMLError: skipped['wazuh unreadable']+=1;continue
  src=m.get('source') or {};sev=(m.get('response') or {}).get('severity')
  if src.get('license')!='DRL-1.1' or src.get('repository')!='SigmaHQ/sigma' or not m.get('author'): skipped['wazuh other licence']+=1;continue
  if sev not in('high','critical') or m.get('status')=='deprecated' or not (m.get('search') or {}).get('query'): skipped['wazuh lower severity']+=1;continue
  try: q=wq(m['search']['query'])
  except Skip: skipped['wazuh other fields']+=1;continue
  q['bool'].setdefault('filter',[]).append({'range':{'timestamp':{'gte':'now-24h'}}})
  desc=re.sub(r'\s*MITRE ATT&CK:[^.]*(?:\.\d+[^.]*)*\.?\s*$','',clean(m.get('description'),700))
  fp=re.sub(r'\s*Baseline expected activity.*$','',clean(m.get('known_false_positives'),700))
  yield rec('wazuh',m['id'],m['name'],p.relative_to(d).as_posix(),hyp=desc,kind='Ready query',tech=tech(json.dumps((m.get('tags') or {}).get('mitre_attack_id'))),cat=['network'] if '22_dns' in str(p) or '03_network' in str(p) else ['endpoint','windows'] if 'data.win' in json.dumps(q) else ['endpoint'],
   need=[clean(x) for x in m.get('data_source') or []][:6],fp='' if fp.lower().strip('. ') in('unknown','none') else fp,q=[{'p':'Wazuh Dev Tools','n':'Converted from Sigma by '+clean(m.get('converted_by') or 'SOCFortress').split(' — ')[0]+' for SOCFortress. We changed the field names to standard Wazuh names and removed the host and customer filters.','c':'GET wazuh-archives-*/_search\n'+json.dumps({'size':100,'sort':[{'timestamp':'desc'}],'query':q},indent=2,ensure_ascii=False)}],by=clean(m['author']),date=str(m.get('date') or '')[:10],refs=[x for x in refs(' '.join(map(str,m.get('references') or []))) if 'attack.mitre.org' not in x])
def catof(r):
 """Main place to look. HEARTH says it itself; for the rest it comes from the title, data and query."""
 if r.get('cat'): return r['cat']
 t=' '.join([r['url'],' '.join(r.get('need',[])),' '.join(q['c'][:1500] for q in r.get('q',[]))]).lower();o=[]
 for k,w in(('email',r'emailevents|emailurl|officeactivity|exchange|phish'),('identity',r'signinlogs|auditlogs|identitylogon|identityquery|identitydirectory|aad|entra|securityevent.*(4624|4625|4769|4662)|behavioranalytics'),('cloud',r'aws|azureactivity|cloudapp|gcp|azurediagnostics|microsoftgraph|arc\b'),('network',r'devicenetwork|commonsecuritylog|dnsevents|_im_dns|firewall|zeek|proxy|network_connection|w3ciis'),('endpoint',r'deviceprocess|devicefile|deviceregistry|deviceevents|deviceimage|devicelogon|sysmon|securityevent|syslog|process_creation|product: (windows|linux|macos)|asimprocess|spark|docs/hunts/windows')):
  if re.search(w,t): o.append(k)
 return o or ['application']
def pack(x): return base64.b64encode(gzip.compress(json.dumps(x,ensure_ascii=False,separators=(',',':')).encode(),mtime=0)).decode()+'\n'
GROUPS={'artex':1,'hearth':12,'playbook':1,'sigma':2,'wazuh':12,'bert':4,'sentinel':24}
REV={};allrows={};man={'schema':1,'generated':dt.datetime.now(dt.timezone.utc).date().isoformat(),'sources':[],'files':[],'count':0};index=[];report={}
for s,fn in(('artex',artex),('hearth',hearth),('playbook',playbook),('sigma',sigma),('wazuh',wazuh),('bert',bert),('sentinel',sentinel)):
 d=SRC/s;REV[s]=subprocess.run(['git','-C',str(d),'rev-parse','HEAD'],check=True,capture_output=True,text=True).stdout.strip();rows=[];ids=set()
 for r in fn(d):
  if AVOID.search(json.dumps(r)): skipped[s+' avoided source']+=1;continue
  if r['id'] in ids: skipped[s+' repeated id']+=1;continue
  ids.add(r['id']);r['cat']=catof(r);rows.append(r)
 if not rows: raise SystemExit(f'{s}: nothing collected')
 allrows[s]=rows
TT=collections.defaultdict(collections.Counter)
for s in('sigma','hearth'):
 for r in allrows[s]:
  if len(r.get('tac',[]))==1:
   for x in r.get('tech',[]): TT[x][r['tac'][0]]+=1;TT[x[:5]][r['tac'][0]]+=1
for s,rows in allrows.items():
 d=SRC/s
 for r in rows:
  if not r.get('tac'):
   o=[(TT.get(x) or TT.get(x[:5]) or collections.Counter()).most_common(1) for x in r.get('tech',[])];o=list(dict.fromkeys(x[0][0] for x in o if x))[:3]
   if o: r['tac']=o
 n=SOURCES[s];man['sources'].append({'id':s,'name':n[0],'repo':'https://github.com/'+n[1],'revision':REV[s],'license':n[2],'licenseUrl':'https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md' if s in('sigma','wazuh') else f'https://github.com/{n[1]}/blob/HEAD/{n[3]}','notice':(rd(SRC/'drl/LICENSE.Detection.Rules.md') if s in('sigma','wazuh') else rd(d/n[3]))[:6000],'count':len(rows)})
 groups=[[] for _ in range(GROUPS[s])]
 for r in sorted(rows,key=lambda r:r['id']): groups[int(hashlib.sha256(r['id'].encode()).hexdigest(),16)%len(groups)].append(r)
 for i,g in enumerate(groups):
  data=pack(g);f=f"{s}-{i+1:02}-{hashlib.sha256(data.encode()).hexdigest()[:10]}.txt";(OUT/f).write_text(data);man['files'].append(f)
  for r in g: index.append({'id':r['id'],'s':s,'f':len(man['files'])-1,'t':r['title'],'h':clean(r.get('hyp'),190),'k':r.get('kind'),'a':r.get('tac',[]),'x':r.get('tech',[]),'c':r['cat'],'g':r.get('tags',[]),'q':sorted({q['p'] for q in r.get('q',[])}),'b':r.get('by',''),'ai':1 if r.get('ai') else 0,'z':1 if AIT.search(' '.join([r['title'],r.get('hyp',''),*r.get('tags',[]),*r.get('refs',[])])) else 0})
 report[s]={'count':len(rows),'with_query':sum(bool(r.get('q')) for r in rows),'ai':sum(bool(r.get('ai')) for r in rows),'no_tactic':sum(not r.get('tac') for r in rows),'no_hyp':sum(not r.get('hyp') for r in rows),'sample':rows[len(rows)//2]}
data=pack(index);f=f"index-{hashlib.sha256(data.encode()).hexdigest()[:10]}.txt";(OUT/f).write_text(data)
man['index']=f;man['count']=len(index);(OUT/'manifest.json').write_text(json.dumps(man,ensure_ascii=False,indent=1))
(OUT/'report.json').write_text(json.dumps({'skipped':skipped,**report},ensure_ascii=False,indent=1));print(json.dumps({'skipped':skipped,**{k:v['count'] for k,v in report.items()}}))
