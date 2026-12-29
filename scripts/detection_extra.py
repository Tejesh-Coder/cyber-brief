"""More rule sources for the detection library: Falco, Emerging Threats Open (Suricata), YARA Forge and Sekoia.
Each source is used only when its own licence file says what we expect. Rules are read as text, never run."""
import hashlib, io, re, tarfile, urllib.request, zipfile
from urllib.parse import quote
import yaml
import build_detection_catalog as B
Loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader)
class Dump(yaml.SafeDumper): pass
Dump.add_representer(str,lambda d,s:d.represent_scalar('tag:yaml.org,2002:str','\n'.join(l.rstrip() for l in s.strip().split('\n')) if '\n' in s else s,style='|' if '\n' in s.strip() else None))
APACHE='https://www.apache.org/licenses/LICENSE-2.0'
B.SOURCES.update({
 'falco':('Falco Rules','falcosecurity/rules','Apache-2.0',APACHE,17,120),
 'etopen':('Emerging Threats Open','https://rules.emergingthreats.net/','BSD-3-Clause','https://rules.emergingthreats.net/OPEN_download_instructions.html',16,400),
 'yara':('YARA Forge','YARAHQ/yara-forge','See each rule','https://github.com/YARAHQ/yara-forge',15,300),
 'sekoia':('Sekoia Community','SEKOIA-IO/Community','','https://github.com/SEKOIA-IO/Community/blob/main/LICENSE.md',0,200)})
LIMIT={'falco':120,'etopen':400,'yara':300,'sekoia':200}
def get(u):
 with urllib.request.urlopen(urllib.request.Request(u,headers={'User-Agent':'CyberAIThreatDailyNews-DetectionLibrary (+https://cyberaithreatdailynews.news)'}),timeout=150) as r: return r.read(250_000_000)
def repo(name,branch):
 z=zipfile.ZipFile(io.BytesIO(get(f'https://codeload.github.com/{name}/zip/refs/heads/{branch}')));rev=z.comment.decode();root=z.namelist()[0]
 if not re.fullmatch(r'[a-f0-9]{40}',rev): raise ValueError('no commit pin')
 return z,rev,root
def licence(source,t,want):
 if not re.search(want,t,re.I): raise ValueError('licence not as expected: '+re.sub(r'\s+',' ',t[:300]))
 return t
def row(source,rid,title,code,platform,mode,link,*,sev='',mitre=(),desc='',log='',author='',fields='',notes='',created='',updated='',cat='',lic=None,tune='',status=''):
 i=B.SOURCES[source]; title=re.sub(r'\s+',' ',title).strip()
 if not title or not code.strip() or len(code)>22000: return
 return {'id':f'{source}-{rid}'[:120],'title':title[:200],'category':cat or B.cate('',log,title),'severity':sev if sev in{'critical','high','medium','low','informational'} else 'unspecified','mitre':', '.join(sorted({x.upper() for x in mitre})),'description':desc[:900],'logic':'Original upstream detection logic (see the rule below).','tune':tune or 'Not specified by upstream. Check for false positives in your own environment first.','test':'Test in a lab before you use it to block or alert.','log':log,'source':link,'author':author or i[0]+' contributors','collection':i[0],'license':lic[0] if lic else i[2],'licenseUrl':lic[1] if lic else i[3],'status':status or 'Upstream rule','variants':{str(platform):{'code':code,'fields':fields,'notes':notes,'mode':mode,'ref':link}},'_title':B.normalized(title),'_logic':hashlib.sha256((source+'\n'+code.strip()).encode()).hexdigest(),'created':created,'updated':updated if updated>created else '','_hot':False}
def falco():
 z,rev,root=repo('falcosecurity/rules','main'); note=licence('falco',z.read(root+'LICENSE').decode(),r'Apache License\s+Version 2\.0'); out=[]
 S={'EMERGENCY':'critical','ALERT':'critical','CRITICAL':'critical','ERROR':'high','WARNING':'medium','NOTICE':'low','INFO':'informational','INFORMATIONAL':'informational','DEBUG':'informational'}
 for n in z.namelist():
  if not re.search(r'/rules/[^/]+\.ya?ml$',n): continue
  for d in yaml.load(z.read(n).decode(),Loader=Loader) or []:
   if not isinstance(d,dict) or not d.get('condition') or not d.get('rule') or not d.get('output'): continue
   tags=[str(t) for t in d.get('tags') or []]; code=yaml.dump([{k:v for k,v in d.items() if k in('rule','desc','condition','output','priority','tags','source','exceptions')}],Dumper=Dump,sort_keys=False,allow_unicode=True,width=110)
   out.append(row('falco',hashlib.sha256(d['rule'].encode()).hexdigest()[:12],d['rule'],code,17,'Falco rule','https://github.com/falcosecurity/rules/blob/'+rev+n[len(root)-1:],sev=S.get(str(d.get('priority','')).upper(),''),mitre=[t for t in tags if re.fullmatch(r'T\d{4}(\.\d{3})?',t)],desc=B.text(d.get('desc')),log='Linux system calls, containers, Kubernetes',fields='Falco with system call capture',notes='Uses macros and lists from the same Falco rules file, so load that file too.',cat='Kubernetes / Containers' if 'container' in tags or 'k8s' in tags else 'Linux / Unix',tune='Use Falco exceptions for known administrators and tools.'))
 return rev,note,[r for r in out if r]
def etopen():
 raw=get('https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz'); t=tarfile.open(fileobj=io.BytesIO(raw)); T={m.name:t.extractfile(m).read().decode('utf-8','replace') for m in t.getmembers() if m.isfile() and m.size<80_000_000}
 lic=next((v for k,v in T.items() if re.search(r'BSD-License|LICENSE',k)),''); note=licence('etopen',lic,r'Redistribution and use in source and binary forms|BSD'); out=[]
 S={'critical':'critical','major':'high','minor':'low','informational':'informational'}
 for name,body in T.items():
  if not re.search(r'emerging-(malware|exploit|exploit_kit|phishing|web_specific_apps|web_server|attack_response|mobile_malware|coinminer|worm|current_events|hunting|ransomware)[\w-]*\.rules$',name): continue
  for l in body.split('\n'):
   if not l.startswith(('alert ','drop ')): continue
   g=lambda k:(re.search(k,l) or [None,''])[1]; msg=g(r'msg:"((?:[^"\\]|\\.)*)"').replace('\\',''); sid=g(r'sid:(\d+)'); d=g(r'created_at (\d{4}_\d\d_\d\d)').replace('_','-'); u=g(r'updated_at (\d{4}_\d\d_\d\d)').replace('_','-')
   if not sid or not d or re.search(r'DNS Query to|in DNS Lookup|TLS SNI|SSL Cert|Observed .* Domain|Known .* IP|User-Agent \(',msg): continue
   cat='Malware / Ransomware' if 'malware' in name or 'coinminer' in name else 'Web / WAF / API' if 'web' in name else 'Email / SaaS' if 'phish' in name else 'Network / NDR'
   out.append(row('etopen',sid,msg,l.strip(),16,'Suricata rule','https://threatintel.proofpoint.com/sid/'+sid,sev=S.get(g(r'signature_severity (\w+)').lower(),''),mitre=re.findall(r'mitre_technique_id (T\d{4}(?:\.\d{3})?)',l),desc='Network rule from the Emerging Threats Open ruleset.'+(' Covers '+', '.join(sorted({'CVE-'+c.replace('_','-') for c in re.findall(r'(?:cve,|cve CVE_)(\d{4}[-_]\d+)',l)})[:4])+'.' if re.search(r'(?:cve,|cve CVE_)\d{4}[-_]\d+',l) else ''),log='Network traffic seen by Suricata',fields='Suricata 7 or later, with $HOME_NET set for your network',notes='Part of a larger ruleset. Encrypted traffic is only visible after decryption.',created=d,updated=u,cat=cat,author='Emerging Threats, Proofpoint'))
 rev=hashlib.sha256(raw).hexdigest()[:40]; return rev,note,[r for r in out if r]
# rule collections in YARA Forge whose licence allows sharing with credit
YLIC={'github.com/Neo23x0/signature-base':('DRL-1.1','https://github.com/Neo23x0/signature-base/blob/master/LICENSE',r'Detection Rule License'),'github.com/reversinglabs/reversinglabs-yara-rules':('MIT','https://github.com/reversinglabs/reversinglabs-yara-rules/blob/develop/LICENSE',r'MIT License|Permission is hereby granted'),'github.com/eset/malware-ioc':('BSD-2-Clause','https://github.com/eset/malware-ioc/blob/master/LICENSE',r'Redistribution and use in source'),'github.com/elastic/protections-artifacts':('Elastic-2.0','https://github.com/elastic/protections-artifacts/blob/main/LICENSE.txt',r'Elastic License')}
def yara():
 raw=get('https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip'); z=zipfile.ZipFile(io.BytesIO(raw)); s='\n'.join(z.read(n).decode('utf-8','replace') for n in z.namelist() if n.endswith('.yar')); notes=[];ok={}
 for b in re.findall(r'/\*.*?\*/',s,re.S):
  for k,(n,u,want) in YLIC.items():
   if k in b and k not in ok and re.search(want,b,re.I): ok[k]=(n,u); notes.append(re.sub(r'(?m)^ ?\* ?','',b.strip('/*\n '))[:9000])
 if not ok: raise ValueError('no licence text found: '+re.sub(r'\s+',' ',s[:900]))
 print('yara licences found:',sorted(ok)); out=[]
 for m in re.finditer(r'(?ms)^((?:private |global )*)rule (\w+)[^\{\n]*\n?\{(.*?)^\}',s):
  if 'private' in m[1]: continue
  body=m[3]; M=dict(re.findall(r'(?m)^\s*(\w+) = "((?:[^"\\]|\\.)*)"',body.split('strings:')[0])); src=M.get('source_url','')
  k=next((k for k in ok if k in src),None)
  if not k: continue
  sc=re.search(r'score = (\d+)',body); sc=int(sc[1]) if sc else 0; title=re.sub(r'^(SIGNATURE_BASE|REVERSINGLABS|ESET|ELASTIC)_','',m[2]).replace('_',' ')
  code=m[0]; imp=sorted(set(re.findall(r'\b(pe|elf|math|hash|dotnet|macho|time|console|magic)\.\w',body)))
  if imp: code='\n'.join(f'import "{x}"' for x in imp)+'\n\n'+code
  t=(m[2]+' '+M.get('description','')).lower(); cat='Linux / Unix' if 'linux' in t else 'macOS' if 'macos' in t else 'Web / WAF / API' if 'webshell' in t else 'Malware / Ransomware'
  out.append(row('yara',re.sub(r'[^a-f0-9-]','',M.get('id',''))or m[2][:60],'YARA: '+title,code,15,'YARA rule',src if src.startswith('https://') else 'https://github.com/YARAHQ/yara-forge',sev='high' if sc>=75 else 'medium' if sc>=50 else 'low',desc=M.get('description',''),log='Files and memory',author=M.get('author',''),fields='A YARA scanner, version 4 or later'+(' with the '+', '.join(imp)+' module'+('s' if len(imp)>1 else '') if imp else ''),notes='Scan files, not live traffic. '+('Reference: '+M['reference'] if M.get('reference','').startswith('https://') else ''),created=M.get('date','')[:10] if re.match(r'\d{4}-\d\d-\d\d',M.get('date','')) else '',updated=M.get('modified','')[:10] if re.match(r'\d{4}-\d\d-\d\d',M.get('modified','')) else '',cat=cat,lic=ok[k]))
 return hashlib.sha256(raw).hexdigest()[:40],'\n\n==========\n\n'.join(notes),[r for r in out if r]
def sekoia():
 z,rev,root=repo('SEKOIA-IO/Community','main'); t=z.read(next(n for n in z.namelist() if re.fullmatch(re.escape(root)+r'LICENSE(\.\w+)?',n))).decode(); print('sekoia licence:',re.sub(r'\s+',' ',t[:260]))
 name,want=next(((a,b) for a,b in(('DRL-1.1',r'Detection Rule License'),('Apache-2.0',r'Apache License'),('MIT',r'MIT License|Permission is hereby granted, free of charge'),('BSD',r'Redistribution and use in source and binary')) if re.search(b,t,re.I)),('',r'$^'))
 licence('sekoia',t,want); B.SOURCES['sekoia']=(*B.SOURCES['sekoia'][:2],name,*B.SOURCES['sekoia'][3:]); out=[];kinds={}
 for n in z.namelist():
  if not n.endswith(('.yml','.yaml')) or z.getinfo(n).file_size>200_000: continue
  rel=n[len(root):]; kinds[rel.split('/')[0]]=kinds.get(rel.split('/')[0],0)+1
  try: raw=z.read(n).decode('utf-8-sig','replace');d=yaml.load(raw,Loader=Loader)
  except Exception: d=None
  docs=[]
  try: docs=[x for x in yaml.load_all(raw,Loader=Loader) if isinstance(x,dict)]
  except Exception: pass
  if not isinstance(d,dict): d={}
  if not isinstance(d.get('detection'),dict): d=next((x for x in docs if isinstance(x.get('detection'),dict)),d); d={**(docs[0] if docs else {}),**d}
  if not isinstance(d.get('detection'),dict): print('sekoia skipped',rel,list(d)[:12]); continue
  title=B.text(d.get('title') or d.get('name') or d.get('rule')) if not isinstance(d.get('rule'),(dict,list)) else B.text(d.get('title') or d.get('name'))
  if not title: title=re.sub(r'[-_]+',' ',rel.rsplit('/',1)[-1].rsplit('.',1)[0]).capitalize()
  if len(out)<3: print('sekoia file',rel,list(d)[:14],title[:80],B.text(d.get('id') or d.get('uuid'))[:40])
  out.append(row('sekoia',B.text(d.get('id') or d.get('uuid')) or hashlib.sha256(rel.encode()).hexdigest()[:12],title,raw.strip(),0,'Sigma YAML rule','https://github.com/SEKOIA-IO/Community/blob/'+rev+'/'+quote(rel),sev=B.text(d.get('level')).lower(),mitre=re.findall(r'(?i)\bt\d{4}(?:\.\d{3})?\b',B.text(d.get('tags'))),desc=B.text(d.get('description')),log=B.text(d.get('logsource')),author=B.text(d.get('author')) or 'Sekoia.io',fields='See the logsource in the rule',notes='Convert with a Sigma backend and test in your environment.',tune=B.text(d.get('falsepositives')),created=B.text(d.get('date')).replace('/','-')[:10] if re.match(r'\d{4}[-/]\d\d[-/]\d\d',B.text(d.get('date'))) else ''))
 print('sekoia folders:',kinds); return rev,t,[r for r in out if r]
GET={'falco':falco,'etopen':etopen,'yara':yara,'sekoia':sekoia}
