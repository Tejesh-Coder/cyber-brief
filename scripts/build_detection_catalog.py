#!/usr/bin/env python3
"""Build a deterministic, attributed catalog from verified upstream snapshots.
Usage: python scripts/build_detection_catalog.py --input /tmp/detection-import
Input: sigma.zip, splunk.zip, elastic.zip; sentinel-tree.json and sentinel-files/ (pinned raw Detections/ YAML).
Requires PyYAML. A refresh must retrieve fresh archives/tree and raw rules before running.
"""
from datetime import datetime, timezone
import argparse, base64, collections, gzip, hashlib, json, random, re, tomllib, zipfile
from pathlib import Path
from urllib.parse import quote
import yaml

SOURCES={
 'sigma':('SigmaHQ','SigmaHQ/sigma','DRL-1.1','https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md',0,650),
 'splunk':('Splunk Security Content','splunk/security_content','Apache-2.0','https://www.apache.org/licenses/LICENSE-2.0',1,250),
 'sentinel':('Microsoft Sentinel','Azure/Azure-Sentinel','MIT','https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE',2,200),
 'elastic':('Elastic Detection Rules','elastic/detection-rules','Elastic-2.0','https://www.elastic.co/licensing/elastic-license',3,250),
}
def text(x):
 if x is None:return ''
 if isinstance(x,dict):return ', '.join(f'{k}: {text(v)}' for k,v in x.items())
 if isinstance(x,list):return ', '.join(text(v) for v in x)
 return str(x).strip()
def normalized(s):return re.sub(r'[^a-z0-9]+','',s.lower())
def cate(path,log,title):
 s=(path+' '+log+' '+title).lower()
 for pattern,name in [
  (r'kubernetes|k8s|container|docker|openshift|\b(eks|aks|gke)\b','Kubernetes / Containers'),
  (r'cloudflare|waf|webshell|web shell|web server|http request|apache|nginx|\biis\b|api gateway','Web / WAF / API'),
  (r'phish|mailbox|office365|exchange|email|smtp|proofpoint','Email / SaaS'),
  (r'aws|azure|gcp|google cloud|oci |oracle cloud|cloudtrail|cloud infrastructure|cloud audit|cloud/','Cloud / Infrastructure'),
  (r'identity|entra|active directory|authentication|logon|login|password|kerberos|account|privilege assignment|ldap|/iam|okta|adfs','Identity / AD'),
  (r'network|firewall|dns|proxy|packet|netflow|vpn|suricata|zeek','Network / NDR'),
  (r'linux|unix|sshd|sudo|auditd|/linux/','Linux / Unix'),
  (r'ransomware|malware|trojan|botnet|backdoor','Malware / Ransomware'),
  (r'exfiltrat|data theft|data leak|insider','Data Exfiltration'),
  (r'genai|chatgpt|bedrock|llm|artificial intelligence','AI / GenAI'),
  (r'macos|osx|osquery','macOS'),
  (r'windows|endpoint|process|sysmon|registry|edr|powershell|/endpoint/','Endpoint / EDR'),
 ]:
  if re.search(pattern,s):return name
 return 'Application / Other'

def normalize(source,path,rev,d,raw=''):
 label,repo,license,license_url,platform,limit=SOURCES[source]
 if source=='sigma':
  if not isinstance(d.get('detection'),dict) or not d['detection'].get('condition'):return
  name=text(d.get('title'));rid=text(d.get('id'));code=raw.strip();log=text(d.get('logsource'));severity=text(d.get('level'));status=text(d.get('status'));author=text(d.get('author'));desc=text(d.get('description'));tune=text(d.get('falsepositives'));tags=text(d.get('tags'));mode='Sigma YAML rule';logic_key=json.dumps([d.get('logsource'),d.get('detection')],sort_keys=True,default=str);fields=log
 elif source=='splunk':
  name=text(d.get('name'));rid=text(d.get('id'));code=text(d.get('search'));log=text(d.get('data_source'));severity=text(d.get('severity') or (d.get('risk') or {}).get('severity') if isinstance(d.get('risk'),dict) else d.get('severity'));status=text(d.get('status'));author=text(d.get('author'));desc=text(d.get('description'));tune=text(d.get('known_false_positives'));tags=text(d.get('tags'));mode='SPL (upstream analytic)';logic_key=code;fields=log
 elif source=='sentinel':
  name=text(d.get('name'));rid=text(d.get('id'));code=text(d.get('query'));log=text(d.get('requiredDataConnectors'));severity=text(d.get('severity'));status=text(d.get('kind'));author=text(d.get('author')) or 'Microsoft Sentinel contributors';desc=text(d.get('description'));tune=text(d.get('falsePositives') or d.get('false_positives'));tags=text(d.get('relevantTechniques'));mode='KQL (upstream analytic)';logic_key=code;fields=log
 else:
  d=d.get('rule',{});name=text(d.get('name'));rid=text(d.get('rule_id'));code=text(d.get('query'));log=text(d.get('index') or d.get('tags'));severity=text(d.get('severity'));status=text(d.get('type'));author=text(d.get('author'));desc=text(d.get('description'));tune=text(d.get('false_positives'));tags=text(d.get('threat'));mode=text(d.get('language')).upper()+' (upstream rule)';logic_key=code;fields=log
 if not name or not rid or not code or len(code)>22000 or 'deprecated' in status.lower() or 'unsupported' in status.lower():return
 if source=='sigma' and not author: return
 techniques=sorted(set(re.findall(r'(?i)\bT\d{4}(?:\.\d{3})?\b',tags)),key=str.upper);techniques=[x.upper() for x in techniques]
 link='https://github.com/'+repo+'/blob/'+rev+'/'+quote(path)
 sev=severity.lower() if severity.lower() in {'critical','high','medium','low','informational'} else 'unspecified'
 # License text and original copyright notices are carried in the manifest with every snapshot.
 variant={'code':code,'fields':fields or 'Consult the original rule data requirements.','notes':{'sigma':'Map Sigma logsource and fields with a suitable backend; inspect any aggregation/condition semantics and test in your environment.','splunk':'Requires the referenced Splunk macros, field mappings and data models. Follow upstream setup and testing instructions.','sentinel':'Requires the source data connectors, functions, watchlists and tables used by the query. Review the upstream analytic settings.','elastic':'Requires the named integrations/indices and matching Elastic version; review upstream setup, rule type, schedule and exception conditions.'}[source],'mode':mode,'ref':link}
 return {'id':source+'-'+rid,'title':name,'category':cate(path,log,name),'severity':sev,'mitre':', '.join(techniques),'description':desc,'logic':'Original upstream detection logic (see query/rule below).','tune':tune or 'Not specified by upstream. Establish a baseline and validate exclusions locally.','test':'Replay representative positive and negative events in a test environment; follow upstream setup and testing instructions.','log':log,'source':link,'author':author or label+' contributors','collection':label,'license':license,'licenseUrl':license_url,'status':status or 'Upstream rule','variants':{str(platform):variant},'_title':normalized(name),'_logic':hashlib.sha256((source+'\n'+logic_key.strip()).encode()).hexdigest()}

def retrieve(input_path,source):
 if source=='sentinel':
  tree=json.loads((input_path/'sentinel-tree.json').read_text());rev=tree['sha']
  for p in sorted((input_path/'sentinel-files').rglob('*.y*ml')):
   yield str(p.relative_to(input_path/'sentinel-files')),rev,p.read_text(encoding='utf-8-sig',errors='replace')
 else:
  z=zipfile.ZipFile(input_path/(source+'.zip'));rev=z.comment.decode(); root=z.namelist()[0]
  if not re.fullmatch(r'[a-f0-9]{40}',rev):raise ValueError('No commit pin '+source)
  for p in z.namelist():
   rel=p[len(root):]
   if source=='sigma' and rel.startswith('rules/') and rel.endswith(('.yml','.yaml')):pass
   elif source=='splunk' and rel.startswith('detections/') and rel.endswith(('.yml','.yaml')):pass
   elif source=='elastic' and rel.startswith('rules/') and '/_deprecated/' not in rel and rel.endswith('.toml'):pass
   else:continue
   yield rel,rev,z.read(p).decode('utf-8-sig',errors='replace')
def gather(input_path,source):
 rows=[];rev='';errors=0
 for path,rev,raw in retrieve(input_path,source):
  try:
   d=tomllib.loads(raw) if source=='elastic' else yaml.safe_load(raw)
   if not isinstance(d,dict):continue
   r=normalize(source,path,rev,d,raw)
   if r:rows.append(r)
  except (ValueError,TypeError,yaml.YAMLError,AttributeError):errors+=1
 print(source,'eligible',len(rows),'parse skipped',errors,'revision',rev,flush=True)
 return rows,rev
def select(rows,limit,seen_titles,seen_logic,seen_ids):
 groups=collections.defaultdict(list);rng=random.Random(20261224)
 for r in sorted(rows,key=lambda r:r['title'].casefold()):groups[r['category']].append(r)
 for group in groups.values():rng.shuffle(group)
 out=[]
 while len(out)<limit and any(groups.values()):
  for key in sorted(groups):
   while groups[key] and len(out)<limit:
    r=groups[key].pop()
    if r['_title'] in seen_titles or r['_logic'] in seen_logic or r['id'] in seen_ids:continue
    seen_titles.add(r.pop('_title'));seen_logic.add(r.pop('_logic'));seen_ids.add(r['id']);out.append(r);break
   if len(out)>=limit:break
 return sorted(out,key=lambda r:(r['category'],r['title'].lower()))
def main():
 p=argparse.ArgumentParser();p.add_argument('--input',required=True,type=Path);p.add_argument('--output',type=Path,default=Path('assets/detection-library'));p.add_argument('--extra-per-source',type=int,default=0);args=p.parse_args();inp=args.input;out=args.output;out.mkdir(parents=True,exist_ok=True)
 # Prefer existing curated titles; preserve platform choices exactly as authored.
 curated_titles=set()
 curated=Path('/tmp/detection-catalog-data.json')
 if curated.exists():curated_titles={normalized(x['title']) for x in json.loads(curated.read_text())}
 seen_titles=curated_titles;seen_logic=set();seen_ids=set();manifest={'schema':1,'generated':datetime.now(timezone.utc).date().isoformat(),'sources':[],'files':[],'count':0,'categories':{}}
 category_counts=collections.Counter()
 for source,info in SOURCES.items():
  if source=='sentinel' and not (inp/'sentinel-files').exists():raise ValueError('Missing Sentinel source snapshot')
  rows,rev=gather(inp,source)
  selected=select(rows,info[-1]+args.extra_per_source,seen_titles,seen_logic,seen_ids)
  if not selected:raise ValueError('No usable rules: '+source)
  # 100-150 records per file so the site can load them in parallel; gzip/Base64 reduces transfer/commit size.
  for i in range(0,len(selected),100):
   group=selected[i:i+100];filename=f'{source}-{i//100+1:02}.txt'
   data=json.dumps(group,ensure_ascii=False,separators=(',',':')).encode()
   (out/filename).write_text(base64.b64encode(gzip.compress(data,mtime=0)).decode()+'\n')
   manifest['files'].append({'path':filename,'count':len(group),'source':source})
  manifest['sources'].append({'id':source,'name':info[0],'repo':'https://github.com/'+info[1],'revision':rev,'license':info[2],'licenseUrl':info[3],'count':len(selected),'notice':'\n\n'.join(p.read_text(encoding='utf-8-sig',errors='replace') for p in sorted((out/'licenses').glob(source+'-*')))})
  category_counts.update(x['category'] for x in selected);manifest['count']+=len(selected)
  print('Selected',source,len(selected),flush=True)
 assert all(x['notice'] for x in manifest['sources']), 'Missing upstream notices'
 manifest['categories']=dict(sorted(category_counts.items()))
 (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
 print('TOTAL',manifest['count'],manifest['categories'],flush=True)
if __name__=='__main__':main()
