#!/usr/bin/env python3
"""Retrieve upstream source snapshots and license notices. No upstream code is executed."""
import argparse, concurrent.futures, json, urllib.parse, urllib.request, zipfile
from pathlib import Path

def get(url,p):
 p.parent.mkdir(parents=True,exist_ok=True)
 req=urllib.request.Request(url,headers={'User-Agent':'CyberThreatDailyNews-DetectionCatalog'})
 with urllib.request.urlopen(req,timeout=90) as r,p.open('wb') as f:
  while chunk:=r.read(1024*1024):f.write(chunk)
 return p

def main():
 a=argparse.ArgumentParser();a.add_argument('--input',type=Path,required=True);a.add_argument('--licenses',type=Path,required=True);v=a.parse_args();v.input.mkdir(parents=True,exist_ok=True);v.licenses.mkdir(parents=True,exist_ok=True)
 repos={'sigma':('SigmaHQ/sigma','master',['LICENSE']), 'splunk':('splunk/security_content','develop',['LICENSE']), 'elastic':('elastic/detection-rules','main',['LICENSE.txt','NOTICE.txt'])}
 def download(item):
  name,(repo,branch,notices)=item;p=get(f'https://codeload.github.com/{repo}/zip/refs/heads/{branch}',v.input/(name+'.zip'))
  with zipfile.ZipFile(p) as z:
   root=z.namelist()[0]
   for n in notices:(v.licenses/(name+'-'+n+'.txt')).write_bytes(z.read(root+n))
 with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:list(ex.map(download,repos.items()))
 get('https://raw.githubusercontent.com/SigmaHQ/Detection-Rule-License/main/LICENSE.Detection.Rules.md',v.licenses/'sigma-DRL-1.1.txt')
 tree=get('https://api.github.com/repos/Azure/Azure-Sentinel/git/trees/master?recursive=1',v.input/'sentinel-tree.json')
 d=json.loads(tree.read_text()); assert not d.get('truncated') and d.get('sha')
 rev=d['sha'];base='https://raw.githubusercontent.com/Azure/Azure-Sentinel/'+rev+'/'
 get(base+'LICENSE',v.licenses/'sentinel-LICENSE.txt')
 paths=[x['path'] for x in d['tree'] if x['type']=='blob' and x['path'].startswith('Detections/') and x['path'].endswith(('.yaml','.yml'))]
 assert len(paths)>100
 def raw(p):return get(base+urllib.parse.quote(p),v.input/'sentinel-files'/p)
 with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:list(ex.map(raw,paths))
 print('Retrieved',len(paths),'Sentinel source rules at',rev)
if __name__=='__main__':main()
