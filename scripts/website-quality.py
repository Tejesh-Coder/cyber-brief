#!/usr/bin/env python3
"""Read-only repository quality audit. No network requests, no publication."""
import json, pathlib, re, sys
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote
from datetime import datetime, timezone, date
ROOT=pathlib.Path(__file__).resolve().parents[1]
warnings=[]; errors=[]; notes=[]
def read_json(name):
    try: return json.loads((ROOT/name).read_text(encoding="utf-8"))
    except Exception as e: errors.append(f"{name}: {e}"); return None
def age(d):
    try:return (datetime.now(timezone.utc).date()-date.fromisoformat(d)).days
    except (ValueError,TypeError):return None
watch=read_json("daily-source-watch.json")
if isinstance(watch,dict):
    sources=watch.get("sources",[]); scan=watch.get("latestScan",{})
    ids={x.get("id") for x in sources if x.get("kind")!="directory"}
    checked=set(scan.get("checked",[]))&ids; unavailable=set(scan.get("unavailable",[]))&ids
    unverified=ids-checked-unavailable
    notes.append(f"Source scan {scan.get('date')}: {len(checked)}/{len(ids)} verified, {len(unavailable)} unavailable, {len(unverified)} unverified; {len(watch.get('records',[]))} stored records.")
    if checked & unavailable: errors.append("Source status overlap: "+", ".join(sorted(checked&unavailable)))
    if unavailable or unverified: warnings.append("Partial source coverage; do not equate attempted sources with verified results.")
    if age(scan.get("date")) is None or age(scan.get("date"))>2: warnings.append("Source scan stale or date missing.")
    for k,n in Counter(x.get("id") for x in watch.get("records",[])).items():
        if n>1: warnings.append(f"Repeated intelligence record ID: {k} ({n})")
manifest=read_json("assets/detection-library/manifest.json")
if isinstance(manifest,dict):
    files=manifest.get("files",[]); total=sum(x.get("count",0) for x in files)
    notes.append(f"Bundled detection manifest {manifest.get('generated')}: {total} records, {len(files)} files, {len(manifest.get('sources',[]))} projects. Deployment validation not measured.")
    for x in files:
        path=x.get("path","")
        if not re.fullmatch(r"[a-z]+-\d+-[a-f0-9]{10}\.txt",path) or not (ROOT/"assets/detection-library"/path).is_file(): errors.append(f"Missing or invalid detection chunk: {path}")
    if manifest.get("stale"): warnings.append("Detection sources stale: "+str(manifest["stale"]))
    if age(manifest.get("generated")) is None or age(manifest.get("generated"))>3: warnings.append("Detection manifest stale or date missing.")
briefs=read_json("briefs.json")
if isinstance(briefs,list):
    dates=[b.get("date","") for b in briefs]; latest=max(dates,default="")
    notes.append(f"Brief archive: {len(briefs)} editions; latest {latest}.")
    if age(latest) is None or age(latest)>1: warnings.append("Daily brief may be stale.")
    if len(set(dates))!=len(dates): errors.append("Duplicate brief dates.")
    for b in briefs:
        d=b.get("date","")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}",d) or not (ROOT/"briefs"/(d+".html")).is_file(): errors.append(f"Missing brief page: {d}")
        for item in [b.get("lead",{}),*b.get("items",[])]:
            if not item.get("title") or not str(item.get("url","")).startswith("https://"): warnings.append(f"Missing title or HTTPS attribution in {d}: {item.get('title','unknown')}")
        titles=Counter(str(i.get("title","")).casefold().strip() for i in b.get("items",[]))
        for title,n in titles.items():
            if title and n>1: warnings.append(f"Duplicate headline in {d}: {title}")
class Parser(HTMLParser):
    def __init__(self):super().__init__();self.links=[];self.ids=[];self.title=False;self.canonical=False
    def handle_starttag(self,tag,attrs):
        at=dict(attrs)
        if at.get("id"):self.ids.append(at["id"])
        if tag=="title":self.title=True
        if tag=="link" and at.get("rel")=="canonical":self.canonical=True
        if tag in ("a","link") and at.get("href"): self.links.append(at["href"])
        if tag in ("script","img") and at.get("src"):self.links.append(at["src"])
for p in sorted(ROOT.glob("*.html"))+sorted((ROOT/"briefs").glob("*.html")):
    parser=Parser()
    try:parser.feed(p.read_text(encoding="utf-8"))
    except Exception as exc:errors.append(f"{p.relative_to(ROOT)}: HTML parse error {exc}");continue
    rel=p.relative_to(ROOT)
    if not parser.title or (not parser.canonical and p.name!="404.html"):warnings.append(f"{rel}: title or canonical missing.")
    if len(parser.ids)!=len(set(parser.ids)):warnings.append(f"{rel}: duplicate HTML ID.")
    for href in parser.links:
        u=urlsplit(href)
        if u.scheme or u.netloc or not u.path: continue
        target=(ROOT/unquote(u.path.lstrip("/"))) if u.path.startswith("/") else (p.parent/unquote(u.path))
        if target.is_dir():target=target/"index.html"
        if not target.exists():errors.append(f"{rel}: missing internal target {href}")
notes.append("External links, page rendering, indexing, traffic, security headers and detection execution are not verified by this offline audit.")
report=["# Cyber AI Threat Daily News — repository quality check","",*["- "+x for x in notes],"","## Errors",*(["- "+x for x in sorted(set(errors))] or ["- None detected by this offline audit."]),"","## Warnings",*(["- "+x for x in sorted(set(warnings))] or ["- None detected by this offline audit."])]
output="\n".join(report)+"\n"
print(output)
import os
if os.getenv("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as fh:fh.write(output)
sys.exit(1 if errors else 0)
