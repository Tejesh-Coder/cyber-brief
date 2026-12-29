#!/usr/bin/env python3
"""Two open vulnerability sources for the Collected IOCs and IOC Lookup pages.
OUT/epss.json: EPSS by FIRST (https://www.first.org/epss), the estimated chance that a CVE is exploited in the next 30 days.
OUT/euvd.json: flaws the European Union Vulnerability Database (ENISA) marks as exploited, source acknowledged on the page.
Each source keeps its previous file when it cannot be read. Usage: python3 scripts/build_open_scores.py OUT"""
import csv, datetime as dt, glob, gzip, io, json, os, re, sys, urllib.request
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); OUT=sys.argv[1] if len(sys.argv)>1 else "live-out"
UA="CyberAIThreatDailyNews-feedreader/1.0 (+https://cyberaithreatdailynews.news)"; NOW=dt.datetime.now(dt.timezone.utc); STAMP=NOW.isoformat(timespec="seconds").replace("+00:00","Z")
CVE=re.compile(r"CVE-\d{4}-\d{4,7}"); MAX=60_000_000
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":UA,"Accept":"*/*"}),timeout=90) as r: b=r.read(MAX+1)
    if len(b)>MAX: raise ValueError("too large")
    return b
def save(n,o):
    p=os.path.join(OUT,n); json.dump(o,open(p+".tmp","w",encoding="utf-8"),ensure_ascii=False,separators=(",",":")); os.replace(p+".tmp",p)
def euvd():
    items=[];seen=set()
    for page in range(3):
        j=json.loads(get(f"https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page={page}")); rows=j.get("items",[]) if isinstance(j,dict) else j
        if not rows: break
        for x in rows:
            ids=sorted(set(CVE.findall((x.get("aliases") or "")+" "+(x.get("id") or ""))))
            if not ids or "rejected" in (x.get("description") or "")[:200].lower() or x.get("id") in seen: continue
            try: d=dt.datetime.strptime(re.sub(r"\s+"," ",x["exploitedSince"]),"%b %d, %Y, %I:%M:%S %p").date().isoformat()
            except Exception: continue
            if d>NOW.date().isoformat() or not re.fullmatch(r"EUVD-\d{4}-\d+",x["id"]): continue
            seen.add(x["id"]); v=((x.get("enisaIdVendor") or [{}])[0].get("vendor") or {}).get("name",""); p=((x.get("enisaIdProduct") or [{}])[0].get("product") or {}).get("name","")
            items.append({"id":x["id"],"cves":ids[:5],"date":d,"product":re.sub(r"[\x00-\x1f<>]"," ",(v+" "+p).strip())[:90],"title":re.sub(r"\s+"," ",re.sub(r"[\x00-\x1f<>]"," ",x.get("description") or "")).strip()[:140],"url":"https://euvd.enisa.europa.eu/vulnerability/"+x["id"]})
    if not items: raise ValueError("no exploited entries")
    items.sort(key=lambda i:i["date"],reverse=True); save("euvd.json",{"updated":STAMP,"note":"Marked as exploited in the European Union Vulnerability Database, ENISA.","count":len(items),"items":items})
    print("EUVD:",len(items),"exploited, newest",items[0]["date"],items[0]["cves"],items[0]["product"])
def epss():
    want=set()
    for f in [os.path.join(ROOT,"briefs.json"),os.path.join(ROOT,"intelligence-history.json"),os.path.join(ROOT,"assets/collected-iocs.json"),*[os.path.join(OUT,n) for n in("live-feed.json","vendor-attacks.json","vendor-direct.json","exploit-db.json","euvd.json")]]:
        try: want|=set(CVE.findall(open(f,encoding="utf-8").read()))
        except OSError: pass
    t=gzip.decompress(get("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")).decode(); head=t.split("\n",1)[0]; d=re.search(r"score_date:(\d{4}-\d{2}-\d{2})",head)
    s={r["cve"]:[round(float(r["epss"]),4),round(float(r["percentile"]),3)] for r in csv.DictReader(io.StringIO(t.split("\n",1)[1] if head.startswith("#") else t)) if r["cve"] in want}
    if len(s)<50: raise ValueError("too few scores")
    save("epss.json",{"updated":STAMP,"scoreDate":d.group(1) if d else "","note":"EPSS by FIRST, https://www.first.org/epss","count":len(s),"scores":s,"items":[1]}); print("EPSS:",len(s),"of",len(want),"CVEs scored,",d.group(1) if d else "")
for f in(euvd,epss):
    try: f()
    except Exception as e: print("skip",f.__name__,type(e).__name__,str(e)[:200])
