"""Writes OUT/packages.json: the newest malicious open source packages, from the OpenSSF malicious-packages
database (Apache-2.0), read through OSV.dev's public data bucket. Names and details only, never package code.
An ecosystem that cannot be read keeps its previous entries."""
import concurrent.futures as cf, csv, datetime as dt, io, json, os, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
L.MAX=150_000_000
B="https://osv-vulnerabilities.storage.googleapis.com/"; P=os.path.join(L.OUT,"packages.json"); SINCE=L.TODAY-dt.timedelta(days=45)
# ecosystem -> (reports to open, reports to keep)
ECO={"npm":(420,200),"PyPI":(260,140),"RubyGems":(60,30),"crates.io":(60,30),"NuGet":(60,30),"Go":(60,30),"Maven":(40,20),"Packagist":(40,20),"VSCode":(60,30)}
def one(eco,i):
    try: r=json.loads(L.get(f"{B}{eco}/{i}.json",wait=30))
    except Exception: return None
    d=L.day(r.get("published")); a=next((x for x in r.get("affected") or [] if (x.get("package") or {}).get("name")),None)
    if r.get("withdrawn") or not d or not a or not SINCE<=d<=L.TODAY: return None
    v=[x for x in a.get("versions") or [] if isinstance(x,str)]; every=any(e.get("introduced")=="0" for g in a.get("ranges") or [] for e in g.get("events") or [])
    o=[x.get("source","") for x in (r.get("database_specific") or {}).get("malicious-packages-origins") or []]
    t=re.sub(r"_-= .*?=-_"," ",re.sub(r"(?m)^-{3,}$|^#+ .*$"," ",r.get("details") or "")); t=re.sub(r"^\s*## Source:.*?\n","",t)
    return {"id":i,"n":L.clean(a["package"]["name"],120),"e":eco,"d":d.isoformat(),"v":"all versions" if every and not v else ", ".join(v[:4])+(f" and {len(v)-4} more" if len(v)>4 else ""),"t":"" if t.strip().startswith("Any computer that has this package") else L.clean(t,230),"by":sorted({L.clean(x,40) for x in o if x})[:4]}
def main():
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}; items=[]; total=dict(old.get("total") or {}); bad=[]
    for eco,(n,keep) in ECO.items():
        try:
            R=[(a,b) for a,b in (x[:2] for x in csv.reader(io.StringIO(L.get(f"{B}{eco}/modified_id.csv",wait=90).decode())) if len(x)>1) if b.rsplit("/",1)[-1].startswith("MAL-")]
            total[eco]=len(R); ids=[b.rsplit("/",1)[-1] for a,b in sorted(R,reverse=True)[:n]]
            with cf.ThreadPoolExecutor(12) as ex: got=[x for x in ex.map(lambda i:one(eco,i),ids) if x]
            got.sort(key=lambda x:(x["d"],x["id"]),reverse=True); items+=got[:keep]; print(eco,len(R),"reports in total,",len(got),"recent,",got[0]["d"] if got else "-",flush=True)
        except Exception as e: bad.append(eco); items+=[x for x in old.get("items",[]) if x["e"]==eco]; print("skip",eco,type(e).__name__,str(e)[:120])
    if not items: raise SystemExit("nothing read, previous data kept")
    items.sort(key=lambda x:(x["d"],x["id"]),reverse=True)
    json.dump({"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"total":total,"failed":bad,"items":items},open(P+".tmp","w",encoding="utf-8"),ensure_ascii=False,separators=(",",":")); os.replace(P+".tmp",P)
    print(len(items),"packages,",sum(total.values()),"reports in total,",os.path.getsize(P),"bytes")
if __name__=="__main__": main()
