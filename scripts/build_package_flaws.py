"""Writes OUT/package-flaws.json: recent flaws in open source packages from OSV.dev, which carries the Go vulnerability
database, the PyPA advisory database and GitHub's reviewed advisories (all CC BY 4.0) and RustSec (CC0)."""
import concurrent.futures as cf, csv, datetime as dt, io, json, os, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
L.MAX=150_000_000; B="https://osv-vulnerabilities.storage.googleapis.com/"; P=os.path.join(L.OUT,"package-flaws.json"); SINCE=L.TODAY-dt.timedelta(days=90)
ECO={"Go":(400,220),"PyPI":(500,260),"npm":(350,180),"Maven":(200,110),"NuGet":(90,50),"RubyGems":(90,50),"Packagist":(200,110),"crates.io":(90,50)}
def one(eco,i):
    try: r=json.loads(L.get(f"{B}{eco}/{i}.json",wait=30))
    except Exception: return None
    d=L.day(r.get("published")); A=[x for x in r.get("affected") or [] if (x.get("package") or {}).get("name") and x["package"].get("ecosystem","").startswith(eco)]
    if r.get("withdrawn") or not d or not A or not SINCE<=d<=L.TODAY: return None
    fix=next((e["fixed"] for a in A for g in a.get("ranges") or [] for e in reversed(g.get("events") or []) if e.get("fixed") and g.get("type")!="GIT"),""); db=r.get("database_specific") or {}
    al=[r["id"],*(r.get("aliases") or [])]
    return {"id":r["id"],"n":L.clean(A[0]["package"]["name"],120),"e":eco,"d":d.isoformat(),"t":L.clean(r.get("summary") or r.get("details") or "",220),"c":sorted({x for x in al if re.fullmatch(r"CVE-\d{4}-\d{4,7}",x)})[:4],"g":next((x for x in al if x.startswith("GHSA-")),""),"s":str(db.get("severity") or "").lower().replace("moderate","medium"),"f":L.clean(fix,40),"w":[x for x in db.get("cwe_ids") or [] if re.fullmatch(r"CWE-\d+",x)][:3]}
def main():
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}; items=[]; bad=[]
    if old.get("items") and (L.NOW-dt.datetime.fromisoformat(old["updated"].replace("Z","+00:00"))).total_seconds()<18000: print("package flaws are less than five hours old"); return
    for eco,(n,keep) in ECO.items():
        try:
            R=sorted(((a,b.rsplit("/",1)[-1]) for a,b in (x[:2] for x in csv.reader(io.StringIO(L.get(f"{B}{eco}/modified_id.csv",wait=90).decode())) if len(x)>1) if not b.rsplit("/",1)[-1].startswith("MAL-")),reverse=True)
            with cf.ThreadPoolExecutor(12) as ex: got=[x for x in ex.map(lambda i:one(eco,i),[b for _,b in R[:n]]) if x]
            seen=set();u=[]
            for x in sorted(got,key=lambda x:(x["d"],bool(x["s"]),x["id"]),reverse=True):  # one entry when two databases describe one flaw
                k={x["n"]+c for c in x["c"] or [x["g"] or x["id"]]}
                if k&seen: continue
                seen|=k;u.append(x)
            items+=u[:keep]; print(eco,len(R),"records,",len(u),"recent",flush=True)
        except Exception as e: bad.append(eco); items+=[x for x in old.get("items",[]) if x["e"]==eco]; print("skip",eco,type(e).__name__,str(e)[:120])
    if not items: raise SystemExit("nothing read")
    items.sort(key=lambda x:(x["d"],x["id"]),reverse=True); json.dump({"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"failed":bad,"items":items},open(P,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":")); print(len(items),"package flaws,",os.path.getsize(P),"bytes")
if __name__=="__main__": main()
