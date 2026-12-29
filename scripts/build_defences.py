"""Writes OUT/defences.json: for each ATT&CK technique, MITRE D3FEND countermeasures and the number of Atomic Red Team tests.
D3FEND: (c) The MITRE Corporation, royalty-free use including commercial with MITRE's copyright notice. Atomic Red Team: MIT."""
import collections, csv, io, json, os, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
L.MAX=200_000_000; P=os.path.join(L.OUT,"defences.json")
def d3fend():
    B=None
    for u in("https://d3fend.mitre.org/ontologies/d3fend-full-mappings.json","https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings","https://d3fend.mitre.org/resources/d3fend-full-mappings.json"):
        try: B=json.loads(L.get(u,wait=180))["results"]["bindings"]; print("D3FEND file:",u); break
        except Exception as e: print("not at",u,type(e).__name__,str(e)[:80])
    if B is None:  # one question per technique, about 500 small files once a day
        import concurrent.futures as cf
        ids=sorted(json.load(open(os.path.join(L.OUT,"cti.json"),encoding="utf-8"))["tech"]); B=[]
        def ask(t):
            for u in(f"https://d3fend.mitre.org/api/offensive-technique/attack/{t}.json",):
                try: return json.loads(L.get(u,wait=30)).get("off_to_def",{}).get("results",{}).get("bindings",[])
                except Exception as e: return e
        first=ask("T1059"); print("D3FEND by technique, T1059:",type(first).__name__,(list(first[0]) if isinstance(first,list) and first else str(first)[:120]))
        if not isinstance(first,list): raise first
        with cf.ThreadPoolExecutor(4) as ex:
            for t,r in zip(ids,ex.map(ask,ids)):
                for b in r if isinstance(r,list) else []: b.setdefault("off_tech_id",{"value":t}); B.append(b)
    T=collections.defaultdict(set); N={}
    v=lambda b,k:(b.get(k) or {}).get("value","")
    for b in B:
        t=v(b,"off_tech_id"); u=v(b,"def_tech"); n=v(b,"def_tech_label"); s=u.rsplit("#",1)[-1]
        if re.fullmatch(r"T\d{4}(\.\d{3})?",t) and n and re.fullmatch(r"[A-Za-z0-9_-]+",s): T[t].add(s); N[s]={"n":L.clean(n,80),"t":L.clean(v(b,"def_tactic_label"),30)}
    if len(T)<100: raise ValueError(f"only {len(T)} techniques mapped")
    return {k:sorted(x) for k,x in T.items()},N
def atomic():
    C=collections.Counter()
    for r in csv.DictReader(io.StringIO(L.get("https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/Indexes-CSV/index.csv",wait=60).decode())):
        t=r.get("Technique #","")
        if re.fullmatch(r"T\d{4}(\.\d{3})?",t): C[(t,r.get("Test GUID") or r.get("Test Name"))]=1
    n=collections.Counter(t for t,_ in C)
    if len(n)<100: raise ValueError("index too small")
    return dict(n)
def main():
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}
    if old.get("map") and old.get("atomic") and (L.NOW-L.dt.datetime.fromisoformat(old["updated"].replace("Z","+00:00"))).total_seconds()<72000: print("defences are less than a day old"); return
    out={"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z")}
    try: out["map"],out["def"]=d3fend(); print("D3FEND:",len(out["map"]),"techniques,",len(out["def"]),"defences")
    except Exception as e: print("skip D3FEND",type(e).__name__,str(e)[:200]); out["map"],out["def"]=old.get("map",{}),old.get("def",{})
    try: out["atomic"]=atomic(); print("Atomic Red Team:",len(out["atomic"]),"techniques,",sum(out["atomic"].values()),"tests")
    except Exception as e: print("skip Atomic",type(e).__name__,str(e)[:200]); out["atomic"]=old.get("atomic",{})
    if out["map"] or out["atomic"]: json.dump(out,open(P,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
if __name__=="__main__": main()
