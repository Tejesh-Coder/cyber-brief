"""Writes OUT/defences.json: for each ATT&CK technique, MITRE D3FEND countermeasures and the number of Atomic Red Team tests.
D3FEND: (c) The MITRE Corporation, royalty-free use including commercial with MITRE's copyright notice. Atomic Red Team: MIT."""
import collections, csv, io, json, os, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
L.MAX=200_000_000; P=os.path.join(L.OUT,"defences.json")
def d3fend():
    B=json.loads(L.get("https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json",wait=180))["results"]["bindings"]; T=collections.defaultdict(set); N={}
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
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}; out={"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z")}
    try: out["map"],out["def"]=d3fend(); print("D3FEND:",len(out["map"]),"techniques,",len(out["def"]),"defences")
    except Exception as e: print("skip D3FEND",type(e).__name__,str(e)[:200]); out["map"],out["def"]=old.get("map",{}),old.get("def",{})
    try: out["atomic"]=atomic(); print("Atomic Red Team:",len(out["atomic"]),"techniques,",sum(out["atomic"].values()),"tests")
    except Exception as e: print("skip Atomic",type(e).__name__,str(e)[:200]); out["atomic"]=old.get("atomic",{})
    if out["map"] or out["atomic"]: json.dump(out,open(P,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
if __name__=="__main__": main()
