"""Writes OUT/cti.json: threat groups, their tools and techniques, from open data that OpenCTI users also load.
MITRE ATT&CK (Enterprise) gives groups, software and techniques; the MISP threat-actor galaxy adds aliases,
suspected country, targets and actors ATT&CK does not list. Data is copied as published, never inferred."""
import json, os, re, sys, datetime as dt
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
L.MAX=120_000_000
ATTACK="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CAPEC="https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
MISP="https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
P=os.path.join(L.OUT,"cti.json"); key=lambda s:re.sub(r"[^a-z0-9]","",str(s).lower())
https=lambda u:u if isinstance(u,str) and re.match(r"https://[^\s\"'<>]+$",u) and len(u)<400 else ""
def text(s,n=420):
    s=re.sub(r"\(Citation:[^)]*\)","",s or ""); s=re.sub(r"\[([^\]]+)\]\([^)]*\)",r"\1",s); s=L.clean(s,5000)
    if len(s)<=n: return s
    c=s[:n]; e=max([m.end() for m in re.finditer(r"(?<!\bU\.S)(?<!\bU\.K)(?<!\be\.g)(?<!\bvs)[.?!](?= [A-Z])",c)] or [0]); return c[:e] if e>120 else c.rsplit(" ",1)[0]+"…"
def many(v): return [L.clean(x,60) for x in (v if isinstance(v,list) else [v] if v else []) if str(x).strip()]
def attack():
    O=json.loads(L.get(ATTACK,wait=120))["objects"]; by={o["id"]:o for o in O}; live=lambda o:not(o.get("revoked") or o.get("x_mitre_deprecated"))
    ref=lambda o:next((r for r in o.get("external_references",[]) if r.get("source_name")=="mitre-attack"),{})
    A={};S={};T={}
    for o in O:
        if not live(o): continue
        r=ref(o); i=r.get("external_id")
        if not i: continue
        if o["type"]=="intrusion-set": A[o["id"]]={"id":i,"name":L.clean(o["name"],80),"aliases":[L.clean(a,60) for a in o.get("aliases",[]) if a!=o["name"]],"desc":text(o.get("description")),"url":https(r.get("url")),"from":"attack","tools":[],"tech":[],"changed":o.get("modified","")[:10]}
        elif o["type"] in("malware","tool"): S[i]={"n":L.clean(o["name"],60),"t":o["type"]}
        elif o["type"]=="attack-pattern": T[i]={"n":L.clean(o["name"],90),**({"c":cap} if (cap:=[x["external_id"] for x in o.get("external_references",[]) if x.get("source_name")=="capec"][:3]) else {}),"p":[k["phase_name"] for k in o.get("kill_chain_phases",[]) if k.get("kill_chain_name")=="mitre-attack"]}
    camp={}
    for o in O:
        if o["type"]=="relationship" and live(o) and o.get("relationship_type")=="attributed-to": camp.setdefault(o["source_ref"],[]).append(o["target_ref"])
    for o in O:
        if o["type"]!="relationship" or not live(o) or o.get("relationship_type")!="uses": continue
        t=by.get(o["target_ref"])
        if not t or not live(t): continue
        i=ref(t).get("external_id")
        for g in [o["source_ref"]]+camp.get(o["source_ref"],[]):
            a=A.get(g)
            if a and i: (a["tools"] if i in S else a["tech"] if i in T else []).append(i)
    for a in A.values(): a["tools"]=sorted(set(a["tools"])); a["tech"]=sorted(set(a["tech"]))
    used={i for a in A.values() for i in a["tools"]}; ut={i for a in A.values() for i in a["tech"]}
    ver=next((o.get("x_mitre_version","") for o in O if o["type"]=="x-mitre-collection"),"")
    return list(A.values()),{k:v for k,v in S.items() if k in used},{k:v for k,v in T.items() if k in ut},ver
def patterns(T):
    """Adds the CAPEC attack patterns that MITRE's CAPEC list maps to each technique."""
    M={}
    for o in json.loads(L.get(CAPEC,wait=60))["objects"]:
        if o.get("type")!="attack-pattern" or o.get("revoked") or o.get("x_capec_status") in("Deprecated","Obsolete"): continue
        R=o.get("external_references",[]); c=next((r["external_id"] for r in R if r.get("source_name")=="capec"),"")
        for r in R:
            i=str(r.get("external_id",""))
            if re.fullmatch(r"CAPEC-\d+",c) and r.get("source_name")=="ATTACK" and i in T: M.setdefault(i,set()).add(c)
    for i,c in M.items(): T[i]["c"]=sorted(c,key=lambda x:int(x[6:]))[:3]
    print(len(M),"techniques linked to CAPEC")
def main():
    if "--discover" not in sys.argv and os.path.exists(P):
        try:
            if (L.NOW-dt.datetime.fromisoformat(json.load(open(P,encoding="utf-8"))["updated"].replace("Z","+00:00"))).total_seconds()<72000: print("threat actors are less than a day old"); return
        except Exception: pass
    A,S,T,ver=attack(); names={}
    try: patterns(T)
    except Exception as e: print('CAPEC not read:',type(e).__name__,str(e)[:120])
    for a in A:
        names.setdefault(key(a["name"]),a)
    for a in A:
        for x in a["aliases"]: names.setdefault(key(x),a)
    G=json.loads(L.get(MISP,wait=60)); extra=0; joined=0
    for v in G["values"]:
        m=v.get("meta") or {}; al=many(m.get("synonyms")); a=names.get(key(v["value"]))
        if not a:  # an alias match counts only when the aliases all point to one group
            hit={id(names[key(x)]):names[key(x)] for x in al if key(x) in names}; a=next(iter(hit.values())) if len(hit)==1 else None
        info={"country":str(m.get("country","")).upper()[:2] if isinstance(m.get("country"),str) else "","sectors":sorted(set(many(m.get("cfr-target-category"))+many(m.get("targeted-sector"))))[:12],"victims":many(m.get("cfr-suspected-victims"))[:14],"kind":", ".join(many(m.get("cfr-type-of-incident"))[:3])}
        if a:
            joined+=1
            have={key(a["name"]),*map(key,a["aliases"])}
            for x in [L.clean(v["value"],60)]+al:
                if key(x) and key(x) not in have: a["aliases"].append(x); have.add(key(x))
            for k,z in info.items():
                if z and not a.get(k): a[k]=z
            continue
        d=text(v.get("description"))
        refs=[https(r) for r in m.get("refs",[]) if https(r)]
        if not d or not refs or v["value"].startswith("["): continue
        extra+=1; A.append({"id":"misp-"+v["uuid"][:8],"name":L.clean(v["value"],80),"aliases":al[:20],"desc":d,"url":refs[0],"from":"misp","tools":[],"tech":[],**{k:z for k,z in info.items() if z}})
    for a in A: a["aliases"]=[x for x in a["aliases"] if x!=a["id"]][:24]
    A.sort(key=lambda a:a["name"].lower())
    if len(A)<150: raise SystemExit("too few groups, previous data kept")
    out={"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"attack":ver,"items":A,"tools":S,"tech":T}
    json.dump(out,open(P+".tmp","w",encoding="utf-8"),ensure_ascii=False,separators=(",",":")); os.replace(P+".tmp",P)
    print(len(A),"groups:",len(A)-extra,"from ATT&CK",ver+",",joined,"MISP entries joined to them,",extra,"only in MISP;",len(S),"tools,",len(T),"techniques,",os.path.getsize(P),"bytes")
if __name__=="__main__": main()
