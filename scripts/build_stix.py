"""Writes OUT/stix-bundle.json: this site's own published data as a STIX 2.1 bundle that OpenCTI, MISP and other
platforms can import. Contains the daily briefs, the vulnerabilities they track and indicators taken from cited
public reports. Unverified posts from X are left out. Ids are stable, so importing again updates instead of duplicating."""
import ipaddress, json, os, re, sys, uuid
ROOT=os.path.join(os.path.dirname(os.path.abspath(__file__)),".."); OUT=sys.argv[1] if len(sys.argv)>1 else "live-out"
SITE="https://cyberaithreatdailynews.news"; NS=uuid.uuid5(uuid.NAMESPACE_URL,SITE); CLEAR="marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
load=lambda p:json.load(open(os.path.join(ROOT,p),encoding="utf-8")); sid=lambda t,k:f"{t}--{uuid.uuid5(NS,t+'|'+k)}"
ts=lambda d:d+"T00:00:00.000Z"; ok=lambda d:bool(re.fullmatch(r"\d{4}-\d\d-\d\d",d or "")); link=lambda u:u if re.match(r"https://[^\s\"'<>]+$",u or "") else ""
ME=sid("identity","site"); O={}
def add(t,k,d,mod=None,**f):
    i=sid(t,k)
    if i not in O: O[i]={"type":t,"spec_version":"2.1","id":i,"created":ts(d),"modified":ts(max(d,mod or d)),"created_by_ref":ME,"object_marking_refs":[CLEAR],**{a:b for a,b in f.items() if b not in(None,"",[])}}
    return i
def refs(name,url): return [{"source_name":name or "source","url":link(url)}] if link(url) else []
def pattern(t,v):
    q=v.replace("\\","\\\\").replace("'","\\'")
    if t in("ipv4","ipv6"):
        a=ipaddress.ip_address(v)
        if not a.is_global: return ""
        return f"[ipv{a.version}-addr:value = '{a}']"
    if t=="domain" and re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}",v,re.I): return f"[domain-name:value = '{q.lower()}']"
    if t=="url" and re.match(r"https?://[^\s]+$",v): return f"[url:value = '{q}']"
    n={"md5":(32,"MD5"),"sha1":(40,"'SHA-1'"),"sha256":(64,"'SHA-256'")}.get(t)
    if n and re.fullmatch(r"[0-9a-f]{%d}"%n[0],v,re.I): return f"[file:hashes.{n[1]} = '{v.lower()}']"
    return ""
def indicator(t,v,d,src,url,about="",malware=""):
    try: p=pattern(t,v.strip())
    except ValueError: p=""
    if not p or not ok(d) or not link(url): return  # nothing without a source to check
    i=add("indicator",p,d,name=v.strip()[:250],description=("Published by "+src+". " if src else "")+(about or "")+" Verify before blocking.",pattern=p,pattern_type="stix",valid_from=ts(d),indicator_types=["malicious-activity"],confidence=60,external_references=refs(src,url))
    m=re.sub(r"\s+"," ",malware or "").strip()
    if m: j=add("malware",m.lower(),d,name=m[:120],is_family=True); add("relationship",i+j,d,relationship_type="indicates",source_ref=i,target_ref=j)
def cve(c,d,desc="",name="",url="",labels=None,mod=None):
    return add("vulnerability",c.upper(),d,mod,name=c.upper(),description=desc,labels=labels,external_references=[{"source_name":"cve","external_id":c.upper(),"url":"https://nvd.nist.gov/vuln/detail/"+c.upper()}]+(refs(name,url) if link(url) else []))
def main():
    B=[b for b in load("briefs.json") if ok(b.get("date")) and (b.get("lead") or {}).get("title")]
    for b in B:
        got=[]
        for v in b.get("vulns") or []:
            for c in re.findall(r"CVE-\d{4}-\d{4,}",v.get("cve") or "",re.I): got.append(cve(c,v["seen"] if ok(v.get("seen")) else b["date"],f"{v.get('product','')}: {v.get('flaw','')}"+(f". Fix: {v['fix']}" if v.get("fix") else ""),"source",v.get("url"),[v["status"]] if v.get("status") else None,b["date"]))
        L=b["lead"]; got=sorted(set(got))
        add("report","brief|"+b["date"],b["date"],name=f"Daily cyber brief {b['date']}: {L['title']}"[:250],description=" ".join(x for x in(L.get("summary"),L.get("why"),L.get("action")) if x),published=ts(b["date"]),report_types=["threat-report"],object_refs=got or [ME],external_references=[{"source_name":"Cyber AI Threat Daily News","url":f"{SITE}/briefs/{b['date']}.html"}])
    for x in load("assets/collected-iocs.json").get("iocs",[]):
        if x.get("x"): continue
        if x.get("type")=="cve":
            if re.fullmatch(r"CVE-\d{4}-\d{4,}",x["v"],re.I) and ok(x.get("date")): cve(x["v"],x["date"],"","source",x.get("url"))
        else: indicator(x.get("type"),x.get("v",""),x.get("date"),x.get("source",""),x.get("url",""),malware=x.get("malware",""))
    for x in load("osint-intelligence.json").get("indicators",[]): indicator(x.get("type"),x.get("value",""),x.get("date"),x.get("source",""),x.get("url",""),x.get("context",""))
    first=min(o["created"] for o in O.values())
    head=[{"type":"marking-definition","spec_version":"2.1","id":CLEAR,"created":"2017-01-20T00:00:00.000Z","definition_type":"tlp","name":"TLP:WHITE","definition":{"tlp":"white"}},{"type":"identity","spec_version":"2.1","id":ME,"created":first,"modified":first,"name":"Cyber AI Threat Daily News","identity_class":"organization","description":"Daily cybersecurity brief written with AI from public sources. Check the linked source before acting.","contact_information":SITE,"object_marking_refs":[CLEAR]}]
    objs=head+[O[k] for k in sorted(O)]
    json.dump({"type":"bundle","id":"bundle--"+str(uuid.uuid5(NS,json.dumps(objs,sort_keys=True))),"objects":objs},open(os.path.join(OUT,"stix-bundle.json"),"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
    n={}
    for o in objs: n[o["type"]]=n.get(o["type"],0)+1
    print("STIX bundle:",n)
if __name__=="__main__": main()
