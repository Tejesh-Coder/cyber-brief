"""Adds security vendors that have no readable advisory feed to OUT/vendor-direct.json.
Source: the US National Vulnerability Database (NVD). Two kinds of entry, labelled on the page:
  cna  = CVE records the vendor itself published as a CVE numbering authority
  name = CVE records about the vendor's product, matched by name; the vendor may not have written them
NVD allows 5 requests in 30 seconds without a key, so vendors are read oldest first within a time budget
and the rest keep their previous entries until the next run. Runs after vendor_direct.py."""
import datetime as dt, json, os, re, sys, time, urllib.parse
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import vendor_direct as V
API="https://services.nvd.nist.gov/rest/json/"; GAP=6.3; DAYS=118; KEEP=15
# vendor shown on the page -> (NVD source e-mail or registered name, words the description must contain, or "")
CNA={
"Check Point":("cve@checkpoint.com",""),"F5":("f5sirt@f5.com",""),"Juniper":("sirt@juniper.net",""),"Zyxel":("security@zyxel.com.tw",""),"Arista":("psirt@arista.com",""),
"SonicWall":("PSIRT@sonicwall.com",""),"Citrix":("secure@citrix.com",""),"NetScaler":("=NetScaler",""),"Forcepoint":("psirt@forcepoint.com",""),"Aruba":("security-alert@hpe.com",r"aruba|clearpass|edgeconnect|\bAOS\b"),
"Trellix":("trellixpsirt@trellix.com",""),"Trend Micro":("security@trendmicro.com",""),"Symantec":("secure@symantec.com",""),"Bitdefender":("cve-requests@bitdefender.com",""),"ESET":("security@eset.com",r"\bESET\b"),
"Kaspersky":("vulnerability@kaspersky.com",r"\bKaspersky\b"),"Norton and Avast (Gen)":("security@nortonlifelock.com",""),"F-Secure":("cve-notifications-us@f-secure.com",""),"Zscaler":("cve@zscaler.com",""),"Netskope":("psirt@netskope.com",""),
"Cloudflare":("cna@cloudflare.com",r"cloudflare|\bWARP\b|quiche|workerd|wrangler|pingora"),"Cato Networks":("=Cato",""),"Illumio":("security@illumio.com",""),"Proofpoint":("security@proofpoint.com",""),"Hillstone Networks":("sec@hillstonenet.com",""),
"Okta":("psirt@okta.com",""),"Ping Identity":("responsible-disclosure@pingidentity.com",""),"SailPoint":("psirt@sailpoint.com",""),"Delinea":("=Delinea",""),"Thales":("psirt@thalesgroup.com",r"\bThales\b|SafeNet|CipherTrust|Luna|Sentinel"),
"Rapid7":("cve@rapid7.com",r"rapid7|velociraptor|VQL|insightvm|nexpose|metasploit|insight ?(?:agent|idr|connect)"),"Qualys":("bugreport@qualys.com",""),
"Tanium":("=Tanium",""),"Wiz":("=Wiz",r"\bWiz\b"),"Snyk":("report@snyk.io",r"\bSnyk\b"),"Checkmarx":("=Checkmarx",r"checkmarx|\bKICS\b"),"Jamf":("=JAMF",""),
"Nozomi Networks":("prodsec@nozominetworks.com",""),"Dragos":("ot-cert@dragos.com",r"\bDragos\b"),"Armis":("=Armis",r"\bArmis\b"),"Secomea":("VulnerabilityReporting@secomea.com",""),"Acronis":("security@acronis.com",""),"Commvault":("=Commvault",""),
"SolarWinds":("psirt@solarwinds.com",""),"Progress":("security@progress.com",""),"ConnectWise":("=ConnectWise",""),"N-able":("=N-able",""),"TeamViewer":("psirt@teamviewer.com",""),"Ubiquiti":("=Ubiquiti",""),"Broadcom":("security@vmware.com",""),"GitHub":("product-cna@github.com","")}
# vendors that are not registered in NVD as a source: matched by product name near the start of the description
NAME={"WatchGuard":"WatchGuard","CrowdStrike":"CrowdStrike","SentinelOne":"SentinelOne","BeyondTrust":"BeyondTrust","CyberArk":"CyberArk","Barracuda Networks":"Barracuda","Veeam":"Veeam","MikroTik":"MikroTik","RSA":"RSA Authentication Manager",
"ManageEngine (Zoho)":"ManageEngine","Fortra":"Fortra","Extreme Networks":"Extreme Networks","Sangfor":"Sangfor","Stormshield":"Stormshield","pfSense (Netgate)":"pfSense","OPNsense":"OPNsense","OpenVPN":"OpenVPN","Wazuh":"Wazuh","Imperva":"Imperva","Radware":"Radware","A10 Networks":"A10 Networks",
"Versa":"Versa","Array Networks":"Array Networks","Mimecast":"Mimecast","Malwarebytes":"Malwarebytes","One Identity":"One Identity","WALLIX":"WALLIX","Rubrik":"Rubrik","Cohesity":"Cohesity","Akamai":"Akamai","D-Link":"D-Link","TP-Link":"TP-Link","NETGEAR":"NETGEAR","Bitwarden":"Bitwarden"}
# shown on the page under another vendor name, with a product label
SHOW={"NetScaler":("Citrix","NetScaler"),"ManageEngine (Zoho)":("Zoho","ManageEngine"),"Broadcom":("Broadcom","VMware"),"Aruba":("Aruba","HPE Aruba Networking")}
STRICT={"CrowdStrike":r"^CrowdStrike|CrowdStrike (?:Falcon|released)|Falcon sensor"}  # other products often mention these names
_last=[0.0]
def nvd(path,q):
    w=_last[0]+GAP-time.monotonic()
    if w>0: time.sleep(w)
    try: return json.loads(V.L.get(API+path+"?"+q,wait=60))
    finally: _last[0]=time.monotonic()
def severity(c):
    m=c.get("metrics",{})
    for k in("cvssMetricV40","cvssMetricV31","cvssMetricV30"):
        for x in m.get(k,[]):
            s=(x.get("cvssData") or {}).get("baseSeverity")
            if s and s!="NONE": return s
    return ""
def link(vendor,c):
    word=re.sub(r"[^a-z0-9]","",vendor.split(" (")[0].split()[0].lower()); refs=[r.get("url","") for r in c.get("references",[])]
    ok=[u for u in refs if u.startswith("https://") and len(u)<400 and "TBD" not in u and not re.search(r"[\s<>\"']",u)]
    return next((u for u in ok if word in re.sub(r"[^a-z0-9.]","",urllib.parse.urlsplit(u).netloc.lower())),"https://nvd.nist.gov/vuln/detail/"+c["id"])
def vendor(name,registered):
    a=(V.NOW-dt.timedelta(days=DAYS)).strftime("%Y-%m-%dT00:00:00.000"); b=V.NOW.strftime("%Y-%m-%dT23:59:59.000"); cna=name in CNA
    q={"pubStartDate":a,"pubEndDate":b,"resultsPerPage":"2000"}
    if cna:
        sid,must=CNA[name]
        if sid.startswith("="):
            sid=registered.get(sid[1:].lower(),"")
            if not sid: raise ValueError("not registered in NVD")
        q["sourceIdentifier"]=sid
    else: q["keywordSearch"]=NAME[name]; must=STRICT.get(name,r"\b"+re.escape(NAME[name])+r"\b")
    j=nvd("cves/2.0",urllib.parse.urlencode(q)+"&noRejected"); out=[]
    for x in j.get("vulnerabilities",[]):
        c=x["cve"]; d=V.day(c.get("published")); t=V.clean(next((s["value"] for s in c.get("descriptions",[]) if s.get("lang")=="en"),""),900)
        if not d or not t or d>V.TODAY or not V.CVE.fullmatch(c["id"]) or c.get("vulnStatus")=="Rejected": continue
        if must and not re.search(must,t if cna else t[:140],re.I if cna else 0): continue
        first=re.split(r"(?<=[a-z0-9)\]])[.!?]\s+(?=[A-Z])",re.sub(r"^summary:?\s*","",t,flags=re.I))[0]
        r=V.rec(*SHOW.get(name,(name,"")),first if len(first)>=90 else t,link(name,c) if cna else "https://nvd.nist.gov/vuln/detail/"+c["id"],d,cves=[c["id"]],severity=severity(c),exploited=True if cna and V.verdict(t) else None)
        r["via"]="Vendor's CVE record" if cna else "NVD record"; out.append(r)
    out.sort(key=lambda r:(r["date"],r["cves"][0]),reverse=True); return out[:KEEP]
def main():
    p=os.path.join(V.OUT,"vendor-direct.json"); data=json.load(open(p,encoding="utf-8")); st=data.setdefault("nvd",{}); now=V.NOW.isoformat(timespec="seconds").replace("+00:00","Z")
    names=[*CNA,*NAME]; items=[r for r in data["items"] if not str(r.get("src","")).startswith("nvd:") or r["src"][4:] in names]
    for k in list(st):
        if k not in names: del st[k]
    end=time.monotonic()+(600 if any(n not in st for n in names) else 200)
    try: registered={x.get("name","").lower():next(iter(x.get("sourceIdentifiers") or []),"") for x in nvd("source/2.0","resultsPerPage=1000").get("sources",[])}
    except Exception as e: registered={}; print("source list",type(e).__name__,e)
    done=fail=0
    for n in sorted(names,key=lambda n:st.get(n,{}).get("tried","")):
        if time.monotonic()>end: break
        s=st.setdefault(n,{}); s["tried"]=now
        try: r=vendor(n,registered)
        except Exception as e: s.update(ok=False,error=f"{type(e).__name__}: {e}"[:140]); fail+=1; print("skip",n,s["error"]); continue
        for x in r: x["src"]="nvd:"+n
        items=[x for x in items if x.get("src")!="nvd:"+n]+r; s.update(ok=True,read=now,items=len(r)); s.pop("error",None); done+=1
        print("read",n,len(r),r[0]["date"] if r else "-",flush=True)
    items.sort(key=lambda r:(r["date"],r["title"]),reverse=True); data["items"]=items
    tmp=p+".tmp"; json.dump(data,open(tmp,"w",encoding="utf-8"),ensure_ascii=False,indent=0); os.replace(tmp,p)
    print(done,"security vendors read from NVD,",fail,"failed,",len(names)-done-fail,"left for the next run")
if __name__=="__main__": main()
