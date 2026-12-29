import json,re,sys,time,datetime as dt,urllib.request,concurrent.futures as cf
sys.path.insert(0,"scripts"); sys.argv=["x","out"]
import vendor_direct as V
UA=V.L.UA
def g(u):
    with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":UA}),timeout=60) as r: return json.loads(r.read())
FE={"checkpoint":["https://advisories.checkpoint.com/feed/","https://support.checkpoint.com/rss","https://blog.checkpoint.com/feed/"],
"sonicwall":["https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/?srch=&vulnerable_products=&ord=-advisory_id","https://psirt.global.sonicwall.com/rss","https://psirt.global.sonicwall.com/feed"],
"watchguard":["https://www.watchguard.com/wgrd-psirt/rss.xml","https://www.watchguard.com/wgrd-psirt/advisories/rss.xml"],
"zyxel":["https://www.zyxel.com/global/en/support/security-advisories/rss","https://www.zyxel.com/rss"],
"tenable":["https://www.tenable.com/security/feed","https://www.tenable.com/security/research/feed"],"zdi":["https://www.zerodayinitiative.com/rss/published/2026/"],
"okta":["https://trust.okta.com/security-advisories/feed","https://trust.okta.com/feed.xml"],"elastic":["https://discuss.elastic.co/c/announcements/security-announcements/31.rss"],
"arista":["https://www.arista.com/en/support/advisories-notices/security-advisories?format=feed&type=rss","https://www.arista.com/en/support/advisories-notices?format=feed&type=rss"],
"beyondtrust":["https://www.beyondtrust.com/trust-center/security-advisories/feed","https://www.beyondtrust.com/trust-center/security-advisories/rss.xml"],
"hashicorp":["https://discuss.hashicorp.com/c/security/52.rss"],"veeam":["https://www.veeam.com/services/open/kb-rss?type=security"],
"citrix":["https://support.citrix.com/feed/products/all/securitybulletins.rss","https://support.citrix.com/s/rss"],"juniper":["https://supportportal.juniper.net/rss"],
"mikrotik":["https://mikrotik.com/current.rss","https://blog.mikrotik.com/rss/?cat=security"],"ubiquiti":["https://community.ui.com/rss/releases/"],
"barracuda":["https://status.barracuda.com/history.rss"],"crowdstrike":["https://www.crowdstrike.com/en-us/security-advisories/feed"],"trendmicro":["https://success.trendmicro.com/rss"],
"eset":["https://support.eset.com/en/rss/news","https://feeds.esetstatic.com/news"],"acronis":["https://security-advisory.acronis.com/feed.xml","https://security-advisory.acronis.com/rss"],"vmware":["https://support.broadcom.com/rss"],"solarwinds":["https://www.solarwinds.com/trust-center/security-advisories/rss"],"netskope":["https://www.netskope.com/feed"],"rapid7":["https://www.rapid7.com/rss.xml"]}
def f(a):
    k,u=a
    try:
        b=V.get(u)
        try: r=[x for x in V.rss(u) if x[2]]; return k,u,"RSS",len(r),str(max(x[2] for x in r)) if r else "",r[0][:2] if r else ""
        except Exception as e: return k,u,"BODY",len(b),b[:160]
    except Exception as e: return k,u,"ERR",str(e)[:60]
with cf.ThreadPoolExecutor(8) as ex:
    for r in ex.map(f,[(k,u) for k,v in FE.items() for u in v]): print("FEED",r)
KW="check point|sonicwall|f5 |juniper|zyxel|watchguard|citrix|netscaler|cloud software|barracuda|trellix|musarubra|trend micro|crowdstrike|sentinelone|zscaler|okta|cyberark|beyondtrust|ping identity|arista|ubiquiti|tenable|rapid7|qualys|eset|kaspersky|bitdefender|netskope|proofpoint|mimecast|forcepoint|symantec|vmware|broadcom|veeam|acronis|elastic|cloudflare|akamai|netgear|d-link|tp-link|solarwinds|zoho|manageengine|commvault|progress|hashicorp|sophos|delinea|sailpoint|opswat|stormshield|extreme|malwarebytes|gen digital|nortonlifelock|avast|rsa|thales|nozomi|claroty|dragos|armis|hewlett|aruba|mikrotik|rubrik|cohesity|logrhythm|exabeam|securonix|wiz|snyk|github|yubico|entrust|digicert|keyfactor|1password|bitwarden|lastpass|dashlane|keeper|teamviewer|connectwise|n-able|kaseya|sangfor|array networks|a10|radware|hillstone|h3c|huawei|dell|absolute|ivanti|cato|versa|aviatrix|illumio|withsecure|f-secure|g data|avira|threatlocker|heimdal|wallix|fortra|lenovo|axis|genetec|tanium|jamf|onelogin|one identity|quest|splunk|checkmarx|sonar|veracode|invicti|portswigger|imperva|menlo|secomea|cisa".split("|")
s=g("https://services.nvd.nist.gov/rest/json/source/2.0?resultsPerPage=1000"); print("total",s.get("totalResults"))
src=s["sources"]; 
if s["totalResults"]>1000: time.sleep(7); src+=g("https://services.nvd.nist.gov/rest/json/source/2.0?resultsPerPage=1000&startIndex=1000")["sources"]
rx=re.compile(r"\b(?:"+"|".join(re.escape(k.strip()) for k in KW)+r")\b",re.I); hit=[]
for x in src:
    x=x.get("source",x); n=x.get("name","")
    if rx.search(n): hit.append((n,[i for i in x.get("sourceIdentifiers",[]) if "@" in i][:2]))
print("SRC",json.dumps(hit))
now=dt.datetime.now(dt.timezone.utc); a=(now-dt.timedelta(days=118)).strftime("%Y-%m-%dT00:00:00.000"); b=now.strftime("%Y-%m-%dT23:59:59.000")
for n,ids in hit[:75]:
    if not ids: continue
    time.sleep(6.2)
    try:
        j=g(f"https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier={urllib.parse.quote(ids[0])}&pubStartDate={a}&pubEndDate={b}&resultsPerPage=2000&noRejected"); v=[c["cve"] for c in j["vulnerabilities"]]; v.sort(key=lambda c:c["published"],reverse=True)
        print("NVD",n,"|",ids[0],"|",j["totalResults"],v[0]["published"][:10] if v else "", v[0]["descriptions"][0]["value"][:110] if v else "", [r["url"] for r in v[0]["references"]][:1] if v else "",flush=True)
    except Exception as e: print("NVD",n,ids[0],"ERR",str(e)[:80],flush=True)
