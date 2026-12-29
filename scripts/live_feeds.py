"""Hourly live collector. Reads public feeds of official, vendor and news sources, and the listing pages of
official sources that have no feed, then writes OUT/live-feed.json. X accounts are not read. Copies title, date and link; every item is marked automatic.
A source that fails keeps its previous items. Sites that refuse automated readers are left alone. Runs in GitHub Actions; output goes to the live-data branch."""
import concurrent.futures as cf, datetime as dt, email.utils, hashlib, html, json, os, re, sys, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
ROOT=os.path.join(os.path.dirname(os.path.abspath(__file__)),"..")
OUT=sys.argv[1] if len(sys.argv)>1 else "live-out"
DISCOVER="--discover" in sys.argv
NOW=dt.datetime.now(dt.timezone.utc); TODAY=NOW.date(); OLDEST=TODAY-dt.timedelta(days=14)
UA="CyberAIThreatDailyNews-feedreader/1.0 (+https://cyberaithreatdailynews.news)"
MAX=5_000_000
# source id -> candidate feed addresses, first working one wins
FEEDS=json.load(open(os.path.join(ROOT,"scripts/live_feeds.json"),encoding="utf-8"))
CYBER=re.compile(r"cyber|vulnerab|malware|ransom|phish|\bCVE-|exploit|security (update|advisor|flaw|bulletin|alert|incident)|patch|backdoor|botnet|breach|threat|hack|zero-day|vulnérab|sicherheitsl|schwachstelle|kwetsba|sårbar|haavoittuv|vulnerabilidad|podatno",re.I)
def get(u,headers=None,wait=25):
    if not u.startswith("https://"): raise ValueError("not https")
    r=urllib.request.Request(u,headers={"User-Agent":UA,"Accept":"application/rss+xml, application/atom+xml, application/xml, text/xml, application/json, text/html;q=0.8, */*;q=0.5",**(headers or {})})
    with urllib.request.urlopen(r,timeout=wait) as x:
        b=x.read(MAX+1)
    if len(b)>MAX: raise ValueError("too large")
    return b
def clean(s,n):
    s=html.unescape(re.sub(r"<[^>]+>"," ",html.unescape(s or "")))
    s=re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"," ",s); s=re.sub(r"\s+"," ",s).strip()
    return s if len(s)<=n else s[:n-1].rstrip()+"…"
def day(s):
    s=(s or "").strip()
    try: return email.utils.parsedate_to_datetime(s).date()
    except Exception: pass
    m=re.match(r"(\d{4})-(\d{2})-(\d{2})",s)
    try: return dt.date(*map(int,m.groups())) if m else None
    except ValueError: return None
site=lambda h:".".join((h or "").lower().split(".")[-3:] if re.search(r"\.(gov|govt|gob|gouv|co|com|or|go|org|ac|admin|gc|bund)\.[a-z]{2}$",(h or "").lower()) else (h or "").lower().split(".")[-2:])
def parse(b):
    if re.search(rb"<!(DOCTYPE|ENTITY)",b[:4000],re.I) or b"<!ENTITY" in b: raise ValueError("DTD refused")
    root=ET.fromstring(b.strip()); out=[]; loc=lambda e:e.tag.rsplit("}",1)[-1].lower()
    for it in root.iter():
        if loc(it) not in ("item","entry"): continue
        f={}
        for c in it:
            k=loc(c)
            if k=="link":
                h=c.get("href") or (c.text or "").strip()
                if h and (c.get("rel") in (None,"alternate")): f.setdefault("link",h)
            elif (c.text or "").strip(): f.setdefault(k,c.text)
        out.append((f.get("title"),f.get("link") or f.get("guid") or f.get("id"),f.get("pubdate") or f.get("published") or f.get("date") or f.get("issued") or f.get("updated")," ".join(f.get(k) or "" for k in("description","summary","content"))))
    return out
def topics(t,default=True):
    t=t.lower(); r=[k for k,p in {"ransomware":"ransom","phishing":"phish","malware":"malware|botnet|trojan|backdoor","ai":r"\bai\b|\bllm","exploitation":"actively exploit|exploited in the wild|known exploited","breach":"data breach|leak","cloud":"cloud|aws|azure","vulnerabilities":"vulnerab|cve-|patch|security update|flaw|advisor"}.items() if re.search(p,t)]
    return r or (["vulnerabilities"] if default else [])
def record(sid,src,title,link,d,extra,**kw):
    c=sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}",(title+" "+extra).upper())))[:12]
    return {"id":kw.pop("id",f"auto-{sid}-{hashlib.sha256(link.encode()).hexdigest()[:12]}"),"date":d.isoformat(),"source":sid,"kind":kw.pop("kind",{"official":"advisory","news":"news"}.get(src["kind"],"vendor")),"title":title,"url":link,"topics":kw.pop("topics",topics(title,src["kind"]!="news")),"region":src["region"],"sector":"","severity":kw.pop("severity",""),"summary":kw.pop("summary","Collected automatically from the publisher's public feed. Not reviewed by the editor."),"cves":c,"auto":True}
def from_feed(sid,src,url):
    base={site(urllib.parse.urlsplit(url).hostname),site(urllib.parse.urlsplit(src["url"]).hostname),*FEEDS.get(sid,{}).get("hosts",[])}
    strict=FEEDS.get(sid,{}).get("filter",False); items=parse(get(url,wait=FEEDS.get(sid,{}).get("timeout",25))); out=[]
    if not items: raise ValueError("no items")
    for t,l,when,desc in items:
        t=clean(t,220); l=urllib.parse.urljoin(url,(l or "").strip()); d=day(when)
        if l.startswith("http://"): l="https://"+l[7:]
        p=urllib.parse.urlsplit(l)
        if not t or not d or not(OLDEST<=d<=TODAY) or p.scheme!="https" or site(p.hostname) not in base: continue
        if strict and not CYBER.search(t+" "+clean(desc,600)): continue
        if len(t)<8: continue  # section pages, not items
        if FEEDS.get(sid,{}).get("describe") and clean(desc,300):  # the title is only a number
            t=clean(t+": "+re.split(r"(?<=[a-z0-9)])\. ",re.sub(r"^(?:(?:Published|Last updated|Description|Severity|Notes)\b:?\s*(?:\d{4}-\d\d-\d\d)?\s*)+","",clean(desc,300)))[0],200)
        out.append(record(sid,src,t,l,d,clean(desc,3000)))
    out.sort(key=lambda r:r["date"],reverse=True); return out[:FEEDS.get(sid,{}).get("max",12 if src["kind"]=="news" else 25)]
# Words the editor keeps out of automatic headlines, stored as short hashes.
SKIP_WORDS={"3e808ece8227f5d4"}
kept_out=lambda t:any(hashlib.sha256(w.encode()).hexdigest()[:16] in SKIP_WORDS for w in re.findall(r"[a-z0-9]+",t.lower()))
PAGES={}
def from_page(sid,src,url,prev):
    """Sources without a feed: remember the links on the listing page and report the ones that appear later."""
    conf=FEEDS.get(sid,{}); want=re.compile(conf["match"]) if conf.get("match") else CYBER
    base={site(urllib.parse.urlsplit(url).hostname),site(urllib.parse.urlsplit(src["url"]).hostname)}; found={}
    body=re.sub(r"(?is)<(script|style|nav|footer)\b.*?</\1>"," ",get(url,wait=conf.get("timeout",25)).decode("utf-8","replace"))
    for h,t in re.findall(r"""(?is)<a\b[^>]*?href=["']([^"'#]+)["'][^>]*>(.*?)</a>""",body):
        t=clean(t,220); l=urllib.parse.urljoin(url,html.unescape(h).strip())
        if l.startswith("http://"): l="https://"+l[7:]
        p=urllib.parse.urlsplit(l)
        if p.scheme=="https" and site(p.hostname) in base and len(t)>=(8 if conf.get("match") else 22) and want.search(t): found.setdefault(l,t)
    if len(found)<conf.get("min",3): raise ValueError(f"only {len(found)} advisory links on the page")
    known=(prev.get("pages") or {}).get(sid); seen=dict(known or {}); out=[]
    for l,t in found.items():
        k=hashlib.sha256(l.encode()).hexdigest()[:12]
        if k in seen: continue
        seen[k]=TODAY.isoformat()
        if known is not None: out.append(record(sid,src,t,l,TODAY,"",summary="New on the publisher's page. The date is when we first saw it. Not reviewed by the editor."))
    PAGES[sid]=dict(sorted(seen.items(),key=lambda x:x[1])[-600:])
    ids={x["id"] for x in out}
    return out[:15]+[x for x in prev.get("records",[]) if x["source"]==sid and x["date"]>=OLDEST.isoformat() and x["id"] not in ids]
KEV_LINK_SKIP=re.compile(r"^https://(www\.)?(cisa\.gov|nvd\.nist\.gov)/",re.I)
def vendor_file(j):
    """Confirmed exploited flaws by vendor for the last 12 months, from the CISA KEV catalog."""
    start=(TODAY-dt.timedelta(days=365)).isoformat(); items=[]
    for v in j["vulnerabilities"]:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}",v.get("cveID","")) or not day(v.get("dateAdded")) or v["dateAdded"]<start: continue
        links=[u for u in re.findall(r"https://[^\s;,]+",v.get("notes") or "") if not KEV_LINK_SKIP.match(u)]
        items.append({"cve":v["cveID"],"vendor":clean(v["vendorProject"],60),"product":clean(v["product"],120),"title":clean(v["vulnerabilityName"],220),"added":v["dateAdded"],"due":v.get("dueDate") or "","ransomware":v.get("knownRansomwareCampaignUse")=="Known","desc":clean(v.get("shortDescription"),500),"link":links[0] if links else ""})
    items.sort(key=lambda x:(x["added"],x["cve"]),reverse=True)
    os.makedirs(OUT,exist_ok=True)
    json.dump({"schema":1,"updated":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"catalog":str(j.get("catalogVersion","")),"vendors":sorted({clean(v["vendorProject"],60) for v in j["vulnerabilities"]}),"items":items},open(os.path.join(OUT,"vendor-attacks.json"),"w",encoding="utf-8"),ensure_ascii=False,indent=0)
def kev(sid,src):
    j=json.loads(get("https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"))
    vendor_file(j)
    return [record(sid,src,clean(v["vulnerabilityName"],220),"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+v["cveID"],day(v["dateAdded"]),v["cveID"],id=v["cveID"],kind="kev",severity="known exploited",topics=["exploitation","vulnerabilities"],summary=clean(v.get("shortDescription"),500)) for v in j["vulnerabilities"] if re.fullmatch(r"CVE-\d{4}-\d{4,7}",v["cveID"]) and TODAY-dt.timedelta(days=30)<=day(v["dateAdded"])<=TODAY]
def ghsa(sid,src):
    h={"Accept":"application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"): h["Authorization"]="Bearer "+os.environ["GITHUB_TOKEN"]
    j=json.loads(get("https://api.github.com/advisories?type=reviewed&severity=critical&sort=published&direction=desc&per_page=30",h))
    return [record(sid,src,clean(a["summary"],220),a["html_url"],day(a["published_at"]),a.get("cve_id") or "",id=a["ghsa_id"],kind="advisory",severity="critical",summary="Critical open-source package advisory. Collected automatically; not evidence of exploitation.") for a in j if not a.get("withdrawn_at") and OLDEST<=day(a["published_at"])<=TODAY and a["html_url"].startswith("https://github.com/advisories/")]
def nvd(sid,src):
    a=NOW-dt.timedelta(days=3); q=urllib.parse.urlencode({"pubStartDate":a.strftime("%Y-%m-%dT%H:%M:%S.000"),"pubEndDate":NOW.strftime("%Y-%m-%dT%H:%M:%S.000"),"cvssV3Severity":"CRITICAL","resultsPerPage":200})
    j=json.loads(get("https://services.nvd.nist.gov/rest/json/cves/2.0?"+q)); out=[]
    if "vulnerabilities" not in j: raise ValueError("no CVE list")
    for v in j["vulnerabilities"]:
        c=v["cve"]; t=next((x["value"] for x in c.get("descriptions",[]) if x.get("lang")=="en"),""); d=day(c.get("published"))
        if t and d and OLDEST<=d<=TODAY and re.fullmatch(r"CVE-\d{4}-\d{4,7}",c["id"]): out.append(record(sid,src,c["id"]+": "+clean(t,180),"https://nvd.nist.gov/vuln/detail/"+c["id"],d,c["id"],id="nvd-"+c["id"],severity="critical",topics=["vulnerabilities"],summary="Rated critical in NVD. Not evidence of exploitation. Collected automatically."))
    out.sort(key=lambda r:(r["date"],r["id"]),reverse=True); return out[:20]
SPECIAL={"cisa-kev":kev,"github-advisory":ghsa,"nvd":nvd}
def discover(src):
    b=get(src["url"]).decode("utf-8","replace"); out=[]
    for m in re.findall(r"<link\b[^>]*>",b,re.I):
        if re.search(r"application/(rss|atom)\+xml",m,re.I):
            h=re.search(r'href=["\']([^"\']+)',m,re.I)
            if h: out.append(urllib.parse.urljoin(src["url"],html.unescape(h.group(1))))
    out+=[urllib.parse.urljoin(src["url"],html.unescape(x)) for x in re.findall(r'href=["\']([^"\']*(?:rss|/feed|atom\.xml|\.rdf)[^"\']*)',b,re.I)]
    return list(dict.fromkeys(u for u in out if u.startswith("https://")))[:6]
def run(sid,src,prev):
    if sid in SPECIAL:
        try: return sid,SPECIAL[sid](sid,src),{"ok":True}
        except Exception as e: return sid,None,{"ok":False,"error":f"{type(e).__name__}: {e}"[:160]}
    urls=list(FEEDS.get(sid,{}).get("urls",[])); errs=[]
    if DISCOVER:
        try: urls+=discover(src)
        except Exception as e: errs.append(f"home {type(e).__name__}: {e}"[:120])
    for u in dict.fromkeys(urls):
        try: return sid,from_feed(sid,src,u),{"ok":True,"feed":u}
        except Exception as e: errs.append(f"{u} {type(e).__name__}: {e}"[:200])
    for u in FEEDS.get(sid,{}).get("pages",[]):
        try: return sid,from_page(sid,src,u,prev),{"ok":True,"page":u}
        except Exception as e: errs.append(f"{u} {type(e).__name__}: {e}"[:200])
    return sid,None,{"ok":False,"error":" ; ".join(errs)[:900] or "no public feed known"}
def main():
    S={s["id"]:s for s in json.load(open(os.path.join(ROOT,"daily-source-watch.json"),encoding="utf-8"))["sources"] if s["kind"] in("official","vendor","news")}
    todo=S if DISCOVER else {k:v for k,v in S.items() if k in FEEDS or k in SPECIAL}
    prev={}
    try: prev=json.load(open(os.path.join(OUT,"live-feed.json"),encoding="utf-8"))
    except Exception: pass
    recs=[]; st={}
    with cf.ThreadPoolExecutor(12) as ex:
        for sid,r,s in ex.map(lambda kv:run(*kv,prev),todo.items()):
            st[sid]=s
            if r is None: r=[x for x in prev.get("records",[]) if x["source"]==sid and x["date"]>=OLDEST.isoformat()]
            s["items"]=len(r); recs+=r
    seen=set(); recs=[r for r in recs if not(r["id"] in seen or seen.add(r["id"])) and not kept_out(r["title"]+" "+r["summary"])]
    recs.sort(key=lambda r:(r["date"],r["id"]),reverse=True)
    ok=sorted(k for k,v in st.items() if v["ok"])
    if not ok: sys.exit("every feed failed; keeping the previous file")
    os.makedirs(OUT,exist_ok=True)
    json.dump({"schema":1,"generatedAt":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"note":"Automatic, not reviewed. Official, vendor and news sources.","read":ok,"failed":sorted(k for k in st if k not in ok),"status":st,"pages":{**(prev.get("pages") or {}),**PAGES},"records":recs},open(os.path.join(OUT,"live-feed.json"),"w",encoding="utf-8"),ensure_ascii=False,indent=1)
    print(len(ok),"of",len(st),"feeds read,",len(recs),"items")
if __name__=="__main__": main()
