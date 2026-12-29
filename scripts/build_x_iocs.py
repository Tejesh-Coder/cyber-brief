#!/usr/bin/env python3
"""Build OUT/x-iocs.json: indicators that security researchers posted on X in the last 7 days.
X itself is not read. Source: TweetFeed (github.com/0xDanielLopez/TweetFeed), public domain (CC0),
which collects them and links every one to the original post. They are community reports, not verified.
Researchers also post the names of victims (hacked but legitimate sites), so a website is listed only when there is a
separate sign that it is hostile, and never when it is a well-known, government or leak site. See hostile().
Usage: python3 scripts/build_x_iocs.py OUT"""
import csv, datetime as dt, io, ipaddress, json, os, re, sys, urllib.parse, urllib.request, zipfile
OUT=sys.argv[1] if len(sys.argv)>1 else "live-out"
BASE="https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/"
UA="CyberAIThreatDailyNews-feedreader/1.0 (+https://cyberaithreatdailynews.news)"
NOW=dt.datetime.now(dt.timezone.utc); SINCE=(NOW-dt.timedelta(days=7)).date().isoformat(); MAX=60_000_000
CAP={"ipv4":500,"domain":600,"url":600,"sha256":400,"md5":200}; PER_USER=250
DOM=re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$",re.I)
POST=re.compile(r"^https://(?:x|twitter)\.com/([A-Za-z0-9_]{1,15})/status/(\d{5,25})/?$")
# whole sites that are often abused but are not malicious themselves
GOOD=re.compile(r"^(?:www\.)?(?:x|twitter|t|github|gitlab|google|youtube|microsoft|live|office|apple|amazon|amazonaws|cloudflare|facebook|instagram|linkedin|telegram|discord|dropbox|paypal|virustotal|urlscan|any|bit|tinyurl|pastebin|wikipedia|mediafire|mega)\.(?:com|org|net|io|co|ly|run|nz|me)$",re.I)
# links that could carry a victim's address, a bot token or a login
PRIVATE=re.compile(r"@|%40|/bot\d{6,}|[?&#](?:e|email|mail|user|login|token|key|pass\w*)=",re.I)
# shared hosting where one subdomain can be hostile although the service itself is popular
HOSTS=re.compile(r"\.(?:workers\.dev|pages\.dev|r2\.dev|trycloudflare\.com|duckdns\.org|sslip\.io|nip\.io|zrok\.io|web\.app|firebaseapp\.com|netlify\.app|vercel\.app|github\.io|gitlab\.io|ngrok\.io|ngrok-free\.(?:app|dev)|pinggy\.(?:link|click)|blogspot\.com|weebly\.com|wixsite\.com|azurewebsites\.net|windows\.net|onrender\.com|serveo\.net|loca\.lt|ddns\.net|hopto\.org|zapto\.org)$",re.I)
ABUSED=re.compile(r"\.(?:top|xyz|click|link|icu|buzz|rest|cfd|sbs|lol|quest|work|gq|tk|ml|cf|ga|cyou|bond|monster|wtf|ink|vip|pw|su|lat)$",re.I)
NEVER=re.compile(r"\.(?:onion|zip|mov|gov|mil|edu|int)$|\.(?:gov|gob|gouv|govt|go|mil|edu|ac)\.[a-z]{2}$|(?:^|\.)ransom[a-z-]*\.[a-z]+$",re.I)
HOSTILE_TAG=re.compile(r"phish|scam|malware|stealer|\brat\b|\w+rat\b|loader|botnet|\bc2\b|\bc&c\b|cobalt|ransom|trojan|backdoor|clickfix|fakecaptcha|opendir|skimm|magecart|smishing|kit",re.I)
VICTIM_POSTERS={"scott_helme"}  # mostly reports sites that were compromised
def base(h):
    p=h.lower().split("."); return ".".join(p[-3:] if len(p)>2 and len(p[-1])==2 and p[-2] in("com","co","org","net","or","ne","biz","web","nom","id") else p[-2:])
def fetch(u):
    with urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":UA}),timeout=90) as r: return r.read(MAX)
def known_sites():
    """The million most visited sites. Needed to keep victims out, so the run stops without it."""
    z=zipfile.ZipFile(io.BytesIO(fetch("https://tranco-list.eu/top-1m.csv.zip"))); out=set()
    for l in io.TextIOWrapper(z.open(z.namelist()[0]),"utf-8"): out.add(base(l.strip().split(",")[-1]))
    if len(out)<200_000: raise ValueError("list of known sites is incomplete")
    return out
def backed():
    """Domains TweetFeed marks as newly registered or reported by several sources."""
    out=set()
    for f in("nrd-domains.txt","domains-corroborated.txt"):
        try: out|={l.strip().lower() for l in fetch("https://api.tweetfeed.live/v1/blocklist/"+f).decode("utf-8","replace").splitlines() if l.strip() and l[0]!="#"}
        except Exception as e: print("skip",f,type(e).__name__,e)
    return out
def hostile(h,tags,known,back):
    h=h.lower().rstrip(".")
    if NEVER.search(h): return False
    if HOSTS.search(h): return True
    if base(h) in known: return False
    if h in back or base(h) in back or ABUSED.search(h): return True
    # a tag alone is not enough for country or .org names: small hacked businesses are often tagged too
    if re.search(r"\.org$|\.(?!cc$|co$|io$|me$|tv$|ws$|is$|to$)[a-z]{2}$",h): return False
    return bool(HOSTILE_TAG.search(tags))
def get(name):
    with urllib.request.urlopen(urllib.request.Request(BASE+name,headers={"User-Agent":UA}),timeout=60) as r: b=r.read(MAX+1)
    if len(b)>MAX: raise ValueError("too large")
    return b.decode("utf-8","replace")
def check(t,v):
    """Return (type, value) when the value is a usable indicator of its stated type."""
    v=v.strip(); t=t.strip().lower()
    if not v or len(v)>300 or re.search(r"[\s<>\"'`\x00-\x1f]",v): return None
    if t=="ip":
        try: a=ipaddress.ip_address(v)
        except ValueError: return None
        return ("ipv4",str(a)) if a.version==4 and a.is_global else None
    if t=="domain": return ("domain",v.lower()) if DOM.match(v) and not GOOD.match(v) else None
    if t in("sha256","md5"): return (t,v.lower()) if re.fullmatch(r"[0-9a-fA-F]{%d}"%(64 if t=="sha256" else 32),v) else None
    if t=="url":
        try: u=urllib.parse.urlsplit(v); h=u.hostname or ""
        except ValueError: return None
        if u.scheme not in("http","https") or u.username or PRIVATE.search(v) or not h: return None
        if GOOD.match(h) and u.path in("","/"): return None
        return ("url",v)
    return None
def main():
    rows=[];seen=set()
    for f in("today.csv","week.csv"):
        try: rows+=list(csv.reader(io.StringIO(get(f))))
        except Exception as e: print("skip",f,type(e).__name__,e)
    known=known_sites(); back=backed(); print(len(known),"known sites,",len(back),"backed domains")
    good=[];held=0
    for r in rows:
        if len(r)<6: continue
        when,_,t,v,tags,post=(x.strip() for x in r[:6]); m=POST.match(post); c=check(t,v)
        if not m or not c or not re.match(r"\d{4}-\d{2}-\d{2}",when) or not SINCE<=when[:10]<=NOW.date().isoformat() or c in seen: continue
        if m.group(1).lower() in VICTIM_POSTERS: held+=1; continue
        if c[0] in("domain","url"):
            h=c[1] if c[0]=="domain" else urllib.parse.urlsplit(c[1]).hostname
            if not re.fullmatch(r"[\d.]+",h) and not hostile(h,tags,known,back): held+=1; continue
        seen.add(c); good.append((when,c,m,tags))
    good.sort(key=lambda g:g[0],reverse=True); n={};who={};items=[]
    for when,(t,v),m,tags in good:
        u=m.group(1)
        if n.get(t,0)>=CAP[t] or who.get(u.lower(),0)>=PER_USER: continue
        n[t]=n.get(t,0)+1; who[u.lower()]=who.get(u.lower(),0)+1
        label=", ".join(dict.fromkeys(x.lstrip("#")[:30] for x in re.split(r"[\s,]+",tags) if re.fullmatch(r"#?[\w.-]{2,30}",x)))[:80]
        items.append({"v":v,"type":t,"malware":label,"source":"@"+u,"url":f"https://x.com/{u}/status/{m.group(2)}","date":when[:10],"x":True})
    if not items: sys.exit("no indicators read; keeping the previous file")
    out={"updated":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"newest":good[0][0],"note":"Indicators posted on X by security researchers in the last 7 days, collected by TweetFeed (public domain). Community reports, not verified; do not block on these alone.","count":len(items),"items":items}
    p=os.path.join(OUT,"x-iocs.json"); json.dump(out,open(p+".tmp","w",encoding="utf-8"),ensure_ascii=False,indent=0); os.replace(p+".tmp",p)
    print(len(items),"indicators from X,",len(who),"accounts, newest",good[0][0],n,"of",len(good),"accepted,",held,"held back as possible victims or known sites,",len(rows),"rows")
if __name__=="__main__": main()
