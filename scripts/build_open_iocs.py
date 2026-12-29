"""Writes OUT/open-iocs.json: indicators from lists that may be reused, commercially too:
SSL Blacklist and Feodo Tracker by abuse.ch (CC0) and Botvrij.eu (free for private and commercial use, not for resale).
Each is read once a day. Well-known sites are removed."""
import csv, datetime as dt, io, ipaddress, json, os, re, sys
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L, build_x_iocs as X
P=os.path.join(L.OUT,"open-iocs.json"); DATE=re.compile(r"\d{4}-\d\d-\d\d"); SINCE=(L.TODAY-dt.timedelta(days=180)).isoformat()
def ip(v):
    try: a=ipaddress.ip_address(v.strip()); return str(a) if a.is_global else ""
    except ValueError: return ""
def sslbl():
    out=[]
    for r in csv.reader(l for l in L.get("https://sslbl.abuse.ch/blacklist/sslblacklist.csv",wait=60).decode().splitlines() if not l.startswith("#")):
        if len(r)>=3 and re.fullmatch(r"[0-9a-f]{40}",r[1]) and r[0][:10]>=SINCE: out.append({"v":r[1],"type":"sha1","malware":L.clean(re.sub(r" ?C&C$","",r[2]),60),"source":"SSL Blacklist (certificate)","url":"https://sslbl.abuse.ch/ssl-certificates/sha1/"+r[1]+"/","date":r[0][:10]})
    return out[:300]
def feodo():
    return [{"v":i,"type":"ipv4","malware":L.clean(r.get("malware"),60),"source":"Feodo Tracker","url":"https://feodotracker.abuse.ch/browse/host/"+i+"/","date":str(r.get("last_online") or r.get("first_seen") or "")[:10]} for r in json.loads(L.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json",wait=60) or b"[]") if (i:=ip(r.get("ip_address","")))][:200]
def botvrij():
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}; first={x["v"]:x["date"] for x in old.get("items",[])}  # the list has no dates: use the day we first saw it
    known=X.known_sites(); out=[]
    for name,t in(("ioclist.ip-dst","ipv4"),("ioclist.domain","domain"),("ioclist.sha256","sha256")):
        try: lines=L.get("https://www.botvrij.eu/data/"+name,wait=60).decode("utf-8","replace").splitlines()
        except Exception as e: print("skip",name,type(e).__name__,str(e)[:100]); continue
        n=0; print(name,len(lines),lines[7:9])
        for l in lines:
            v,_,note=l.partition("#"); v=v.strip().lower()
            if not v: continue
            if t=="ipv4": v=ip(v)
            elif t=="domain" and (not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}",v) or X.base(v) in known or X.NEVER.search(v)): continue
            elif t=="sha256" and not re.fullmatch(r"[0-9a-f]{64}",v): continue
            if not v: continue
            d=first.get(v,L.TODAY.isoformat()); m=re.sub(r"\s*\(\d+\)\s*$","",re.sub(r"^\s*\S+\s*-\s*","",note))
            out.append({"v":v,"type":t,"malware":L.clean(m,70).strip(" -"),"source":"Botvrij.eu","url":"https://www.botvrij.eu/","date":d}); n+=1
            if n>=250: break
    return out
def main():
    old=json.load(open(P,encoding="utf-8")) if os.path.exists(P) else {}
    if "--discover" not in sys.argv and old.get("updated") and (L.NOW-dt.datetime.fromisoformat(old["updated"].replace("Z","+00:00"))).total_seconds()<72000: print("open lists are less than a day old"); return
    items=[]; S={"SSL Blacklist (certificate)":sslbl,"Feodo Tracker":feodo,"Botvrij.eu":botvrij}; ok=0
    for n,f in S.items():
        try: g=f(); ok+=1; print(n,len(g))
        except Exception as e: g=[x for x in old.get("items",[]) if x["source"]==n]; print("skip",n,type(e).__name__,str(e)[:160])
        items+=g
    if not ok: raise SystemExit("nothing read")
    items=sorted({x["v"]:x for x in items}.values(),key=lambda x:x["date"],reverse=True); json.dump({"schema":1,"updated":L.NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"items":items},open(P,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":")); print(len(items),"open indicators")
if __name__=="__main__": main()
