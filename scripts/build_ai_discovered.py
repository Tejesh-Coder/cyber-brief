#!/usr/bin/env python3
"""Build assets/ai-discovered.json: CVEs that a public source credits to an AI system.
Securin's public tracker is used only to find candidate CVE ids and evidence links. Titles, products,
scores, weaknesses, dates and credits come from the official CVE records, and exploitation from CISA KEV.
The hourly job runs it with a folder: python3 scripts/build_ai_discovered.py live-out
Run by hand from the repo root without a folder to refresh the published copy in assets/.
The CVE records are read again when the tracker changes or once a day; CISA KEV is read every time."""
import json,re,sys,hashlib,datetime as dt,urllib.request,os
from concurrent.futures import ThreadPoolExecutor
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T="https://raw.githubusercontent.com/securin-public/frontier-ai-cve-tracker/HEAD/"
def get(u):
    for i in range(3):
        try:
            with urllib.request.urlopen(u,timeout=30) as r: return r.read().decode("utf-8")
        except Exception as e:
            if i==2: raise
AI=re.compile(r"claude|anthropic|openai|codex|chatgpt|gpt-|big ?sleep|xbow|aisle|depth ?first|mdash|bugbunny|zeropath|atuin|nebusec|\bAI\b|gemini|aardvark|mythos",re.I)
ORG={"Big Sleep":"Google Big Sleep","MDASH":"Microsoft MDASH","Xuanwu Atuin AI":"Tencent Atuin"}
KIND=[("Memory safety",{119,120,121,122,125,126,127,131,190,191,193,415,416,476,680,787,788,805,822,823,824,825,843,908,457,369,401,617,665,681,704,129,1284,672,763,562,590}),
("Injection and code execution",{20,74,77,78,79,80,88,89,90,91,93,94,95,96,98,113,116,117,134,470,502,611,643,829,917,1321,1336,150,444}),
("Access and login",{200,201,203,208,209,250,255,256,259,266,267,269,270,271,272,273,276,277,280,281,284,285,286,287,288,289,290,294,302,303,304,305,306,307,345,346,347,348,352,354,384,425,441,521,522,532,538,552,601,613,614,639,640,641,653,668,732,862,863,918,922,942,1220,693,697,436,501,359,497}),
("Files and paths",{22,23,24,25,29,35,36,59,61,73,367,377,378,379,426,427,428,434,494}),
("Encryption and certificates",{295,296,297,298,299,310,311,312,319,320,321,322,323,325,326,327,328,329,330,331,335,338,340,757,780,916,1240}),
("Crash or overload",{362,364,400,404,405,407,409,662,667,674,770,772,774,776,789,799,833,835,834,1333,606,920})]
# Flaws the tracker has no evidence for, added from the finder's own announcement. Checked by hand on 30 December 2026.
X="https://xbow.com/labs/advisories"
EXTRA=[("CVE-2024-9143","Google OSS-Fuzz AI","Autonomous","https://security.googleblog.com/2024/11/leveling-up-fuzzing-finding-more.html"),
("CVE-2025-37899","OpenAI","Human+AI","https://sean.heelan.io/2025/05/22/how-i-used-o3-to-find-cve-2025-37899/"),
("CVE-2024-50334","XBOW","Autonomous","https://xbow.com/blog/xbow-scoold-vuln")]+[("CVE-"+i,"XBOW","Autonomous",X) for i in(
"2024-52597 2024-52598 2024-53844 2024-53930 2024-53982 2025-0133 2025-8264 2025-8868 2025-24853 2025-24854 2025-24961 2025-25189 2025-25190 2025-25284 2025-25286 2025-25295 2025-25296 2025-25297 2025-27092 2025-27136 2025-27888 2025-30220 2025-32013 2025-49493 2025-58360").split()]
NAMES={"CVE-2024-53930":("WikiDocs","WikiDocs"),"CVE-2025-8264":("Z-Push","Z-Push")}
def kind(w):
    for n in w:
        for k,s in KIND:
            if n in s: return k
    return "Other"
def tidy(s): return re.sub(r"\s+"," ",str(s or "")).strip()
MAIL=re.compile(r"\s*[(<]?[\w.+-]+@[\w-]+\.[\w.]+[)>]?")
SHORT={"Apache Software Foundation":"Apache","Legion of the Bouncy Castle Inc.":"Bouncy Castle","The Document Foundation":"LibreOffice","Wireshark Foundation":"Wireshark","Joomla! Project":"Joomla","nodejs":"Node.js","rejetto":"Rejetto","jfrog":"JFrog","twigphp":"Symfony","The Libreswan Project":"Libreswan","mastodon":"Mastodon","frrouting":"FRRouting","HP Inc.":"HP"}
def cut(s,n): return s if len(s)<=n else s[:n].rsplit(" ",1)[0]+"…"
def main():
    out_path=os.path.join(sys.argv[1] if len(sys.argv)>1 else os.path.join(ROOT,"assets"),"ai-discovered.json")
    now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0); stamp=now.isoformat().replace("+00:00","Z")
    old=None
    for p in(out_path,os.path.join(ROOT,"assets/ai-discovered.json")):
        try: old=json.load(open(p,encoding="utf-8")); break
        except Exception: pass
    def save(o):
        with open(out_path+".tmp","w",encoding="utf-8") as f: json.dump(o,f,ensure_ascii=False,separators=(",",":")); f.write("\n")
        os.replace(out_path+".tmp",out_path)
    rows=[]; seen_txt=""
    for i in range(1,30):
        try: txt=get(T+f"CVES-part{i}.md")
        except Exception: break
        seen_txt+=txt
        for l in txt.splitlines():
            c=[x.strip() for x in l.strip().strip("|").split(" | ")]
            if l.startswith("| [CVE-") and len(c)==14 and c[7] in("Autonomous","Human+AI"): rows.append(c)
    if len(rows)<300: sys.exit(f"Only {len(rows)} rows found; the tracker layout may have changed. Nothing written.")
    have={re.search(r"CVE-\d{4}-\d+",c[0]).group(0) for c in rows}
    rows+=[[i,"",*NAMES.get(i,("Not stated","")),"","",a,m,f"[Finder's announcement]({u})"] for i,a,m,u in EXTRA if i not in have]
    kev={v["cveID"]:v["dateAdded"] for v in json.loads(get("https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"))["vulnerabilities"]}
    if len(kev)<1000: sys.exit("The CISA list looks incomplete. Nothing written.")
    sig=hashlib.sha256((seen_txt+open(os.path.abspath(__file__),encoding="utf-8").read()).encode()).hexdigest()[:16]
    if old and old.get("sig")==sig and old.get("read") and (now-dt.datetime.fromisoformat(old["read"].replace("Z","+00:00"))).total_seconds()<86400:
        for x in old["items"]: x["x"]=kev.get(x["id"],"")
        old["updated"]=stamp; save(old); print("Tracker unchanged;",len(old["items"]),"entries checked against CISA KEV"); return
    def one(c):
        cid=re.search(r"CVE-\d{4}-\d+",c[0]).group(0); y,n=cid.split("-")[1:]
        d=json.loads(get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{n[:-3] or 0}xxx/{cid}.json"))
        if d["cveMetadata"].get("state")!="PUBLISHED": return None
        a=d["containers"]["cna"]; boxes=[a]+d["containers"].get("adp",[])
        score=None
        for b in boxes:
            for m in b.get("metrics",[]):
                for k in("cvssV4_0","cvssV3_1","cvssV3_0"):
                    if k in m and m[k].get("baseScore") is not None and score is None: score=m[k]["baseScore"]
        cw=[int(x) for b in boxes for p in b.get("problemTypes",[]) for q in p.get("descriptions",[]) for x in re.findall(r"CWE-(\d+)",str(q.get("cweId") or "")+" "+str(q.get("description") or ""))]
        af=(a.get("affected") or [{}])[0]; na=lambda s: "" if tidy(s).lower() in("n/a","unknown","unspecified","") else tidy(s)
        desc=next((tidy(x.get("value")) for x in a.get("descriptions",[]) if x.get("lang","").startswith("en")),"")
        title=tidy(a.get("title")) or desc
        cred=[tidy(MAIL.sub("",x.get("value"))) for x in a.get("credits") or [] if AI.search(x.get("value") or "")]
        m=re.search(r"\[(.+?)\]\((https://[^)\s]+)\)",c[8]); 
        if not m: return None
        rec=m.group(1)=="CVE record"
        if rec and not cred: return None      # the official record no longer names an AI system
        who=[ORG.get(x,x) for x in c[6].split(" + ") if x!="Calif"] or ["Calif"]
        return {"id":cid,"d":(a.get("datePublic") or d["cveMetadata"].get("datePublished") or "")[:10],"v":SHORT.get(na(af.get("vendor")),na(af.get("vendor"))) or tidy(c[2]).replace("_"," "),"p":na(af.get("product")) or tidy(c[3]),"t":cut(title,170),"s":score,"k":kind(cw),"w":f"CWE-{cw[0]}" if cw else "","ai":who,"m":"ai" if c[7]=="Autonomous" else "team","c":cut("; ".join(cred),200),"e":m.group(1),"u":m.group(2),"x":kev.get(cid,"")}
    def safe(c):
        try: return one(c)
        except Exception as e: print("Skipped",c[0][:20],e); return None
    with ThreadPoolExecutor(12) as ex: L=[x for x in ex.map(safe,rows) if x]
    seen={}; [seen.setdefault(x["id"],x) for x in L]
    L=sorted(seen.values(),key=lambda x:(x["d"],x["id"]),reverse=True)
    if old and len(L)<.8*len(old["items"]): sys.exit(f"Only {len(L)} entries, down from {len(old['items'])}. Previous list kept.")
    up=re.search(r"Last updated: (\d{4}-\d\d-\d\d)",get(T+"README.md"))
    out={"schema":1,"updated":stamp,"read":stamp,"sig":sig,"trackerDate":up.group(1) if up else "","items":L}
    save(out)
    print(len(L),"entries;",sum(x["e"]=="CVE record" for x in L),"confirmed in the CVE record;",sum(bool(x["x"]) for x in L),"in CISA KEV")
if __name__=="__main__": main()
