"""Reads public model data from Hugging Face and project data from GitHub, writes OUT/ai-models.json.
Reports only what those services publish. There is no approval status, because no such worldwide register exists."""
import concurrent.futures as cf, json, os, re, sys, urllib.parse
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
OUT=L.OUT; NOW=L.NOW; L.MAX=60_000_000
HF="https://huggingface.co/api/models"
GH={"Accept":"application/vnd.github+json",**({"Authorization":"Bearer "+os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {})}
TASKS=[("chat","text-generation"),("vision","image-text-to-text"),("vision","any-to-any"),("embed","feature-extraction"),("embed","sentence-similarity"),("rerank","text-ranking"),("speech","automatic-speech-recognition"),("voice","text-to-speech"),("image","text-to-image"),("image","image-to-image"),("video","text-to-video"),("video","image-to-video"),("translate","translation"),("summary","summarization"),("classify","text-classification"),("classify","token-classification"),("qa","question-answering")]
FIELDS=["downloads","downloadsAllTime","likes","gated","tags","lastModified","createdAt","author","pipeline_tag","safetensors","disabled"]
CODE=re.compile(r"(?:^|[-_/.])(code|coder|codestral|starcoder|codellama|devstral|codegen|codegemma)(?:$|[-_.\d])",re.I)
SAFE=re.compile(r"guard|shield|prompt-?injection|moderation|toxic|jailbreak",re.I)
UNF=re.compile(r"uncensored|abliterat|heretic|\bunfiltered\b|jailbroken|decensored",re.I)
OPEN={"apache-2.0","mit","bsd-3-clause","bsd-2-clause","bsd","isc","cc0-1.0","unlicense","cc-by-4.0","cc-by-sa-4.0","mpl-2.0","artistic-2.0","postgresql","openmdw","openmdw-1.0","openmdw-1.1"}
def lic(tags):
    l=next((t[8:] for t in tags if t.startswith("license:")),"")
    if not l: return "", "none"
    if re.search(r"(^|-)nc(-|$)|non-?commercial|research",l): return l,"noncommercial"
    if l in OPEN: return l,"open"
    if l.startswith(("gpl","agpl","lgpl")): return l,"open"
    return l,"custom"
def models(task):
    cat,tag=task
    u=HF+"?"+urllib.parse.urlencode([("pipeline_tag",tag),("sort","downloads"),("direction","-1"),("limit","1000")]+[("expand[]",f) for f in FIELDS])
    j=json.loads(L.get(u)); out=[]
    for m in j:
        i=m.get("id") or m.get("modelId") or ""
        if not re.fullmatch(r"[\w.\-]+(/[\w.\-]+)?",i) or m.get("disabled"): continue
        tags=m.get("tags") or []; l,k=lic(tags); st=m.get("safetensors") or {}
        c="rerank" if cat=="classify" and re.search(r"rerank",i,re.I) else "code" if cat=="chat" and CODE.search(i) else "safety" if cat in("chat","classify") and SAFE.search(i) else cat
        out.append({"id":i,"cat":c,"task":tag,"by":m.get("author") or i.split("/")[0],"d30":int(m.get("downloads") or 0),"all":int(m.get("downloadsAllTime") or 0),"likes":int(m.get("likes") or 0),"license":l,"lk":k,"gated":bool(m.get("gated")),"updated":(m.get("lastModified") or "")[:10],"created":(m.get("createdAt") or "")[:10],"params":int(st.get("total") or 0),"safe":"safetensors" in tags,"gguf":"gguf" in tags,"code":"custom_code" in tags,"unfiltered":bool(UNF.search(i+" "+" ".join(tags)))})
    return tag,out
def scan(m):
    try:
        s=(json.loads(L.get(f"{HF}/{m['id']}?securityStatus=true")).get("securityRepoStatus") or {})
        bad=s.get("filesWithIssues") or []; lv={str(b.get("level","")).lower() for b in bad if isinstance(b,dict)}
        m["scan"]="unsafe" if "unsafe" in lv else "caution" if lv&{"suspicious","caution"} else "clean" if s.get("scansDone") else "pending"
    except Exception: m["scan"]="unknown"
def repos():
    seen={}
    for q in ("topic:llm","topic:ai-agents","topic:mcp","topic:rag","topic:generative-ai","topic:llmops"):
        try: j=json.loads(L.get("https://api.github.com/search/repositories?"+urllib.parse.urlencode({"q":q+" stars:>5000 archived:false","sort":"stars","order":"desc","per_page":50}),GH))
        except Exception as e: print(q,e); continue
        for r in j.get("items",[]): seen.setdefault(r["full_name"],{"name":r["full_name"],"url":r["html_url"],"desc":L.clean(r.get("description"),180),"stars":r["stargazers_count"],"forks":r["forks_count"],"license":(r.get("license") or {}).get("spdx_id") or "","pushed":(r.get("pushed_at") or "")[:10],"created":(r.get("created_at") or "")[:10],"topics":(r.get("topics") or [])[:12]})
    out=sorted(seen.values(),key=lambda r:-r["stars"])[:80]
    def score(r):
        try: r["score"]=json.loads(L.get("https://api.securityscorecards.dev/projects/github.com/"+r["name"])).get("score")
        except Exception: r["score"]=None
    with cf.ThreadPoolExecutor(6) as ex: list(ex.map(score,out))
    return out
def main():
    p=os.path.join(OUT,"ai-models.json"); errs={}; allm={}
    with cf.ThreadPoolExecutor(4) as ex:
        futs={ex.submit(models,t):t for t in TASKS}
        for f in cf.as_completed(futs):
            try:
                for m in f.result()[1]: allm.setdefault(m["id"],m)
            except Exception as e: errs[futs[f][1]]=f"{type(e).__name__}: {e}"[:160]
    if len(allm)<500: sys.exit(f"too little data from Hugging Face, keeping the previous file: {errs}")
    total=sum(m["d30"] for m in allm.values()); cats={}; orgs={}
    for m in allm.values():
        c=cats.setdefault(m["cat"],{"d30":0,"n":0}); c["d30"]+=m["d30"]; c["n"]+=1
        o=orgs.setdefault(m["by"],{"d30":0,"n":0}); o["d30"]+=m["d30"]; o["n"]+=1
    keep=[]
    for c in cats: keep+=sorted((m for m in allm.values() if m["cat"]==c),key=lambda m:-m["d30"])[:40]
    with cf.ThreadPoolExecutor(6) as ex: list(ex.map(scan,keep))
    try: old={m["id"]:m.get("scan") for m in json.load(open(p,encoding="utf-8"))["models"]}
    except Exception: old={}
    for m in keep:
        if m["scan"]=="unknown" and old.get(m["id"]) in("clean","caution","unsafe","pending"): m["scan"]=old[m["id"]]
    try: gh=repos()
    except Exception as e: gh=[]; errs["github"]=str(e)[:160]
    if not gh:
        try: gh=json.load(open(p,encoding="utf-8"))["repos"]
        except Exception: pass
    os.makedirs(OUT,exist_ok=True)
    json.dump({"schema":1,"updated":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"tracked":len(allm),"total30":total,"categories":cats,"publishers":[{"name":k,**v} for k,v in sorted(orgs.items(),key=lambda x:-x[1]["d30"])[:25]],"models":sorted(keep,key=lambda m:-m["d30"]),"repos":gh,"errors":errs},open(p,"w",encoding="utf-8"),ensure_ascii=False,indent=0)
    print(len(allm),"models tracked,",len(keep),"listed,",len(gh),"repos",errs)
if __name__=="__main__": main()
