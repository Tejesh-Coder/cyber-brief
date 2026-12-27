"""Reads public model data from Hugging Face and project data from GitHub, writes OUT/ai-models.json.
Reports only what those services publish. There is no approval status, because no such worldwide register exists."""
import concurrent.futures as cf, json, os, re, sys, time, urllib.parse
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
OUT=L.OUT; NOW=L.NOW; L.MAX=60_000_000
HF="https://huggingface.co/api/models"
GH={"Accept":"application/vnd.github+json",**({"Authorization":"Bearer "+os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {})}
TASKS=[("chat","text-generation"),("vision","image-text-to-text"),("vision","any-to-any"),("embed","feature-extraction"),("embed","sentence-similarity"),("rerank","text-ranking"),("speech","automatic-speech-recognition"),("voice","text-to-speech"),("image","text-to-image"),("image","image-to-image"),("video","text-to-video"),("video","image-to-video"),("translate","translation"),("summary","summarization"),("classify","text-classification"),("classify","token-classification"),("qa","question-answering")]
FIELDS=["downloads","downloadsAllTime","likes","gated","tags","lastModified","createdAt","author","pipeline_tag","safetensors","gguf","disabled"]
TOP=100; SCANS=380
# Well-known makers whose main models are always listed, whatever their download rank.
MAKERS=["meta-llama","mistralai","google","openai","deepseek-ai","microsoft","nvidia","moonshotai","zai-org","MiniMaxAI","xai-org","CohereLabs","ibm-granite","tiiuae","Qwen","allenai","ai21labs","amazon","apple","tencent","baidu","ByteDance-Seed","XiaomiMiMo","stepfun-ai","LiquidAI","HuggingFaceTB","stabilityai","black-forest-labs","Snowflake","ServiceNow-AI","LGAI-EXAONE","inceptionai","humain-ai","QCRI","sarvamai","swiss-ai","bigcode","arcee-ai","NousResearch"]
CATOF={}
CODE=re.compile(r"(?:^|[-_/.])(code|coder|codestral|starcoder|codellama|devstral|codegen|codegemma)(?:$|[-_.\d])",re.I)
SAFE=re.compile(r"guard|shield|prompt-?injection|moderation|toxic|jailbreak",re.I)
UNF=re.compile(r"uncensored|abliterat|heretic|\bunfiltered\b|jailbroken|decensored",re.I)
OPEN={"apache-2.0","mit","bsd-3-clause","bsd-2-clause","bsd","isc","cc0-1.0","unlicense","cc-by-4.0","cc-by-sa-4.0","mpl-2.0","artistic-2.0","postgresql","openmdw","openmdw-1.0","openmdw-1.1"}
for _c,_t in TASKS: CATOF.setdefault(_t,_c)
def lic(tags):
    l=next((t[8:] for t in tags if t.startswith("license:")),"")
    if not l: return "", "none"
    if re.search(r"(^|-)nc(-|$)|non-?commercial|research",l): return l,"noncommercial"
    if l in OPEN: return l,"open"
    if l.startswith(("gpl","agpl","lgpl")): return l,"open"
    return l,"custom"
def models(task):
    cat,tag=task
    return tag,parse(ask([("pipeline_tag",tag),("limit","1000")]),cat)
def ask(q): return json.loads(L.get(HF+"?"+urllib.parse.urlencode(q+[("sort","downloads"),("direction","-1")]+[("expand[]",f) for f in FIELDS])))
def maker(name): return parse(ask([("author",name),("limit","60")]),None)
def parse(j,fixed):
    out=[]
    for m in j:
        i=m.get("id") or m.get("modelId") or ""
        if not re.fullmatch(r"[\w.\-]+(/[\w.\-]+)?",i) or m.get("disabled"): continue
        tag=m.get("pipeline_tag") or ""; cat=fixed or CATOF.get(tag)
        tags=m.get("tags") or []
        if not cat and not tag and (set(tags)&{"text-generation","causal-lm","conversational"} or re.search(r"/(jais|grok|allam|k2-)",i,re.I)): cat="chat"
        if not cat: continue
        l,k=lic(tags); st=m.get("safetensors") or {}
        c="rerank" if cat=="classify" and re.search(r"rerank",i,re.I) else "code" if cat=="chat" and CODE.search(i) else "safety" if cat in("chat","classify") and SAFE.search(i) else cat
        out.append({"id":i,"cat":c,"task":tag,"by":m.get("author") or i.split("/")[0],"d30":int(m.get("downloads") or 0),"all":int(m.get("downloadsAllTime") or 0),"likes":int(m.get("likes") or 0),"license":l,"lk":k,"gated":bool(m.get("gated")),"updated":(m.get("lastModified") or "")[:10],"created":(m.get("createdAt") or "")[:10],"params":int(st.get("total") or (m.get("gguf") or {}).get("total") or 0),"safe":"safetensors" in tags,"gguf":"gguf" in tags,"code":"custom_code" in tags,"unfiltered":bool(UNF.search(i+" "+" ".join(tags)))})
    return out
def scan(m):
    try:
        s=(json.loads(L.get(f"{HF}/{m['id']}?securityStatus=true")).get("securityRepoStatus") or {})
        bad=s.get("filesWithIssues") or []; lv={str(b.get("level","")).lower() for b in bad if isinstance(b,dict)}
        m["scan"]="unsafe" if "unsafe" in lv else "caution" if lv&{"suspicious","caution"} else "clean" if s.get("scansDone") else "pending"
        m["sd"]=NOW.isoformat(timespec="minutes")[:16]
    except Exception: pass
def services():
    """Commercial and hosted models, from OpenRouter's public model list."""
    u="https://openrouter.ai/api/v1/models"
    try: j=json.loads(L.get(u+"?output_modalities=all"))
    except Exception: j=json.loads(L.get(u))
    out=[]
    for m in j.get("data",[]):
        i=m.get("id") or ""
        if "/" not in i or ":" in i or i.startswith(("openrouter/","~")): continue
        a=m.get("architecture") or {}; p=m.get("pricing") or {}
        def price(k):
            try: v=float(p.get(k)); return round(v*1e6,4) if v>=0 else None
            except (TypeError,ValueError): return None
        out.append({"id":i,"name":L.clean(m.get("name"),90),"by":i.split("/")[0],"added":time.strftime("%Y-%m-%d",time.gmtime(int(m.get("created") or 0))),"in":a.get("input_modalities") or [],"out":a.get("output_modalities") or [],"ctx":int(m.get("context_length") or 0),"pin":price("prompt"),"pout":price("completion"),"hf":m.get("hugging_face_id") or "","ends":(m.get("expiration_date") or "")[:10]})
    return sorted(out,key=lambda x:x["added"],reverse=True)
GENERAL=[q+" stars:>5000" for q in ("topic:llm","topic:ai-agents","topic:mcp","topic:rag","topic:generative-ai","topic:llmops")]
SECURITY=["topic:ai-security stars:>1000","topic:llm-security stars:>1000","topic:ai-pentesting stars:>1000","topic:pentesting topic:llm stars:>1000","topic:pentesting topic:ai-agents stars:>1000","topic:red-team topic:llm stars:>1000","topic:prompt-injection stars:>1000","artex in:name stars:>1000"]
# Kits whose stated purpose is removing an AI product's safety limits are left out, as are general lists.
SKIP=re.compile(r"\u7834\u7532|bypass|jailbreak|dsh-pojia|dsh-purge|cheat|awesome|ultimate-guide|AI-Engineer|h4cker|Scanners-Box|CVE-\d{4}|lean-ctx|secure-code-game|keypaste|jadx",re.I)
KIND={"microsoft/PyRIT":"defence","microsoft/AI-Red-Teaming-Playground-Labs":"defence","ThreatDefence/agentic-attack-detections":"defence","j3ssie/osmedeus":"attack","Kritt-ai/open-kritt":"attack"}
ATTACK=re.compile(r"pen-?test|penetration|offensive|red[- ]?team|hack|bug[- ]?(bounty|hunt)|exploit|artex",re.I)
GUARD=re.compile(r"guardrail|scanner for|evaluation & testing|protects your|vulnerability scanner|test your prompts|toolkit for llm|observability|honeypot|securing (ai|agents|skills)|agent runtime|security operations center|finding, validating, and fixing",re.I)
def security():
    out=[]
    for r in repos(SECURITY,60):
        t=r["name"]+" "+r["desc"]
        if SKIP.search(t) or not r["desc"] and "artex" not in t.lower(): continue
        r["kind"]=KIND.get(r["name"]) or ("attack" if not GUARD.search(t) and ATTACK.search(t) else "defence"); out.append(r)
    return out
def repos(queries=GENERAL,top=80):
    seen={}
    for q in queries:
        try: j=json.loads(L.get("https://api.github.com/search/repositories?"+urllib.parse.urlencode({"q":q+" archived:false","sort":"stars","order":"desc","per_page":50}),GH))
        except Exception as e: print(q,e); continue
        for r in j.get("items",[]): seen.setdefault(r["full_name"],{"name":r["full_name"],"url":r["html_url"],"desc":L.clean(r.get("description"),180),"stars":r["stargazers_count"],"forks":r["forks_count"],"license":(r.get("license") or {}).get("spdx_id") or "","pushed":(r.get("pushed_at") or "")[:10],"created":(r.get("created_at") or "")[:10],"topics":(r.get("topics") or [])[:12]})
    out=sorted(seen.values(),key=lambda r:-r["stars"])[:top]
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
    must=set()
    with cf.ThreadPoolExecutor(4) as ex:
        futs={ex.submit(maker,n):n for n in MAKERS}
        for f in cf.as_completed(futs):
            try:
                got=f.result()
                if not got: errs[futs[f]]="no models returned"
                for n,m in enumerate(got):
                    allm.setdefault(m["id"],m)
                    if n<20: must.add(m["id"])
            except Exception as e: errs[futs[f]]=f"{type(e).__name__}: {e}"[:160]
    if len(allm)<500: sys.exit(f"too little data from Hugging Face, keeping the previous file: {errs}")
    total=sum(m["d30"] for m in allm.values()); cats={}; orgs={}
    for m in allm.values():
        c=cats.setdefault(m["cat"],{"d30":0,"n":0}); c["d30"]+=m["d30"]; c["n"]+=1
        o=orgs.setdefault(m["by"],{"d30":0,"n":0}); o["d30"]+=m["d30"]; o["n"]+=1
    keep=[]
    for c in cats: keep+=sorted((m for m in allm.values() if m["cat"]==c),key=lambda m:-m["d30"])[:TOP]
    have={m["id"] for m in keep}; keep+=[allm[i] for i in must if i not in have]; keep.sort(key=lambda m:-m["d30"])
    try: prev=json.load(open(p,encoding="utf-8"))
    except Exception: prev={}
    old={m["id"]:m for m in prev.get("models",[])}
    for m in keep:
        o=old.get(m["id"],{}); s=o.get("scan"); m["scan"]=s if s in("clean","caution","unsafe","pending") else "unknown"; m["sd"]=o.get("sd","")
    # Hugging Face limits requests, so each run checks the unchecked models first, then the oldest results.
    todo=sorted(keep,key=lambda m:(m["scan"]!="unknown",m["sd"],-m["d30"]))[:SCANS]
    with cf.ThreadPoolExecutor(6) as ex: list(ex.map(scan,todo))
    try: svc=services()
    except Exception as e: svc=[]; errs["openrouter"]=f"{type(e).__name__}: {e}"[:160]
    svc=svc or prev.get("services",[])
    try: gh=repos()
    except Exception as e: gh=[]; errs["github"]=str(e)[:160]
    if not gh:
        try: gh=json.load(open(p,encoding="utf-8"))["repos"]
        except Exception: pass
    try: sec=security()
    except Exception as e: sec=[]; errs["security"]=str(e)[:160]
    sec=sec or prev.get("security",[])
    os.makedirs(OUT,exist_ok=True)
    json.dump({"schema":1,"updated":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"tracked":len(allm),"total30":total,"categories":cats,"publishers":[{"name":k,**v} for k,v in sorted(orgs.items(),key=lambda x:-x[1]["d30"])[:25]],"models":sorted(keep,key=lambda m:-m["d30"]),"repos":gh,"services":svc,"security":sec,"errors":errs},open(p,"w",encoding="utf-8"),ensure_ascii=False,separators=(",",":"))
    print(len(allm),"models tracked,",len(keep),"listed,",len(gh),"repos,",len(svc),"services,",sum(m["scan"]=="unknown" for m in keep),"without a scan result",errs)
if __name__=="__main__": main()
