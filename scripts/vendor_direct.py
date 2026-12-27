"""Reads vendors' own security pages and writes OUT/vendor-direct.json.
exploited: true  = the vendor's advisory says the flaw has been exploited
           false = the vendor says it knows of no exploitation
           null  = the vendor does not say. Never inferred from anywhere else."""
import concurrent.futures as cf, datetime as dt, html, json, os, re, sys, urllib.parse
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import live_feeds as L
OUT=L.OUT; NOW=L.NOW; TODAY=L.TODAY; START=TODAY-dt.timedelta(days=365)
L.MAX=60_000_000
get,clean,day=L.get,L.clean,L.day
GH={"Accept":"application/vnd.github+json",**({"Authorization":"Bearer "+os.environ["GITHUB_TOKEN"]} if os.environ.get("GITHUB_TOKEN") else {})}
CVE=re.compile(r"CVE-\d{4}-\d{4,7}")
YES=re.compile(r"\b(?:is|are|was|were|became|been made) aware of (?!any)(?:[^.]{0,80}?)\b(?:exploitation|exploited|attacks?|attempts? to exploit)\b|\b(?:has|have) been (?:actively )?(?:observed (?:to be )?)?exploited\b(?! by any)|\b(?:being|actively) (?:actively )?exploited in the wild\b|exploit for CVE-[\d-]+ exists in the wild|may have been exploited|observed (?:active|limited|attempted)? ?exploitation",re.I)
NO=re.compile(r"\bnot (?:currently )?aware of any\b[^.]{0,160}\b(?:exploit|malicious|attack|public announcements)|\bno (?:known|evidence of) (?:malicious |active )?exploitation|not (?:been )?(?:observed|known) (?:to be )?exploited",re.I)
DEBUG=[]
def verdict(t):
    t=re.sub(r"\s+"," ",html.unescape(re.sub(r"<(script|style)\b.*?</\1>|<[^>]+>"," ",t,flags=re.S|re.I)))
    y,n=YES.search(t),NO.search(t)
    if y: DEBUG.append((bool(n),t[max(0,y.start()-90):y.end()+60]))
    if y and n: return None  # mixed wording on one page: do not guess
    return True if y else False if n else None
def rec(vendor,product,title,url,d,**k):
    t=clean(title,220); return {"vendor":vendor,"product":product,"title":t,"url":url,"date":d.isoformat(),"cves":sorted(set(k.get("cves") or CVE.findall(t)))[:12],"severity":(k.get("severity") or "").lower(),"exploited":k.get("exploited"),"ai":bool(k.get("ai")),"kind":k.get("kind","advisory")}
def rss(url): return [(clean(t,220),(l or "").strip(),day(w),x) for t,l,w,x in L.parse(get(url))]
def pages(vendor,items,n=25,product="",**k):
    items=[i for i in items if i[2] and START<=i[2]<=TODAY and i[1].startswith("https://")][:n]
    def one(i):
        try: b=get(i[1]).decode("utf-8","replace"); e=verdict(b); (print("YES" if e else "MIXED",vendor,i[0][:60],"::",next((x for m,x in reversed(DEBUG) if x),"")) if e or (e is None and YES.search(re.sub(r"<[^>]+>"," ",b))) else None)
        except Exception: b="";e=None
        s=re.search(r"\b(critical|high|medium|low)\b",i[0]+" "+clean(i[3],300),re.I)
        return rec(vendor,product,i[0],i[1],i[2],exploited=e,cves=CVE.findall(i[0]+" "+i[3]) or sorted(set(CVE.findall(b)))[:6],severity=s.group(1) if s else "",**k)
    with cf.ThreadPoolExecutor(4) as ex: return list(ex.map(one,items))
def cisco(): return pages("Cisco",rss("https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"))
def fortinet():
    out=pages("Fortinet",rss("https://filestore.fortinet.com/fortiguard/rss/ir.xml"),30); return out
def paloalto():
    out=[]
    for t,l,d,x in rss("https://security.paloaltonetworks.com/rss.xml"):
        if not d or not START<=d<=TODAY: continue
        i=l.rstrip("/").split("/")[-1]; e=None; sev=""
        try:
            j=json.loads(get("https://security.paloaltonetworks.com/json/"+i)); c=j.get("containers",{}).get("cna",{})
            e=verdict(" ".join(v.get("value","") for v in c.get("exploits",[])))
            sev=next((m[k].get("baseSeverity","") for m in c.get("metrics",[]) for k in m if isinstance(m[k],dict) and m[k].get("baseSeverity")),"")
        except Exception: pass
        s=re.search(r"Severity:\s*(\w+)",t); out.append(rec("Palo Alto Networks","",re.sub(r"\s*\(Severity:[^)]*\)","",t),l,d,exploited=e,severity=sev or (s.group(1) if s else "")))
    return out[:40]
def microsoft():
    out=[];ok=0; m=TODAY.replace(day=1)
    for _ in range(3):
        try: j=json.loads(get("https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"+m.strftime("%Y-%b"),{"Accept":"application/json"})); ok+=1
        except Exception as e:
            print("msrc",m,e); m=(m-dt.timedelta(days=1)).replace(day=1); continue
        for v in j.get("Vulnerability",[]):
            th=[(t.get("Type"),(t.get("Description") or {}).get("Value") or "") for t in v.get("Threats",[])]
            ex=" ".join(x for t,x in th if t==1); sv={x for t,x in th if t==3}
            e=True if re.search(r"Exploited:\s*Yes",ex) else False if re.search(r"Exploited:\s*No",ex) else None
            title=(v.get("Title") or {}).get("Value") or v.get("CVE",""); ai=bool(re.search(r"copilot|\bAI\b|azure openai|foundry|semantic kernel",title,re.I))
            ds=[day(r.get("Date")) for r in v.get("RevisionHistory",[]) if r.get("Date")]; d=min([x for x in ds if x],default=None)
            if not d or not START<=d<=TODAY or not CVE.fullmatch(v.get("CVE","")): continue
            s="critical" if "Critical" in sv else "important" if "Important" in sv else ""
            if e or ai or s=="critical": out.append(rec("Microsoft","Copilot and AI" if ai else "",title,"https://msrc.microsoft.com/update-guide/vulnerability/"+v["CVE"],d,exploited=e,cves=[v["CVE"]],severity=s,ai=ai))
        m=(m-dt.timedelta(days=1)).replace(day=1)
    if not ok: raise ValueError("no month readable")
    out.sort(key=lambda r:(bool(r["exploited"]),r["ai"],r["date"]),reverse=True); return out[:90]
def apple():
    b=get("https://support.apple.com/en-us/100100").decode("utf-8","replace"); it=[]
    for row in re.findall(r"<tr\b.*?</tr>",b,re.S|re.I):
        a=re.search(r'href="([^"]+)"[^>]*>(.*?)</a>',row,re.S); d=re.search(r"\b(\d{1,2} [A-Z][a-z]{2} 20\d\d)\b",clean(row,2000))
        if a and d: it.append((clean(a.group(2),200),urllib.parse.urljoin("https://support.apple.com",a.group(1)),dt.datetime.strptime(d.group(1),"%d %b %Y").date(),""))
    if not it: raise ValueError("table not found")
    return pages("Apple",it,20)
def chrome():
    out=[]
    for t,l,d,x in rss("https://chromereleases.googleblog.com/feeds/posts/default?max-results=40"):
        if d and START<=d<=TODAY and "stable" in t.lower() and CVE.search(x): out.append(rec("Google","Chrome",t+" ("+d.strftime("%d %b")+")",l if l.startswith("https") else l.replace("http://","https://"),d,exploited=True if verdict(x) else None,cves=CVE.findall(x)))
    return out[:15]
def feed(vendor,urls,**k):
    err=None
    for u in urls:
        try:
            r=pages(vendor,rss(u),15,**k)
            if r: return r
            err=ValueError("no dated items")
        except Exception as e: err=e
    raise err
def github(repo,vendor,product):
    j=json.loads(get(f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=30&sort=published&direction=desc",GH)); out=[]
    for a in j:
        d=day(a.get("published_at"))
        if d and verdict(a.get("description") or ""): print("YES",repo,a["summary"][:60],"::",DEBUG[-1][1])
        if d and START<=d<=TODAY and a.get("html_url","").startswith("https://github.com/"): out.append(rec(vendor,product,a["summary"],a["html_url"],d,exploited=True if verdict(a.get("description") or "") else None,cves=[a["cve_id"]] if a.get("cve_id") else [],severity=a.get("severity"),ai=True))
    return out
def openai_news():
    out=[]
    for t,l,d,x in rss("https://openai.com/news/rss.xml"):
        if d and START<=d<=TODAY and re.search(r"malicious|threat|security|cyber|incident|misuse|vulnerab",t,re.I): out.append(rec("OpenAI","OpenAI security posts",t,l,d,ai=True,kind="post"))
    return out[:12]
def anthropic_news():
    b=get("https://www.anthropic.com/news").decode("utf-8","replace"); out={}
    for h,x in re.findall(r'<a\b[^>]*href="(/(?:news|research)/[^"#?]+)"[^>]*>(.*?)</a>',b,re.S):
        t=clean(x,300); d=re.search(r"\b([A-Z][a-z]{2}) (\d{1,2}), (20\d\d)\b",t)
        if not d: continue
        when=dt.datetime.strptime(" ".join(d.groups()),"%b %d %Y").date(); t=re.sub(r"\s+"," ",t.replace(d.group(0)," ")).strip(); t=re.sub(r"^(Announcements|Policy|Product|Research|Security|Societal Impacts)\s+","",t)
        if START<=when<=TODAY and re.search(r"malicious|threat|security|cyber|misuse|espionage|vulnerab|safeguard",t,re.I): out[h]=rec("Anthropic","Anthropic security posts",t,"https://www.anthropic.com"+h,when,ai=True,kind="post")
    if not out: raise ValueError("no dated posts found")
    return list(out.values())[:12]
REPOS=[("anthropics/claude-code","Anthropic","Claude Code"),("anthropics/anthropic-sdk-python","Anthropic","Claude SDK"),("anthropics/anthropic-sdk-typescript","Anthropic","Claude SDK"),("modelcontextprotocol/servers","Model Context Protocol","MCP servers"),("modelcontextprotocol/inspector","Model Context Protocol","MCP Inspector"),("modelcontextprotocol/python-sdk","Model Context Protocol","MCP SDK"),("modelcontextprotocol/typescript-sdk","Model Context Protocol","MCP SDK"),
("openai/codex","OpenAI","Codex"),("openai/openai-python","OpenAI","OpenAI SDK"),("openai/openai-agents-python","OpenAI","Agents SDK"),("google-gemini/gemini-cli","Google","Gemini CLI"),("google/adk-python","Google","Agent Development Kit"),("cursor/cursor","Cursor","Cursor"),("github/copilot-cli","GitHub","Copilot CLI"),("microsoft/semantic-kernel","Microsoft","Semantic Kernel"),
("huggingface/transformers","Hugging Face","Transformers"),("huggingface/text-generation-inference","Hugging Face","Text Generation Inference"),("gradio-app/gradio","Hugging Face","Gradio"),("ollama/ollama","Ollama","Ollama"),("vllm-project/vllm","vLLM","vLLM"),("sgl-project/sglang","SGLang","SGLang"),("langchain-ai/langchain","LangChain","LangChain"),("langchain-ai/langgraph","LangChain","LangGraph"),("run-llama/llama_index","LlamaIndex","LlamaIndex"),("BerriAI/litellm","BerriAI","LiteLLM"),("langflow-ai/langflow","Langflow","Langflow"),("open-webui/open-webui","Open WebUI","Open WebUI"),("FlowiseAI/Flowise","Flowise","Flowise"),("langgenius/dify","Dify","Dify"),("mlflow/mlflow","MLflow","MLflow"),("ray-project/ray","Ray-Project","Ray"),("gpustack/gpustack","GPUStack","GPUStack"),("pytorch/pytorch","PyTorch","PyTorch"),("meta-llama/llama-stack","Meta","Llama Stack"),("Comfy-Org/ComfyUI","ComfyUI","ComfyUI"),("crewAIInc/crewAI","CrewAI","CrewAI"),("mistralai/mistral-vibe","Mistral AI","Mistral Vibe")]
JOBS={"cisco":cisco,"paloalto":paloalto,"fortinet":fortinet,"microsoft":microsoft,"apple":apple,"chrome":chrome,"openai-news":openai_news,"anthropic-news":anthropic_news,
"ivanti":lambda:feed("Ivanti",["https://www.ivanti.com/blog/topics/security-advisory/rss","https://www.ivanti.com/blog/rss"]),
"gitlab":lambda:feed("GitLab",["https://about.gitlab.com/security-releases.xml"]),
"splunk":lambda:feed("Splunk",["https://advisory.splunk.com/feed.xml"]),
"watchguard":lambda:feed("WatchGuard",["https://www.watchguard.com/wgrd-psirt/rss.xml","https://www.watchguard.com/wgrd-psirt/advisories/feed"]),
"sonicwall":lambda:feed("SonicWall",["https://psirtapi.global.sonicwall.com/api/v1/vulnsummary/rss","https://psirt.global.sonicwall.com/rss"]),
"sophos":lambda:feed("Sophos",["https://www.sophos.com/en-us/security-advisories/feed","https://www.sophos.com/en-us/security-advisories.rss"]),
"juniper":lambda:feed("Juniper",["https://supportportal.juniper.net/s/rss/security-advisories"]),
"drupal":lambda:feed("Drupal",["https://www.drupal.org/security/rss.xml"]),
"jenkins":lambda:feed("Jenkins",["https://www.jenkins.io/security/advisories/rss.xml"]),
"aws":lambda:feed("Amazon",["https://aws.amazon.com/security/security-bulletins/rss/feed/"]),
"nvidia":lambda:feed("NVIDIA",["https://nvidia.custhelp.com/app/answers/list/rss","https://www.nvidia.com/en-us/security/rss.xml"],ai=True),
**{"gh:"+r:(lambda r=r,v=v,p=p:github(r,v,p)) for r,v,p in REPOS}}
def main():
    p=os.path.join(OUT,"vendor-direct.json")
    try: prev=json.load(open(p,encoding="utf-8"))
    except Exception: prev={}
    st={};items=[]
    def run(k):
        try: return k,JOBS[k](),""
        except Exception as e: return k,None,f"{type(e).__name__}: {e}"[:160]
    with cf.ThreadPoolExecutor(8) as ex:
        for k,r,e in ex.map(run,JOBS):
            st[k]={"ok":r is not None,**({"error":e} if e else {})}
            if r is None: r=[{a:b for a,b in x.items()} for x in prev.get("items",[]) if x.get("src")==k and x["date"]>=START.isoformat()]
            for x in r: x["src"]=k
            st[k]["items"]=len(r); items+=r
    if not any(v["ok"] for v in st.values()): sys.exit("nothing readable; keeping the previous file")
    items.sort(key=lambda r:(r["date"],r["title"]),reverse=True)
    json.dump({"schema":1,"updated":NOW.isoformat(timespec="seconds").replace("+00:00","Z"),"status":st,"items":items},open(p,"w",encoding="utf-8"),ensure_ascii=False,indent=0)
    print(sum(v["ok"] for v in st.values()),"of",len(st),"vendor sources read,",len(items),"items")
if __name__=="__main__": main()
