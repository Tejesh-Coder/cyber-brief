#!/usr/bin/env python3
"""Add new cyber incidents from the AI Incident Database (official API) to ai-incidents.html, through a pull request.
Needs AIID_API_TOKEN in the environment. The token is never printed. Data: CC BY-SA 4.0, incidentdatabase.ai."""
import datetime as dt,html,json,os,re,sys,urllib.error,urllib.request
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)));PAGE=os.path.join(ROOT,"ai-incidents.html");STATE=os.path.join(ROOT,"assets/aiid-state.json")
API="https://incidentdatabase.ai/api/graphql"
# First match wins.
TYPES=[("Deepfake and identity fraud",r"deepfake|voice[- ]?clon|cloned voice|impersonat|identity fraud"),
("Ransomware and malware",r"ransomware|malware|stealer|extort"),("Phishing",r"phish"),
("Supply chain",r"supply chain|\bnpm\b|pypi|software update|malicious (?:package|skill)"),
("AI product flaw or leak",r"prompt injection|vulnerab|\bbug\b|(?:data|database) (?:leak|exposure)|exposed (?:data|users)"),
("AI agent went too far",r"\bagent\b.*(?:delet|wip|expos|unauthori[sz]ed|without permission|accessed)|coding agent"),
("Attack using AI",r"cyber|\bhack|breach|intrusion|espionage|ARTEX|credential|exfiltrat|unauthori[sz]ed access|threat actor|data theft|steal .*data")]
SKIP=re.compile(r"sexual|nude|nudif|CSAM|child|minor\b|school|suicid|teen|student|porn|intimate|sextort|kidnap|romance|celebrit|election|facial recognition|robotaxi|autopilot|drone|missile|lawyer|attorney|court|daughter|grandpar|mother|father|widow",re.I)
plain=lambda t:re.sub(r"[<>\[\]@#`|*_]","",t)
def kind(t):
    if SKIP.search(t): return ""
    return next((k for k,p in TYPES if re.search(p,t,re.I)),"")
def ask(query,token):
    q=urllib.request.Request(API,data=json.dumps({"query":query}).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+token,"User-Agent":"cyberaithreatdailynews.news weekly update"})
    try:
        with urllib.request.urlopen(q,timeout=60) as r: d=json.load(r)
    except urllib.error.HTTPError as e: sys.exit(f"The API answered HTTP {e.code}: {e.read(400).decode('utf-8','replace')}")
    if d.get("errors"): sys.exit("The API reported: "+"; ".join(str(e.get("message"))[:300] for e in d["errors"]))
    return d["data"]["incidents"]
def main():
    token=os.environ.get("AIID_API_TOKEN","").strip()
    if not token: sys.exit("AIID_API_TOKEN is not set.")
    last=json.load(open(STATE))["lastId"];page=open(PAGE,encoding="utf-8").read();have={int(x) for x in re.findall(r"incidentdatabase\.ai/cite/(\d+)/",page)}
    got=ask("{ incidents(pagination: {limit: 100}, sort: {incident_id: DESC}) { incident_id title date } }",token)
    new=[];top=last
    for x in got:
        i=int(x["incident_id"]);t=re.sub(r"\s+"," ",str(x.get("title") or "")).strip()[:300];m=re.match(r"\d{4}-\d\d-\d\d",str(x.get("date") or ""))
        top=max(top,i)
        if i>last and i not in have and t and m and kind(t): new.append((dt.date.fromisoformat(m[0]),i,t,kind(t)))
    unseen=[int(x["incident_id"]) for x in got if int(x["incident_id"])>last]
    if len(unseen)==len(got)>=100: print("Warning: more than 100 new incidents, so older ones may be missing.")
    print(f"{len(unseen)} incidents since number {last}; {len(new)} look cyber-related.")
    if not new:return
    a,b=page.index('<tbody id="db-rows">')+len('<tbody id="db-rows">'),page.index("</tbody>",page.index('<tbody id="db-rows">'))
    rows=[(r,dt.datetime.strptime(re.search(r'data-l="Date">([^<]+)<',r)[1],"%d %b %Y").date()) for r in re.findall(r"<tr data-t=.*?</tr>",page[a:b],re.S)];old=len(rows)
    for d,i,t,k in new:
        rows.append((f'<tr data-t="{k}"><td><b>{html.escape(t)}</b></td><td data-l="Type">{k}</td><td data-l="Date">{d.day} {d:%b %Y}</td><td data-l="Source"><a href="https://incidentdatabase.ai/cite/{i}/" target="_blank" rel="noopener noreferrer">Entry {i} ↗</a></td></tr>',d))
    rows.sort(key=lambda r:r[1],reverse=True);n=len(rows);page=page[:a]+"\n"+"\n".join(r for r,_ in rows)+"\n"+page[b:]
    today=dt.datetime.now(dt.timezone(dt.timedelta(hours=3))).date()
    for x,y in((f"{old} more from the AI Incident Database",f"{n} more from the AI Incident Database"),(f"{old} from the database",f"{n} from the database"),(f">{old} incidents, newest first.",f">{n} incidents, newest first.")):
        if page.count(x)!=1: sys.exit(f"Could not update the count: {x}")
        page=page.replace(x,y)
    page=re.sub(r"\b(\d+)(?= cyber incidents (?:where AI|linked to AI))",lambda m:str(int(m[1])+n-old),page)
    page=re.sub(r"\d{1,2} [A-Z][a-z]+ \d{4}(?= (?:export|data), and is)",f"{today.day} {today:%B %Y}",page,count=1).replace(f"{today.day} {today:%B %Y} export",f"{today.day} {today:%B %Y} data")
    open(PAGE,"w",encoding="utf-8").write(page);json.dump({"lastId":top},open(STATE,"w"));open(STATE,"a").write("\n")
    lines="\n".join(f"- {d} · {k} · [{plain(t)}](https://incidentdatabase.ai/cite/{i}/)" for d,i,t,k in sorted(new,reverse=True))
    if os.environ.get("GITHUB_OUTPUT"): open(os.environ["GITHUB_OUTPUT"],"a").write(f"new={len(new)}\n")
    if os.environ.get("PR_BODY"): open(os.environ["PR_BODY"],"w",encoding="utf-8").write(f"{len(new)} new cyber incidents from the AI Incident Database. The page says these are not checked by us.\n\nBatches of up to 15 publish by themselves when the checks pass. If this pull request is still open, check the list and merge it to publish.\n\n{lines}\n")
if __name__=="__main__": main()
