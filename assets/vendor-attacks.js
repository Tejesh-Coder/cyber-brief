/* Vendor attacks: flaws confirmed as exploited, grouped by the vendor whose product was attacked. */
(()=>{
"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return""}};
const iso=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||""),fmt=d=>iso(d)?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"";
const slug=v=>v.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");
const get=u=>fetch(u,{cache:"no-store"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()});
const NET=new Set(["Cisco","Palo Alto Networks","Fortinet","Check Point","SonicWall","Ivanti","F5","Citrix","Juniper","Sophos","Trend Micro","Barracuda Networks","Trellix","WatchGuard","Zyxel","Arista","CrowdStrike","SentinelOne","Zscaler","RSA","Pulse Secure","Array Networks","Aruba","D-Link","TP-Link","NETGEAR","MikroTik","Ubiquiti","Symantec","McAfee","BeyondTrust","CyberArk","Ping Identity","Okta","NetScaler","Forcepoint","Bitdefender","ESET","Kaspersky","Norton and Avast (Gen)","F-Secure","Netskope","Cloudflare","Cato Networks","Illumio","Proofpoint","Hillstone Networks","SailPoint","Delinea","Thales","HashiCorp","Tenable","Rapid7","Qualys","Tanium","Wiz","Snyk","Checkmarx","Elastic","Splunk","Jamf","Nozomi Networks","Dragos","Armis","Secomea","Fortra","Extreme Networks","Sangfor","Stormshield","pfSense (Netgate)","OPNsense","OpenVPN","Wazuh","Imperva","Radware","A10 Networks","Versa","Mimecast","Malwarebytes","One Identity","WALLIX","Akamai","Bitwarden"]);
const canon=window.VulnSearch?.canon||(v=>v),listedVendors=()=>(meta.vendors||[]).map(canon).filter(v=>!window.VulnSearch?.SKIP.has(v));
for(const v of ["DrayTek","Tenda","TRENDnet","Edimax","Huawei","Moxa","Ruckus Wireless","Netis","Grandstream","Yealink","OpenSSL","nginx","HAProxy","Squid","Nagios","Zabbix","ISC","Aviatrix","FatPipe","Pi-hole","Synology","QNAP","ForgeRock","Sangoma"])NET.add(v);
const BIG=new Set(["Mozilla","Intel","AMD","NVIDIA","Debian","Ubuntu (Canonical)","SUSE","FreeBSD","HP","Dell","Lenovo","Samsung","Hewlett Packard Enterprise (HPE)","Kubernetes","Docker","PostgreSQL","MariaDB","Microsoft","Apple","Google","Oracle","Adobe","SAP","IBM","Broadcom","VMware","Linux","Red Hat","Apache","Android","Amazon"]);
/* AI products only: model gateways and servers, agent builders, ML frameworks and products named as AI. */
const AI_RX=/\b(AI|LLM|MCP|GenAI|Copilot|ChatGPT|LiteLLM|Langflow|LangChain|LangGraph|LlamaIndex|Flowise|Dify|Ollama|vLLM|GPUStack|MLflow|Ray|Gradio|Hugging ?Face|PyTorch|TensorFlow|Triton|Open ?WebUI|ComfyUI|AutoGPT|CrewAI|MONAI|SGLang|Kubeflow|OpenAI|Anthropic)\b/i;
const isAI=x=>AI_RX.test(x.product)||AI_RX.test(x.vendor);
const ALWAYS=["Cisco","Palo Alto Networks","Fortinet","Microsoft","Check Point","Ivanti"];
/* Main AI companies first, so readers can find them even with no confirmed attacks. */
const AI_MAIN=["Anthropic","OpenAI","Google","Microsoft","GitHub","Cursor","Meta","Hugging Face"];
const AI_NAME={"Anthropic":"Anthropic (Claude)","OpenAI":"OpenAI (ChatGPT, Codex)","Google":"Google (Gemini)","Microsoft":"Microsoft (Copilot)","GitHub":"GitHub (Copilot CLI)","BerriAI":"BerriAI (LiteLLM)","Ray-Project":"Ray"};
const ALIAS=[[/^six apart|^movable type/i,"Six Apart"],[/^vmware/i,"Broadcom"],[/^(ios|ipados|macos)\b/i,"Apple"],[/^(windows|exchange|sharepoint)\b/i,"Microsoft"],[/^(chrome|android)\b/i,"Google"],[/^pan-os|^palo alto/i,"Palo Alto Networks"]];
let items=[],briefVulns=[],direct=[],news=[],directAt="",sources=new Set(),aiOnly=new Set(),nvdOnly=new Set(),malware=[],cases=[],view="attacks",list="llm",group="all",sel="",meta={};
function vendorOf(p,known){
 for(const [rx,v] of ALIAS)if(rx.test(p))return v;
 const l=p.toLowerCase(),hit=known.filter(v=>l===v.toLowerCase()||l.startsWith(v.toLowerCase()+" ")).sort((a,b)=>b.length-a.length)[0];
 return hit||p.split(/\s+/)[0];
}
function fromBriefs(briefs,known,listed){
 const out=new Map();
 for(const b of briefs)for(const v of b.vulns||[]){
  if(v.status!=="zero-day"&&v.status!=="exploited")continue;
  const cves=String(v.cve||"").match(/CVE-\d{4}-\d{4,7}/g)||[];
  if(cves.some(c=>listed.has(c))||/KEV/i.test(v.kev||""))continue;
  const k=v.product+"|"+(cves[0]||"");if(out.has(k)||!iso(v.seen)||(!cves.length&&[...out.values()].some(x=>x.product===v.product)))continue;
  out.set(k,{cve:cves.join(", ")||"No CVE yet",vendor:vendorOf(v.product,known),product:v.product,title:v.flaw||v.product,added:v.seen,due:"",ransomware:false,desc:v.fix?"Fix: "+v.fix:"",link:safe(v.url),reported:true});
 }
 return [...out.values()];
}
const since=()=>{const n=$("va-period").value;return new Date(Date.now()-n*864e5).toISOString().slice(0,10)};
const inGroup=x=>group==="all"||(group==="ai"?isAI(x):kindOf(x.vendor)===group);
const kindOf=v=>NET.has(v)?"net":BIG.has(v)?"big":"other";
function card(x){
 const nvd=/^CVE-/.test(x.cve)&&!x.cve.includes(",")?"https://nvd.nist.gov/vuln/detail/"+x.cve:"";
 return '<article class="va-card'+(x.reported?" reported":"")+'"><div class="va-tags"><span class="va-tag '+(x.reported?"rep":"cisa")+'">'+(x.byVendor?"Vendor confirmed, not on CISA list":x.reported?"Reported, not on CISA list":"CISA confirmed")+'</span>'+(x.vendorSays?'<span class="va-tag plain">Vendor confirmed too</span>':"")+(x.ransomware?'<span class="va-tag ran">Used in ransomware</span>':"")+'<time datetime="'+E(x.added)+'">'+E(fmt(x.added))+'</time></div><h3>'+E(x.title)+'</h3><p class="va-prod">'+E(x.reported?x.product:x.vendor+" · "+x.product)+'</p><p class="va-cve">'+E(x.cve)+'</p>'+(x.desc?'<p>'+E(x.desc)+'</p>':"")+(x.due?'<p class="va-due">CISA patch deadline for US agencies: <b>'+E(fmt(x.due))+'</b></p>':"")+'<div class="va-links">'+(x.reported?"":'<a target="_blank" rel="noopener noreferrer" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+E(x.cve)+'">CISA entry ↗</a>')+(safe(x.link)?'<a target="_blank" rel="noopener noreferrer" href="'+E(safe(x.link))+'">'+(x.reported?"Source":"Vendor information")+' ↗</a>':"")+(nvd?'<a target="_blank" rel="noopener noreferrer" href="'+nvd+'">CVE details ↗</a>':"")+'</div></article>';
}
const label=v=>group==="ai"&&AI_NAME[v]||v;
const verdictTag=r=>!r.onCisa&&STATUS[r.status]?'<span class="va-tag '+STATUS[r.status][0]+'">'+STATUS[r.status][1]+'</span>':r.kind==="post"?'<span class="va-tag plain">Company post</span>':r.exploited===true?'<span class="va-tag cisa">Vendor: exploited</span>':r.onCisa?'<span class="va-tag cisa">On CISA exploited list'+(r.cves.length>1?" ("+E(r.onCisa)+")":"")+'</span>'+(r.exploited===false?'<span class="va-tag plain">Vendor: not aware of exploitation</span>':""):r.exploited===false?'<span class="va-tag ok">Vendor: no known exploitation</span>':'<span class="va-tag plain">Exploitation not stated</span>';
const directRows=from=>direct.filter(r=>r.date>=from&&((group==="all"?(!r.ai||r.vendor===sel):group==="ai"?r.ai:!r.ai&&kindOf(r.vendor)===group)));
const STATUS={"zero-day":["cisa","Reported as exploited"],"exploited":["cisa","Reported as exploited"],"suspected":["plain","Exploitation suspected"],"poc":["plain","Public exploit, no confirmed attacks"],"not-exploited":["ok","No known exploitation"]};
/* New flaws from vendors whose own pages this site does not read: CISA list entries, then this site's briefs. */
function extraRows(from){
 const own=new Map(),kev=new Map(),out=[],seen=new Set();
 for(const r of direct)for(const c of r.cves)if(!(own.get(c)>r.date))own.set(c,r.date);
 for(const x of items)if(!x.reported){kev.set(x.cve,x.added);if(x.added>=from&&inGroup(x)&&!(own.get(x.cve)>=x.added))out.push({vendor:x.vendor,product:x.product,title:x.title,url:safe(x.link)||"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+encodeURIComponent(x.cve),date:x.added,cves:[x.cve],severity:"",exploited:null,onCisa:x.cve,via:"CISA list"})}
 for(const v of briefVulns){
  const cves=String(v.cve||"").match(/CVE-\d{4}-\d{4,7}/g)||[],vendor=vendorOf(v.product,meta.vendors||[]),k=v.product.toLowerCase();
  if(!iso(v.seen)||v.seen<from||!safe(v.url)||seen.has(k)||!inGroup({vendor,product:v.product})||cves.some(c=>own.get(c)>=v.seen||kev.get(c)>=v.seen))continue;
  seen.add(k);const c=cves.find(c=>kev.has(c));
  out.push({vendor,product:"",title:v.product+": "+v.flaw,url:safe(v.url),date:v.seen,cves,severity:"",exploited:null,onCisa:c,status:v.status,via:"This site's brief"});
 }
 return out;
}
function renderDirect(from,q){
 const extra=sel?[]:extraRows(from),shown=new Set(extra.flatMap(r=>r.cves));
 let rows=[...directRows(from).filter(r=>!(r.cves.length===1&&shown.has(r.cves[0]))),...extra].sort((a,b)=>b.date.localeCompare(a.date)).filter(r=>(!sel||r.vendor===sel)&&(!q||(r.vendor+" "+r.product+" "+r.title+" "+r.cves.join(" ")).toLowerCase().includes(q)));
 const total=rows.length;
 if(!sel){const n=new Map();rows=rows.filter(r=>{const c=(n.get(r.vendor)||0)+1;n.set(r.vendor,c);return c<=2})}
 rows=rows.slice(0,sel?20:24);
 const box=$("va-direct"),who=sel?label(sel):group==="ai"?"AI companies":"vendors";
 if(!rows.length){box.innerHTML=sel?'<h2>Straight from '+E(who)+'</h2><p class="va-hint">'+(nvdOnly.has(sel)?"This site checks public CVE records for "+E(who)+", covering about the last four months, and has none to show for this period. Cloud services often get no CVE, so also check the vendor's own site.":sources.has(sel)?"This site reads public security advisories from "+E(who)+" and found none in this period.":"This site does not read advisories from "+E(who)+" directly yet. Use the vendor links on each flaw.")+'</p>':"";return}
 box.innerHTML='<h2>'+(sel?"Straight from "+E(who):"Latest from "+who)+'</h2><p class="va-hint">Read from the vendors\' own security pages'+(directAt?" on "+E(directAt):"")+'.'+(rows.some(r=>r.via)?" Entries marked “From” come from public CVE records"+(sel?"":", CISA's exploited list or this site's briefs")+" instead.":"")+' An advisory is a flaw the vendor disclosed. It is <b>not</b> an attack unless marked “Vendor: exploited”, “Reported as exploited” or “On CISA exploited list”.'+(sel&&total>rows.length?" Newest "+rows.length+" of "+total+".":"")+'</p><ul>'+rows.map(r=>'<li><time>'+E(fmt(r.date))+'</time><div><a target="_blank" rel="noopener noreferrer" href="'+E(r.url)+'">'+E(r.title)+' ↗</a><div class="va-meta">'+(sel?"":'<b>'+E(label(r.vendor))+'</b>')+(r.product?'<span>'+E(r.product)+'</span>':"")+verdictTag(r)+(r.via?'<span>From: '+E(r.via)+'</span>':"")+(r.severity&&!/^none$/i.test(r.severity)?'<span>'+E(r.severity[0].toUpperCase()+r.severity.slice(1))+'</span>':"")+(r.cves.length?'<span>'+E(r.cves.slice(0,2).join(", ")+(r.cves.length>2?" +"+(r.cves.length-2):""))+'</span>':"")+'</div></div></li>').join("")+'</ul>';
}
const linkTo=(u,t)=>'<a target="_blank" rel="noopener noreferrer" href="'+E(safe(u))+'">'+E(t)+' ↗</a>';
const RISK=window.AI_RISKS;
/* Real items whose own wording matches a risk. Confirmed flaws first, then news, then vendor advisories. */
const AGENTS=new Set(["Anthropic","OpenAI","Google","GitHub","Cursor","LangChain","Flowise","Langflow","CrewAI","Dify","Model Context Protocol"]);
function examples(rx,id){
 if(!rx)return [];
 const agent=id.startsWith("ASI"),supply=/04$/.test(id),isCase=new Set(cases.map(c=>c.url));
 const seen=new Set(),out=[];
 const add=(t,u,d,k,x)=>{if(rx.test(x)&&safe(u)&&!seen.has(u)){seen.add(u);out.push({t,u,d,k})}};
 if(supply)cases.forEach(c=>{if(!seen.has(c.url)){seen.add(c.url);out.push({t:c.title,u:c.url,d:c.date,k:"Reported case"})}});
 items.filter(x=>isAI(x)&&(!agent||AGENTS.has(x.vendor))).forEach(x=>add(x.title,x.reported?x.link:"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+x.cve,x.added,x.reported?"Reported":"CISA confirmed",x.title+" "+x.desc));
 news.filter(n=>supply||!isCase.has(n.url)).forEach(n=>add(n.title,n.url,n.date,"News",n.title+" "+n.summary));
 direct.filter(r=>r.ai&&r.kind!=="post"&&(!agent||AGENTS.has(r.vendor))).forEach(r=>add(r.vendor+": "+r.title,r.url,r.date,"Advisory",r.title));
 return out;
}
function owaspHTML(q){
 const L=RISK[list];
 return '<h2>'+E(L.title)+'</h2><p class="va-hint">'+E(L.when)+' by the OWASP GenAI Security Project. '+linkTo("https://genai.owasp.org/","Read the official lists")+'. Explanations are in our own words. Examples are matched automatically by wording, not by OWASP.</p><div class="va-groups" role="group" aria-label="OWASP list"><button type="button" data-l="llm" aria-pressed="'+(list==="llm")+'">LLM apps</button><button type="button" data-l="agent" aria-pressed="'+(list==="agent")+'">AI agents</button></div><ol class="va-risks">'+L.items.map(([id,name,what,fix,rx])=>{
  const ex=examples(rx,id),hit=!q||(id+" "+name+" "+what).toLowerCase().includes(q);if(!hit)return "";
  return '<li class="va-card'+(/04$/.test(id)?" hot":"")+'"><div class="va-tags"><span class="va-tag plain">'+id+'</span>'+(/04$/.test(id)?'<button type="button" class="va-inline" data-w="supply">See supply chain attacks</button>':"")+'</div><h3>'+E(name)+'</h3><p>'+E(what)+'</p><p><b>What to do:</b> '+E(fix)+'</p>'+(ex.length?'<details><summary>'+ex.length+' related '+(ex.length===1?"item":"items")+' on this site</summary><ul>'+ex.slice(0,6).map(e=>'<li>'+linkTo(e.u,e.t)+'<span>'+E(e.k)+" · "+E(fmt(e.d))+'</span></li>').join("")+'</ul></details>':'<p class="va-small">No matching items on this site yet.</p>')+'</li>'}).join("")+'</ol>';
}
function supplyHTML(from,q){
 const m=t=>!q||t.toLowerCase().includes(q),S=RISK.supply,cs=cases.filter(c=>c.date>=from&&m(c.title+" "+c.summary)),ml=malware.filter(p=>p.date>=from&&m(p.name));
 return '<h2>AI supply chain attacks</h2><p class="va-intro">Attackers do not always target your AI system. They tamper with something it depends on: a package, a model, a plugin or an agent skill. OWASP lists this as <b>LLM04:2026 Supply Chain</b> and <b>ASI04 Agentic Supply Chain Vulnerabilities</b>.</p><h3>How it happens</h3><div class="va-ways">'+S.ways.map(([t,d])=>'<div><b>'+E(t)+'</b><p>'+E(d)+'</p></div>').join("")+'</div><h3>Reported cases</h3>'+(cs.length?'<ul class="va-plain">'+cs.slice(0,20).map(c=>'<li><time>'+E(fmt(c.date))+'</time><div>'+linkTo(c.url,c.title)+(c.summary?'<p>'+E(c.summary)+'</p>':"")+'</div></li>').join("")+'</ul>':'<p class="va-empty">No reported cases in this period.</p>')+'<h3>Malicious packages with AI names</h3><p class="va-hint">From GitHub\'s malware advisories'+(directAt?", read "+E(directAt):"")+'. Do not install these. Chosen by name, so a few may have nothing to do with AI. Check the affected versions, because some are real projects that were hijacked.</p>'+(ml.length?'<div class="va-tablewrap" tabindex="0" role="region" aria-label="Malicious packages"><table class="va-table"><thead><tr><th>Package</th><th>Registry</th><th>Affected versions</th><th>Published</th></tr></thead><tbody>'+ml.slice(0,40).map(p=>'<tr><td>'+linkTo(p.url,p.name)+'</td><td>'+E(p.ecosystem)+'</td><td>'+E(p.versions==="> 0"||p.versions===">= 0"?"All":p.versions||"See advisory")+'</td><td>'+E(fmt(p.date))+'</td></tr>').join("")+'</tbody></table></div>':'<p class="va-empty">None found in this period.</p>')+'<h3>How to reduce the risk</h3><ul class="va-checks">'+S.checks.map(c=>'<li>'+E(c)+'</li>').join("")+'</ul>';
}
function renderView(from,q){
 const ai=group==="ai",extra=ai&&view!=="attacks";
 $("va-views").hidden=!ai;$("va-views").querySelectorAll("button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.w===view));
 $("va-extra").hidden=!extra;$("va-extra").innerHTML=extra?(view==="owasp"?owaspHTML(q):supplyHTML(from,q)):"";
 for(const id of ["va-vendors","va-ai","va-direct","va-title","va-nums","va-list","va-more","va-ainews"])$(id).classList.toggle("va-off",extra);
}
function render(){
 const from=since(),q=$("va-q").value.toLowerCase().trim(),rows=items.filter(x=>x.added>=from&&inGroup(x));
 const count=new Map();rows.forEach(x=>count.set(x.vendor,(count.get(x.vendor)||0)+1));
 (group==="ai"?[...AI_MAIN,...direct.filter(r=>r.ai).map(r=>r.vendor)]:[...ALWAYS,...sources,...listedVendors()].filter(v=>!aiOnly.has(v)&&(group==="all"||kindOf(v)===group))).forEach(v=>{if(!count.has(v))count.set(v,0)});if(sel&&!count.has(sel))count.set(sel,0);
 const rank=v=>group==="ai"&&AI_MAIN.includes(v)?AI_MAIN.indexOf(v):99,hits=directRows(from);
 const vendors=[...count].filter(([v])=>v===sel||(!q||label(v).toLowerCase().includes(q)||hits.some(r=>r.vendor===v&&(r.title+r.product+r.cves.join()).toLowerCase().includes(q))||rows.some(x=>x.vendor===v&&(x.title+x.product+x.cve).toLowerCase().includes(q)))).sort((a,b)=>rank(a[0])-rank(b[0])||b[1]-a[1]||a[0].localeCompare(b[0]));
 $("va-vendors").innerHTML='<button type="button" data-v="" aria-pressed="'+!sel+'"><span>'+(group==="ai"?"All AI products":"All vendors")+'</span><b>'+rows.length+'</b></button>'+vendors.map(([v,n])=>'<button type="button" data-v="'+E(v)+'" aria-pressed="'+(sel===v)+'"><span>'+E(label(v))+'</span><b>'+n+'</b></button>').join("");
 const list=rows.filter(x=>(!sel||x.vendor===sel)&&(!q||(x.vendor+" "+x.title+" "+x.product+" "+x.cve+" "+x.desc).toLowerCase().includes(q))).sort((a,b)=>b.added.localeCompare(a.added));
 $("va-title").textContent=group==="ai"?(sel?label(sel)+": confirmed attacks":"Confirmed attacks on AI products"):sel?sel+": confirmed attacks":"All confirmed attacks";
 $("va-nums").innerHTML=[["Exploited flaws",list.length],["CISA confirmed",list.filter(x=>!x.reported).length],["Used in ransomware",list.filter(x=>x.ransomware).length],["Newest",list[0]?fmt(list[0].added):"None"]].map(([l,n])=>'<div><span>'+l+'</span><b>'+E(n)+'</b></div>').join("");
 const max=60;$("va-list").innerHTML=list.length?list.slice(0,max).map(card).join(""):'<p class="va-empty">'+(q?"Nothing matches your search":"No confirmed attacks on "+E(sel?label(sel):"these vendors")+" are recorded")+' in this period. That does not prove there were none. Try a longer period'+(sel?", or see all known flaws from every year below":"")+'.</p>';
 $("va-more").textContent=list.length>max?"Showing the newest "+max+" of "+list.length+". Pick a vendor to narrow the list.":"";
 const ai=group==="ai",stories=ai?news.filter(n=>n.date>=from&&(!q||(n.title+" "+n.summary).toLowerCase().includes(q))).slice(0,15):[];
 $("va-ai").hidden=!ai;$("va-ainews").hidden=!stories.length;
 if(stories.length)$("va-ainews").innerHTML='<h2>AI security in the news</h2><p class="va-hint">From this site\'s daily briefs. These are reported stories, <b>not</b> confirmed attacks on a vendor\'s product.</p><ul>'+stories.map(n=>'<li><time>'+E(fmt(n.date))+'</time><div><a target="_blank" rel="noopener noreferrer" href="'+E(n.url)+'">'+E(n.title)+' ↗</a><p>'+E(n.summary)+'</p></div></li>').join("")+'</ul>';
 renderDirect(from,q);renderView(from,q);
 dispatchEvent(new CustomEvent("va-pick",{detail:{vendor:sel,name:sel?label(sel):"",q:$("va-q").value.trim(),hidden:group==="ai"&&view!=="attacks"}}));
}
const HASH={attacks:"#ai",supply:"#ai-supply-chain",owasp:"#ai-owasp"};
const setGroup=g=>{group=g;sel="";view="attacks";$("va-groups").querySelectorAll("button").forEach(x=>x.setAttribute("aria-pressed",x.dataset.g===g))};
const base=()=>group==="ai"?HASH[view]:location.pathname;
const setView=w=>{view=w;sel="";history.replaceState(null,"",base());render();$("va-views").scrollIntoView({block:"start",behavior:matchMedia("(prefers-reduced-motion:reduce)").matches?"auto":"smooth"})};
$("va-views").addEventListener("click",e=>{const b=e.target.closest("[data-w]");if(b)setView(b.dataset.w)});
$("va-extra").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;if(b.dataset.w)setView(b.dataset.w);else if(b.dataset.l){list=b.dataset.l;render();$("va-extra").querySelector('[data-l="'+list+'"]').focus()}});
function pick(v,push){sel=v;if(push)history.replaceState(null,"",v&&group!=="ai"?"#"+slug(v):base());render()}
$("va-vendors").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;pick(b.dataset.v,true);$("va-title").scrollIntoView({block:"start",behavior:matchMedia("(prefers-reduced-motion:reduce)").matches?"auto":"smooth"})});
$("va-groups").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;setGroup(b.dataset.g);history.replaceState(null,"",base());render()});
$("va-period").addEventListener("change",render);$("va-q").addEventListener("input",render);
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
const fromHash=()=>{const h=location.hash.slice(1);if(!h)return;const w=Object.keys(HASH).find(k=>HASH[k]==="#"+h);if(w){if(group!=="ai"||view!==w){setGroup("ai");view=w;render()}return}const v=[...new Set([...ALWAYS,...items.map(x=>x.vendor),...direct.map(x=>x.vendor),...sources,...listedVendors()])].find(x=>slug(x)===h);if(v){if(group!=="all")setGroup("all");pick(v,false)}};
addEventListener("hashchange",fromHash);
async function load(){
 const [k,b,w,h]=await Promise.allSettled([get("assets/vendor-attacks.json"),get("briefs.json"),get("assets/vendor-direct.json"),get("intelligence-history.json")]);
 if(k.status==="rejected"||!Array.isArray(k.value.items))throw Error("No data");
 meta=k.value;meta.items.forEach(x=>{x.vendor=canon(x.vendor)});const listed=new Set(meta.items.map(x=>x.cve));
 items=[...meta.items.filter(x=>x.vendor&&iso(x.added)),...(b.status==="fulfilled"&&Array.isArray(b.value)?fromBriefs(b.value,meta.vendors||[],listed):[])];
 briefVulns=b.status==="fulfilled"&&Array.isArray(b.value)&&b.value[0]?(b.value.find(d=>Array.isArray(d.vulns)&&d.vulns.length)?.vulns||[]).filter(v=>v&&typeof v.product==="string"&&typeof v.flaw==="string"):[];
 news=b.status==="fulfilled"&&Array.isArray(b.value)?b.value.flatMap(d=>(d.items||[]).filter(i=>i.cat==="ai"&&iso(d.date)&&safe(i.url)&&!/^(industry|defence)$/i.test(i.tag||"")).map(i=>({date:d.date,title:i.title,summary:i.summary||"",url:safe(i.url)}))).sort((a,b)=>b.date.localeCompare(a.date)):[];
 if(w.status==="fulfilled"&&Array.isArray(w.value.items)){
  direct=w.value.items.filter(r=>r&&r.vendor&&typeof r.title==="string"&&iso(r.date)&&safe(r.url)&&!/[\u0370-\u1fff\u3040-\ud7ff]/.test(r.title)&&!(r.kind==="post"&&/^(how|introducing)\b/i.test(r.title))).map(r=>({...r,vendor:canon(r.vendor),url:safe(r.url),cves:Array.isArray(r.cves)?r.cves:[],product:r.product||"",severity:String(r.severity||"")}));
  malware=(Array.isArray(w.value.malware)?w.value.malware:[]).filter(p=>p&&typeof p.name==="string"&&iso(p.date)&&safe(p.url));
  directAt=new Date(w.value.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"});
  const SHOWN={"NetScaler":"Citrix","ManageEngine (Zoho)":"Zoho"},secure=new Set(direct.filter(r=>!r.ai).map(r=>r.vendor));
  sources=new Set([...direct.map(r=>r.vendor),"OpenAI","Google",...Object.entries(w.value.nvd||{}).filter(([,s])=>s.read).map(([v])=>SHOWN[v]||v)]);
  nvdOnly=new Set(Object.keys(w.value.nvd||{}).map(v=>SHOWN[v]||v).filter(v=>!direct.some(r=>r.vendor===v&&!r.via)));
  aiOnly=new Set(direct.filter(r=>r.ai&&!secure.has(r.vendor)).map(r=>r.vendor).concat("OpenAI"));
  direct.forEach(r=>{const c=r.cves.find(c=>listed.has(c));if(c)r.onCisa=c});
  const said=new Set(direct.filter(r=>r.exploited===true).flatMap(r=>r.cves));
  items.forEach(x=>{if(!x.reported&&said.has(x.cve))x.vendorSays=true});
  /* The vendor says it was exploited but CISA has not listed it: keep it, clearly labelled. Single-flaw advisories only. */
  for(const r of direct)if(r.exploited===true&&r.cves.length===1&&!listed.has(r.cves[0])&&!items.some(x=>x.cve.includes(r.cves[0])))items.push({cve:r.cves[0],vendor:r.vendor,product:r.product||r.vendor,title:r.title,added:r.date,due:"",ransomware:false,desc:"",link:r.url,reported:true,byVendor:true});
 }
 /* Supply chain cases: reviewed brief stories and archive records that mention both AI and the supply chain. */
 const SC=/supply[- ]chain|malicious (package|version|skill|model|repositor)|poisoned (package|version)|fake .{0,20}skills?|rotsquat|updater|pull requests? opened|repositories built to probe/i,AIW=/\bAI\b|LLM|\bagent|\bmodels?\b|MCP|Milvus|Hugging Face|\bskills?\b/i,seen=new Set();
 cases=[...(b.status==="fulfilled"&&Array.isArray(b.value)?b.value.flatMap(d=>(d.items||[]).map(i=>({date:d.date,title:i.title,summary:i.summary||"",url:i.url,tag:i.tag||"",brief:true}))):[]),...(h.status==="fulfilled"&&Array.isArray(h.value.records)?h.value.records.map(r=>({date:r.date,title:r.title,summary:r.summary||"",url:r.url,tag:(r.topics||[]).includes("supply")?"Supply chain":""})):[])].filter(c=>{const t=c.title+" "+c.summary;if(!iso(c.date)||!safe(c.url)||!AIW.test(t)||!(SC.test(t)||(c.brief&&/supply chain/i.test(c.tag)))||seen.has(c.title))return false;seen.add(c.title);return true}).sort((x,y)=>y.date.localeCompare(x.date));
 $("va-updated").textContent="CISA list read "+new Date(meta.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+(meta.catalog?" · catalog version "+meta.catalog:"")+" · refreshes automatically, usually within a few hours";
 render();fromHash();
}
load().catch(()=>{$("va-list").innerHTML='<p class="va-empty">The data could not be loaded. Reload the page to try again.</p>'});
setInterval(()=>{if(!document.hidden)load().catch(()=>{})},9e5);
})();
