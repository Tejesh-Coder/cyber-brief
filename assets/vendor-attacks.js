/* Vendor attacks: flaws confirmed as exploited, grouped by the vendor whose product was attacked. */
(()=>{
"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return""}};
const iso=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||""),fmt=d=>iso(d)?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"";
const slug=v=>v.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");
const get=u=>fetch(u,{cache:"no-store"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()});
const NET=new Set(["Cisco","Palo Alto Networks","Fortinet","Check Point","SonicWall","Ivanti","F5","Citrix","Juniper","Sophos","Trend Micro","Barracuda Networks","Trellix","WatchGuard","Zyxel","Arista","CrowdStrike","SentinelOne","Zscaler","RSA","Pulse Secure","Array Networks","Aruba","D-Link","TP-Link","NETGEAR","MikroTik","Ubiquiti","Symantec","McAfee","BeyondTrust","CyberArk","Ping Identity","Okta"]);
const BIG=new Set(["Microsoft","Apple","Google","Oracle","Adobe","SAP","IBM","Broadcom","VMware","Linux","Red Hat","Apache","Android","Amazon"]);
/* AI products only: model gateways and servers, agent builders, ML frameworks and products named as AI. */
const AI_RX=/\b(AI|LLM|MCP|GenAI|Copilot|ChatGPT|LiteLLM|Langflow|LangChain|LangGraph|LlamaIndex|Flowise|Dify|Ollama|vLLM|GPUStack|MLflow|Ray|Gradio|Hugging ?Face|PyTorch|TensorFlow|Triton|Open ?WebUI|ComfyUI|AutoGPT|CrewAI|MONAI|SGLang|Kubeflow|OpenAI|Anthropic)\b/i;
const isAI=x=>AI_RX.test(x.product)||AI_RX.test(x.vendor);
const ALWAYS=["Cisco","Palo Alto Networks","Fortinet","Microsoft","Check Point","Ivanti"];
/* Vendors whose own advisory feed this site reads. */
const FEED={"Cisco":["cisco"],"Palo Alto Networks":["paloalto"],"Fortinet":["fortinet"],"Microsoft":["microsoft"],"GitLab":["gitlab"],"Amazon":["aws"]};
const ALIAS=[[/^six apart|^movable type/i,"Six Apart"],[/^vmware/i,"Broadcom"],[/^(ios|ipados|macos)\b/i,"Apple"],[/^(windows|exchange|sharepoint)\b/i,"Microsoft"],[/^(chrome|android)\b/i,"Google"],[/^pan-os|^palo alto/i,"Palo Alto Networks"]];
let items=[],feed=[],news=[],group="all",sel="",meta={};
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
 return '<article class="va-card'+(x.reported?" reported":"")+'"><div class="va-tags"><span class="va-tag '+(x.reported?"rep":"cisa")+'">'+(x.reported?"Reported, not on CISA list":"CISA confirmed")+'</span>'+(x.ransomware?'<span class="va-tag ran">Used in ransomware</span>':"")+'<time datetime="'+E(x.added)+'">'+E(fmt(x.added))+'</time></div><h3>'+E(x.title)+'</h3><p class="va-prod">'+E(x.reported?x.product:x.vendor+" · "+x.product)+'</p><p class="va-cve">'+E(x.cve)+'</p>'+(x.desc?'<p>'+E(x.desc)+'</p>':"")+(x.due?'<p class="va-due">CISA patch deadline for US agencies: <b>'+E(fmt(x.due))+'</b></p>':"")+'<div class="va-links">'+(x.reported?"":'<a target="_blank" rel="noopener noreferrer" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve='+E(x.cve)+'">CISA entry ↗</a>')+(safe(x.link)?'<a target="_blank" rel="noopener noreferrer" href="'+E(safe(x.link))+'">'+(x.reported?"Source":"Vendor information")+' ↗</a>':"")+(nvd?'<a target="_blank" rel="noopener noreferrer" href="'+nvd+'">CVE details ↗</a>':"")+'</div></article>';
}
function render(){
 const from=since(),q=$("va-q").value.toLowerCase().trim(),rows=items.filter(x=>x.added>=from&&inGroup(x));
 const count=new Map();rows.forEach(x=>count.set(x.vendor,(count.get(x.vendor)||0)+1));
 if(group!=="ai")ALWAYS.forEach(v=>{if(!count.has(v)&&(group==="all"||kindOf(v)===group))count.set(v,0)});if(sel&&!count.has(sel))count.set(sel,0);
 const vendors=[...count].filter(([v])=>v===sel||(!q||v.toLowerCase().includes(q)||rows.some(x=>x.vendor===v&&(x.title+x.product+x.cve).toLowerCase().includes(q)))).sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]));
 $("va-vendors").innerHTML='<button type="button" data-v="" aria-pressed="'+!sel+'"><span>'+(group==="ai"?"All AI products":"All vendors")+'</span><b>'+rows.length+'</b></button>'+vendors.map(([v,n])=>'<button type="button" data-v="'+E(v)+'" aria-pressed="'+(sel===v)+'"><span>'+E(v)+'</span><b>'+n+'</b></button>').join("");
 const list=rows.filter(x=>(!sel||x.vendor===sel)&&(!q||(x.vendor+" "+x.title+" "+x.product+" "+x.cve+" "+x.desc).toLowerCase().includes(q))).sort((a,b)=>b.added.localeCompare(a.added));
 $("va-title").textContent=group==="ai"?(sel?sel+": AI products":"Confirmed attacks on AI products"):sel||"All vendors";
 $("va-nums").innerHTML=[["Exploited flaws",list.length],["CISA confirmed",list.filter(x=>!x.reported).length],["Used in ransomware",list.filter(x=>x.ransomware).length],["Newest",list[0]?fmt(list[0].added):"None"]].map(([l,n])=>'<div><span>'+l+'</span><b>'+E(n)+'</b></div>').join("");
 const max=60;$("va-list").innerHTML=list.length?list.slice(0,max).map(card).join(""):'<p class="va-empty">'+(q?"Nothing matches your search":"No confirmed attacks on "+E(sel||"these vendors")+" are recorded")+' in this period. That does not prove there were none. Try a longer period.</p>';
 $("va-more").textContent=list.length>max?"Showing the newest "+max+" of "+list.length+". Pick a vendor to narrow the list.":"";
 const ai=group==="ai",stories=ai?news.filter(n=>n.date>=from&&(!q||(n.title+" "+n.summary).toLowerCase().includes(q))).slice(0,15):[];
 $("va-ai").hidden=!ai;$("va-ainews").hidden=!stories.length;
 if(stories.length)$("va-ainews").innerHTML='<h2>AI security in the news</h2><p class="va-hint">From this site\'s daily briefs. These are reported stories, <b>not</b> confirmed attacks on a vendor\'s product.</p><ul>'+stories.map(n=>'<li><time>'+E(fmt(n.date))+'</time><div><a target="_blank" rel="noopener noreferrer" href="'+E(n.url)+'">'+E(n.title)+' ↗</a><p>'+E(n.summary)+'</p></div></li>').join("")+'</ul>';
 const adv=sel&&!ai?feed.filter(r=>(FEED[sel]||[]).includes(r.source)).sort((a,b)=>b.date.localeCompare(a.date)).slice(0,12):[];
 $("va-adv").hidden=!adv.length;
 if(adv.length)$("va-adv").innerHTML='<h2>Latest '+E(sel)+' security advisories</h2><p class="va-hint">Published by the vendor. These are <b>not</b> confirmed attacks.</p><ul>'+adv.map(r=>'<li><time>'+E(fmt(r.date))+'</time><a target="_blank" rel="noopener noreferrer" href="'+E(safe(r.url))+'">'+E(r.title)+' ↗</a></li>').join("")+'</ul>';
}
const setGroup=g=>{group=g;sel="";$("va-groups").querySelectorAll("button").forEach(x=>x.setAttribute("aria-pressed",x.dataset.g===g))};
const base=()=>group==="ai"?"#ai":location.pathname;
function pick(v,push){sel=v;if(push)history.replaceState(null,"",v&&group!=="ai"?"#"+slug(v):base());render()}
$("va-vendors").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;pick(b.dataset.v,true);$("va-title").scrollIntoView({block:"start",behavior:matchMedia("(prefers-reduced-motion:reduce)").matches?"auto":"smooth"})});
$("va-groups").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;setGroup(b.dataset.g);history.replaceState(null,"",base());render()});
$("va-period").addEventListener("change",render);$("va-q").addEventListener("input",render);
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("cyber-portal-theme",root.dataset.theme)}catch{}paint()});
const fromHash=()=>{const h=location.hash.slice(1);if(!h)return;if(h==="ai"){if(group!=="ai"){setGroup("ai");render()}return}const v=[...new Set([...ALWAYS,...items.map(x=>x.vendor)])].find(x=>slug(x)===h);if(v){if(group!=="all")setGroup("all");pick(v,false)}};
addEventListener("hashchange",fromHash);
async function load(){
 const [k,b,w]=await Promise.allSettled([get("assets/vendor-attacks.json"),get("briefs.json"),get("daily-source-watch.json")]);
 if(k.status==="rejected"||!Array.isArray(k.value.items))throw Error("No data");
 meta=k.value;const listed=new Set(meta.items.map(x=>x.cve));
 items=[...meta.items.filter(x=>x.vendor&&iso(x.added)),...(b.status==="fulfilled"&&Array.isArray(b.value)?fromBriefs(b.value,meta.vendors||[],listed):[])];
 news=b.status==="fulfilled"&&Array.isArray(b.value)?b.value.flatMap(d=>(d.items||[]).filter(i=>i.cat==="ai"&&iso(d.date)&&safe(i.url)&&!/^(industry|defence)$/i.test(i.tag||"")).map(i=>({date:d.date,title:i.title,summary:i.summary||"",url:safe(i.url)}))).sort((a,b)=>b.date.localeCompare(a.date)):[];
 feed=w.status==="fulfilled"?(w.value.records||[]).filter(r=>safe(r.url)&&iso(r.date)):[];
 $("va-updated").textContent="CISA list read "+new Date(meta.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+(meta.catalog?" · catalog version "+meta.catalog:"")+" · refreshes about every hour";
 render();fromHash();
}
load().catch(()=>{$("va-list").innerHTML='<p class="va-empty">The data could not be loaded. Reload the page to try again.</p>'});
setInterval(()=>{if(!document.hidden)load().catch(()=>{})},9e5);
})();
