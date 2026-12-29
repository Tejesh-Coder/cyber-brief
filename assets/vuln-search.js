/* Search known flaws by product, vendor, words or CVE number. The lists are downloaded and searched in this browser. */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const LIVE="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/",KEV="https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
const safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return ""}},day=d=>/^\d{4}-\d\d-\d\d$/.test(d||"")?d:"";
const norm=s=>" "+String(s||"").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g," ").trim()+" ",isCve=s=>/^CVE-\d{4}-\d{4,}$/.test(s);
const long=d=>new Date(d+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
const get=u=>{const a=new AbortController(),t=setTimeout(()=>a.abort(),20000);return fetch(u,{signal:a.signal,credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>r.ok?r.json():null).catch(()=>null).finally(()=>clearTimeout(t))};
/* one name per vendor, shared with the Vendor attacks page */
const CANON={"VMware":"Broadcom","VMware Tanzu":"Broadcom","QNAP Systems":"QNAP","Hewlett Packard (HP)":"HP","Meta Platforms":"Meta","Grafana Labs":"Grafana","PHP":"PHP Group","D-Link and TRENDnet":"TRENDnet"},canon=v=>CANON[v]||v,SKIP=new Set(["Npm package","IETF"]);
let index;
function load(){return index||=Promise.all([get("briefs.json"),get(KEV),get(LIVE+"vendor-direct.json"),get(LIVE+"euvd.json"),get(LIVE+"exploit-db.json"),get(LIVE+"live-feed.json"),get(LIVE+"epss.json"),get(LIVE+"package-flaws.json")]).then(([b,k,v,u,x,f,p,g])=>{
 const M=new Map(),page=new Set(["Microsoft"]),at=(id,key=id)=>{let o=M.get(key);if(!o)M.set(key,o={id,name:"",title:"",text:"",names:"",date:"",sev:"",src:"",rank:4,vs:new Set(),nl:[],cwe:new Set()});return o};
 const add=(o,n)=>{for(const q of["name","title","date","sev","src","fix"])if(!o[q]&&n[q])o[q]=n[q];o.names+=" "+(n.name||"");if(n.name)o.nl.push(norm(n.name));o.text+=" "+(n.name||"")+" "+(n.title||"")+" "+(n.more||"")};
 for(const e of Array.isArray(b)?b:[])for(const q of e.vulns||[]){
  const ids=(String(q.cve||"").match(/CVE-\d{4}-\d{4,}/gi)||[]).map(c=>c.toUpperCase());
  for(const id of ids.length?ids:[""]){const o=at(id||(/GHSA/i.test(q.cve)?q.cve:""),id||"b:"+norm(q.product));const first=!o.status;add(o,{name:q.product,title:q.flaw,date:day(q.seen),sev:q.cvss,src:safe(q.url),fix:q.fix});if(first){o.status=q.status;if(q.status==="zero-day"||q.status==="exploited")o.rank=1;else if(q.status==="poc"||q.status==="suspected")o.rank=2}}}
 for(const q of k?.vulnerabilities||[]){const o=at(q.cveID);const vn=canon(q.vendorProject);o.vs.add(vn);o.kv=vn;if(!SKIP.has(vn))page.add(vn);add(o,{name:q.vendorProject+(q.product&&!q.product.startsWith(q.vendorProject)?" "+q.product:""),title:q.shortDescription,more:q.vulnerabilityName,date:day(q.dateAdded)});o.kev=q.dateAdded;(q.cwes||[]).forEach(w=>o.cwe.add(w));o.due=q.dueDate;o.ransom=q.knownRansomwareCampaignUse==="Known";o.rank=1}
 for(const q of u?.items||[])for(const id of q.cves||[]){const o=at(id);add(o,{name:q.product,title:q.title,date:day(q.date),src:safe(q.url)});o.eu=true;o.rank=1}
 for(const q of v?.items||[])for(const id of q.cves||[]){const o=at(id);o.vs.add(canon(q.vendor));page.add(canon(q.vendor));add(o,{name:q.vendor+(q.product&&!q.product.toLowerCase().includes(q.vendor.toLowerCase())?" "+q.product:""),title:q.title,date:day(q.date),sev:q.severity,src:safe(q.url)});(q.cwe||[]).forEach(w=>o.cwe.add(w));if(q.exploited){o.told=true;o.rank=1}}
 for(const q of x?.items||[])for(const id of q.cves||[]){const o=at(id);add(o,{name:q.title.split(" - ")[0],title:q.title,date:day(q.date)});o.edb=safe(q.url);o.rank=Math.min(o.rank,2)}
 for(const q of f?.records||[])for(const id of q.cves||[]){if(!isCve(id))continue;const o=at(id);add(o,{title:String(q.title||"").replace(/^CVE-[\d-]+:\s*/,""),date:day(q.date),sev:q.severity==="known exploited"?"":q.severity,src:safe(q.url)})}
 for(const q of g?.items||[])for(const id of q.c.length?q.c:[q.g||q.id]){const o=at(id);add(o,{name:q.n+" ("+q.e+" package)",title:q.t,date:day(q.d),sev:q.s,fix:q.f?"version "+q.f+" or later":"",src:"https://osv.dev/vulnerability/"+q.id});q.w.forEach(w=>o.cwe.add(w))}
 const S=p?.scores||{};
 for(const o of M.values()){o.page=[...o.vs].find(z=>page.has(z))||"";o.n=norm(o.names+" "+o.id);o.h=norm(o.text+" "+o.id);o.epss=+(S[o.id]?.[0]||0);if(o.epss>=.1)o.rank=Math.min(o.rank,2);if(o.rank>2&&(/critical|high/i.test(o.sev)||parseFloat(o.sev)>=7))o.rank=3}
 const miss=[["our briefs",b],["CISA’s exploited list",k],["vendor advisories",v],["the EU database",u],["Exploit-DB",x],["the live feed",f],["package flaws",g]].filter(z=>!z[1]).map(z=>z[0]);
 if(miss.length)index=null;
 return {all:[...M.values()],miss}})}

/* MITRE CWE names for the most common weaknesses */
const CWE={20:"Improper input validation",22:"Path traversal",59:"Link following",74:"Injection",77:"Command injection",78:"OS command injection",79:"Cross-site scripting",88:"Argument injection",89:"SQL injection",94:"Code injection",95:"Eval injection",98:"File inclusion",113:"HTTP response splitting",116:"Improper output encoding",119:"Memory buffer error",120:"Classic buffer overflow",121:"Stack buffer overflow",122:"Heap buffer overflow",125:"Out-of-bounds read",134:"Format string",190:"Integer overflow",191:"Integer underflow",200:"Information exposure",203:"Observable discrepancy",250:"Unnecessary privileges",264:"Permissions and access control",269:"Improper privilege management",276:"Incorrect default permissions",284:"Improper access control",285:"Improper authorization",287:"Improper authentication",288:"Authentication bypass",290:"Authentication bypass by spoofing",294:"Capture and replay",295:"Improper certificate validation",306:"Missing authentication",307:"Unlimited login attempts",311:"Missing encryption",312:"Cleartext storage",319:"Cleartext transmission",321:"Hard-coded key",326:"Weak encryption",327:"Broken cryptography",345:"Insufficient data authenticity checks",346:"Origin validation error",347:"Improper signature verification",352:"Cross-site request forgery",362:"Race condition",367:"Check-then-use race",384:"Session fixation",399:"Resource management error",400:"Uncontrolled resource use",401:"Memory leak",404:"Improper resource shutdown",415:"Double free",416:"Use after free",426:"Untrusted search path",427:"Uncontrolled search path",434:"Unrestricted file upload",441:"Unintended proxy",444:"HTTP request smuggling",470:"Unsafe reflection",476:"NULL pointer dereference",494:"Download without integrity check",502:"Unsafe deserialization",506:"Embedded malicious code",522:"Weakly protected credentials",532:"Secrets in log files",552:"Files open to outsiders",601:"Open redirect",610:"External resource reference",611:"XML external entity",613:"Insufficient session expiration",639:"Bypass with user-controlled key",640:"Weak password recovery",665:"Improper initialization",668:"Resource exposed to wrong sphere",693:"Protection mechanism failure",697:"Incorrect comparison",704:"Incorrect type conversion",732:"Incorrect permissions",749:"Exposed dangerous method",754:"Unusual conditions not checked",770:"No limit on resource use",772:"Missing resource release",776:"XML entity expansion",787:"Out-of-bounds write",798:"Hard-coded credentials",822:"Untrusted pointer dereference",824:"Uninitialized pointer",829:"Untrusted functionality",835:"Infinite loop",843:"Type confusion",862:"Missing authorization",863:"Incorrect authorization",908:"Uninitialized resource",912:"Hidden functionality",913:"Improper control of dynamic code",915:"Mass assignment",916:"Weak password hash",917:"Expression language injection",918:"Server-side request forgery",922:"Insecure storage",1188:"Insecure default",1284:"Improper quantity validation",1321:"Prototype pollution",1333:"Slow regular expression",1336:"Template injection",1392:"Default credentials"};
const weak=o=>[...o.cwe].filter(w=>/^CWE-\d+$/.test(w)).slice(0,2).map(w=>{const n=w.slice(4);return `<a href="https://cwe.mitre.org/data/definitions/${n}.html" target="_blank" rel="noopener noreferrer">${CWE[n]?CWE[n]+" ("+w+")":w}</a>`}).join(", ");
const LABEL=["","Used in attacks","Public exploit or likely target","High severity","No known attacks"];
const sevText=s=>!s?"":/^\d/.test(s)?"severity "+s:s.toLowerCase()+" severity";
/* hardware and nicknames people type -> the name used in advisories */
const ALSO={fortigate:["fortios","FortiOS, the software FortiGate runs"],log4shell:["log4j","Log4j, the software behind Log4Shell"],panos:["pan os","PAN-OS"],bigip:["big ip","BIG-IP"],heartbleed:["cve 2014 0160","CVE-2014-0160"]};
/* short words must match whole words or be followed by a number, so "sma" finds SMA1000 but not "smart" */
const one=(h,w)=>w.length<=3?new RegExp(" "+w+"(?=[ \\d])").test(h):h.includes(" "+w),has=(h,W)=>W.every(w=>one(h,w)||(ALSO[w]&&h.includes(" "+ALSO[w][0])));
const slug=v=>v.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");
function item(o,vendorLink){
  const w=[];if(o.shared)w.push(`Shared part made by ${o.kv}. The attacks may have been on other products`);if(o.status==="zero-day")w.push("Attacked before a fix existed");if(o.kev)w.push(`On CISA’s exploited list since ${long(o.kev)}`+(o.due?`, deadline for US agencies ${long(o.due)}`:""));else if(o.rank===1)w.push(o.eu?"Marked as exploited in the EU vulnerability database":"Reported as exploited");if(o.ransom)w.push("Used in ransomware attacks");if(o.edb)w.push("Public exploit listed in Exploit-DB");else if(o.status==="poc")w.push("Public exploit reported");if(o.status==="suspected"&&o.rank>1)w.push("Attacks suspected, not confirmed");if(o.epss>=.01)w.push(`${o.epss>=.995?"Over 99":Math.round(o.epss*100)}% estimated chance of attack in the next 30 days (EPSS)`);
  const nvd=isCve(o.id)?"https://nvd.nist.gov/vuln/detail/"+o.id:"",A=[nvd&&[nvd,"NVD record"],o.src&&o.src!==nvd&&[o.src,"Source"],o.edb&&[o.edb,"Exploit-DB entry"]].filter(Boolean),t=o.title.length>330?o.title.slice(0,330).replace(/\s+\S*$/,"")+"…":o.title;
  return `<li class="t${o.rank}"><h3>${E([o.name,o.id].filter(Boolean).join(": "))}</h3><p class="m">${[LABEL[o.rank],o.rank===3&&!/^\d/.test(o.sev)?"":sevText(o.sev),o.date&&long(o.date)].filter(Boolean).map(E).join(" · ")}</p><p>${E(t)}</p>${w.length?`<p class="w">${w.map(z=>`<span>${E(z)}</span>`).join("")}</p>`:""}${o.fix?`<p><b>Fix:</b> ${E(o.fix)}</p>`:""}${o.cwe.size?`<p><b>Weakness:</b> ${weak(o)}</p>`:""}<p class="vs-a">${A.map(([h,n])=>`<a href="${E(h)}" target="_blank" rel="noopener noreferrer">${n}</a>`).join("")}${vendorLink&&o.page?`<a href="vendor-attacks.html#${slug(o.page)}">More on ${E(o.page)}</a>`:""}</p></li>`}
const best=(a,b)=>b.near-a.near||a.rank-b.rank||b.date.localeCompare(a.date);
function find(D,raw){const W=norm(raw).trim().split(" ").filter(Boolean),id=raw.trim().toUpperCase(),R=isCve(id)?D.all.filter(o=>o.id===id):D.all.filter(o=>has(o.h,W)),ph=" "+W.join(" ");
 for(const o of R){o.shared=false;const m=norm(o.name+" "+o.id);o.near=m.includes(ph)?3:has(m,W)?2:has(o.n,W)?1:0}return R}
/* one vendor: its own records, plus flaws whose product name carries the vendor's name */
function vendor(D,v){const A=[norm(v.replace(/\s*\(.*\)/,"")),...Object.keys(CANON).filter(k=>CANON[k]===v).map(norm)],own=o=>o.nl.some(n=>A.some(p=>n.startsWith(p))),R=D.all.filter(o=>o.vs.has(v)||own(o));
 for(const o of R){o.shared=!!o.kv&&o.kv!==v&&!A.some(p=>norm(o.name).startsWith(p));o.near=o.shared?0:1}return R}
window.VulnSearch={load,find,vendor,item,best,canon,SKIP};
if(!$("vs-form"))return;
let also="",hits=[],shown=20,asked=0,q0="";
function draw(){
 const only=$("vs-only").checked,sort=$("vs-sort").value,L=hits.filter(o=>!only||o.rank===1);
 L.sort(sort==="new"?(a,b)=>b.date.localeCompare(a.date)||a.rank-b.rank:best);
 $("vs-count").textContent=L.length?`${L.length} ${L.length===1?"flaw":"flaws"} found for “${q0}”, ${L.filter(o=>o.rank===1).length} used in attacks.`+(also?` This includes ${also}.`:""):only&&hits.length?`None of the ${hits.length} flaws found for “${q0}” is known to be used in attacks.`:`Nothing found for “${q0}” in our lists. That does not mean the product is safe.`;
 $("vs-list").innerHTML=L.slice(0,shown).map(o=>item(o,true)).join("");
 $("vs-more").hidden=L.length<=shown;$("vs-bar").hidden=!hits.length;
 const id=q0.toUpperCase(),url=isCve(id)?"https://nvd.nist.gov/vuln/detail/"+id:"https://www.cve.org/CVERecord/SearchResults?query="+encodeURIComponent(q0);
 $("vs-else").innerHTML=`Our lists cover exploited flaws and recent advisories, not every CVE. <a href="${E(url)}" target="_blank" rel="noopener noreferrer">${isCve(id)?"Open "+E(id)+" in NVD":"Search all CVEs for “"+E(q0)+"”"}</a>`;
}
async function search(){
 const raw=$("vs-q").value.trim().slice(0,120),W=norm(raw).trim().split(" ").filter(Boolean),me=++asked;
 if(!W.length){$("vs-count").textContent="Type a product, a vendor or a CVE number first.";$("vs-out").hidden=false;$("vs-list").innerHTML=$("vs-else").innerHTML="";$("vs-bar").hidden=$("vs-more").hidden=true;$("vs-q").focus();return}
 $("vs-out").hidden=false;$("vs-count").textContent="Searching…";const D=await load();if(me!==asked)return;
 q0=raw;shown=20;hits=find(D,raw);also=W.filter(w=>ALSO[w]).map(w=>ALSO[w][1]).join(" and ");
 draw();if(D.miss.length)$("vs-count").textContent+=` Could not load ${D.miss.join(", ")}, so results may be missing.`;
 try{history.replaceState(null,"","?q="+encodeURIComponent(raw))}catch{}
}
$("vs-form").onsubmit=e=>{e.preventDefault();search()};$("vs-only").onchange=$("vs-sort").onchange=()=>{shown=20;draw()};$("vs-more").onclick=()=>{shown+=40;draw()};
document.querySelectorAll("[data-vs]").forEach(b=>b.onclick=()=>{$("vs-q").value=b.dataset.vs;search()});
const q=new URLSearchParams(location.search).get("q");if(q){$("vs-q").value=q;search()}
})();
