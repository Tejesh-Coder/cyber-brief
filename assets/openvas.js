/* OpenVAS / Greenbone report reader. The report is read in this browser and never sent anywhere:
   the page only downloads public exploit lists and compares them here. */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const LIVE="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/",KEV="https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",MAXB=150e6;
const CVE=/CVE-\d{4}-\d{4,}/gi,cves=s=>[...new Set((String(s||"").match(CVE)||[]).map(c=>c.toUpperCase()))],num=x=>{const n=parseFloat(x);return isFinite(n)?n:0};
const T=[["","" ],["Fix now","known to be used in attacks"],["Fix next","public exploit or likely to be attacked"],["Fix soon","high severity, no known attacks"],["Plan","medium and low severity"]];

/* ---------- exploit data ---------- */
let data;
const get=(u,ms=15000)=>{const a=new AbortController(),t=setTimeout(()=>a.abort(),ms);return fetch(u,{signal:a.signal,credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>r.ok?r.json():null).catch(()=>null).finally(()=>clearTimeout(t))};
function load(){return data||=Promise.all([get(KEV),get(LIVE+"euvd.json"),get(LIVE+"exploit-db.json"),get(LIVE+"epss.json"),get("briefs.json"),get("intelligence-history.json")]).then(([k,u,x,p,b,h])=>{
 const D={kev:new Map(),eu:new Set(),edb:new Map(),epss:p?.scores||{},brief:new Map(),got:[],miss:[]};
 for(const r of h?.records||[])if(r.kind==="kev")for(const c of r.cves||[])D.kev.set(c,{});
 for(const v of k?.vulnerabilities||[])D.kev.set(v.cveID,{due:v.dueDate,ransom:v.knownRansomwareCampaignUse==="Known",vendor:v.dateAdded>=new Date(Date.now()-364*864e5).toISOString().slice(0,10)?v.vendorProject:""});
 for(const i of u?.items||[])for(const c of i.cves||[])D.eu.add(c);
 for(const i of x?.items||[])for(const c of i.cves||[])if(!D.edb.has(c))D.edb.set(c,i.url);
 for(const e of Array.isArray(b)?b:[])for(const v of e.vulns||[])for(const c of cves(v.cve))if(!D.brief.has(c))D.brief.set(c,v);
 for(const [n,v] of [["CISA’s exploited list",k],["the EU vulnerability database",u],["Exploit-DB",x],["EPSS",p],["our daily briefs",b]])(v?D.got:D.miss).push(n);
 if(!k&&!u&&!b)data=null;
 return D})}

/* ---------- report formats ---------- */
function fromXml(t){
 const d=new DOMParser().parseFromString(t,"text/xml");if(d.querySelector("parsererror"))throw Error("This XML file is damaged or incomplete. Export the report again.");
 const kid=(n,k)=>n&&[...n.children].find(c=>c.localName===k),txt=n=>(n?.textContent||"").trim(),own=n=>n?[...n.childNodes].filter(c=>c.nodeType===3).map(c=>c.data).join("").trim():"";
 const seen=new Set(),out=[];
 for(const r of d.getElementsByTagName("result")){
  const n=kid(r,"nvt"),h=kid(r,"host");if(!n||!h)continue;const id=r.getAttribute("id");if(id){if(seen.has(id))continue;seen.add(id)}
  const tags=Object.fromEntries(txt(kid(n,"tags")).split("|").map(p=>[p.slice(0,p.indexOf("=")),p.slice(p.indexOf("=")+1)])),refs=[...(kid(n,"refs")?.children||[])].filter(x=>/^cve$/i.test(x.getAttribute("type")||"")).map(x=>x.getAttribute("id")).join(" ");
  out.push({host:own(h),name:txt(kid(h,"hostname")),port:own(kid(r,"port")),oid:n.getAttribute("oid")||"",title:txt(kid(n,"name"))||txt(kid(r,"name")),sev:num(txt(kid(r,"severity"))||txt(kid(n,"cvss_base"))),qod:num(txt(kid(kid(r,"qod"),"value"))),fix:txt(kid(n,"solution"))||tags.solution||"",cves:cves(refs+" "+txt(kid(n,"cve")))});
 }
 if(!out.length&&!d.getElementsByTagName("report").length)throw Error("This XML file is not an OpenVAS or Greenbone report.");
 return out;
}
function rows(t){ // CSV with quoted fields and line breaks inside them
 const R=[];let r=[],f="",q=false;const sep=(t.split("\n",1)[0].match(/;/g)||[]).length>(t.split("\n",1)[0].match(/,/g)||[]).length?";":",";
 for(let i=0;i<t.length;i++){const c=t[i];if(q){if(c==='"'){if(t[i+1]==='"'){f+=c;i++}else q=false}else f+=c}else if(c==='"')q=true;else if(c===sep){r.push(f);f=""}else if(c==="\n"){r.push(f.replace(/\r$/,""));R.push(r);r=[];f=""}else f+=c}
 if(f||r.length){r.push(f.replace(/\r$/,""));R.push(r)}return R;
}
function fromCsv(t){
 const [H,...R]=rows(t.replace(/^\ufeff/,"")),ix={};(H||[]).forEach((h,i)=>ix[h.trim().toLowerCase()]=i);
 if(ix["nvt name"]===undefined||ix.ip===undefined)throw Error("This CSV does not look like an OpenVAS report. Choose the “CSV Results” or “XML” format when you export.");
 const g=(r,k)=>(r[ix[k]]||"").trim();
 return R.filter(r=>r.length>3).map(r=>({host:g(r,"ip"),name:g(r,"hostname"),port:[g(r,"port"),g(r,"port protocol")].filter(Boolean).join("/"),oid:g(r,"nvt oid"),title:g(r,"nvt name"),sev:num(g(r,"cvss")),qod:num(g(r,"qod")),fix:g(r,"solution"),cves:cves(g(r,"cves"))}));
}
const parse=t=>/^\s*(\ufeff)?\s*</.test(t)?fromXml(t):fromCsv(t);

/* ---------- ranking ---------- */
function rank(R,D){
 const G=new Map();let info=0;
 for(const r of R){if(r.sev<=0){info++;continue}
  const k=r.oid||r.title;let g=G.get(k);if(!g)G.set(k,g={title:r.title,fix:r.fix,sev:0,qod:0,cves:new Set(),hosts:new Map()});
  g.sev=Math.max(g.sev,r.sev);g.qod=Math.max(g.qod,r.qod);r.cves.forEach(c=>g.cves.add(c));const h=g.hosts.get(r.host)||{name:r.name,ports:new Set()};if(r.port)h.ports.add(r.port);g.hosts.set(r.host,h)}
 const L=[...G.values()].map(g=>{
  const C=[...g.cves],why=[],short=a=>a.slice(0,3).join(", ")+(a.length>3?` and ${a.length-3} more`:"");let t=g.sev>=7?3:4;
  const st=(...s)=>C.filter(c=>s.includes(D.brief.get(c)?.status)),kv=C.filter(c=>D.kev.has(c)),ex=C.filter(c=>!D.kev.has(c)&&(D.eu.has(c)||st("zero-day","exploited").includes(c)));
  if(kv.length){t=1;const due=kv.map(c=>D.kev.get(c).due).filter(Boolean).sort()[0];why.push(`On CISA’s exploited list: ${short(kv)}`+(due?`. CISA deadline for US agencies: ${due}`:""));if(kv.some(c=>D.kev.get(c).ransom))why.push("Used in ransomware attacks")}
  if(ex.length){t=1;why.push("Reported as exploited: "+short(ex))}
  const pe=C.filter(c=>D.edb.has(c)),ps=st("poc","suspected"),hi=C.filter(c=>num(D.epss[c]?.[0]??D.epss[c])>=.1);
  if(pe.length){t=Math.min(t,2);why.push("Public exploit in Exploit-DB: "+short(pe))}
  if(ps.length){t=Math.min(t,2);why.push("Our brief reports a public exploit or suspected attacks: "+short(ps))}
  const top=Math.max(0,...C.map(c=>num(D.epss[c]?.[0]??D.epss[c])));if(hi.length)t=Math.min(t,2);if(top>=.01)why.push(`${top>=.995?"Over 99":Math.round(top*100)}% estimated chance of attack in the next 30 days (EPSS)`);
  return {...g,cves:C,t,why,top,vendor:kv.map(c=>D.kev.get(c).vendor).find(Boolean)||"",ransom:kv.some(c=>D.kev.get(c).ransom)}});
 L.sort((a,b)=>a.t-b.t||b.ransom-a.ransom||b.sev-a.sev||b.top-a.top||b.hosts.size-a.hosts.size);
 return {L,info,hosts:new Set(R.map(r=>r.host)).size};
}

/* ---------- screen ---------- */
let res=null,tier=0,shown=50;
const match=()=>{const q=$("ov-q").value.trim().toLowerCase();return res.L.filter(g=>(!tier||g.t===tier)&&(!q||[g.title,...g.cves,...g.hosts.keys(),...[...g.hosts.values()].map(h=>h.name)].join(" ").toLowerCase().includes(q)))};
function list(){
 const M=match();$("ov-count").textContent=`${M.length} of ${res.L.length} findings`;
 $("ov-list").innerHTML=M.slice(0,shown).map(g=>{const H=[...g.hosts];return `<li class="t${g.t}"><h3>${E(g.title)}</h3><p class="m">${T[g.t][0]} · severity ${g.sev.toFixed(1)} · ${H.length} ${H.length===1?"host":"hosts"}</p>`+(g.why.length?`<p class="w">${g.why.map(w=>`<span>${E(w)}</span>`).join("")}</p>`:"")+(g.qod&&g.qod<70?`<p class="m">Check this by hand first: the scanner is only ${g.qod}% sure.</p>`:"")+(g.fix?`<p><b>Fix:</b> ${E(g.fix.length>420?g.fix.slice(0,420)+"…":g.fix)}</p>`:"")
  +(g.vendor?`<p><a href="vendor-attacks.html#${g.vendor.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")}">More attacks on ${E(g.vendor)}</a></p>`:"")+`<details><summary>Affected hosts${g.cves.length?" and CVEs":""}</summary><ul>${H.slice(0,200).map(([h,v])=>`<li>${E(h)}${v.name?` (${E(v.name)})`:""}${v.ports.size?`, ${E([...v.ports].join(", "))}`:""}</li>`).join("")}${H.length>200?`<li>and ${H.length-200} more, all in the CSV</li>`:""}</ul>${g.cves.length?`<ul>${g.cves.slice(0,60).map(c=>`<li><a href="https://nvd.nist.gov/vuln/detail/${E(c)}" rel="noopener noreferrer" target="_blank">${E(c)}</a></li>`).join("")}${g.cves.length>60?`<li>and ${g.cves.length-60} more, all in the CSV</li>`:""}</ul>`:""}</details></li>`}).join("");
 $("ov-more").hidden=M.length<=shown;
 document.querySelectorAll("#ov-tiles button").forEach(b=>b.setAttribute("aria-pressed",String(+b.dataset.t===tier)));
}
async function run(text,name){
 $("ov-err").hidden=true;$("ov-status").textContent="Reading the report…";await new Promise(r=>setTimeout(r,30));
 try{
  const R=parse(text);$("ov-status").textContent="Comparing with the exploit lists…";const D=await load();
  if(!D.kev.size&&!D.eu.size&&!D.brief.size)throw Error("The exploit lists could not be loaded, so nothing was ranked. Check your connection and try again.");
  res=rank(R,D);tier=0;shown=50;$("ov-q").value="";const n=t=>res.L.filter(g=>g.t===t).length;
  $("ov-title").textContent=res.L.length?`${n(1)} to fix now, out of ${res.L.length} findings`:"No vulnerabilities in this report";
  $("ov-sub").textContent=`${name}: ${res.hosts} ${res.hosts===1?"host":"hosts"} with results. ${res.info} information-only results are left out.`;
  $("ov-tiles").innerHTML=[1,2,3,4].map(t=>`<li class="t${t}"><button type="button" data-t="${t}" aria-pressed="false"><b>${n(t)}</b><strong>${T[t][0]}</strong>${T[t][1]}</button></li>`).join("");
  $("ov-src").textContent="Compared with "+D.got.join(", ")+"."+(D.miss.length?" Could not load "+D.miss.join(", ")+", so some findings may be ranked too low.":"");
  $("ov-res").hidden=false;list();$("ov-status").textContent="Done.";$("ov-title").focus({preventScroll:true});$("ov-res").scrollIntoView({behavior:"smooth"});
 }catch(e){$("ov-status").textContent="";$("ov-err").textContent=e.message||"The report could not be read.";$("ov-err").hidden=false;$("ov-res").hidden=true;res=null}
}
function file(f){if(!f)return;if(f.size>MAXB){$("ov-err").textContent="This file is over 150 MB. Filter the report in OpenVAS, then export it again.";$("ov-err").hidden=false;return}f.text().then(t=>run(t,f.name)).catch(()=>{$("ov-err").textContent="The file could not be opened.";$("ov-err").hidden=false})}
$("ov-file").onchange=e=>{file(e.target.files[0]);e.target.value=""};
const z=$("ov-drop");["dragover","dragenter"].forEach(n=>z.addEventListener(n,e=>{e.preventDefault();z.classList.add("on")}));["dragleave","drop"].forEach(n=>z.addEventListener(n,()=>z.classList.remove("on")));z.addEventListener("drop",e=>{e.preventDefault();file(e.dataTransfer.files[0])});
addEventListener("dragover",e=>e.preventDefault());addEventListener("drop",e=>e.preventDefault());
$("ov-tiles").onclick=e=>{const b=e.target.closest("button");if(!b)return;tier=tier===+b.dataset.t?0:+b.dataset.t;shown=50;list()};
$("ov-q").oninput=()=>{shown=50;list()};$("ov-more").onclick=()=>{shown+=100;list()};
$("ov-clear").onclick=()=>{res=null;$("ov-list").innerHTML=$("ov-tiles").innerHTML="";$("ov-res").hidden=true;$("ov-status").textContent="Report cleared.";scrollTo({top:0})};
$("ov-csv").onclick=()=>{const q=v=>{v=String(v??"");if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'};
 const out=[["Priority","Finding","Severity","Reasons","CVEs","Hosts","Detection confidence %","Fix"],...match().map(g=>[T[g.t][0],g.title,g.sev,g.why.join("; "),g.cves.join(" "),[...g.hosts].map(([h,v])=>h+(v.name?` (${v.name})`:"")+(v.ports.size?" "+[...v.ports].join(" "):"")).join("; "),g.qod||"",g.fix])].map(r=>r.map(q).join(",")).join("\r\n");
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+out],{type:"text/csv"}));a.download="openvas-priorities.csv";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
/* made-up network, using addresses reserved for examples */
const X=(h,n,p,oid,t,s,q,c,f)=>`<result id="${oid}-${h}"><name>${t}</name><host>${h}<hostname>${n}</hostname></host><port>${p}</port><nvt oid="${oid}"><name>${t}</name><refs>${c.map(x=>`<ref type="cve" id="${x}"/>`).join("")}</refs><solution type="VendorFix">${f}</solution></nvt><severity>${s}</severity><qod><value>${q}</value></qod></result>`;
$("ov-demo").onclick=()=>run("<report><report><results>"+[["192.0.2.10","app1.example","8080/tcp"],["192.0.2.11","app2.example","8080/tcp"]].map(a=>X(...a,"demo-1","Apache Log4j Remote Code Execution (Log4Shell)",10,95,["CVE-2021-44228"],"Update Log4j to the latest version.")).join("")+X("192.0.2.20","files.example","445/tcp","demo-2","Microsoft Windows SMB Server Multiple Vulnerabilities (MS17-010)",8.8,95,["CVE-2017-0143","CVE-2017-0144"],"Install the MS17-010 update and turn off SMBv1.")+X("192.0.2.30","shop.example","443/tcp","demo-3","SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection",4.3,98,[],"Allow only TLS 1.2 and 1.3.")+X("192.0.2.31","db.example","3306/tcp","demo-4","Database Server Default Credentials",9,60,[],"Set a strong password.")+X("192.0.2.30","shop.example","general/tcp","demo-5","TCP Timestamps Information Disclosure",2.6,80,[],"Turn off TCP timestamps.")+X("192.0.2.30","shop.example","general/tcp","demo-6","OS Detection",0,80,[],"")+"</results></report></report>","Example report");
})();
