/* Bulk IOC lookup: extraction runs locally; enrichment calls free public sources from the visitor's browser. */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

/* ---------- theme toggle (shared key with the rest of the site) ---------- */
const setThemeBtn=()=>{const d=document.documentElement.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};
setThemeBtn();
$("theme").onclick=()=>{const r=document.documentElement,n=r.dataset.theme==="dark"?"light":"dark";r.dataset.theme=n;try{localStorage.setItem("cyber-portal-theme",n)}catch{}setThemeBtn()};

/* ---------- extraction ---------- */
const LIMITS={ip:300,domain:200,hash:200};
const LONG_TLD=new Set("com net org info biz name pro edu gov mil int aero coop museum mobi asia tel travel jobs cat xyz top online site club shop store tech cloud live app dev ai io page blog news link click space website icu buzz fun host press digital network agency email solutions services support center company group world today life media one zone global social tools systems software security cyber bank finance capital money tokyo moscow london berlin paris amazon google microsoft apple run work loan win bid date men party review stream download racing science accountant faith trade webcam cricket gdn kim ltd ink wiki design studio art photo pics gallery market sale deals best vip lol xxx porn sex rocks ninja guru expert legal law health care help hosting domains report".split(" "));
const FILE_EXT=new Set("exe dll sys bat cmd ps1 psm1 vbs log txt json xml csv tsv zip rar 7z gz tar png jpg jpeg gif bmp svg pdf doc docx xls xlsx ppt pptx html htm php asp aspx jsp cfg ini tmp dat bin py sh md yml yaml conf lnk msi iso img js css map so dylib jar class".split(" "));
function refang(t){
 return t.replace(/hxxp/gi,"http").replace(/\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}/gi,".").replace(/\[:\]/g,":").replace(/\[@\]|\(at\)|\[at\]/gi,"@").replace(/\[\/\]/g,"/");
}
const RE={
 url:/\bhttps?:\/\/[^\s"'<>`)\]]+/gi,
 email:/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b/gi,
 ipv4:/\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
 ipv6:/(?<![:\w])(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?:[0-9a-f:]*)(?![:\w])/gi,
 sha256:/\b[a-f0-9]{64}\b/gi, sha1:/\b[a-f0-9]{40}\b/gi, md5:/\b[a-f0-9]{32}\b/gi,
 cve:/\bCVE-\d{4}-\d{4,7}\b/gi,
 domain:/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b/gi
};
const validV6=x=>{try{new URL("http://["+x+"]");return x.includes(":")&&!/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(x)}catch{return false}};
function extract(text){
 const t=refang(text),out=new Map(),add=(v,type)=>{const k=type+"|"+v;if(!out.has(k))out.set(k,{v,type})};
 const urls=t.match(RE.url)||[];urls.forEach(u=>add(u.replace(/[.,;:]+$/,""),"url"));
 const emails=t.match(RE.email)||[];emails.forEach(e=>add(e.toLowerCase(),"email"));
 (t.match(RE.sha256)||[]).forEach(h=>add(h.toLowerCase(),"sha256"));
 const noSha256=t.replace(RE.sha256," ");
 (noSha256.match(RE.sha1)||[]).forEach(h=>add(h.toLowerCase(),"sha1"));
 (noSha256.replace(RE.sha1," ").match(RE.md5)||[]).forEach(h=>add(h.toLowerCase(),"md5"));
 (t.match(RE.cve)||[]).forEach(c=>add(c.toUpperCase(),"cve"));
 (t.match(RE.ipv4)||[]).forEach(i=>add(i,"ipv4"));
 (t.match(RE.ipv6)||[]).forEach(i=>{if(validV6(i))add(i.toLowerCase(),"ipv6")});
 const emailHosts=new Set(emails.map(e=>e.split("@")[1].toLowerCase()));
 const stripped=t.replace(RE.email," ");
 (stripped.match(RE.domain)||[]).forEach(d=>{d=d.toLowerCase().replace(/\.$/,"");const tld=d.split(".").pop();
  if(FILE_EXT.has(tld)||!(tld.length===2||LONG_TLD.has(tld)||tld.startsWith("xn--"))||/^\d+(\.\d+)+$/.test(d)||emailHosts.has(d))return;add(d,"domain")});
 urls.forEach(u=>{try{const h=new URL(u).hostname.toLowerCase();if(h&&!/^\d+(\.\d+){3}$/.test(h)&&!h.includes(":"))add(h,"domain")}catch{}});
 return [...out.values()];
}

/* ---------- private / reserved ranges ---------- */
const v4n=ip=>ip.split(".").reduce((a,o)=>a*256+ +o,0);
const R4=[["0.0.0.0",8,"This network"],["10.0.0.0",8,"Private (RFC 1918)"],["100.64.0.0",10,"Carrier-grade NAT"],["127.0.0.0",8,"Loopback"],["169.254.0.0",16,"Link-local"],["172.16.0.0",12,"Private (RFC 1918)"],["192.0.0.0",24,"IETF protocol"],["192.0.2.0",24,"Documentation"],["192.168.0.0",16,"Private (RFC 1918)"],["198.18.0.0",15,"Benchmarking"],["198.51.100.0",24,"Documentation"],["203.0.113.0",24,"Documentation"],["224.0.0.0",4,"Multicast"],["240.0.0.0",4,"Reserved"]];
function reserved(v,type){
 if(type==="ipv4"){const n=v4n(v);for(const [b,m,l] of R4){const s=2**(32-m),bn=v4n(b);if(n>=bn&&n<bn+s)return l}return ""}
 if(type==="ipv6"){const x=v.toLowerCase();if(x==="::1")return "Loopback";if(/^fe[89ab]/.test(x))return "Link-local";if(/^f[cd]/.test(x))return "Unique local";if(/^ff/.test(x))return "Multicast";if(/^2001:db8/.test(x))return "Documentation";if(x==="::")return "Unspecified";}
 return "";
}

/* ---------- enrichment ---------- */
async function getJSON(url,opt){const r=await fetch(url,{...opt,cache:"no-store"});if(r.status===404)return {__404:true};if(!r.ok)throw new Error(r.status);return r.json()}
const BAD_TAGS=new Set(["malware","c2","compromised","botnet"]),WATCH_TAGS=new Set(["tor","scanner","proxy","vpn","honeypot","starlink"]);
async function enrichIP(row,opt){
 if(opt.geo){
  let ok=false;
  try{const g=await getJSON(`https://ipwho.is/${encodeURIComponent(row.v)}?fields=success,country_code,city,region,connection`);
   if(g&&g.success!==false&&!g.__404){row.country=g.country_code||"";row.city=[g.city,g.region].filter(Boolean).join(", ");const c=g.connection||{};row.org=[c.asn?"AS"+c.asn:"",c.org||c.isp||""].filter(Boolean).join(" ");ok=true}}catch{}
  if(!ok){try{const g=await getJSON(`https://ipinfo.io/${encodeURIComponent(row.v)}/json`);if(!g.__404){row.country=g.country||"";row.city=[g.city,g.region].filter(Boolean).join(", ");row.org=g.org||"";row.host=g.hostname||"";if(g.bogon)row.reserved="Bogon";ok=true}}catch{}}
  if(!ok)row.errs.push("geo");
 }
 if(opt.ports){try{const s=await getJSON(`https://internetdb.shodan.io/${encodeURIComponent(row.v)}`);if(!s.__404){row.ports=s.ports||[];row.tags=s.tags||[];row.vulns=s.vulns||[];if(!row.host&&s.hostnames?.length)row.host=s.hostnames[0]}else row.ports=[]}catch(e){row.errs.push("ports")}}
 const tags=row.tags||[];
 if(tags.some(t=>BAD_TAGS.has(t)))row.verdict=["Suspicious","bad"];
 else if(tags.some(t=>WATCH_TAGS.has(t)))row.verdict=["Watch: "+tags.filter(t=>WATCH_TAGS.has(t)).join(", "),"warn"];
 else if((row.vulns||[]).length)row.verdict=[`Exposed: ${row.vulns.length} CVE${row.vulns.length>1?"s":""}`,"warn"];
 else if(row.errs.length===2)row.verdict=["Lookup failed","muted"];
 else row.verdict=["No flags in free sources","ok"];
}
async function enrichDomain(row){
 try{const d=await getJSON(`https://dns.google/resolve?name=${encodeURIComponent(row.v)}&type=A`);
  if(d.Status===3)row.verdict=["Does not resolve","muted"];
  else{const ips=(d.Answer||[]).filter(a=>a.type===1).map(a=>a.data);row.resolved=ips;row.verdict=ips.length?["Resolves","ok"]:["No A record","muted"]}
 }catch{row.errs.push("dns");row.verdict=["Lookup failed","muted"]}
}
async function enrichHash(row){
 const algo=row.type==="sha1"?"sha1":row.type;
 try{const r=await fetch(`https://hashlookup.circl.lu/lookup/${algo}/${row.v.toUpperCase()}`,{cache:"no-store",headers:{accept:"application/json"}});
  if(r.status===404){row.verdict=["Not in known-good sets","warn"];return}
  if(!r.ok)throw new Error(r.status);
  const h=await r.json();
  row.verdict=["Known good","ok"];
  row.org=[h.FileName,h.ProductCode&&h.ProductCode.ProductName,h.source].filter(x=>x&&typeof x==="string").slice(0,2).join(" · ")||"Known software";
 }catch{
  /* the service omits browser (CORS) headers on "not found" replies, so a blocked reply almost always means the hash is not in its known-good sets */
  row.verdict=["Not in known-good sets","warn"];row.note="no match (or source unreachable)";
 }
}
async function pool(items,n,fn,onDone){let i=0;const w=async()=>{while(i<items.length){const it=items[i++];await fn(it);onDone()}};await Promise.all(Array.from({length:Math.min(n,items.length)},w))}

/* ---------- pivots ---------- */
function pivots(r){
 const v=encodeURIComponent(r.v),L=(h,t)=>`<a href="${h}" target="_blank" rel="noopener noreferrer">${t}</a>`;
 if(r.type==="ipv4"||r.type==="ipv6")return [L(`https://www.virustotal.com/gui/ip-address/${v}`,"VT"),L(`https://www.abuseipdb.com/check/${v}`,"AbuseIPDB"),L(`https://viz.greynoise.io/ip/${v}`,"GreyNoise"),L(`https://www.shodan.io/host/${v}`,"Shodan"),L(`https://talosintelligence.com/reputation_center/lookup?search=${v}`,"Talos"),L(`https://otx.alienvault.com/indicator/ip/${v}`,"OTX")].join(" ");
 if(r.type==="domain")return [L(`https://www.virustotal.com/gui/domain/${v}`,"VT"),L(`https://urlscan.io/search/#domain:${v}`,"urlscan"),L(`https://otx.alienvault.com/indicator/domain/${v}`,"OTX"),L(`https://talosintelligence.com/reputation_center/lookup?search=${v}`,"Talos")].join(" ");
 if(r.type==="url")return [L(`https://www.virustotal.com/gui/search/${encodeURIComponent(v)}`,"VT"),L(`https://urlhaus.abuse.ch/browse.php?search=${v}`,"URLhaus"),L(`https://urlscan.io/search/#${v}`,"urlscan")].join(" ");
 if(["md5","sha1","sha256"].includes(r.type))return [L(`https://www.virustotal.com/gui/file/${v}`,"VT"),L(`https://bazaar.abuse.ch/browse.php?search=${r.type}%3A${v}`,"MalwareBazaar"),L(`https://otx.alienvault.com/indicator/file/${v}`,"OTX")].join(" ");
 if(r.type==="cve")return [L(`https://nvd.nist.gov/vuln/detail/${v}`,"NVD"),L(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${v}`,"CISA KEV")].join(" ");
 if(r.type==="email")return L(`https://haveibeenpwned.com/`,"HIBP");
 return "";
}

/* ---------- state + render ---------- */
let rows=[],filter="all",running=false;
const TYPE={ipv4:"IPv4",ipv6:"IPv6",domain:"Domain",url:"URL",email:"Email",md5:"MD5",sha1:"SHA-1",sha256:"SHA-256",cve:"CVE"};
const group=t=>t==="ipv4"||t==="ipv6"?"ip":["md5","sha1","sha256"].includes(t)?"hash":t;
const excluded=()=>new Set(($("opt-cc").value||"").toUpperCase().split(/[^A-Z]+/).filter(Boolean));
function visible(){
 const ex=excluded(),q=$("ioc-q").value.trim().toLowerCase();
 return rows.filter(r=>(filter==="all"||group(r.type)===filter)&&!(r.country&&ex.has(r.country))&&!($("opt-private").checked&&r.reserved&&r.reserved!=="Bogon"?true:false)&&(!q||JSON.stringify(r).toLowerCase().includes(q)));
}
function intel(r){
 const b=[];
 if(r.reserved&&r.reserved!=="Bogon")b.push(`<span class="chip">Internal address: check your CMDB, DHCP and EDR logs</span>`);
 if(r.ports?.length)b.push(`<span class="chip">Ports ${E(r.ports.slice(0,8).join(", "))}${r.ports.length>8?" …":""}</span>`);
 (r.tags||[]).forEach(t=>b.push(`<span class="chip ${BAD_TAGS.has(t)?"bad":WATCH_TAGS.has(t)?"warn":""}">${E(t)}</span>`));
 if(r.vulns?.length)b.push(`<span class="chip warn">${E(r.vulns.slice(0,3).join(", "))}${r.vulns.length>3?` +${r.vulns.length-3}`:""}</span>`);
 if(r.resolved?.length)b.push(`<span class="chip">→ ${E(r.resolved.slice(0,3).join(", "))}${r.resolved.length>3?" …":""}</span>`);
 if(r.host)b.push(`<span class="chip">${E(r.host)}</span>`);
 if(r.errs?.length)b.push(`<span class="chip muted">${r.errs.length>1?"sources":"source"} unavailable: ${E(r.errs.join(", "))}</span>`);
 return b.join(" ")||'<span class="muted">—</span>';
}
function render(){
 const list=visible();
 $("ioc-rows").innerHTML=list.map(r=>`<tr><td class="ioc-v"><code>${E(r.v)}</code></td><td>${TYPE[r.type]}</td><td><span class="verdict ${r.verdict?.[1]||"muted"}">${E(r.reserved&&r.reserved!=="Bogon"?r.reserved:r.verdict?.[0]||(r.pending?"Checking…":"Not checked"))}</span></td><td>${E([r.city,r.country].filter(Boolean).join(", "))}${r.org?`<span class="sub">${E(r.org)}</span>`:""}</td><td>${intel(r)}</td><td class="ioc-piv">${pivots(r)}</td></tr>`).join("")||(()=>{const hid=rows.filter(r=>r.reserved&&r.reserved!=="Bogon").length;return hid&&$("opt-private").checked?`<tr><td colspan="6" class="muted">${hid} private or reserved address${hid>1?"es are":" is"} hidden. <button type="button" class="btn" id="ioc-showpriv">Show them</button></td></tr>`:`<tr><td colspan="6" class="muted">Nothing matches this filter.</td></tr>`})();
 $("ioc-showpriv")?.addEventListener("click",()=>{$("opt-private").checked=false;render()});
 const c=k=>rows.filter(r=>k==="all"||group(r.type)===k).length;
 $("ioc-filter").innerHTML=[["all","All"],["ip","IPs"],["domain","Domains"],["url","URLs"],["hash","Hashes"],["email","Emails"],["cve","CVEs"]].filter(([k])=>k==="all"||c(k)).map(([k,l])=>`<button class="pill" type="button" data-f="${k}" aria-pressed="${filter===k}">${l} ${c(k)}</button>`).join("");
 $("ioc-filter").querySelectorAll(".pill").forEach(b=>b.onclick=()=>{filter=b.dataset.f;render()});
 const bad=rows.filter(r=>r.verdict?.[1]==="bad").length,warn=rows.filter(r=>r.verdict?.[1]==="warn").length,priv=rows.filter(r=>r.reserved&&r.reserved!=="Bogon").length;
 const asn={};rows.forEach(r=>{if(r.org&&group(r.type)==="ip"){const a=r.org.split(" ")[0];asn[a]=(asn[a]||0)+1}});
 const top=Object.entries(asn).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([a,n])=>`${a} (${n})`).join(", ");
 const cc={};rows.forEach(r=>{if(r.country)cc[r.country]=(cc[r.country]||0)+1});
 const topc=Object.entries(cc).sort((a,b)=>b[1]-a[1]).slice(0,4).map(([a,n])=>`${a} ${n}`).join(" · ");
 $("ioc-summary").innerHTML=[["Indicators",rows.length],["Suspicious",bad,"bad"],["Watch / exposed",warn,"warn"],["Private / reserved",priv]].map(([l,n,c])=>`<div class="ioc-tile ${c||""}"><span>${l}</span><strong>${n}</strong></div>`).join("")+(top||topc?`<p class="ioc-mix">${topc?`Top countries: ${E(topc)}`:""}${top&&topc?" · ":""}${top?`Top ASNs: ${E(top)}`:""}</p>`:"");
 for(const id of ["ioc-copy","ioc-xlsx","ioc-csv"])$(id).disabled=!list.length;
}

async function run(){
 if(running)return;
 const text=$("ioc-input").value;if(!text.trim()){$("ioc-status").textContent="Paste some text first.";return}
 running=true;$("ioc-run").disabled=true;
 const found=extract(text.slice(0,500000));
 rows=found.map(x=>({...x,reserved:reserved(x.v,x.type),errs:[]}));
 $("ioc-results").hidden=false;filter="all";render();
 const opt={geo:$("opt-geo").checked,ports:$("opt-ports").checked};
 const ips=rows.filter(r=>group(r.type)==="ip"&&!r.reserved).slice(0,LIMITS.ip);
 const doms=$("opt-dns").checked?rows.filter(r=>r.type==="domain").slice(0,LIMITS.domain):[];
 const hashes=[];rows.filter(r=>group(r.type)==="hash").forEach(r=>r.verdict=["Check with pivot links","muted"]);
 const jobs=[...((opt.geo||opt.ports)?ips.map(r=>["ip",r]):[]),...doms.map(r=>["dom",r]),...hashes.map(r=>["hash",r])];
 jobs.forEach(([,r])=>r.pending=true);
 const cut=rows.filter(r=>group(r.type)==="ip"&&!r.reserved).length>LIMITS.ip;
 let done=0;const prog=document.querySelector(".ioc-progress");prog.hidden=!jobs.length;
 const tick=()=>{done++;$("ioc-bar").style.width=(done/jobs.length*100).toFixed(1)+"%";$("ioc-status").textContent=`Checked ${done} of ${jobs.length}…`;if(done%5===0||done===jobs.length)render()};
 $("ioc-status").textContent=`Found ${rows.length} indicators. Checking ${jobs.length}…`;
 await pool(jobs,4,async([k,r])=>{try{if(k==="ip")await enrichIP(r,opt);else if(k==="dom")await enrichDomain(r);else await enrichHash(r)}finally{r.pending=false}},tick);
 prog.hidden=true;running=false;$("ioc-run").disabled=false;
 $("ioc-status").textContent=`Done: ${rows.length} indicators${jobs.length?`, ${jobs.length} checked`:""}${cut?` (first ${LIMITS.ip} public IPs enriched)`:""}.`;
 render();
}

/* ---------- export ---------- */
const HEAD=["Indicator","Type","Verdict","Country","City / region","Owner / ASN","Hostname","Open ports","Tags","CVEs","Resolves to","Private / reserved"];
const rowOf=r=>[r.v,TYPE[r.type],r.verdict?.[0]||"",r.country||"",r.city||"",r.org||"",r.host||"",(r.ports||[]).join(" "),(r.tags||[]).join(" "),(r.vulns||[]).join(" "),(r.resolved||[]).join(" "),r.reserved||""];
function download(blob,name){const a=document.createElement("a"),u=URL.createObjectURL(blob);a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)}
const stamp=()=>new Date().toISOString().slice(0,10);
$("ioc-csv").onclick=()=>{const cell=x=>{let t=String(x??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};download(new Blob(["\ufeff"+[HEAD,...visible().map(rowOf)].map(r=>r.map(cell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}),`ioc-lookup-${stamp()}.csv`)};
$("ioc-copy").onclick=e=>{const b=e.currentTarget,t=[HEAD,...visible().map(rowOf)].map(r=>r.join("\t")).join("\n");const ok=()=>{const o=b.textContent;b.textContent="Copied ✓";setTimeout(()=>b.textContent=o,1600)};if(navigator.clipboard?.writeText)navigator.clipboard.writeText(t).then(ok,()=>{b.textContent="Copy blocked"});else{const ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);ta.select();try{document.execCommand("copy");ok()}catch{}ta.remove()}};
const CRC=(()=>{const t=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc32=b=>{let c=0xFFFFFFFF;for(let i=0;i<b.length;i++)c=CRC[(c^b[i])&255]^(c>>>8);return (c^0xFFFFFFFF)>>>0};
function zip(files){const enc=new TextEncoder(),parts=[],central=[];let off=0;
 for(const [name,str] of files){const n=enc.encode(name),d=enc.encode(str),c=crc32(d);
  const h=new DataView(new ArrayBuffer(30));h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint32(14,c,true);h.setUint32(18,d.length,true);h.setUint32(22,d.length,true);h.setUint16(26,n.length,true);parts.push(new Uint8Array(h.buffer),n,d);
  const ch=new DataView(new ArrayBuffer(46));ch.setUint32(0,0x02014b50,true);ch.setUint16(4,20,true);ch.setUint16(6,20,true);ch.setUint16(8,0x0800,true);ch.setUint32(16,c,true);ch.setUint32(20,d.length,true);ch.setUint32(24,d.length,true);ch.setUint16(28,n.length,true);ch.setUint32(42,off,true);central.push(new Uint8Array(ch.buffer),n);off+=30+n.length+d.length}
 const size=central.reduce((a,x)=>a+x.length,0),e=new DataView(new ArrayBuffer(22));e.setUint32(0,0x06054b50,true);e.setUint16(8,files.length,true);e.setUint16(10,files.length,true);e.setUint32(12,size,true);e.setUint32(16,off,true);
 return new Blob([...parts,...central,new Uint8Array(e.buffer)],{type:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})}
$("ioc-xlsx").onclick=()=>{
 const X=v=>String(v??"").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
 const col=i=>{let s="";i++;while(i){const m=(i-1)%26;s=String.fromCharCode(65+m)+s;i=Math.floor((i-1)/26)}return s};
 const data=[HEAD,...visible().map(rowOf)],W=[42,10,26,8,22,34,30,22,24,30,30,20];
 const sheet='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>'+W.map((w,i)=>`<col min="${i+1}" max="${i+1}" width="${w}" customWidth="1"/>`).join("")+'</cols><sheetData>'+data.map((r,ri)=>`<row r="${ri+1}">`+r.map((v,ci)=>`<c r="${col(ci)}${ri+1}" t="inlineStr" s="${ri?2:1}"><is><t xml:space="preserve">${X(v)}</t></is></c>`).join("")+"</row>").join("")+`</sheetData><autoFilter ref="A1:${col(HEAD.length-1)}${data.length}"/></worksheet>`;
 const styles='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF0F766E"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
 download(zip([["[Content_Types].xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>'],
  ["_rels/.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
  ["xl/workbook.xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="IOC lookup" sheetId="1" r:id="rId1"/></sheets></workbook>'],
  ["xl/_rels/workbook.xml.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'],
  ["xl/styles.xml",styles],["xl/worksheets/sheet1.xml",sheet]]),`ioc-lookup-${stamp()}.xlsx`);
};

/* ---------- wiring ---------- */
const SAMPLE=`2026-12-24T08:12:41Z sshd[2211]: Failed password for root from 185.220.101.4 port 51122 ssh2
2026-12-24T08:12:45Z sshd[2211]: Failed password for admin from 45.155.205.233 port 40210 ssh2
fw: ALLOW TCP 10.20.4.17:51544 -> 8.8.8.8:53
proxy: user j.doe GET hxxps://login-micros0ft-support[.]com/auth?id=88 (blocked)
EDR: suspicious file invoice_2026.exe SHA256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
EDR: test file eicar.com MD5 44d88612fea8a8f36de82e1278abb02f
netstat: ESTABLISHED 192.168.1.20:49832 1.1.1.1:443  2001:4860:4860::8888
ticket: user reported email from billing@invoices-update[.]net about CVE-2026-131524`;
$("ioc-sample").onclick=()=>{$("ioc-input").value=SAMPLE;$("ioc-chars").textContent=`(${SAMPLE.length.toLocaleString()} characters)`};
$("ioc-clear").onclick=()=>{$("ioc-input").value="";rows=[];$("ioc-results").hidden=true;$("ioc-status").textContent="";$("ioc-chars").textContent=""};
$("ioc-run").onclick=run;
$("ioc-input").addEventListener("input",()=>{const n=$("ioc-input").value.length;$("ioc-chars").textContent=n?`(${n.toLocaleString()} characters)`:""});
$("ioc-input").addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key==="Enter")run()});
for(const id of ["opt-private","opt-cc"])$(id).addEventListener("input",()=>rows.length&&render());
$("ioc-q").addEventListener("input",()=>rows.length&&render());
window.iocExtract=extract;
})();
