/* Threat actors: groups from MITRE ATT&CK and MISP, joined in the browser with this site's own reporting. */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const LIVE="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/",safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return ""}};
const get=u=>fetch(u,{credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>{if(!r.ok)throw 0;return r.json()}),norm=s=>String(s||"").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"");
const names=new Intl.DisplayNames(["en"],{type:"region"}),land=c=>{try{return names.of(c)}catch{return c}},day=d=>new Date(d+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
let D,shown=20;
/* names that are also everyday words would match unrelated stories */
const COMMON=new Set(["Play","Silence","Inception","Equation","Strider","Leviathan","Carbon","Sphinx","Orange","Phantom","Shadow","Domino","Cobalt","Mercury","Titanium","Bronze","Hydra","Nemesis","Lead","Barium","Platinum","Hafnium Group","Group","Snake","Dust","Storm","Ghost","Volatile","Honeybee","Whisper","Medusa","Akira","Handala","Predator"]);
/* agencies appear in the news as the ones reporting an attack */
const AGENCY=/directorate|agency|ministry|bureau|headquarters|command\b|\bNSA\b|GCHQ/i;
const usable=n=>!COMMON.has(n)&&!AGENCY.test(n)&&/^[A-Z0-9]/.test(n)&&(n.length>=6||/[A-Za-z]+-?\d/.test(n)&&n.length>=4);
function mentions(stories){
 const byName=new Map();for(const a of D.items){a.seen=[];for(const n of new Set([a.name,...(a.aliases||[])]))if(usable(n)){if(!byName.has(n))byName.set(n,[]);byName.get(n).push(a)}}
 const rx=new RegExp("(?<![\\w-])("+[...byName.keys()].sort((a,b)=>b.length-a.length).map(n=>n.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")).join("|")+")(?![\\w-])","g");
 for(const s of stories)for(const a of new Set([...(s.t+" "+s.x).matchAll(rx)].flatMap(m=>byName.get(m[1])||[])))if(!a.seen.some(q=>q.u===s.u))a.seen.push(s);
 for(const a of D.items)a.seen.sort((x,y)=>y.d.localeCompare(x.d));
}
const T=i=>`<a href="detection-engineering.html?q=${i}" title="Find detection rules for ${i}">${i} ${E(D.tech[i].n)}</a>`;
function card(a){
 const f=[a.country&&"Suspected country: "+land(a.country),a.sectors?.length&&"Targets: "+a.sectors.join(", "),a.victims?.length&&"Seen in: "+a.victims.slice(0,8).join(", ")+(a.victims.length>8?" and others":"")].filter(Boolean);
 return `<li class="t${a.seen.length?1:a.from==="attack"?3:4}" id="${E(a.id)}"><h3>${E(a.name)}</h3>${a.aliases?.length?`<p class="m">Also called ${E(a.aliases.slice(0,10).join(", "))}${a.aliases.length>10?" and more":""}</p>`:""}<p>${E(a.desc)}</p>${f.length?`<p class="m">${f.map(E).join("<br>")}</p>`:""}`
 +(a.seen.length?`<p class="w"><span>In our reporting: ${a.seen.length} ${a.seen.length===1?"story":"stories"}</span></p><ul>${a.seen.slice(0,4).map(s=>`<li>${s.u?`<a href="${E(s.u)}" rel="noopener" target="_blank">${E(s.t)}</a>`:E(s.t)}, ${day(s.d)}</li>`).join("")}</ul>`:"")
 +(a.tools.length?`<details><summary>${a.tools.length} ${a.tools.length===1?"tool":"tools"} and malware</summary><p>${a.tools.map(i=>`<a href="https://attack.mitre.org/software/${i}/" rel="noopener" target="_blank">${E(D.tools[i].n)}</a>`).join(", ")}</p></details>`:"")
 +(a.tech.length?`<details><summary>${a.tech.length} techniques, with detection rules</summary><ul>${a.tech.map(i=>`<li>${T(i)}</li>`).join("")}</ul></details>`:"")
 +`<p class="vs-a">${safe(a.url)?`<a href="${E(safe(a.url))}" rel="noopener" target="_blank">${a.from==="attack"?"MITRE ATT&amp;CK "+E(a.id):"Source"}</a>`:""}</p></li>`;
}
function draw(){
 const q=norm($("ta-q").value.trim()),s=$("ta-sector").value,c=$("ta-country").value;
 const L=D.items.filter(a=>(!s||a.sectors?.includes(s))&&(!c||a.country===c)&&(!$("ta-news").checked||a.seen.length)&&(!$("ta-mitre").checked||a.from==="attack")&&(!q||a.hay.includes(q)));
 L.sort((a,b)=>(q?(norm(b.name).startsWith(q)||b.al.includes(q))-(norm(a.name).startsWith(q)||a.al.includes(q)):0)||(b.seen[0]?.d||"").localeCompare(a.seen[0]?.d||"")||b.tech.length-a.tech.length||a.name.localeCompare(b.name));
 $("ta-count").textContent=L.length?`${L.length} of ${D.items.length} groups. ${L.filter(a=>a.seen.length).length} appear in our reporting.`:"No group matches. Try another name or fewer filters.";
 $("ta-list").innerHTML=L.slice(0,shown).map(card).join("");$("ta-more").hidden=L.length<=shown;
}
const again=()=>{shown=20;draw()};
Promise.all([get(LIVE+"cti.json"),get("briefs.json").catch(()=>[]),get("intelligence-history.json").catch(()=>({}))]).then(([d,b,h])=>{
 D=d;const S=[];for(const e of b){for(const i of [e.lead,...(e.items||[])])if(i?.title)S.push({d:e.date,t:i.title,x:i.summary||"",u:safe(i.url)})}
 for(const r of h.records||[])if(r.title&&/^\d{4}-\d\d-\d\d$/.test(r.date))S.push({d:r.date,t:r.title,x:r.summary||"",u:safe(r.url)});
 mentions(S);
 for(const a of D.items){a.al=(a.aliases||[]).map(norm);a.hay=norm([a.name,a.id,...(a.aliases||[]),...a.tools.map(i=>i+" "+D.tools[i].n),...a.tech.map(i=>i+" "+D.tech[i].n)].join(" | "))}
 const fill=(id,V,f=x=>x)=>$(id).insertAdjacentHTML("beforeend",[...new Set(V)].filter(Boolean).map(v=>[v,f(v)]).sort((x,y)=>x[1].localeCompare(y[1])).map(([v,n])=>`<option value="${E(v)}">${E(n)}</option>`).join(""));
 fill("ta-sector",D.items.flatMap(a=>a.sectors||[]));fill("ta-country",D.items.map(a=>a.country),land);
 $("ta-ver").textContent=`ATT&CK version ${D.attack||"unknown"}, read ${day(D.updated.slice(0,10))}.`;
 const p=new URLSearchParams(location.search).get("q");if(p)$("ta-q").value=p.slice(0,80);
 for(const i of["ta-sector","ta-country","ta-news","ta-mitre"])$(i).onchange=again;let t;$("ta-q").oninput=()=>{clearTimeout(t);t=setTimeout(again,120)};$("ta-more").onclick=()=>{shown+=30;draw()};draw();
}).catch(()=>{$("ta-count").textContent="The list could not be loaded. Check your connection and reload the page."});
$("ta-stix").onclick=async()=>{const n=$("ta-stixn");n.textContent="Preparing…";try{const r=await fetch(LIVE+"stix-bundle.json",{credentials:"omit",cache:"no-cache"});if(!r.ok)throw 0;const x=await r.text(),o=JSON.parse(x).objects,c=t=>o.filter(y=>y.type===t).length,a=document.createElement("a");a.href=URL.createObjectURL(new Blob([x],{type:"application/json"}));a.download="cyber-ai-threat-daily-news-stix.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);n.textContent=`Saved: ${c("indicator")} indicators, ${c("vulnerability")} vulnerabilities, ${c("report")} briefs.`}catch{n.textContent="The file could not be downloaded. Try again."}};
})();
