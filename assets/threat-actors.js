/* Threat actors: groups from MITRE ATT&CK and MISP, joined in the browser with this site's own reporting. */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const LIVE="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/",safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return ""}};
const get=u=>fetch(u,{credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>{if(!r.ok)throw 0;return r.json()}),norm=s=>String(s||"").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"");
const names=new Intl.DisplayNames(["en"],{type:"region"}),land=c=>{try{return names.of(c)}catch{return c}},day=d=>new Date(d+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
let D;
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
const TAC=["reconnaissance","resource-development","initial-access","execution","persistence","privilege-escalation","stealth","defense-evasion","defense-impairment","credential-access","discovery","lateral-movement","collection","command-and-control","exfiltration","impact"],cap=t=>{t=t.replace(/-/g," ");return t[0].toUpperCase()+t.slice(1)};
let cur="";
/* tests and attack patterns for one technique */
const extra=i=>{const n=F.atomic[i],c=D.tech[i].c||[];return n||c.length?`<small>${[n&&`<a href="https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/${i}/${i}.md" target="_blank" rel="noopener">${n} ${n===1?"test":"tests"}</a>`,...c.slice(0,1).map(x=>`<a href="https://capec.mitre.org/data/definitions/${x.replace(/\D/g,"")}.html" target="_blank" rel="noopener">${E(x)}</a>`)].filter(Boolean).join(", ")}</small>`:""};
/* D3FEND countermeasures that apply to the most of this group's techniques */
function defend(a){
 const n=new Map();for(const i of a.tech)for(const d of new Set([...(F.map[i]||[]),...(i.includes(".")?F.map[i.split(".")[0]]||[]:[])]))n.set(d,(n.get(d)||0)+1);
 const G=[["Harden","Make it harder"],["Detect","Spot it"],["Isolate","Contain it"],["Evict","Remove it"],["Restore","Recover"]].map(([t,h])=>[h,[...n].filter(([d])=>F.def[d]?.t===t).sort((x,y)=>y[1]-x[1]||F.def[x[0]].n.localeCompare(F.def[y[0]].n)).slice(0,3)]).filter(g=>g[1].length);
 return G.length?`<div class="dfn"><h4>Defences to consider</h4><dl>${G.map(([h,T])=>`<div><dt>${h}</dt><dd>${T.map(([d,c])=>`<a href="https://d3fend.mitre.org/technique/d3f:${E(d)}/" target="_blank" rel="noopener">${E(F.def[d].n)}</a> <span>(${c} of ${a.tech.length} techniques)</span>`).join("<br>")}</dd></div>`).join("")}</dl></div>`:"";
}
function profile(a,move){
 cur=a.id;const f=[["Suspected country",a.country&&land(a.country)],["Targets",a.sectors?.join(", ")],["Seen in",a.victims?.slice(0,8).join(", ")],["Activity",a.kind],["Listed in",a.from==="attack"?"MITRE ATT&CK, "+a.id:"MISP"]].filter(x=>x[1]);
 const by=new Map();for(const i of a.tech)for(const t of (D.tech[i].p||[]).slice(0,1)){if(!by.has(t))by.set(t,[]);by.get(t).push(i)}
 $("ta-pro").innerHTML=`<h2 id="ta-name" tabindex="-1">${E(a.name)}</h2>${a.aliases?.length?`<p class="aka">Also called ${E(a.aliases.join(", "))}</p>`:""}<dl>${f.map(([k,v])=>`<div><dt>${k}</dt><dd>${E(v)}</dd></div>`).join("")}</dl><p>${E(a.desc)}</p>${safe(a.url)?`<p><a href="${E(safe(a.url))}" rel="noopener" target="_blank">${a.from==="attack"?"Full MITRE ATT&amp;CK entry":"Read the source"}</a></p>`:""}`
 +(a.seen.length?`<h3>In our stories</h3><ul class="st">${a.seen.slice(0,6).map(s=>`<li><time>${day(s.d)}</time>${s.u?`<a href="${E(s.u)}" rel="noopener" target="_blank">${E(s.t)}</a>`:E(s.t)}</li>`).join("")}</ul>`:"")
 +(a.tools.length?`<h3>Tools and malware (${a.tools.length})</h3><p class="tl">${a.tools.map(i=>`<a href="https://attack.mitre.org/software/${i}/" rel="noopener" target="_blank">${E(D.tools[i].n)}</a>`).join(", ")}</p>`:"")
 +(a.tech.length?`<h3>How they work (${a.tech.length} techniques)</h3><p class="aka">Select a technique to find detection rules for it.</p>${defend(a)}<div class="mx">${[...by].sort((x,y)=>TAC.indexOf(x[0])-TAC.indexOf(y[0])).map(([t,L])=>`<section><h4>${E(cap(t))}</h4><ul>${L.map(i=>`<li><a href="detection-engineering.html?q=${i}">${E(D.tech[i].n)}</a>${extra(i)}</li>`).join("")}</ul></section>`).join("")}</div>`:"");
 document.querySelectorAll("#ta-list button").forEach(b=>b.toggleAttribute("aria-current",b.dataset.i===a.id));
 if(move){try{history.replaceState(null,"","#"+a.id)}catch{}if(matchMedia("(max-width:860px)").matches)$("ta-name").scrollIntoView();$("ta-name").focus({preventScroll:true})}
}
function draw(){
 const q=norm($("ta-q").value.trim()),s=$("ta-sector").value,m=$("ta-mitre").checked;
 const L=D.items.filter(a=>(!s||a.sectors?.includes(s))&&(!m||a.from==="attack"||a.seen.length)&&(!q||a.hay.includes(q))),hit=a=>q&&(norm(a.name).startsWith(q)||a.al.includes(q))?1:0;
 const G=new Map(),put=(k,a)=>{if(!G.has(k))G.set(k,[]);G.get(k).push(a)};for(const a of L)put(hit(a)?"Best match":a.seen.length?"In our stories":a.country?land(a.country):"Country not recorded",a);
 const first=k=>k==="Best match"?3:k==="In our stories"?2:k==="Country not recorded"?0:1,K=[...G].sort((x,y)=>first(y[0])-first(x[0])||y[1].length-x[1].length||x[0].localeCompare(y[0]));
 $("ta-count").textContent=L.length?`${L.length} of ${D.items.length} groups, by suspected country`:"No group matches."+(m?" Untick the box to search all groups.":"");
 $("ta-list").innerHTML=K.map(([k,A])=>`<h2>${E(k)} (${A.length})</h2>`+A.sort((x,y)=>y.tech.length-x.tech.length||x.name.localeCompare(y.name)).map(a=>`<button type="button" data-i="${E(a.id)}">${E(a.name)}<span>${a.tech.length?a.tech.length+" techniques":""}</span></button>`).join("")).join("");
 const f=L.find(a=>a.id===cur)||K[0]?.[1][0];if(f)profile(f);else $("ta-pro").innerHTML="<p>No group to show. Try another name, tool or technique.</p>";
}
let F={map:{},def:{},atomic:{}};
Promise.all([get(LIVE+"cti.json"),get("briefs.json").catch(()=>[]),get("intelligence-history.json").catch(()=>({})),get(LIVE+"defences.json").catch(()=>null)]).then(([d,b,h,f])=>{
 if(f?.map)F={map:f.map,def:f.def||{},atomic:f.atomic||{}};
 D=d;const S=[];for(const e of b){for(const i of [e.lead,...(e.items||[])])if(i?.title)S.push({d:e.date,t:i.title,x:i.summary||"",u:safe(i.url)})}
 for(const r of h.records||[])if(r.title&&/^\d{4}-\d\d-\d\d$/.test(r.date))S.push({d:r.date,t:r.title,x:r.summary||"",u:safe(r.url)});
 mentions(S);
 for(const a of D.items){a.al=(a.aliases||[]).map(norm);a.hay=norm([a.name,a.id,...(a.aliases||[]),...a.tools.map(i=>i+" "+D.tools[i].n),...a.tech.map(i=>i+" "+D.tech[i].n)].join(" | "))}
 const fill=(id,V,f=x=>x)=>$(id).insertAdjacentHTML("beforeend",[...new Set(V)].filter(Boolean).map(v=>[v,f(v)]).sort((x,y)=>x[1].localeCompare(y[1])).map(([v,n])=>`<option value="${E(v)}">${E(n)}</option>`).join(""));
 fill("ta-sector",D.items.flatMap(a=>a.sectors||[]));
 $("ta-ver").textContent=`ATT&CK version ${D.attack||"unknown"}, read ${day(D.updated.slice(0,10))}.`;
 const P=new URLSearchParams(location.search),p=P.get("q");if(p)$("ta-q").value=p.slice(0,80);if(P.get("all"))$("ta-mitre").checked=false;
 const pick=()=>{const a=D.items.find(x=>x.id===decodeURIComponent(location.hash.slice(1)));if(!a)return false;cur=a.id;$("ta-q").value="";$("ta-sector").value="";if(a.from!=="attack")$("ta-mitre").checked=false;draw();document.querySelector("#ta-list [aria-current]")?.scrollIntoView({block:"nearest"});return true};
 $("ta-sector").onchange=$("ta-mitre").onchange=draw;let t;$("ta-q").oninput=()=>{clearTimeout(t);t=setTimeout(()=>{cur="";draw()},120)};
 $("ta-list").onclick=e=>{const b=e.target.closest("button");if(b)profile(D.items.find(a=>a.id===b.dataset.i),true)};addEventListener("hashchange",pick);if(!pick())draw();
}).catch(()=>{$("ta-count").textContent="The list could not be loaded. Check your connection and reload the page."});
$("ta-stix").onclick=async()=>{const n=$("ta-stixn");n.textContent="Preparing…";try{const r=await fetch(LIVE+"stix-bundle.json",{credentials:"omit",cache:"no-cache"});if(!r.ok)throw 0;const x=await r.text(),o=JSON.parse(x).objects,c=t=>o.filter(y=>y.type===t).length,a=document.createElement("a");a.href=URL.createObjectURL(new Blob([x],{type:"application/json"}));a.download="cyber-ai-threat-daily-news-stix.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);n.textContent=`Saved: ${c("indicator")} indicators, ${c("vulnerability")} vulnerabilities, ${c("report")} briefs.`}catch{n.textContent="The file could not be downloaded. Try again."}};
})();
