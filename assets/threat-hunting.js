/* Threat hunting page: searchable hunt library. Data: assets/hunt-library (gzip/Base64 JSON, shown as text only) */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
const BASE="assets/hunt-library/",STEP=40,HIDE=new Set(["Defense Evasion","Stealth","Defense Impairment"]);
const PLACE={endpoint:"Computers and servers",windows:"Windows",identity:"Accounts and sign-ins",email:"Email",network:"Network",web_proxy:"Web proxy",cloud:"Cloud",macos:"Macs",application:"Applications",appliance:"Firewalls and appliances"};
let M,I=[],n=STEP;const files=new Map();
const get=async(f,o)=>{const r=await fetch(BASE+f,o);if(!r.ok)throw new Error(r.status);return r};
const unpack=async f=>{const b=Uint8Array.from(atob((await(await get(f)).text()).trim()),c=>c.charCodeAt(0));return JSON.parse(await new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream("gzip"))).text())};
const load=i=>{if(!files.has(i)){const p=unpack(M.files[i]).then(a=>new Map(a.map(x=>[x.id,x])));p.catch(()=>files.delete(i));files.set(i,p)}return files.get(i)};
const src=s=>M.sources.find(x=>x.id===s),web=u=>/^https:\/\//.test(u)?u:"#",ext=(u,t)=>`<a href="${E(web(u))}" target="_blank" rel="noopener noreferrer">${E(t)} ↗</a>`;
const list=()=>{const w=$("th-q").value.trim().toLowerCase().split(/\s+/).filter(Boolean),z=$("th-z").value,a=$("th-a").value,c=$("th-c").value,k=$("th-k").value,pl=$("th-p").value,s=$("th-s").value;
 return I.filter(x=>(!z||x.z)&&(!s||x.s===s)&&(!a||(a==="Hide"?x.a.some(t=>HIDE.has(t)):x.a.includes(a)))&&(!c||x.c.includes(c)||(c==="endpoint"&&x.c.includes("windows")))&&(!k||(k==="q"?x.q.length:!x.q.length))&&(!pl||x.q.some(t=>t.toLowerCase().includes(pl)))&&w.every(t=>x._.includes(t)))};
const row=x=>`<details data-id="${E(x.id)}"><summary><b>${E(x.t)}</b>${x.h&&!x.h.startsWith(x.t.slice(0,60))?`<span>${E(x.h)}</span>`:""}<span>${[x.a.join(", "),x.k,src(x.s).name].filter(Boolean).map(E).join(" · ")}</span></summary><div class="th-body"><p>Loading…</p></div></details>`;
function draw(){const L=list();$("th-n").textContent=L.length?`${L.length.toLocaleString("en")} of ${I.length.toLocaleString("en")} hunts. Showing ${Math.min(n,L.length)}. Select one to open it.`:"No hunt matches. Try another word or fewer filters.";
 $("th-rows").innerHTML=L.slice(0,n).map(row).join("");$("th-more").hidden=L.length<=n}
const part=(h,b)=>b?`<div><h4>${h}</h4>${b}</div>`:"",ul=a=>a?.length?`<ul>${a.map(t=>`<li>${E(t)}</li>`).join("")}</ul>`:"",p=t=>t?`<p>${E(t)}</p>`:"";
function body(r){const s=src(r.s);return [
 part("What to look for",p(r.hyp||r.title)),
 r.ai?`<p class="va-note">HEARTH says its automatic tool wrote this hunt from a report. Check the details before you rely on it.</p>`:"",
 r.status?`<p class="va-note">${E(r.status)}.</p>`:"",
 part("Where to look",p([...new Set((r.cat||[]).map(c=>PLACE[c]||c))].join(", "))+ul(r.need)),
 part("Why it matters",ul(r.why)),part("How to hunt",p(r.notes)),part("What can look the same but is normal",p(r.fp)),
 (r.q||[]).map((q,i)=>`<div class="th-code"><div><h4>${E(q.p||"Query")}</h4><button class="ax-btn" type="button" data-copy="${i}">Copy</button></div>${p(q.n)}<pre tabindex="0"><code>${E(q.c)}</code></pre></div>`).join(""),
 part("Techniques",r.tech?.length?`<p>${r.tech.map(t=>ext("https://attack.mitre.org/techniques/"+t.replace(".","/")+"/",t)).join(" · ")}</p>`:""),
 part("Practice data",r.data?.length?`<ul>${r.data.map(u=>`<li>${ext(u,u.split("/").pop())}</li>`).join("")}</ul>`:""),
 part("Read more",r.refs?.length?`<ul>${r.refs.map(u=>`<li>${ext(u,u.replace(/^https:\/\/(www\.)?/,"").slice(0,90))}</li>`).join("")}</ul>`:""),
 `<p class="va-small">By ${E(r.by||s.name)}${r.date?`, ${E(r.date)}`:""}. ${ext(r.url,"Original in "+s.name)} · Licence: ${ext(s.licenseUrl,s.license)}</p>`].join("")}
async function open(d){const el=d.querySelector(".th-body"),x=I.find(i=>i.id===d.dataset.id);if(d._done||!x)return;d._done=1;
 try{const r=(await load(x.f)).get(x.id);d._r=r;el.innerHTML=body(r)}catch{d._done=0;el.innerHTML="<p>This hunt did not load. Close it and open it again.</p>"}}
$("th-rows").addEventListener("toggle",e=>{if(e.target.open)open(e.target)},true);
$("th-rows").addEventListener("click",async e=>{const b=e.target.closest("[data-copy]");if(!b)return;const r=b.closest("details")._r;let ok=1;try{await navigator.clipboard.writeText(r.q[+b.dataset.copy].c)}catch{ok=0}b.textContent=ok?"Copied":"Select the text to copy";setTimeout(()=>{b.textContent="Copy"},2000)});
for(const k of["q","z","a","c","p","k","s"])$("th-"+k).addEventListener("input",()=>{n=STEP;draw()});
$("th-more").addEventListener("click",()=>{const o=n;n+=STEP;const L=list();$("th-rows").insertAdjacentHTML("beforeend",L.slice(o,n).map(row).join(""));$("th-n").textContent=`${L.length.toLocaleString("en")} of ${I.length.toLocaleString("en")} hunts. Showing ${Math.min(n,L.length)}.`;$("th-more").hidden=L.length<=n;$("th-rows").children[o]?.querySelector("summary").focus({preventScroll:true})});
function jump(){const m=location.hash.match(/^#hunt=([\w-]+)$/),x=m&&I.find(i=>i.id===m[1]);if(!x)return;
 for(const k of["z","a","c","p","k","s"])$("th-"+k).value="";$("th-q").value=x.id.split("-").slice(1).join("-");n=STEP;draw();
 let d=[...$("th-rows").children].find(e=>e.dataset.id===x.id);if(!d){$("th-rows").insertAdjacentHTML("afterbegin",row(x));d=$("th-rows").firstElementChild}
 d.open=true;d.scrollIntoView();d.querySelector("summary").focus({preventScroll:true})}
addEventListener("hashchange",jump);document.addEventListener("click",e=>{const a=e.target.closest("[data-hunt]");if(a&&location.hash===a.getAttribute("href"))jump()});
$("th-wz").addEventListener("click",()=>{for(const k of["q","z","a","c","k","s"])$("th-"+k).value="";$("th-p").value="wazuh";n=STEP;draw();$("library").scrollIntoView();$("th-p").focus({preventScroll:true})});
$("th-lic").addEventListener("toggle",()=>{if(M)$("th-licbody").innerHTML=M.sources.map(s=>`<h3>${E(s.name)}</h3><div class="th-lic">${E(s.notice)}</div>`).join("")});
(async()=>{try{M=await(await get("manifest.json",{cache:"no-cache"})).json();I=await unpack(M.index);
 const rank={artex:0,hearth:1,playbook:2,sigma:3,wazuh:4,bert:5,sentinel:6};for(const x of I)x._=[x.id,x.t,x.h,x.k,x.b,...x.a,...x.x,...x.g,...x.q].join(" ").toLowerCase();
 I.sort((a,b)=>rank[a.s]-rank[b.s]||(a.s==="hearth"?"HBM".indexOf(a.id[7])-"HBM".indexOf(b.id[7])||b.id.slice(8)-a.id.slice(8):0));draw();jump()}
 catch{$("th-n").textContent="The hunts did not load. Reload the page to try again, or open a source below."}})();
})();
