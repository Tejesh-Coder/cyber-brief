/* Metro map homepage. Everything is drawn from briefs.json, so a new brief updates the page by itself. */
(()=>{"use strict";
const $=id=>document.getElementById(id),root=document.documentElement;
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=u=>{try{const x=new URL(u);return x.protocol==="https:"?x.href:""}catch{return ""}};
const CONF={"confirmed":["Confirmed","The vendor, an official agency or the affected organisation published this, and we opened that page."],"reported":["Reported","A reputable outlet or researcher says this. We have not confirmed it on the primary source."],"unconfirmed":["Unconfirmed","A claim or early signal. Do not act on it alone."]};
const conf=x=>{const c=Object.hasOwn(CONF,x?.conf)?CONF[x.conf]:null;return c?`<a class="cf ${x.conf}" href="about.html#confidence" title="${c[1]}">${c[0]}</a>`:''};
const long=d=>new Date(d+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"long",year:"numeric",timeZone:"UTC"});
const paint=()=>{$("theme").textContent=root.dataset.theme==="dark"?"Light":"Dark"};paint();
$("theme").onclick=()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()};
$("chk").onsubmit=e=>{e.preventDefault();const v=$("ioc").value.trim();let q="";if(v)try{sessionStorage.setItem("ioc-prefill",v);q="?prefill=1"}catch{}location.href="ioc-lookup.html"+q};

/* A story goes to a line by its category; breaches at banks and payment firms get the bank line. */
const BANK=/\bbank|\bpayments?\b|\bfraud\b|card skimming|\bfintech\b|\bcredit cards?\b|\binsur(er|ance)/i;
const LINES=[["exploited","red","Exploited line","Attacked flaws and urgent fixes"],["bank","blue","Bank line","Banks, payments and customers"],["breach","violet","Breach line","Suppliers and stolen data"],["ai","amber","AI line","AI tools and attacks on them"],["rules","green","Rules line","Policy, standards and research"]];
const lineOf=i=>i.cat==="exploited"?"exploited":i.cat==="ai"?"ai":i.cat==="policy"||i.cat==="research"?"rules":BANK.test((i.tag||"")+" "+(i.title||""))?"bank":"breach";
const rank=i=>/exploited|zero-day|kev/i.test(i.tag||"")&&!/not/i.test(i.tag)?0:i.sev==="critical"?1:i.sev==="high"?2:3,MAX=3;

const still=matchMedia("(prefers-reduced-motion: reduce)").matches;
function draw(){
 const s=$("tracks"),hs=[...document.querySelectorAll("#lines .ln")];if(!hs.length||getComputedStyle(s).display==="none")return;
 const r=s.getBoundingClientRect(),W=r.width,H=r.height,n=hs.length,mid=W/2;s.setAttribute("viewBox",`0 0 ${W} ${H}`);
 const xs=hs.map(h=>h.getBoundingClientRect().left-r.left+21);
 s.innerHTML=hs.map((h,i)=>{
  const x0=mid+(i-(n-1)/2)*12,x=xs[i],c=getComputedStyle(h).getPropertyValue("--c"),dir=x<x0?-1:1;
  const y=30+12*(x<x0?i:n-1-i),q=Math.min(22,Math.abs(x-x0)/2);
  const d=Math.abs(x-x0)<3?`M${x0} 0V${H}`:`M${x0} 0V${y-q}Q${x0} ${y} ${x0+dir*q} ${y}H${x-dir*q}Q${x} ${y} ${x} ${y+q}V${H}`;
  return `<path pathLength="1" d="${d}" stroke="${c}"/>`+(still?"":`<g><rect x="-15" y="-7" width="30" height="14" rx="7" fill="#fff" stroke="#16202e" stroke-width="3"/><animateMotion dur="${5+i*.8}s" begin="${i*.7}s" repeatCount="indefinite" rotate="auto" keyPoints="0;1;1" keyTimes="0;.7;1" calcMode="linear" path="${d}"/></g>`)}).join("");
}
/* Defense insights: the lead, the top bank story (or policy story) and the top AI story, attacks that used AI first. */
function insights(b,page){
 const I=(b.items||[]).filter(i=>i.title&&i.action).sort((x,y)=>rank(x)-rank(y)),ai=I.filter(i=>i.cat==="ai"),L=b.lead;
 const A=ai.find(i=>/ransomware|ai attacks?/i.test(i.tag||""))||ai[0],K=I.find(i=>i.cat!=="ai"&&BANK.test((i.tag||"")+" "+i.title))||I.find(i=>i.cat==="policy");
 const C=[["Top priority",L],["Banking and policy",K],["AI security",A]].filter(c=>c[1]&&c[1].action);if(!C.length)return;
 $("insnote").textContent=long(b.date)+" · Priorities for security teams, from the daily brief";
 $("inslist").innerHTML=C.map(([k,i])=>{const u=safe(i.url);return `<article style="border:1px solid var(--line);border-radius:16px;padding:18px;min-width:0">${conf(i)}<p class="n" style="margin:10px 0 0">${k}</p><h3 style="margin:2px 0 8px">${E(i.title)}</h3><p style="color:var(--mute)">${E(i===L?i.why||i.summary:i.summary)}</p><p style="margin-top:10px"><strong>What to do:</strong> ${E(i.action)}</p><p style="margin-top:12px"><a href="${page}">Read the full brief</a>${u?` &middot; <a href="${E(u)}" rel="noopener">${E(i.source||"Source")}</a>`:""}</p></article>`}).join("");
}
function show(B){
 const b=B[0],L=b.lead||{},page=`/briefs/${b.date}.html`,u=safe(L.url);
 $("when").textContent="Today’s main stop, "+long(b.date);$("title").textContent=L.title||"";$("leadconf").innerHTML=conf(L);
 if(b.date<new Date(Date.now()+108e5).toISOString().slice(0,10))$("when").textContent="Latest main stop, "+long(b.date);
 $("why").textContent=L.why||L.summary||"";$("act").innerHTML=L.action?"<b>Do this now:</b> "+E(L.action):"";
 $("go").innerHTML=`<a class="btn" href="${page}">Read the full brief</a>`+(u?`<a href="${E(u)}" rel="noopener">Source: ${E(L.source||"article")}</a>`:"")+'<a href="https://www.linkedin.com/sharing/share-offsite/?url='+encodeURIComponent("https://cyberaithreatdailynews.news"+page)+'" rel="noopener">Share on LinkedIn</a>';
 const G=LINES.map(([k,c,n,s])=>[c,n,s,(b.items||[]).filter(i=>lineOf(i)===k).sort((x,y)=>rank(x)-rank(y))]).filter(g=>g[3].length);
 $("lines").innerHTML=G.map(([c,n,s,I])=>`<section class="ln ${c}"><h2>${n}<span>${s}</span></h2><ol>`+I.slice(0,MAX).map(i=>{const h=safe(i.url),t=E(i.title);
  return `<li><span class="t">${E(i.tag)}</span>${conf(i)}<h3>${h?`<a href="${E(h)}" rel="noopener">${t}</a>`:t}</h3><p>${E(i.action||i.summary)}</p>${i.source?`<p class="s">Source: ${E(i.source)}</p>`:""}</li>`}).join("")+(I.length>MAX?`<li class="m"><a href="${page}">${I.length-MAX} more in the full brief</a></li>`:"")+"</ol></section>").join("");
 draw();
 const P=b.patch||[];$("patch").hidden=!P.length;$("patchlist").innerHTML=P.map(p=>`<li><em>${E(p.status)}</em><b>${E(p.product)}</b><span>${E(p.fix)}</span></li>`).join("");
 const V=b.vulns||[],z=V.filter(v=>v.status==="zero-day").length,x=V.filter(v=>v.status==="exploited").length+z;
 $("count").textContent=V.length?`${V.length} flaws tracked, ${x} exploited, including ${z} zero-day${z===1?"":"s"}.`:"";
 insights(b,page);
 $("pastlist").innerHTML=B.slice(1,6).map(p=>`<li><time datetime="${E(p.date)}">${long(p.date)}</time><a href="/briefs/${E(p.date)}.html">${E(p.lead?.title)}</a></li>`).join("");
}
fetch("briefs.json",{cache:"no-cache"}).then(r=>{if(!r.ok)throw 0;return r.json()}).then(a=>{
 const B=a.filter(b=>/^\d{4}-\d\d-\d\d$/.test(b?.date)&&b.lead?.title);if(!B.length)throw 0;show(B)}).catch(()=>{$("when").textContent="Archive highlight · Latest update unavailable";$("act").innerHTML='The latest data could not be loaded. Open <a href="/briefs/">all daily briefs</a>.'});
let t,W0=innerWidth;$("tracks").classList.add("first");setTimeout(()=>$("tracks").classList.remove("first"),4000);
addEventListener("resize",()=>{if(innerWidth===W0)return;W0=innerWidth;clearTimeout(t);t=setTimeout(draw,120)});document.fonts?.ready.then(draw);

/* Newest automatic headlines. The section stays hidden when the feed cannot be read. */
const cut=s=>s.length>150?s.slice(0,149).replace(/\s+\S*$/,"")+"…":s;
fetch("https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/live-feed.json",{credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>r.ok?r.json():null).then(d=>{
 const seen={},R0=(d?.records||[]).filter(r=>(r.kind==="news"||r.kind==="kev")&&safe(r.url)&&typeof r.title==="string"&&!/[\u0370-\u1fff\u3040-\ud7ff]/.test(r.title)&&/^\d{4}-\d\d-\d\d$/.test(r.date))
  .sort((a,b)=>b.date.localeCompare(a.date)),R=(window.groupStories?window.groupStories(R0,r=>({title:r.title,date:r.date,source:r.source,news:r.kind==="news"})):R0).filter(r=>(seen[r.source]=(seen[r.source]||0)+1)<=2).slice(0,7);
 if(!R.length)return;
 $("arrlist").innerHTML=R.map(r=>`<li><time datetime="${r.date}">${new Date(r.date+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",timeZone:"UTC"})}</time><div><a href="${E(safe(r.url))}" rel="noopener">${E(cut(r.title))}</a><small>${E(new URL(r.url).hostname.replace(/^www\./,""))}</small></div></li>`).join("");
 const at=new Date(d.generatedAt);$("arrnote").textContent="Automatic, not reviewed."+(isNaN(at)?"":" Updated "+at.toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+" your time.");$("arr").hidden=false;
}).catch(()=>{});
})();
