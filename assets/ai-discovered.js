/* AI-discovered vulnerabilities: map, filters and list. Data: assets/ai-discovered.json */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COL=["#d9822b","#1f9e89","#4285d6","#8a63d2","#c94f7c","#7a8a99"],OTHER="Other AI systems",REST="Other vendors";
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
let I=[],side="v",ai="",ot="",n=40,topAI=[],topV=[];
const aiOf=x=>[...new Set(x.ai.map(a=>topAI.includes(a)?a:OTHER))],vOf=x=>topV.includes(x.v)?x.v:REST,oOf=x=>side==="v"?vOf(x):x.k;
const day=d=>d?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"";
const tally=(L,f)=>{const m=new Map();for(const x of L)for(const k of [].concat(f(x)))m.set(k,(m.get(k)||0)+1);return[...m].sort((a,b)=>(/^Other/.test(a[0])-/^Other/.test(b[0]))||b[1]-a[1])};
const colour=a=>COL[a===OTHER?5:Math.min(topAI.indexOf(a),5)];
const P=(r,a)=>[500+r*Math.cos(a),350+r*Math.sin(a)].map(v=>v.toFixed(1)).join(" ");
const arc=(a,b,r,R)=>`M${P(R,a)}A${R} ${R} 0 ${b-a>Math.PI?1:0} 1 ${P(R,b)}L${P(r,b)}A${r} ${r} 0 ${b-a>Math.PI?1:0} 0 ${P(r,a)}Z`;
function map(){
 const A=tally(I,aiOf),O=tally(I,oOf),R=265,r=246,gap=.03;
 const lay=(L,from,span,rev)=>{const t=L.reduce((s,x)=>s+x[1],0),min=.05,free=span-gap*(L.length-1)-min*L.length,out=new Map();let p=from;for(const[k,c]of rev?[...L].reverse():L){const w=min+free*c/t;out.set(k,{a:p,b:p+w,c,u:p,w});p+=w+gap}return out};
 const o=lay(O,-Math.PI/2+.16,Math.PI-.32,false),l=lay(A,Math.PI/2+.16,Math.PI-.32,true);
 const pair=new Map();for(const x of I)for(const a of aiOf(x)){const k=a+"\t"+oOf(x);pair.set(k,(pair.get(k)||0)+1)}
 let s="";
 for(const[a]of A)for(const[b]of O){const c=pair.get(a+"\t"+b);if(!c)continue;const x=l.get(a),y=o.get(b),wx=x.w*c/x.c,wy=y.w*c/y.c,x0=x.b-(x.u-x.a)-wx,x1=x0+wx,y0=y.u,y1=y0+wy;x.u+=wx;y.u+=wy;
  const on=(!ai||ai===a)&&(!ot||ot===b);
  s+=`<path class="ad-rib ${ai||ot?(on?"lit":"dim"):""}" data-a="${E(a)}" data-o="${E(b)}" data-c="${c}" fill="${colour(a)}" d="M${P(r-4,x0)}A${r-4} ${r-4} 0 0 1 ${P(r-4,x1)}Q500 350 ${P(r-4,y0)}A${r-4} ${r-4} 0 0 1 ${P(r-4,y1)}Q500 350 ${P(r-4,x0)}Z"/>`}
 const seg=(m,t)=>{let last=-99;for(const[k,g]of[...m].sort((p,q)=>Math.sin((p[1].a+p[1].b)/2)-Math.sin((q[1].a+q[1].b)/2))){const mid=(g.a+g.b)/2,[x,y0]=P(R+16,mid).split(" "),y=last=Math.max(+y0,last+23),left=t==="a",sel=left?ai:ot;
  s+=`<g class="ad-seg${sel&&sel!==k?" off":""}" data-t="${t}" data-k="${E(k)}"><path fill="${left?colour(k):"var(--acc)"}" d="${arc(g.a,g.b,r,R)}"/><text x="${x}" y="${y}" dy=".35em" text-anchor="${left?"end":"start"}"><tspan>${E(k)}</tspan><tspan dx="7">${g.c}</tspan></text></g>`}};
 seg(l,"a");seg(o,"o");
 const L=list(true);
 s+=`<text class="big halo" x="500" y="352">${L.length}</text><text class="cap halo" x="500" y="384">${L.length===1?"flaw":"flaws"}</text>`;
 $("ad-svg").innerHTML=s;
 const chip=(k,c,sel,col)=>`<button type="button" data-k="${E(k)}" aria-pressed="${sel===k}">${col?`<i style="background:${col}"></i>`:""}${E(k)} <b>${c}</b></button>`;
 $("ad-ai").innerHTML=A.map(([k,c])=>chip(k,c,ai,colour(k))).join("");$("ad-other").innerHTML=O.map(([k,c])=>chip(k,c,ot)).join("");$("ad-oh").textContent=side==="v"?"Vendor":"Weakness";
}
function list(mapOnly){
 const q=$("ad-q").value.trim().toLowerCase(),sv=$("ad-sev").value,m=$("ad-mode").value,x=$("ad-x").value;
 return I.filter(i=>(!ai||aiOf(i).includes(ai))&&(!ot||oOf(i)===ot)&&(mapOnly||((!q||[i.id,i.v,i.p,i.t,i.c,i.ai.join(" "),i.w,i.k].join(" ").toLowerCase().includes(q))&&(!m||i.m===m)&&(!x||(x==="kev"?i.x:i.e==="CVE record"))&&(!sv||(sv==="n"?i.s==null:i.s!=null&&band(i.s)===+sv)))));
}
const band=s=>s>=9?9:s>=7?7:s>=4?4:0,NAME={9:"Critical",7:"High",4:"Medium",0:"Low"},CLS={9:"caution",7:"review",4:"",0:""};
function rows(){
 const L=list();$("ad-count").textContent=L.length?`${L.length} of ${I.length} flaws, newest first`:"No flaw matches. Clear a filter or try another word.";
 $("ad-on").innerHTML=[ai&&["ai",ai],ot&&["ot",ot]].filter(Boolean).map(([k,t])=>`<button type="button" class="am-more" data-c="${k}" aria-label="Remove filter ${E(t)}">${E(t)} ✕</button>`).join("");
 $("ad-rows").innerHTML=L.slice(0,n).map(i=>`<tr><td><a href="https://www.cve.org/CVERecord?id=${i.id}" target="_blank" rel="noopener noreferrer"><b>${i.id}</b></a>${i.x?` <span class="am-chk kev">Exploited</span>`:""}<small>${E(i.t)}</small></td><td data-l="Vendor">${E(i.v)}<small>${E(i.p)}</small></td><td class="n" data-l="Score">${i.s==null?"Not scored":`<span class="am-chk ${CLS[band(i.s)]}">${i.s.toFixed(1)} ${NAME[band(i.s)]}</span>`}</td><td data-l="AI system">${E(i.ai.join(", "))}<small>${i.m==="ai"?"AI named as the finder":"People working with AI"}</small></td><td data-l="Weakness">${E(i.k)}<small>${E(i.w)}</small></td><td data-l="Evidence"><a href="${E(i.u)}" target="_blank" rel="noopener noreferrer">${E(i.e)} ↗</a>${i.c?`<small class="cr">Credit: ${E(i.c)}</small>`:""}</td><td data-l="Published">${day(i.d)}</td></tr>`).join("");
 $("ad-more").hidden=L.length<=n;
}
const mq=matchMedia("(max-width:760px)"),fit=()=>$("ad-svg").setAttribute("viewBox",mq.matches?"215 65 570 570":"100 62 800 610");fit();mq.onchange=fit;
const all=()=>{n=40;map();rows()};
const pick=(t,k)=>{if(t==="a")ai=ai===k?"":k;else ot=ot===k?"":k;all()};
const load=()=>fetch("assets/ai-discovered.json",{cache:"no-cache"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()}).then(d=>{
 I=d.items.filter(x=>/^CVE-\d{4}-\d+$/.test(x.id)&&/^https:\/\//.test(x.u)&&Array.isArray(x.ai));
 topAI=tally(I,x=>x.ai).slice(0,5).map(x=>x[0]);topV=tally(I,x=>x.v).slice(0,13).map(x=>x[0]);
 if(ai&&!tally(I,aiOf).some(x=>x[0]===ai))ai="";if(ot&&!tally(I,oOf).some(x=>x[0]===ot))ot="";
 const c=f=>I.filter(f).length,at=new Date(d.updated),old=Date.now()-at>864e5;
 $("ad-updated").textContent=`Last checked ${at.toLocaleString("en-GB",{day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"})}, your time. ${old?"The automatic check is running late.":"Checked automatically several times a day."}${d.trackerDate?` The tracker behind this list was last updated on ${day(d.trackerDate)}.`:""}`;
 $("ad-nums").innerHTML=[["Flaws with public evidence",I.length],["AI named as the finder",c(x=>x.m==="ai")],["Critical severity",c(x=>x.s>=9)],["On the CISA exploited list",c(x=>x.x)]].map(([t,v])=>`<div><span>${t}</span><b>${v}</b></div>`).join("");
 map();rows();
});
load().then(()=>{
 setInterval(()=>{if(!document.hidden)load().catch(()=>{})},9e5);
 $("ad-sync").onclick=async()=>{const b=$("ad-sync");b.disabled=true;b.textContent="Checking…";try{await load();b.textContent="Up to date"}catch{b.textContent="Could not check"}setTimeout(()=>{b.disabled=false;b.textContent="Check for updates"},2500)};
 const svg=$("ad-svg"),tip=$("ad-tip");
 svg.onclick=e=>{const g=e.target.closest(".ad-seg");if(g)pick(g.dataset.t,g.dataset.k)};
 svg.onpointerover=e=>{const p=e.target.closest(".ad-rib"),g=e.target.closest(".ad-seg");tip.textContent=p?`${p.dataset.a} → ${p.dataset.o}: ${p.dataset.c}`:g?g.querySelector("text").textContent.replace(/(\d+)$/,": $1"):""};
 svg.onpointerleave=()=>tip.textContent="";
 $("ad-ai").onclick=e=>{const b=e.target.closest("button");if(b){const k=b.dataset.k;pick("a",k);back("ad-ai",k)}};
 $("ad-other").onclick=e=>{const b=e.target.closest("button");if(b){const k=b.dataset.k;pick("o",k);back("ad-other",k)}};
 const back=(id,k)=>{for(const b of $(id).children)if(b.dataset.k===k)b.focus({preventScroll:true})};
 $("ad-side").onclick=e=>{const b=e.target.closest("button");if(!b)return;side=b.dataset.s;ot="";for(const x of $("ad-side").children)x.setAttribute("aria-pressed",x===b);all()};
 $("ad-on").onclick=e=>{const b=e.target.closest("button");if(!b)return;if(b.dataset.c==="ai")ai="";else ot="";all()};
 for(const k of["ad-q","ad-sev","ad-mode","ad-x"])$(k).oninput=()=>{n=40;rows()};
 $("ad-more").onclick=()=>{n+=60;rows()};
 $("ad-csv").onclick=()=>{const q=v=>{v=String(v??"");if(/^[=+\-@\t\r]/.test(v))v="'"+v;return'"'+v.replace(/"/g,'""')+'"'},out=[["CVE","Published","Vendor","Product","Title","Score","Weakness","CWE","AI system","How found","Credit","Evidence","CISA exploited since"],...list().map(i=>[i.id,i.d,i.v,i.p,i.t,i.s,i.k,i.w,i.ai.join(", "),i.m==="ai"?"AI named as the finder":"People working with AI",i.c,i.u,i.x])],a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+out.map(r=>r.map(q).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="ai-discovered-vulnerabilities.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)};
}).catch(()=>{$("ad-updated").textContent="The list could not be loaded. Reload the page to try again."});
})();
