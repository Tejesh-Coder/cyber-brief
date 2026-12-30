/* AI-discovered vulnerabilities: map, filters and list. Data: assets/ai-discovered.json */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const COL=["#f2a65a","#3ee0c8","#6ea8ff","#b795ff","#ff86ae","#e6dc6a","#9fb0c6"],OTHER="Other AI systems",REST="Other vendors";
let I=[],ALL=[],span=36,ai="",kd="",vd="",n=40,topAI=[],topV=[],first=true;
const aiOf=x=>[...new Set(x.ai.map(a=>topAI.includes(a)?a:OTHER))],vOf=x=>topV.includes(x.v)?x.v:REST,isV=x=>!vd||x.v===vd||(vd===REST&&!topV.includes(x.v));
const day=d=>d?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"";
const tally=(L,f)=>{const m=new Map();for(const x of L)for(const k of [].concat(f(x)))m.set(k,(m.get(k)||0)+1);return[...m].sort((a,b)=>(/^Other/.test(a[0])-/^Other/.test(b[0]))||b[1]-a[1])};
const colour=a=>COL[a===OTHER?6:Math.min(topAI.indexOf(a),6)];
const CX=500,CY=370,P=(r,a)=>[CX+r*Math.cos(a),CY+r*Math.sin(a)].map(v=>v.toFixed(1)).join(" ");
const arc=(a,b,r,R)=>{const f=b-a>Math.PI?1:0;return`M${P(R,a)}A${R} ${R} 0 ${f} 1 ${P(R,b)}L${P(r,b)}A${r} ${r} 0 ${f} 0 ${P(r,a)}Z`};
/* Each sector is a weakness type, each bar a vendor, each colour the AI system credited. Lines join types that affect the same vendors. */
function map(){
 const K=tally(I,x=>x.k),G=new Map();
 for(const[k]of K){const m=new Map();for(const x of I)if(x.k===k){if(!m.has(x.v))m.set(x.v,[]);m.get(x.v).push(x)}
  const L=[...m].sort((p,q)=>q[1].length-p[1].length),o=[];L.forEach((e,i)=>i%2?o.push(e):o.unshift(e));G.set(k,o)}
 const bars=[...G.values()].reduce((t,o)=>t+o.length,0),gap=.075,step=(2*Math.PI-gap*K.length)/bars,r0=156,long=Math.max(...[...G.values()].flat().map(e=>e[1].length)),unit=140/long;
 let s="",at=-Math.PI/2+gap/2;const mid=new Map(),lab=[];
 for(const t of[10,20,30,40,50])if(t<=long)s+=`<circle class="ad-ring" cx="${CX}" cy="${CY}" r="${(r0+t*unit).toFixed(1)}"/><text class="ad-num" x="${CX}" y="${(CY-r0-t*unit+4).toFixed(1)}">${t}</text>`;
 let B="";
 for(const[k,o]of G){const a0=at,a1=at+step*o.length,m=(a0+a1)/2;mid.set(k,m);
  const off=kd&&kd!==k;
  B+=`<g class="ad-seg${off?" off":""}" data-k="${E(k)}"><path class="ad-base" d="${arc(a0,a1,138,150)}"/></g>`;
  for(const[v,L]of o){const lit=!off&&isV(L[0]);let r=r0,q="";
   for(const[g,c]of tally(L,x=>aiOf(x)[0])){const R=r+c*unit;q+=`<path fill="${colour(g)}"${ai&&!L.some(x=>aiOf(x).includes(ai)&&aiOf(x)[0]===g)?' class="off"':""} d="${arc(at+step*.12,at+step*.88,r,R)}"/>`;r=R}
   if(L.some(x=>x.x)){const[x,y]=P(r+7,at+step/2).split(" ");q+=`<circle class="ad-hot" cx="${x}" cy="${y}" r="4.5"/>`}
   B+=`<g class="ad-bar${lit?"":" off"}" data-v="${E(v)}" data-k="${E(k)}" data-c="${L.length}"><path class="ad-hit" d="${arc(at,at+step,r0,Math.max(r,r0+34))}"/>${q}</g>`;at+=step}
  lab.push([k,m,o.reduce((t,e)=>t+e[1].length,0),off,Math.max(...o.map((e,i)=>e[1].length*unit*(Math.abs(i-(o.length-1)/2)<14?1:.5)))]);at+=gap}
 const ks=[...G.keys()],V=new Map(ks.map(k=>[k,new Set(G.get(k).map(e=>e[0]))]));
 for(let i=0;i<ks.length;i++)for(let j=i+1;j<ks.length;j++){const both=[...V.get(ks[i])].filter(v=>V.get(ks[j]).has(v)),w=both.length;if(!w)continue;
  const on=(!kd||kd===ks[i]||kd===ks[j])&&(!vd||both.some(v=>isV({v}))),x=mid.get(ks[i]),y=mid.get(ks[j]);
  s+=`<path class="ad-link${on?(kd||vd?" lit":""):" off"}" data-t="${E(ks[i])} and ${E(ks[j])}: ${w} ${w===1?"vendor":"vendors"} in common" stroke-width="${(1+w*.42).toFixed(1)}" d="M${P(136,x)}Q${P(62,(x+y)/2+(Math.abs(y-x)>Math.PI?Math.PI:0))} ${P(136,y)}"/>`}
 s+=B;
 for(const[k,m,c,off,h]of lab){const[x,y]=P(r0+h+34,m).split(" "),cs=Math.cos(m),A=cs>.25?"start":cs<-.25?"end":"middle",W=k.split(" and "),two=k.length>18&&W.length===2;
  s+=`<g class="ad-seg ad-lab${off?" off":""}" data-k="${E(k)}"><text x="${x}" y="${(+y+(two?-9:0)).toFixed(1)}" text-anchor="${A}">${two?`<tspan>${E(W[0])} and</tspan><tspan x="${x}" dy="20">${E(W[1])}</tspan>`:`<tspan>${E(k)}</tspan>`}<tspan class="c" x="${x}" dy="19">${c} flaws</tspan></text></g>`}
 const N=list(true).length;
 s+=`<circle class="ad-core" cx="${CX}" cy="${CY}" r="56"/><text class="big" x="${CX}" y="${CY+8}">${N}</text><text class="cap" x="${CX}" y="${CY+30}">${N===1?"flaw":"flaws"}</text>`;
 const svg=$("ad-svg");svg.classList.toggle("ad-in",first);first=false;svg.innerHTML=s;
 const chip=(k,c,sel,col)=>`<button type="button" data-k="${E(k)}" aria-pressed="${sel===k}">${col?`<i style="background:${col}"></i>`:""}${E(k)} <b>${c}</b></button>`;
 $("ad-ai").innerHTML=tally(I,aiOf).map(([k,c])=>chip(k,c,ai,colour(k))).join("");$("ad-kind").innerHTML=K.map(([k,c])=>chip(k,c,kd)).join("");$("ad-vend").innerHTML=tally(I,vOf).map(([k,c])=>chip(k,c,vd)).join("");
}
function list(mapOnly){
 const q=$("ad-q").value.trim().toLowerCase(),sv=$("ad-sev").value,m=$("ad-mode").value,x=$("ad-x").value;
 return I.filter(i=>(!ai||aiOf(i).includes(ai))&&(!kd||i.k===kd)&&isV(i)&&(mapOnly||((!q||[i.id,i.v,i.p,i.t,i.c,i.ai.join(" "),i.w,i.k].join(" ").toLowerCase().includes(q))&&(!m||i.m===m)&&(!x||(x==="kev"?i.x:i.e==="CVE record"))&&(!sv||(sv==="n"?i.s==null:i.s!=null&&band(i.s)===+sv)))));
}
const band=s=>s>=9?9:s>=7?7:s>=4?4:0,NAME={9:"Critical",7:"High",4:"Medium",0:"Low"},CLS={9:"caution",7:"review",4:"",0:""};
function rows(){
 const L=list();$("ad-count").textContent=L.length?`${L.length} of ${I.length} flaws from the ${TEXT[span]}, newest first`:"No flaw matches. Clear a filter or try another word.";
 $("ad-on").innerHTML=[ai&&["ai",ai],kd&&["kd",kd],vd&&["vd",vd]].filter(Boolean).map(([k,t])=>`<button type="button" class="am-more" data-c="${k}" aria-label="Remove filter ${E(t)}">${E(t)} ✕</button>`).join("");
 $("ad-rows").innerHTML=L.slice(0,n).map(i=>`<tr><td><a href="https://www.cve.org/CVERecord?id=${i.id}" target="_blank" rel="noopener noreferrer"><b>${i.id}</b></a>${i.x?` <span class="am-chk kev">Exploited</span>`:""}<small>${E(i.t)}</small></td><td data-l="Vendor">${E(i.v)}<small>${E(i.p)}</small></td><td class="n" data-l="Score">${i.s==null?"Not scored":`<span class="am-chk ${CLS[band(i.s)]}">${i.s.toFixed(1)} ${NAME[band(i.s)]}</span>`}</td><td data-l="AI system">${E(i.ai.join(", "))}<small>${i.m==="ai"?"AI named as the finder":"People working with AI"}</small></td><td data-l="Weakness">${E(i.k)}<small>${E(i.w)}</small></td><td data-l="Evidence"><a href="${E(i.u)}" target="_blank" rel="noopener noreferrer">${E(i.e)} ↗</a>${i.c?`<small class="cr">Credit: ${E(i.c)}</small>`:""}</td><td data-l="Published">${day(i.d)}</td></tr>`).join("");
 $("ad-more").hidden=L.length<=n;
}
const mq=matchMedia("(max-width:760px)"),fit=()=>$("ad-svg").setAttribute("viewBox",mq.matches?"190 60 620 620":"110 38 780 668");fit();mq.onchange=fit;
const all=()=>{n=40;map();rows()};
const pick=(t,k)=>{if(t==="a")ai=ai===k?"":k;else if(t==="k")kd=kd===k?"":k;else vd=vd===k?"":k;all()};
const M=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"],TEXT={36:"last 3 years",12:"last 12 months",6:"last 6 months",1:"last month"};
/* Everything on the page follows the chosen period. */
function period(){
 const now=new Date(),from=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()-span,now.getUTCDate())).toISOString().slice(0,10);
 I=ALL.filter(x=>x.d>=from);
 topAI=tally(I,x=>x.ai).slice(0,6).map(x=>x[0]);topV=tally(I,x=>x.v).slice(0,13).map(x=>x[0]);
 if(ai&&!tally(I,aiOf).some(x=>x[0]===ai))ai="";if(kd&&!I.some(x=>x.k===kd))kd="";if(vd&&!I.some(isV))vd="";
 const c=f=>I.filter(f).length;
 $("ad-nums").innerHTML=[["Flaws with public evidence",I.length],["AI named as the finder",c(x=>x.m==="ai")],["Critical severity",c(x=>x.s>=9)],["On the CISA exploited list",c(x=>x.x)]].map(([t,v])=>`<div><span>${t}</span><b>${v}</b></div>`).join("");
 for(const b of $("ad-span").children)b.setAttribute("aria-pressed",+b.dataset.m===span);
 const mo=[];for(let i=35;i>=0;i--){const d=new Date(Date.UTC(now.getUTCFullYear(),now.getUTCMonth()-i,1));mo.push([d.toISOString().slice(0,7),`${M[d.getUTCMonth()]} ${d.getUTCFullYear()}`,d.getUTCMonth(),d.getUTCFullYear()])}
 const cnt=mo.map(m=>ALL.filter(x=>x.d.slice(0,7)===m[0]).length),top=Math.max(...cnt,1),old=ALL.filter(x=>x.d.slice(0,7)>=mo[0][0]).map(x=>x.d).sort()[0];
 $("ad-months").innerHTML=mo.map((m,i)=>`<li class="${m[0]>=from.slice(0,7)?"":"out"}" title="${m[1]}: ${cnt[i]}"><b>${cnt[i]||""}</b><i style="height:${(cnt[i]/top*100).toFixed(1)}%"></i><span>${m[2]===0||i===0?m[3]:""}</span><em>${m[1]}: ${cnt[i]} flaws</em></li>`).join("");
 $("ad-range").textContent=old?`The oldest flaw with public evidence of AI credit in this period was published on ${day(old)}. Empty months mean we found no such evidence, not that AI found nothing.`:"";
 map();rows();
}
const load=()=>fetch("assets/ai-discovered.json",{cache:"no-cache"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()}).then(d=>{
 ALL=d.items.filter(x=>/^CVE-\d{4}-\d+$/.test(x.id)&&/^https:\/\//.test(x.u)&&Array.isArray(x.ai));
 const at=new Date(d.updated),old=Date.now()-at>864e5;
 $("ad-updated").textContent=`Last checked ${at.toLocaleString("en-GB",{day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit"})}, your time. ${old?"The automatic check is running late.":"Checked automatically several times a day."}${d.trackerDate?` The tracker behind this list was last updated on ${day(d.trackerDate)}.`:""}`;
 period();
});
load().then(()=>{
 $("ad-span").onclick=e=>{const b=e.target.closest("button");if(b){span=+b.dataset.m;n=40;period()}};
 setInterval(()=>{if(!document.hidden)load().catch(()=>{})},9e5);
 $("ad-sync").onclick=async()=>{const b=$("ad-sync");b.disabled=true;b.textContent="Checking…";try{await load();b.textContent="Up to date"}catch{b.textContent="Could not check"}setTimeout(()=>{b.disabled=false;b.textContent="Check for updates"},2500)};
 const svg=$("ad-svg"),tip=$("ad-tip");
 svg.onclick=e=>{const g=e.target.closest(".ad-seg"),v=e.target.closest(".ad-bar");if(g)pick("k",g.dataset.k);else if(v)pick("v",v.dataset.v)};
 const HINT="Point at or tap a bar for details";tip.textContent=HINT;
 svg.onpointerover=e=>{const l=e.target.closest(".ad-link"),v=e.target.closest(".ad-bar"),g=e.target.closest(".ad-seg");
  for(const x of svg.querySelectorAll(".same"))x.classList.remove("same");svg.classList.toggle("focus",!!v);
  if(v)for(const x of svg.querySelectorAll(".ad-bar"))if(x.dataset.v===v.dataset.v)x.classList.add("same");
  if(v){const all=I.filter(x=>x.v===v.dataset.v);tip.textContent=`${v.dataset.v}: ${v.dataset.c} in ${v.dataset.k.toLowerCase()}, ${all.length} in total. Found by ${tally(all,aiOf).map(x=>x[0]).join(", ")}`}
  else tip.textContent=l?l.dataset.t:g?`${g.dataset.k}: ${I.filter(x=>x.k===g.dataset.k).length} flaws`:HINT};
 svg.onpointerleave=()=>{tip.textContent=HINT;svg.classList.remove("focus")};
 for(const[id,t]of[["ad-ai","a"],["ad-kind","k"],["ad-vend","v"]])$(id).onclick=e=>{const b=e.target.closest("button");if(b){const k=b.dataset.k;pick(t,k);back(id,k)}};
 const back=(id,k)=>{for(const b of $(id).children)if(b.dataset.k===k)b.focus({preventScroll:true})};
 $("ad-on").onclick=e=>{const b=e.target.closest("button");if(!b)return;const c=b.dataset.c;if(c==="ai")ai="";else if(c==="kd")kd="";else vd="";all()};
 for(const k of["ad-q","ad-sev","ad-mode","ad-x"])$(k).oninput=()=>{n=40;rows()};
 $("ad-more").onclick=()=>{n+=60;rows()};
 $("ad-csv").onclick=()=>{const q=v=>{v=String(v??"");if(/^[=+\-@\t\r]/.test(v))v="'"+v;return'"'+v.replace(/"/g,'""')+'"'},out=[["CVE","Published","Vendor","Product","Title","Score","Weakness","CWE","AI system","How found","Credit","Evidence","CISA exploited since"],...list().map(i=>[i.id,i.d,i.v,i.p,i.t,i.s,i.k,i.w,i.ai.join(", "),i.m==="ai"?"AI named as the finder":"People working with AI",i.c,i.u,i.x])],a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+out.map(r=>r.map(q).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="ai-discovered-vulnerabilities.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)};
}).catch(()=>{$("ad-updated").textContent="The list could not be loaded. Reload the page to try again."});
})();
