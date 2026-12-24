/* AI visual layer: living neural-network background, typed headings, AI badge and scan beams.
   Light on CPU (capped node count, paused when the tab is hidden) and off for reduced motion. */
(()=>{"use strict";
const doc=document,reduce=matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- AI badge in the header ---------- */
const brand=doc.querySelector(".portal .brand div");
if(brand&&!doc.querySelector(".ai-chip")){
 const chip=doc.createElement("span");chip.className="ai-chip";chip.innerHTML='<i aria-hidden="true"></i>AI-curated · human-reviewed';
 brand.appendChild(chip);
}

if(reduce)return;

/* ---------- neural network canvas ---------- */
const cv=doc.createElement("canvas");cv.className="neural";cv.setAttribute("aria-hidden","true");doc.body.prepend(cv);
const ctx=cv.getContext("2d");
let W=0,H=0,DPR=1,nodes=[],pulses=[],running=true,last=0;
const dark=()=>doc.documentElement.dataset.theme==="dark";
function size(){
 DPR=Math.min(devicePixelRatio||1,1.5);W=innerWidth;H=innerHeight;
 cv.width=W*DPR;cv.height=H*DPR;cv.style.width=W+"px";cv.style.height=H+"px";ctx.setTransform(DPR,0,0,DPR,0,0);
 const n=Math.round(Math.min(W<700?28:55,Math.max(22,W*H/30000)));
 nodes=Array.from({length:n},()=>({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.22,vy:(Math.random()-.5)*.22,r:1+Math.random()*1.8,p:Math.random()*Math.PI*2}));
}
size();addEventListener("resize",()=>{clearTimeout(size.t);size.t=setTimeout(size,200)});
let mx=-999,my=-999;addEventListener("pointermove",e=>{mx=e.clientX;my=e.clientY},{passive:true});
doc.addEventListener("visibilitychange",()=>{running=!doc.hidden;if(running)requestAnimationFrame(tick)});
const LINK=135;
function tick(t){
 if(!running)return;
 const dt=Math.min(50,t-last||16);last=t;
 ctx.clearRect(0,0,W,H);
 const dk=dark(),lineRGB=dk?"110,200,255":"25,110,210",nodeRGB=dk?"140,240,225":"0,150,160";
 for(const a of nodes){
  a.x+=a.vx*dt*.06;a.y+=a.vy*dt*.06;a.p+=dt*.002;
  if(a.x<-20)a.x=W+20;if(a.x>W+20)a.x=-20;if(a.y<-20)a.y=H+20;if(a.y>H+20)a.y=-20;
  const dxm=a.x-mx,dym=a.y-my,dm=dxm*dxm+dym*dym;if(dm<16000){a.x+=dxm*.004;a.y+=dym*.004}
 }
 for(let i=0;i<nodes.length;i++){const a=nodes[i];
  for(let j=i+1;j<nodes.length;j++){const b=nodes[j],dx=a.x-b.x,dy=a.y-b.y,d=Math.hypot(dx,dy);
   if(d<LINK){ctx.strokeStyle=`rgba(${lineRGB},${(1-d/LINK)*(dk?.32:.34)})`;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();
    if(pulses.length<8&&Math.random()<.0009)pulses.push({a,b,k:0});}}
 }
 for(const a of nodes){const g=.45+.35*Math.sin(a.p);ctx.fillStyle=`rgba(${nodeRGB},${g*(dk?.8:.85)})`;ctx.beginPath();ctx.arc(a.x,a.y,a.r+(dk?0:.4),0,7);ctx.fill()}
 pulses=pulses.filter(p=>{p.k+=dt*.0012;if(p.k>=1)return false;const x=p.a.x+(p.b.x-p.a.x)*p.k,y=p.a.y+(p.b.y-p.a.y)*p.k;
  const gr=ctx.createRadialGradient(x,y,0,x,y,7);gr.addColorStop(0,dk?"rgba(56,225,198,.95)":"rgba(0,170,190,1)");gr.addColorStop(1,"rgba(56,225,198,0)");ctx.fillStyle=gr;ctx.beginPath();ctx.arc(x,y,7,0,7);ctx.fill();return true});
 requestAnimationFrame(tick);
}
requestAnimationFrame(tick);


/* ---------- AI threat HUD over the lead image ---------- */
const HX=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function buildHud(fig){
 const lead=fig.closest("#lead");if(!lead)return;
 const kicker=(lead.querySelector(".kicker")?.textContent||"Threat").trim();
 const title=(lead.querySelector("h2")?.textContent||"").trim();
 const level=((doc.getElementById("dm")?.textContent||"").replace(/.*:\s*/,"")||"—").trim();
 const figs=[...doc.querySelectorAll("#stats .fig")].map(f=>[(f.querySelector("span")?.textContent||"").trim(),(f.querySelector("b")?.dataset.cu||f.querySelector("b")?.textContent||"").trim()]);
 const get=re=>(figs.find(([l])=>re.test(l))||[])[1]||"0";
 const zero=get(/zero/i),expl=get(/exploit/i),brc=get(/breach/i),ai=get(/ai/i);
 const sig=Math.abs([...title].reduce((a,c)=>a*31+c.charCodeAt(0)|0,7));
 const lines=[`scanning public sources for ${(doc.getElementById("dd")?.textContent||"today").trim()}`,`${zero} zero-days · ${expl} exploited flaws tracked`,`${brc} breach reports · ${ai} AI-related stories`,`lead signal: ${kicker.toLowerCase()}`,`threat level → ${level.toUpperCase()}`];
 const blips=Array.from({length:6},(_,i)=>{const a=((sig>>(i*3))%360)*Math.PI/180,r=18+((sig>>(i*2))%30);return `<i style="left:${50+Math.cos(a)*r}%;top:${50+Math.sin(a)*r}%;animation-delay:${i*.45}s"></i>`}).join("");
 const hud=doc.createElement("div");hud.className="hud";hud.setAttribute("aria-hidden","true");
 hud.innerHTML=`<span class="hud-c tl"></span><span class="hud-c tr"></span><span class="hud-c bl"></span><span class="hud-c br"></span>
 <div class="hud-scan"></div><div class="hud-grid"></div>
 <div class="hud-top"><span class="hud-live"><b></b>AI THREAT ANALYSIS · LIVE</span><span class="hud-tag">${HX(kicker)}</span></div>
 <div class="hud-radar"><div class="hud-sweep"></div>${blips}<em></em></div>
 <div class="hud-term"></div>
 <div class="hud-meter"><span>THREAT</span><div><i class="lv-${HX(level.toLowerCase())}"></i></div><b>${HX(level)}</b></div>`;
 fig.appendChild(hud);
 const term=hud.querySelector(".hud-term");let li=0;
 const next=()=>{if(!hud.isConnected)return;if(li>=lines.length){setTimeout(()=>{term.innerHTML="";li=0;next()},5200);return}
  const row=doc.createElement("div");row.className="hud-line";term.appendChild(row);while(term.children.length>4)term.firstChild.remove();
  const s="› "+lines[li++];let k=0;const typ=()=>{if(!hud.isConnected)return;k+=2;row.textContent=s.slice(0,k);if(k<s.length)setTimeout(typ,22);else setTimeout(next,650)};typ()};
 setTimeout(next,500);
}
const hudCheck=()=>{const f=doc.querySelector("#lead .feature-visual");if(f&&!f.querySelector(".hud")&&doc.querySelector("#stats .fig"))buildHud(f)};
new MutationObserver(()=>{clearTimeout(hudCheck.t);hudCheck.t=setTimeout(hudCheck,150)}).observe(doc.body,{childList:true,subtree:true});
setTimeout(hudCheck,600);

/* ---------- typed page title with caret ---------- */
const title=doc.getElementById("workspace-title");
if(title){
 let typing=false,lastText="";
 const type=()=>{
  const full=title.textContent;if(typing||full===lastText||!full.trim())return;lastText=full;typing=true;
  title.classList.add("typing");let i=0;title.textContent="";
  const step=()=>{i+=Math.max(1,Math.round(full.length/22));title.textContent=full.slice(0,i);
   if(i<full.length)setTimeout(step,28);else{title.textContent=full;typing=false;setTimeout(()=>title.classList.remove("typing"),900)}};
  step();
 };
 new MutationObserver(()=>{if(!typing)type()}).observe(title,{childList:true,characterData:true,subtree:true});
 setTimeout(type,200);
}

/* ---------- AI scan beam on cards when they appear ---------- */
const scanSel=".card,.catalog-card,.history-item";
const io=new IntersectionObserver(es=>{for(const e of es)if(e.isIntersecting){e.target.classList.add("ai-scan");io.unobserve(e.target)}},{threshold:.25});
const tagScan=root=>{(root.querySelectorAll?root.querySelectorAll(scanSel):[]).forEach(el=>{if(el.dataset.sc)return;el.dataset.sc="1";if(el.closest(".portal-sidebar,.top"))return;io.observe(el)})};
new MutationObserver(ms=>{for(const m of ms)for(const n of m.addedNodes)if(n.nodeType===1)tagScan(n)}).observe(doc.body,{childList:true,subtree:true});
tagScan(doc.body);
})();
