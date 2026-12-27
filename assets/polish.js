/* Polish layer: ambient orbs, staggered reveal, count-up numbers, floating buttons, scroll progress. */
(()=>{"use strict";
const reduce=matchMedia("(prefers-reduced-motion: reduce)").matches;
const doc=document;
/* ambient layer + progress bar + floating buttons */
const amb=doc.createElement("div");amb.className="ambient";amb.setAttribute("aria-hidden","true");amb.innerHTML="<i></i><i></i><i></i>";doc.body.prepend(amb);
const bar=doc.createElement("div");bar.className="progress";bar.setAttribute("aria-hidden","true");doc.body.appendChild(bar);
const fab=doc.createElement("div");fab.className="fab";
fab.innerHTML='<button type="button" aria-label="Back to top" title="Back to top">↑</button>';
doc.body.appendChild(fab);
fab.querySelector("button").onclick=()=>scrollTo({top:0,behavior:reduce?"auto":"smooth"});
const setH=()=>{const t=doc.querySelector(".top");if(t)doc.documentElement.style.setProperty("--hh",t.offsetHeight+"px")};setH();addEventListener("resize",setH);
let ticking=false;
addEventListener("scroll",()=>{if(ticking)return;ticking=true;requestAnimationFrame(()=>{const h=doc.documentElement,max=h.scrollHeight-h.clientHeight;bar.style.setProperty("--p",max>0?(h.scrollTop/max).toFixed(4):0);fab.classList.toggle("on",h.scrollTop>500);ticking=false})},{passive:true});

if(reduce)return;
/* staggered reveal for cards as they appear */
const SEL=".card,.fig,.number-grid>a,.catalog-card,.history-item,.arch a,.atk-s,.query-case";
const io=new IntersectionObserver(es=>{for(const e of es)if(e.isIntersecting){e.target.classList.add("in");io.unobserve(e.target)}},{rootMargin:"0px 0px -6% 0px",threshold:.05});
function tag(root){
 const els=[...root.querySelectorAll?root.querySelectorAll(SEL):[]];
 if(root.matches&&root.matches(SEL))els.unshift(root);
 let i=0;
 for(const el of els){
  if(el.dataset.rv)continue;el.dataset.rv="1";
  if(el.closest(".portal-sidebar,.top"))continue;
  el.classList.add("reveal");el.style.setProperty("--d",Math.min(i++,8)*55+"ms");
  io.observe(el);
 }
}
/* count-up for plain integer figures */
function countUp(el){
 const t=el.textContent.trim();if(!/^\d{1,5}$/.test(t)||el.dataset.cu===t)return;
 el.dataset.cu=t;const end=+t;if(end<2)return;
 const t0=performance.now(),dur=Math.min(900,350+end*12);
 const step=now=>{const k=Math.max(0,Math.min(1,(now-t0)/dur)),v=Math.round(end*(1-Math.pow(1-k,3)));el.textContent=v;if(k<1)requestAnimationFrame(step);else el.textContent=t};
 el.textContent="0";requestAnimationFrame(step);
}
function numbers(root){(root.querySelectorAll?root.querySelectorAll(".fig b,.number-grid strong,.history-metrics strong,.watch-metrics strong,#watch-metrics strong"):[]).forEach(countUp)}
const mo=new MutationObserver(ms=>{for(const m of ms)for(const n of m.addedNodes)if(n.nodeType===1){tag(n);numbers(n)}});
mo.observe(doc.body,{childList:true,subtree:true});
tag(doc.body);numbers(doc.body);
})();
/* Mobile: group header action buttons into one scrollable row; clamp long coverage note */
(function(){
 function chips(){const a=document.querySelector('.portal header.top .header-actions');if(!a||a.querySelector('.mobile-chips'))return;
  const row=document.createElement('div');row.className='mobile-chips';
  [...a.children].filter(e=>e.classList.contains('control')).forEach(e=>row.appendChild(e));a.appendChild(row)}
 function clamp(){const s=document.getElementById('watch-status');if(!s||s.dataset.clampInit)return;s.dataset.clampInit=1;
  const btn=document.createElement('button');btn.type='button';btn.className='status-more';btn.textContent='Show full note';
  s.after(btn);let open=false;const set=()=>{s.classList.toggle('clamp',!open);btn.textContent=open?'Show less':'Show full note'};
  btn.addEventListener('click',()=>{open=!open;set()});set();
  new MutationObserver(()=>{btn.hidden=s.scrollHeight<=s.clientHeight+4&&!open}).observe(s,{childList:true,characterData:true,subtree:true})}
 const run=()=>{chips();clamp()};
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();
 setTimeout(clamp,1500);
})();
