/* Draws the moving sky behind the page. Decoration only: hidden from screen readers, still when reduced motion is asked for. */
(()=>{"use strict";
const still=matchMedia("(prefers-reduced-motion: reduce)").matches,el=document.createElement("div");el.className="sky";el.setAttribute("aria-hidden","true");
const C=[[260,6,95,-20,8],[170,22,70,-48,62],[340,44,125,-90,30],[200,66,85,-10,78],[290,82,110,-60,4]];
const L=[["M-80 210H420Q470 210 505 245L640 380Q675 415 725 415H1700","#c8102e",34,0],["M-80 640H300Q350 640 385 605L500 490Q535 455 585 455H1050Q1100 455 1135 490L1290 645Q1325 680 1375 680H1700","#0b5fbf",42,-12],["M1180 -80V180Q1180 230 1145 265L900 510Q865 545 865 595V1000","#0a7a4b",38,-25]];
const car=c=>`<g class="car"><rect x="-34" y="-9" width="68" height="18" rx="9" fill="${c}"/><rect class="win" x="-22" y="-4" width="10" height="8" rx="2"/><rect class="win" x="-6" y="-4" width="10" height="8" rx="2"/><rect class="win" x="10" y="-4" width="10" height="8" rx="2"/>`;
el.innerHTML=C.map(()=>"<i></i>").join("")+`<svg viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice">`+L.map(l=>`<path class="rail" d="${l[0]}"/>`).join("")+[[250,210],[900,415],[1400,415],[180,640],[760,455],[1500,680],[1180,120],[865,760]].map(([x,y])=>`<circle class="st" cx="${x}" cy="${y}" r="11"/>`).join("")+(still?"":L.map(l=>car(l[1])+`<animateMotion dur="${l[2]}s" begin="${l[3]}s" repeatCount="indefinite" rotate="auto" path="${l[0]}"/></g>`).join(""))+"</svg>";
el.querySelectorAll("i").forEach((n,k)=>{const [w,y,t,d,x]=C[k],s=n.style;s.setProperty("--w",w+"px");s.setProperty("--t",t+"s");s.setProperty("--d",d+"s");s.setProperty("--x",x+"vw");s.top=y+"%"});
document.body.prepend(el);
const svg=el.querySelector("svg");document.addEventListener("visibilitychange",()=>{document.hidden?svg.pauseAnimations():svg.unpauseAnimations()});
})();
