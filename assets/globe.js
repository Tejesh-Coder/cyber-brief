/* 3D threat globe (canvas, orthographic projection). Uses the local d3-geo build (ISC licence). */
(function(){
"use strict";
const G=window.d3geo;if(!G)return;
let paused=false,canvas,ctx,proj,path,world=null,counts={},max=1,rot=[-40,-18,0],scale=1,W=0,H=0,dpr=1,auto=true,dragging=false,last=null,arcs=[],pulses=[],focus=null,raf=0,running=false,sel="";
const grat=G.geoGraticule10();
const lvl=n=>{const v=counts[n]||0;if(!v)return 0;const k=v/max;return k>.5?3:k>.15?2:1};
let TH={fill:["#17344d","#1f6f7a","#2aa39a","#38e1c6"],sel:"#7cc7ff",border:"rgba(6,20,34,.9)",glow:"56,225,198",ocean:["#1a4a6e","#0d2a44","#071827"],grat:"rgba(120,200,255,.12)",rim:"rgba(56,225,198,.45)",dot:"rgba(255,179,181,.9)",arc:"255,90,95",attr:"255,176,32",pulse:"#ff5a5f",label:"rgba(6,18,32,.88)",labelBorder:"rgba(42,163,154,.9)",labelText:"#e8f6ff",shade:.45};
const TH0=Object.assign({},TH);
const SEV={critical:{dash:[],w:4.4,col:"255,59,59"},high:{dash:[14,7],w:3.8,col:"255,140,40"},medium:{dash:[2,8],w:3.6,col:"250,204,21"},low:{dash:[1,9],w:3.2,col:"125,211,252"}};
const THEMES={
 ocean:{},
 neon:{fill:["#1a0f2e","#4b1d7a","#a020f0","#ff2bd6"],sel:"#00f0ff",border:"rgba(0,240,255,.35)",glow:"255,43,214",ocean:["#1b0b33","#0c0620","#05020f"],grat:"rgba(0,240,255,.16)",rim:"rgba(0,240,255,.7)",dot:"rgba(0,240,255,.95)",arc:"0,240,255",attr:"255,230,0",pulse:"#00f0ff",label:"rgba(15,4,30,.9)",labelBorder:"rgba(255,43,214,.9)",labelText:"#fbe9ff",shade:.5},
 command:{fill:["#0b1f0f","#155d27","#22a447","#39ff6a"],sel:"#ffd23f",border:"rgba(57,255,106,.25)",glow:"57,255,106",ocean:["#0b2412","#06150a","#020803"],grat:"rgba(57,255,106,.14)",rim:"rgba(57,255,106,.6)",dot:"rgba(255,210,63,.95)",arc:"255,210,63",attr:"255,90,60",pulse:"#ffd23f",label:"rgba(2,10,4,.92)",labelBorder:"rgba(57,255,106,.8)",labelText:"#c9ffd6",shade:.5},
 sunset:{fill:["#3a1d1a","#8a3b12","#e8620c","#ffb547"],sel:"#ffe8a3",border:"rgba(20,6,4,.85)",glow:"255,140,60",ocean:["#4a1f2e","#26101f","#120610"],grat:"rgba(255,170,110,.14)",rim:"rgba(255,160,80,.6)",dot:"rgba(255,230,160,.95)",arc:"255,214,102",attr:"255,77,109",pulse:"#ffd666",label:"rgba(25,8,14,.9)",labelBorder:"rgba(255,140,60,.9)",labelText:"#fff1e0",shade:.5},
 arctic:{fill:["#1c3550","#3f7fae","#8fd3ff","#e8f8ff"],sel:"#ffffff",border:"rgba(220,245,255,.35)",glow:"170,230,255",ocean:["#21486e","#10263f","#071425"],grat:"rgba(200,240,255,.16)",rim:"rgba(200,240,255,.7)",dot:"rgba(255,255,255,.95)",arc:"125,211,252",attr:"251,113,133",pulse:"#7dd3fc",label:"rgba(7,20,37,.9)",labelBorder:"rgba(170,230,255,.9)",labelText:"#f0fbff",shade:.4},
 redalert:{fill:["#2a0f12","#6b1018","#c21a26","#ff3b3b"],sel:"#ffffff",border:"rgba(10,2,3,.9)",glow:"255,40,40",ocean:["#2c0b0f","#160507","#080102"],grat:"rgba(255,80,80,.14)",rim:"rgba(255,60,60,.7)",dot:"rgba(255,220,220,.95)",arc:"255,255,255",attr:"255,196,0",pulse:"#ffffff",label:"rgba(20,3,5,.92)",labelBorder:"rgba(255,59,59,.95)",labelText:"#ffe9e9",shade:.5},
 royal:{fill:["#13233f","#2a4a7f","#b8892b","#f5c451"],sel:"#ffffff",border:"rgba(4,10,24,.85)",glow:"245,196,81",ocean:["#1a2f58","#0d1a35","#060c1c"],grat:"rgba(245,196,81,.12)",rim:"rgba(245,196,81,.6)",dot:"rgba(255,236,180,.95)",arc:"245,196,81",attr:"96,165,250",pulse:"#f5c451",label:"rgba(6,12,28,.92)",labelBorder:"rgba(245,196,81,.9)",labelText:"#fdf3dc",shade:.45},
 emerald:{fill:["#0f2a22","#0f6b4c","#16a36f","#5eead4"],sel:"#ffffff",border:"rgba(2,14,10,.85)",glow:"52,211,153",ocean:["#0f3b33","#08211c","#03100d"],grat:"rgba(110,231,183,.14)",rim:"rgba(110,231,183,.6)",dot:"rgba(255,255,255,.95)",arc:"255,255,255",attr:"250,204,21",pulse:"#ffffff",label:"rgba(3,16,13,.92)",labelBorder:"rgba(52,211,153,.9)",labelText:"#ecfdf5",shade:.45},
 mono:{fill:["#2a2a2a","#4a4a4a","#8a8a8a","#e5e5e5"],sel:"#ffffff",border:"rgba(0,0,0,.85)",glow:"200,200,200",ocean:["#2e2e2e","#171717","#0a0a0a"],grat:"rgba(255,255,255,.08)",rim:"rgba(255,255,255,.35)",dot:"rgba(255,255,255,.95)",arc:"239,68,68",attr:"250,204,21",pulse:"#ef4444",label:"rgba(10,10,10,.92)",labelBorder:"rgba(200,200,200,.7)",labelText:"#fafafa",shade:.5},
 light:{fill:["#dbe6f0","#9cc9e8","#4f8cff","#1d4ed8"],sel:"#f97316",border:"rgba(255,255,255,.95)",glow:"79,140,255",ocean:["#ffffff","#e8f1fa","#c9dcee"],grat:"rgba(30,64,120,.12)",rim:"rgba(30,64,120,.35)",dot:"rgba(220,38,38,.9)",arc:"220,38,38",attr:"234,88,12",pulse:"#dc2626",label:"rgba(255,255,255,.95)",labelBorder:"rgba(79,140,255,.9)",labelText:"#0f172a",shade:.18}};

function size(){const r=canvas.getBoundingClientRect();dpr=Math.min(2,window.devicePixelRatio||1);W=r.width;H=r.height;canvas.width=W*dpr;canvas.height=H*dpr;ctx.setTransform(dpr,0,0,dpr,0,0);proj.translate([W/2,H/2]).scale(Math.min(W,H)/2.15*scale)}
function visible(ll){return G.geoDistance(ll,[-rot[0],-rot[1]])<Math.PI/2-0.02}
let dayNight=true,live=[],liveOn=false;
function subsolar(){const now=new Date();const h=now.getUTCHours()+now.getUTCMinutes()/60+now.getUTCSeconds()/3600;
 const start=Date.UTC(now.getUTCFullYear(),0,0);const doy=(Date.UTC(now.getUTCFullYear(),now.getUTCMonth(),now.getUTCDate())-start)/86400000;
 const dec=-23.44*Math.cos((2*Math.PI/365)*(doy+10));const lon=-15*(h-12);return [lon,dec];}
function termPoints(S){const d2r=Math.PI/180,lo=S[0]*d2r,la=S[1]*d2r;
 const s=[Math.cos(la)*Math.cos(lo),Math.cos(la)*Math.sin(lo),Math.sin(la)];
 let u=[-s[1],s[0],0];const un=Math.hypot(u[0],u[1],u[2])||1;u=[u[0]/un,u[1]/un,u[2]/un];
 const v=[s[1]*u[2]-s[2]*u[1],s[2]*u[0]-s[0]*u[2],s[0]*u[1]-s[1]*u[0]];
 const pts=[];for(let i=0;i<=120;i++){const a=i/120*2*Math.PI,x=Math.cos(a)*u[0]+Math.sin(a)*v[0],y=Math.cos(a)*u[1]+Math.sin(a)*v[1],z=Math.cos(a)*u[2]+Math.sin(a)*v[2];
  pts.push([Math.atan2(y,x)/d2r,Math.asin(Math.max(-1,Math.min(1,z)))/d2r]);}return pts;}

function draw(t){
 const R=proj.scale(),cx=W/2,cy=H/2;ctx.clearRect(0,0,W,H);
 /* outer glow */
 let g=ctx.createRadialGradient(cx,cy,R*.9,cx,cy,R*1.25);g.addColorStop(0,"rgba("+TH.glow+",.35)");g.addColorStop(1,"rgba("+TH.glow+",0)");ctx.fillStyle=g;ctx.beginPath();ctx.arc(cx,cy,R*1.25,0,7);ctx.fill();
 /* ocean sphere with light */
 g=ctx.createRadialGradient(cx-R*.35,cy-R*.4,R*.1,cx,cy,R);g.addColorStop(0,TH.ocean[0]);g.addColorStop(.6,TH.ocean[1]);g.addColorStop(1,TH.ocean[2]);ctx.fillStyle=g;ctx.beginPath();path({type:"Sphere"});ctx.fill();
 ctx.strokeStyle=TH.grat;ctx.lineWidth=.6;ctx.beginPath();path(grat);ctx.stroke();
 const S=dayNight?subsolar():null;
 if(world){for(const f of world.features){const n=f.properties.n,l=lvl(n);ctx.beginPath();path(f);ctx.fillStyle=n===sel?TH.sel:TH.fill[l];ctx.fill();ctx.strokeStyle=n===sel?"#ffffff":TH.border;ctx.lineWidth=n===sel?1.4:.5;ctx.stroke();
   if(S&&n!==sel){const c=world.centroids[n];if(c){const d=G.geoDistance(c,S)-Math.PI/2;if(d>0){const a=Math.min(.5,.18+d*.9);ctx.beginPath();path(f);ctx.fillStyle="rgba(4,8,24,"+a+")";ctx.fill()}}}}
  /* activity dots */
  for(const n in counts){const c=world.centroids[n];if(c&&visible(c)){const p=proj(c);ctx.fillStyle=TH.dot;ctx.beginPath();ctx.arc(p[0],p[1],1.8,0,7);ctx.fill()}}}
 if(S){const pts=termPoints(S);ctx.strokeStyle="rgba(255,214,120,.45)";ctx.lineWidth=1.1;ctx.setLineDash([5,5]);let pen=false;ctx.beginPath();for(const ll of pts){if(!visible(ll)){pen=false;continue}const p=proj(ll);if(!pen){ctx.moveTo(p[0],p[1]);pen=true}else ctx.lineTo(p[0],p[1])}ctx.stroke();ctx.setLineDash([]);
  const sp=proj(S);if(visible(S)){ctx.fillStyle="rgba(255,221,120,.9)";ctx.shadowColor="rgba(255,221,120,.8)";ctx.shadowBlur=14;ctx.beginPath();ctx.arc(sp[0],sp[1],4,0,7);ctx.fill();ctx.shadowBlur=0}}
 /* terminator-like shading for depth */
 g=ctx.createRadialGradient(cx-R*.3,cy-R*.35,R*.2,cx,cy,R*1.02);g.addColorStop(0,"rgba(255,255,255,.06)");g.addColorStop(.7,"rgba(0,0,0,0)");g.addColorStop(1,"rgba(0,0,0,"+TH.shade+")");ctx.fillStyle=g;ctx.beginPath();path({type:"Sphere"});ctx.fill();
 ctx.strokeStyle=TH.rim;ctx.lineWidth=1;ctx.beginPath();path({type:"Sphere"});ctx.stroke();
 /* live malicious-IP layer */
 if(liveOn&&live.length){const tw=(t||performance.now())/600,B=4,buck=[[],[],[],[]],fi=Math.floor((t||0)/40);let j=0;
   for(const m of live){const ll=[m.lon,m.lat];if(!visible(ll)){j++;continue}const p=proj(ll);
     const pulse=.5+.5*Math.sin(tw+(m.lon+m.lat));buck[Math.min(B-1,pulse*B|0)].push(p);
     if(((j+fi)%45)===0){ctx.strokeStyle="rgba(255,70,80,"+(.35*(1-pulse))+")";ctx.lineWidth=1;ctx.beginPath();ctx.arc(p[0],p[1],2.2+pulse*5,0,7);ctx.stroke()}
     j++}
   for(let b=0;b<B;b++){const arr=buck[b];if(!arr.length)continue;ctx.fillStyle="rgba(255,70,80,"+(.5+((b+.5)/B)*.4)+")";ctx.beginPath();for(const p of arr){ctx.moveTo(p[0]+2.2,p[1]);ctx.arc(p[0],p[1],2.2,0,7)}ctx.fill()}}
 /* great-circle arcs */
 const now=t||performance.now();
 arcs=arcs.filter(a=>now-a.t0<a.life);
 for(const a of arcs){const k=Math.min(1,(now-a.t0)/1400),fade=Math.max(0,1-(now-a.t0-1400)/(a.life-1400));const N=a.faint?22:48,pts=[];
  for(let i=0;i<=N*k;i++){const s=i/N,ll=a.interp(s),h=1+Math.sin(Math.PI*s)*a.lift;const p=proj(ll);if(!visible(ll)){pts.push(null);continue}
   const dx=p[0]-cx,dy=p[1]-cy;pts.push([cx+dx*h,cy+dy*h])}
  const sv=a.attr?null:(SEV[a.sev]||null);const col=a.attr?TH.attr:(sv?sv.col:TH.arc);
  ctx.lineWidth=a.faint?1.2:(a.attr?3:(sv?sv.w:3.4));ctx.setLineDash(a.faint?[]:(a.attr?[16,5,3,5]:(sv?sv.dash:[])));ctx.lineCap="round";
  ctx.strokeStyle="rgba("+col+","+((a.faint?.5:.95)*fade)+")";ctx.shadowColor=a.faint?"transparent":"rgb("+col+")";ctx.shadowBlur=a.faint?0:12;
  ctx.beginPath();let pen=false;for(const p of pts){if(!p){pen=false;continue}if(!pen){ctx.moveTo(p[0],p[1]);pen=true}else ctx.lineTo(p[0],p[1])}ctx.stroke();
  const hd=pts[pts.length-1];if(hd&&k<1){ctx.fillStyle="#fff";ctx.beginPath();ctx.arc(hd[0],hd[1],a.faint?1.8:4,0,7);ctx.fill()}
  ctx.shadowBlur=0;ctx.setLineDash([]);
  if(a.detail){const age=now-a.t0,ca=age<2200?1:Math.max(0,1-(age-2200)/1000);const mp=a.interp(.5);if(ca>0&&visible(mp)){const m=proj(mp);drawCard(m[0],m[1],a.detail,ca,col)}}}
 /* pulses */
 pulses=pulses.filter(p=>now-p.t0<2600);
 for(const p of pulses){if(!visible(p.ll))continue;const q=proj(p.ll),k=(now-p.t0)/2600;
  for(const off of [0,.25]){const kk=Math.max(0,k-off);ctx.strokeStyle="rgba("+TH.arc+","+(1-kk)+")";ctx.lineWidth=2;ctx.beginPath();ctx.arc(q[0],q[1],3+kk*28,0,7);ctx.stroke()}
  ctx.fillStyle=TH.pulse;ctx.shadowColor=TH.pulse;ctx.shadowBlur=10;ctx.beginPath();ctx.arc(q[0],q[1],3.4,0,7);ctx.fill();ctx.shadowBlur=0;
  if(p.detail){const ca=k<.75?1:Math.max(0,1-(k-.75)/.25);if(ca>0)drawCard(q[0],q[1],p.detail,ca,(SEV[p.sev]||{}).col||TH.arc)}
  else if(p.label&&k<.85){ctx.font="600 13px Inter,system-ui,sans-serif";const w=Math.min(340,ctx.measureText(p.label).width+18);const x=Math.max(6,Math.min(W-w-6,q[0]+10)),y=Math.max(18,q[1]-14);ctx.fillStyle=TH.label;ctx.strokeStyle=TH.labelBorder;ctx.lineWidth=1;roundRect(x,y-17,w,26,7);ctx.fill();ctx.stroke();ctx.fillStyle=TH.labelText;ctx.fillText(clip(p.label,w-16),x+8,y)}}
}
function drawCard(px,py,d,alpha,svcol){
 const pad=10,lh=16,maxW=320;
 ctx.font="700 11px Inter,system-ui,sans-serif";const head=[d.s,d.k,d.r].filter(Boolean).join("  ·  ");const hw=ctx.measureText(head).width;
 ctx.font="600 13px Inter,system-ui,sans-serif";const tw=Math.min(maxW,ctx.measureText(d.t||"").width);
 ctx.font="500 11px Inter,system-ui,sans-serif";const dw=d.d?ctx.measureText(d.d).width:0;
 const w=Math.min(maxW+pad*2,Math.max(hw,tw,dw)+pad*2),lines=d.d?3:2,h=pad*2+lh*lines-3;
 let x=px+14,y=py-h-10;x=Math.max(6,Math.min(W-w-6,x));y=Math.max(6,Math.min(H-h-6,y));
 ctx.save();ctx.globalAlpha=alpha;
 ctx.fillStyle=TH.label;ctx.strokeStyle="rgba("+svcol+",.9)";ctx.lineWidth=1;roundRect(x,y,w,h,8);ctx.fill();ctx.stroke();
 ctx.fillStyle="rgb("+svcol+")";roundRect(x,y,4,h,2);ctx.fill();
 let ty=y+pad+8;
 ctx.font="700 11px Inter,system-ui,sans-serif";ctx.fillStyle="rgb("+svcol+")";ctx.fillText(clip(head,w-pad*2),x+pad,ty);ty+=lh;
 ctx.font="600 13px Inter,system-ui,sans-serif";ctx.fillStyle=TH.labelText;ctx.fillText(clip(d.t||"",w-pad*2),x+pad,ty);ty+=lh;
 if(d.d){ctx.font="500 11px Inter,system-ui,sans-serif";ctx.fillStyle="rgba("+TH.glow+",.85)";ctx.fillText(clip(d.d,w-pad*2),x+pad,ty)}
 ctx.restore();
}
function clip(s,w){if(ctx.measureText(s).width<=w)return s;while(s.length>3&&ctx.measureText(s+"…").width>w)s=s.slice(0,-1);return s+"…"}
function roundRect(x,y,w,h,r){ctx.beginPath();ctx.moveTo(x+r,y);ctx.arcTo(x+w,y,x+w,y+h,r);ctx.arcTo(x+w,y+h,x,y+h,r);ctx.arcTo(x,y+h,x,y,r);ctx.arcTo(x,y,x+w,y,r);ctx.closePath()}

function loop(t){
 if(!running)return;
 if(focus){const k=Math.min(1,(t-focus.t0)/1200),e=k<.5?2*k*k:1-Math.pow(-2*k+2,2)/2;rot=[focus.a[0]+(focus.b[0]-focus.a[0])*e,focus.a[1]+(focus.b[1]-focus.a[1])*e,0];if(k>=1)focus=null}
 else if(auto&&!paused&&!dragging&&!document.hidden)rot[0]+=0.06;
 proj.rotate(rot);draw(t);raf=requestAnimationFrame(loop);
}
function flyTo(ll){const b=[-ll[0],Math.max(-60,Math.min(60,-ll[1]))];let a=rot.slice(0,2);let d=b[0]-a[0];d=((d+540)%360)-180;focus={a,b:[a[0]+d,b[1]],t0:performance.now()}}

function hit(x,y){if(!world)return "";const ll=proj.invert([x,y]);if(!ll||!visible(ll))return "";for(const f of world.features){if(G.geoContains?G.geoContains(f,ll):false)return f.properties.n}return ""}

window.RTGlobe={
 async init(el,opts){
  const o=typeof opts==="function"?{onPick:opts}:(opts||{});
  canvas=el;ctx=canvas.getContext("2d");proj=G.geoOrthographic().clipAngle(90).precision(.4);path=G.geoPath(proj,ctx);
  try{const r=await fetch("assets/world-geo.json");world=await r.json()}catch{}
  size();new ResizeObserver(size).observe(canvas);
  const at=e=>{const r=canvas.getBoundingClientRect();return [e.clientX-r.left,e.clientY-r.top]};
  const nameAt=xy=>{if(!world)return "";const ll=proj.invert(xy);if(!ll||!visible(ll))return "";for(const f of world.features)if(G.geoContains(f,ll))return f.properties.n;return ""};
  let downAt=null,moved=0,hoverRaf=0;
  canvas.addEventListener("pointerdown",e=>{dragging=true;downAt=[e.clientX,e.clientY];moved=0;last=[e.clientX,e.clientY];canvas.setPointerCapture(e.pointerId)});
  canvas.addEventListener("pointermove",e=>{
   if(dragging){moved+=Math.abs(e.clientX-last[0])+Math.abs(e.clientY-last[1]);if(moved>4){auto=false;const s=75/proj.scale();rot[0]+=(e.clientX-last[0])*s*1.2;rot[1]=Math.max(-80,Math.min(80,rot[1]-(e.clientY-last[1])*s*1.2));focus=null}last=[e.clientX,e.clientY];return}
   if(o.onHover&&!hoverRaf){hoverRaf=requestAnimationFrame(()=>{hoverRaf=0;const xy=at(e);o.onHover(nameAt(xy),xy[0],xy[1])})}});
  canvas.addEventListener("pointerleave",()=>{if(o.onHover)o.onHover("",0,0)});
  const up=e=>{if(!dragging)return;dragging=false;if(moved<=4&&o.onPick){const xy=at(e),n=nameAt(xy);if(n)o.onPick(n,xy[0],xy[1])}if(moved>4)setTimeout(()=>{if(!paused)auto=true},4000)};
  canvas.addEventListener("pointerup",up);canvas.addEventListener("pointercancel",()=>{dragging=false});
  canvas.addEventListener("wheel",e=>{e.preventDefault();scale=Math.max(.7,Math.min(3,scale*(e.deltaY<0?1.1:.9)));size()},{passive:false});
 },
 pause(p){paused=!!p;auto=!paused},
 setTheme(name){const base=THEMES.ocean,t=THEMES[name]||{};TH=Object.assign({},TH0,t)},
 isPaused(){return paused},
 select(n){sel=n||""},
 start(){if(running)return;running=true;size();raf=requestAnimationFrame(loop)},
 stop(){running=false;cancelAnimationFrame(raf)},
 setData(c,selected){counts=c||{};max=Math.max(1,...Object.values(counts));sel=selected||""},
 centroid(n){return world&&world.centroids[n]},
 zoom(f){scale=Math.max(.7,Math.min(3,scale*f));size()},
 arc(from,target,sev){if(!world||!from||!target)return;const t0=performance.now();if(G.geoDistance(from,target)>.02)arcs.push({interp:G.geoInterpolate(from,target),t0,life:5200,lift:Math.min(.4,.05+G.geoDistance(from,target)*.2),attr:false,sev,faint:true})},
 dayNight(b){dayNight=b!==false},
 isDayNight(){return dayNight},
 setLive(pts){live=Array.isArray(pts)?pts:[]},
 liveLayer(b){liveOn=!!b},
 isLive(){return liveOn},
 reset(){rot=[-40,-18,0];scale=1;size()},
 event(target,label,from,attrFrom,sev,detail){
  if(!world)return;const t0=performance.now();
  const hasArc=from&&target&&G.geoDistance(from,target)>.02;
  if(target){pulses.push({ll:target,t0,label:(hasArc&&detail)?null:label,detail:hasArc?null:detail,sev});flyTo(target)}
  if(hasArc)arcs.push({interp:G.geoInterpolate(from,target),t0,life:9000,lift:Math.min(.4,.06+G.geoDistance(from,target)*.22),attr:false,sev,detail});
  if(attrFrom&&target)arcs.push({interp:G.geoInterpolate(attrFrom,target),t0,life:9000,lift:Math.min(.45,.08+G.geoDistance(attrFrom,target)*.25),attr:true});
 }
};
})();
