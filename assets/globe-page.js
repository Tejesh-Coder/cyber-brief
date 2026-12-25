/* Standalone live threat globe page */
(function(){
"use strict";
const $=id=>document.getElementById(id);
const E=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const TD=window.ThreatData,GL=window.RTGlobe;
if(!TD||!GL){document.body.insertAdjacentHTML("beforeend",'<p style="position:fixed;top:45%;width:100%;text-align:center">The globe could not load. <a href="regional-threats.html" style="color:#38e1c6">Open the regional view</a>.</p>');return}
let all=[],days=7,showLines=true,newest=[],idx=0,timer=0,prevLL=null,counts={},byCountry={},nextRefresh=Date.now()+300000;
const ALIAS={"European Union":"Germany"};
const ll=c=>GL.centroid(c)||GL.centroid(ALIAS[c]);
const TYPE=TD.TYPE_NAME,COL={incident:"#ff5a5f",vuln:"#f5a524",research:"#4f8cff",policy:"#8e6bf2"};

function inRange(){
 const latest=all.reduce((m,r)=>r.date>m?r.date:m,"0000-00-00");
 const cut=new Date(Date.parse(latest+"T00:00:00Z")-(days-1)*864e5).toISOString().slice(0,10);
 return {list:all.filter(r=>r.date>=cut),latest};
}
function render(){
 const {list,latest}=inRange();byCountry={};counts={};
 for(const r of list)for(const c of r.countries){(byCountry[c]=byCountry[c]||[]).push(r)}
 for(const c in byCountry){byCountry[c].sort((a,b)=>b.date.localeCompare(a.date));const k=ALIAS[c]&&!GL.centroid(c)?ALIAS[c]:c;counts[k]=(counts[k]||0)+byCountry[c].length}
 GL.setData(counts,"");
 const att=list.filter(r=>r.type==="incident"),exp=list.filter(r=>r.type==="vuln"&&/exploit|kev|zero/i.test(r.title+" "+r.tag));
 $("k-att").textContent=att.length;$("k-exp").textContent=exp.length;$("k-cty").textContent=Object.keys(byCountry).length;$("k-upd").textContent=latest.slice(5);
 $("gp-range-l").textContent=days===1?"last 24 h":days===2?"last 48 h":"last "+days+" days";
 const atkBy={};for(const r of list.filter(TD.isAttack))for(const c of r.countries)atkBy[c]=(atkBy[c]||0)+1;
 const top=Object.entries(atkBy).sort((a,b)=>b[1]-a[1]).slice(0,7),mx=top.length?top[0][1]:1;
 $("gp-top").innerHTML=top.map(([c,v])=>'<li><button type="button" data-c="'+E(c)+'"><span>'+E(c)+'</span><b>'+v+'</b><i style="width:'+Math.max(6,v/mx*100)+'%"></i></button></li>').join("")||'<li style="color:#93aec4;font-size:13px">No country-specific attacks in this period.</li>';
 $("gp-top").querySelectorAll("button").forEach(b=>b.onclick=()=>{const c=b.dataset.c;info(c);const p=ll(c);if(p)GL.event(p,c,null,null)});
 const mix={incident:0,vuln:0,research:0,policy:0};list.forEach(r=>mix[r.type]++);
 $("gp-mix").innerHTML=Object.entries(mix).map(([k,v])=>'<div><i style="background:'+COL[k]+'"></i>'+TYPE[k]+'<b>'+v+'</b></div>').join("");
 newest=list.filter(TD.isAttack).sort((a,b)=>b.date.localeCompare(a.date)).slice(0,18);
 $("gp-ticker").innerHTML=newest.map((r,i)=>'<li data-i="'+i+'"><small><em>'+(r.type==="incident"?"Attack":"Exploited")+'</em><span>'+E(r.date)+'</span><span>'+E(r.countries.join(", ")||"Global")+'</span></small><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.title)+'</a></li>').join("")||'<li>No attacks in this period.</li>';
 idx=0;clearInterval(timer);step();timer=setInterval(step,3200);
}
function step(){
 if(!newest.length||document.hidden)return;const r=newest[idx%newest.length];
 document.querySelectorAll("#gp-ticker li").forEach(li=>li.classList.toggle("now",+li.dataset.i===idx%newest.length));idx++;
 const tgt=r.countries.map(ll).find(Boolean)||null;const act=TD.actorOf(r);
 GL.event(tgt||[20,30],(r.countries.join(", ")||"Global")+" · "+r.title,showLines?prevLL:null,showLines&&act?ll(act):null);if(tgt)prevLL=tgt;
}
function info(n){
 const l=byCountry[n]||byCountry[n==="Germany"?"European Union":""]||[];const inc=l.filter(r=>r.type==="incident").length,vul=l.filter(r=>r.type==="vuln").length;
 GL.select(n);const box=$("gp-info");
 box.innerHTML='<button type="button" class="gp-x" aria-label="Close">✕</button><b class="t">'+E(n)+'</b><div class="gp-istats"><span><strong>'+l.length+'</strong>records</span><span><strong>'+inc+'</strong>attacks</span><span><strong>'+vul+'</strong>advisories</span></div>'+(l.length?'<ol>'+l.slice(0,5).map(r=>'<li><small>'+E(r.date)+' · '+E(TYPE[r.type])+'</small><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.title)+'</a></li>').join("")+'</ol>':'<p style="margin:0;color:#93aec4">No records for this country in the selected period.</p>')+(TD.C2R[n]?'<a class="more" href="regional-threats.html#region='+TD.C2R[n]+'&country='+encodeURIComponent(n)+'">All records for '+E(n)+' →</a>':'');
 box.hidden=false;box.querySelector(".gp-x").onclick=()=>{box.hidden=true;GL.select("")};
}
function tip(n,x,y){const t=$("gp-tip");if(!n){t.hidden=true;return}const l=byCountry[n]||byCountry[n==="Germany"?"European Union":""]||[];
 t.innerHTML="<b>"+E(n)+"</b>"+(l.length?l.length+" record"+(l.length>1?"s":"")+" · "+E(l[0].title):"No records in this period");t.style.left=Math.max(130,Math.min(innerWidth-130,x))+"px";t.style.top=Math.max(60,y)+"px";t.hidden=false}

function clock(){const n=new Date(),f=o=>n.toLocaleTimeString("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",...o});let r;try{r=f({timeZone:"Asia/Riyadh"})}catch{r=f({})}
 const left=Math.max(0,nextRefresh-Date.now());$("gp-clock").textContent="LIVE · Riyadh "+r+" · UTC "+f({timeZone:"UTC"})+" · refresh "+Math.floor(left/60000)+":"+String(Math.floor(left%60000/1000)).padStart(2,"0")}
setInterval(clock,1000);clock();

async function load(){const a=await TD.load();if(a.length)all=a;render()}
(async()=>{
 await GL.init($("gp-globe"),{onPick:n=>info(n),onHover:tip});GL.start();
 await load();
 setInterval(()=>{if(!document.hidden){nextRefresh=Date.now()+300000;load()}},300000);
})();

document.querySelectorAll(".gp-seg button").forEach(b=>b.onclick=()=>{document.querySelectorAll(".gp-seg button").forEach(x=>x.classList.toggle("on",x===b));days=+b.dataset.d;prevLL=null;render()});
$("gp-lines").onclick=()=>{showLines=!showLines;$("gp-lines").setAttribute("aria-pressed",showLines);prevLL=null};
$("gp-pause").onclick=()=>{const p=!GL.isPaused();GL.pause(p);$("gp-pause").setAttribute("aria-pressed",p);$("gp-pause").textContent=p?"▶ Rotate":"⏸ Pause"};
document.querySelectorAll(".gp-controls [data-z]").forEach(b=>b.onclick=()=>GL.zoom(+b.dataset.z));
$("gp-panels").onclick=()=>{const g=$("gp"),on=g.classList.toggle("nopanels");$("gp-panels").setAttribute("aria-pressed",!on)};
const fsBtn=$("gp-fs");
fsBtn.onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();else if(document.documentElement.requestFullscreen)document.documentElement.requestFullscreen().catch(()=>{})};
document.addEventListener("fullscreenchange",()=>{fsBtn.textContent=document.fullscreenElement?"✕ Exit full screen":"⛶ Full screen"});
if(!document.documentElement.requestFullscreen)fsBtn.hidden=true;
function setTpl(t){if(!["ocean","neon","command","light","sunset","arctic","redalert","royal","emerald","mono"].includes(t))t="royal";$("gp").dataset.gt=t;$("gp").classList.toggle("tv",["sunset","arctic","redalert","royal","emerald","mono"].includes(t));$("gp-tpl").value=t;GL.setTheme(t);document.querySelector('meta[name="theme-color"]').setAttribute("content",({ocean:"#06121f",neon:"#0b0418",command:"#020803",light:"#eef4fb",sunset:"#1a0812",arctic:"#071425",redalert:"#0a0203",royal:"#060c1c",emerald:"#03100d",mono:"#0a0a0a"}[t]||"#06121f"));try{localStorage.setItem("gp-template2",t)}catch{}}
$("gp-tpl").onchange=e=>setTpl(e.target.value);
let t0="royal";try{t0=new URLSearchParams(location.search).get("template")||localStorage.getItem("gp-template2")||"royal"}catch{}setTpl(t0);
})();
