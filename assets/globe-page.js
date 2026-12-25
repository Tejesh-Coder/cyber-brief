/* Standalone live threat globe page */
(function(){
"use strict";
const $=id=>document.getElementById(id);
const E=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const TD=window.ThreatData,GL=window.RTGlobe;
if(!TD||!GL){document.body.insertAdjacentHTML("beforeend",'<p style="position:fixed;top:45%;width:100%;text-align:center">The globe could not load. <a href="regional-threats.html" style="color:#38e1c6">Open the regional view</a>.</p>');return}
let mode="all",all=[],days=30,kind="all",showLines=true,newest=[],idx=0,timer=0,prevLL=null,counts={},byCountry={},nextRefresh=Date.now()+300000;
const ALIAS={"European Union":"Germany"};
const ll=c=>GL.centroid(c)||GL.centroid(ALIAS[c]);
const HUBS=[[-98,39],[-74,40],[10,50],[2,48],[-0.1,51],[55,25],[77,22],[104,35],[139,36],[151,-33],[-47,-15],[37,55]];
const isKEV=r=>r.type==="vuln"&&(/\bKEV\b/i.test(r.tag||"")||/exploit|kev|zero-?day|0-day|actively exploited|in the wild/i.test((r.title||"")+" "+(r.summary||"")+" "+(r.tag||"")));
function globalPos(r){const s=(r.title||"")+(r.url||"");let h=5381;for(let i=0;i<s.length;i++)h=((h*33)^s.charCodeAt(i))>>>0;const b=HUBS[h%HUBS.length];return [b[0]+((h>>7)%11-5),b[1]+((h>>12)%9-4)]}
const TYPE=TD.TYPE_NAME,COL={incident:"#ff5a5f",vuln:"#f5a524",research:"#4f8cff",policy:"#8e6bf2"};


const AI_RX=/\bAI\b|\bLLMs?\b|large language|agentic|AI[- ]agents?|AI[- ]assisted|AI[- ]powered|AI[- ]driven|autonomous agent|agent (?:skill|framework)|prompt injection|jailbreak|hugging ?face|model (?:supply|repositor|weights|poison)|deepfake|voice clon|artex|chatgpt|openai|gpt-\d|copilot|chatbot|mcp server|machine learning/i;
const sevOf=r=>{const s=String(r.sev||"").toLowerCase(),t=(r.title+" "+r.summary+" "+r.tag).toLowerCase();if(/critical|known exploited/.test(s)||/zero-day|0-day|critical|backdoor|wiper/.test(t))return "critical";if(/high/.test(s)||r.type==="incident"||/exploit|ransomware|breach|kev/.test(t))return "high";if(/medium|moderate/.test(s)||r.type==="vuln")return "medium";return "low"};
const isAI=r=>(r.topics||[]).map(String).some(t=>/^ai$|^ai attacks$/i.test(t))||/^ai/i.test(r.tag||"")||AI_RX.test(r.title+" "+r.summary);
const AI_CLASS=[["Agentic / AI-run intrusion",/agentic|ai[- ]agents?|autonomous|artex|agent framework|operator, (?:one|290)|solo attacker/i,"#f5c451"],["Prompt injection & jailbreak",/prompt injection|jailbreak|indirect injection/i,"#ff6b6b"],["Model & AI supply chain",/hugging ?face|model|pypi|pymilvus|npm|skills?|plugin|mcp|supply chain/i,"#60a5fa"],["AI-assisted fraud, theft & deepfakes",/deepfake|voice clon|fraud|phish|scam|impersonat|leak|breach|stole|theft|exfiltrat/i,"#f472b6"],["AI-assisted malware",/malware|ransomware|backdoor|android/i,"#a78bfa"],["AI platform vulnerabilities",/vulnerab|flaw|cve-|zero-day|patch|exploit/i,"#fb923c"],["AI security policy & defence",/./,"#34d399"]];
const aiClass=r=>{const t=r.title+" "+r.summary;for(const [n,rx] of AI_CLASS)if(rx.test(t))return n;return AI_CLASS[AI_CLASS.length-1][0]};
function inRange(){
 if(!all.length)return {list:[],latest:"—"};
 const latest=all.reduce((m,r)=>r.date>m?r.date:m,"0000-00-00");
 const cut=new Date(Date.parse(latest+"T00:00:00Z")-(days-1)*864e5).toISOString().slice(0,10);
 return {list:all.filter(r=>r.date>=cut&&(mode!=="ai"||isAI(r))&&(kind==="all"||r.type===kind)),latest};
}
function render(){
 const {list,latest}=inRange();byCountry={};counts={};
 for(const r of list)for(const c of r.countries){(byCountry[c]=byCountry[c]||[]).push(r)}
 for(const c in byCountry){byCountry[c].sort((a,b)=>b.date.localeCompare(a.date));const k=ALIAS[c]&&!GL.centroid(c)?ALIAS[c]:c;counts[k]=(counts[k]||0)+byCountry[c].length}
 GL.setData(counts,"");
 const att=mode==="ai"?list:list.filter(r=>r.type==="incident"),exp=mode==="ai"?list.filter(r=>r.type==="incident"):list.filter(r=>r.type==="vuln"&&/exploit|kev|zero/i.test(r.title+" "+r.tag));
 $("gp-sum-title").textContent=mode==="ai"?"AI & LLM threat summary":"Threat summary";$("k-att-l").textContent=mode==="ai"?"AI & LLM records":"Attacks & incidents";$("k-exp-l").textContent=mode==="ai"?"AI-enabled attacks":"Exploited flaws";$("gp-mix-title").textContent=mode==="ai"?"AI attack classes":"Attack types";
 $("k-att").textContent=att.length;$("k-exp").textContent=exp.length;$("k-cty").textContent=Object.keys(byCountry).length;$("k-upd").textContent=latest.slice(5);
 $("gp-range-l").textContent=days===1?"last 24 h":days===2?"last 48 h":"last "+days+" days";
 const atkBy={};for(const r of (mode==="ai"?list:list.filter(TD.isAttack)))for(const c of r.countries)atkBy[c]=(atkBy[c]||0)+1;
 const top=Object.entries(atkBy).sort((a,b)=>b[1]-a[1]).slice(0,7),mx=top.length?top[0][1]:1;
 $("gp-top").innerHTML=top.map(([c,v])=>'<li><button type="button" data-c="'+E(c)+'"><span>'+E(c)+'</span><b>'+v+'</b><i style="width:'+Math.max(6,v/mx*100)+'%"></i></button></li>').join("")||'<li style="color:#93aec4;font-size:13px">No country-specific attacks in this period.</li>';
 $("gp-top").querySelectorAll("button").forEach(b=>b.onclick=()=>{const c=b.dataset.c;info(c);const p=ll(c);if(p)GL.event(p,c,null,null)});
 const mix={incident:0,vuln:0,research:0,policy:0};list.forEach(r=>mix[r.type]++);
 if(mode==="ai"){const cc={};list.forEach(r=>{const k=aiClass(r);cc[k]=(cc[k]||0)+1});$("gp-mix").innerHTML=AI_CLASS.filter(([n])=>cc[n]).map(([n,,c])=>'<div><i style="background:'+c+'"></i>'+n+'<b>'+cc[n]+'</b></div>').join("")||'<div>No AI records in this period.</div>';
  $("gp-aiclasses").innerHTML=AI_CLASS.filter(([n])=>cc[n]).map(([n,,c])=>'<span style="--c:'+c+'"><i></i>'+n+' <b>'+cc[n]+'</b></span>').join("")}
 else $("gp-mix").innerHTML=Object.entries(mix).map(([k,v])=>'<div><i style="background:'+COL[k]+'"></i>'+TYPE[k]+'<b>'+v+'</b></div>').join("");
 $("gp-aiclasses").hidden=mode!=="ai";
 newest=(mode==="ai"?list:list.filter(r=>TD.isAttack(r)||isKEV(r))).sort((a,b)=>b.date.localeCompare(a.date)||(a.type==="incident"?-1:1)) .slice(0,80);
 $("gp-ticker").innerHTML=newest.map((r,i)=>'<li data-i="'+i+'"><small><em>'+(mode==="ai"?"🤖 "+({"Agentic / AI-run intrusion":"Agentic intrusion","Prompt injection & jailbreak":"Prompt injection","Model & AI supply chain":"AI supply chain","AI-assisted fraud, theft & deepfakes":"AI fraud / theft","AI-assisted malware":"AI malware","AI platform vulnerabilities":"AI platform flaw","AI security policy & defence":"AI policy / defence"}[aiClass(r)]):(r.type==="incident"?"Attack":"Exploited"))+'</em><span class="sv sv-'+sevOf(r)+'">'+sevOf(r)+'</span><span>'+E(r.date)+'</span><span>'+E(r.countries.join(", ")||"Global")+'</span></small><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.title)+'</a></li>').join("")||'<li>'+(mode==="ai"?"No AI or LLM attacks in this period.":"No attacks in this period.")+'</li>';
 idx=0;clearInterval(timer);step();timer=setInterval(step,1300);
}
function step(){
 if(!newest.length||document.hidden)return;const r=newest[idx%newest.length];
 document.querySelectorAll("#gp-ticker li").forEach(li=>li.classList.toggle("now",+li.dataset.i===idx%newest.length));idx++;
 const tgt=r.countries.map(ll).find(Boolean)||null;const act=TD.actorOf(r);
 const tc=r.countries.join(", ")||"Global";
 const kind=mode==="ai"?({"Agentic / AI-run intrusion":"Agentic AI","Prompt injection & jailbreak":"Prompt injection","Model & AI supply chain":"AI supply chain","AI-assisted fraud, theft & deepfakes":"AI fraud/theft","AI-assisted malware":"AI malware","AI platform vulnerabilities":"AI platform flaw","AI security policy & defence":"AI policy"}[aiClass(r)]):(r.type==="incident"?"Attack":r.type==="vuln"?"Exploited vuln":TYPE[r.type]||"Threat");
 const detail={s:sevOf(r).toUpperCase(),k:kind,r:act?(act+" → "+tc):tc,t:r.title,d:r.date+(r.source?"  ·  "+r.source:"")};
 const pos=tgt||globalPos(r);GL.event(pos,tc+" · "+r.title,showLines?prevLL:null,showLines&&act?ll(act):null,sevOf(r),detail);if(tgt)prevLL=tgt;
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

document.querySelectorAll(".gp-period button").forEach(b=>b.onclick=()=>{document.querySelectorAll(".gp-period button").forEach(x=>x.classList.toggle("on",x===b));days=+b.dataset.d;prevLL=null;render()});
document.querySelectorAll(".gp-kind button").forEach(b=>b.onclick=()=>{document.querySelectorAll(".gp-kind button").forEach(x=>x.classList.toggle("on",x===b));kind=b.dataset.k;prevLL=null;$("gp-info").hidden=true;GL.select("");render()});
(function(){const m=$("gp-embed-modal");if(!m)return;const ta=$("gp-embed-code"),copy=$("gp-embed-copy"),x=$("gp-embed-x");
 function snippet(){let base;try{const u=new URL(location.href);u.search="";u.hash="";base=u.href}catch{base="https://cyberaithreatdailynews.news/globe.html"}
  const q=[];if(mode==="ai")q.push("focus=ai");const tpl=$("gp-tpl")&&$("gp-tpl").value;if(tpl&&tpl!=="royal")q.push("template="+tpl);const src=base+(q.length?"?"+q.join("&"):"");
  return '<iframe src="'+src+'" title="Live Cyber Threat Globe" width="100%" height="560" style="border:0;border-radius:12px" loading="lazy" referrerpolicy="no-referrer-when-downgrade"></iframe>\n<p style="font:13px system-ui;margin:6px 0"><a href="https://cyberaithreatdailynews.news/globe.html" target="_blank" rel="noopener">Live threat map by Cyber AI Threat Daily News</a></p>'}
 $("gp-embed").onclick=()=>{ta.value=snippet();m.hidden=false;ta.focus();ta.select()};
 const hide=()=>m.hidden=true;x.onclick=hide;m.addEventListener("click",e=>{if(e.target===m)hide()});
 copy.onclick=()=>{ta.select();let ok=false;try{ok=document.execCommand("copy")}catch{}if(navigator.clipboard)navigator.clipboard.writeText(ta.value).then(()=>{},()=>{});copy.textContent=ok||navigator.clipboard?"Copied ✓":"Press Ctrl+C";setTimeout(()=>copy.textContent="Copy code",1800)};
})();
function setMode(m){mode=m;prevLL=null;document.querySelectorAll(".gp-mode button").forEach(x=>x.classList.toggle("on",x.dataset.m===m));$("tab-all").classList.toggle("on",m==="all");$("tab-ai").classList.toggle("on",m==="ai");$("tab-all").setAttribute("aria-selected",m==="all");$("tab-ai").setAttribute("aria-selected",m==="ai");$("gp").classList.toggle("aimode",m==="ai");$("gp-info").hidden=true;GL.select("");render();try{const u=new URL(location.href);m==="ai"?u.searchParams.set("focus","ai"):u.searchParams.delete("focus");history.replaceState(null,"",u)}catch{}}
document.querySelectorAll(".gp-mode button").forEach(b=>b.onclick=()=>setMode(b.dataset.m));
$("tab-all").onclick=()=>setMode("all");$("tab-ai").onclick=()=>setMode("ai");
try{if(new URLSearchParams(location.search).get("focus")==="ai"){mode="ai";setTimeout(()=>setMode("ai"),0)}}catch{}
$("gp-lines").onclick=()=>{showLines=!showLines;$("gp-lines").setAttribute("aria-pressed",showLines);prevLL=null};
$("gp-pause").onclick=()=>{const p=!GL.isPaused();GL.pause(p);$("gp-pause").setAttribute("aria-pressed",p);$("gp-pause").textContent=p?"▶ Rotate":"⏸ Pause"};
document.querySelectorAll(".gp-controls [data-z]").forEach(b=>b.onclick=()=>GL.zoom(+b.dataset.z));
$("gp-panels").onclick=()=>{const g=$("gp"),on=g.classList.toggle("nopanels");$("gp-panels").setAttribute("aria-pressed",!on)};
const fsBtn=$("gp-fs");
fsBtn.onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();else if(document.documentElement.requestFullscreen)document.documentElement.requestFullscreen().catch(()=>{})};
document.addEventListener("fullscreenchange",()=>{fsBtn.textContent=document.fullscreenElement?"✕ Exit full screen":"⛶ Full screen"});
const liveBtn=$("gp-live");
let livePts=[],actTimer=0;
const ACT_HUBS=[[-98,39],[-74,41],[2,48],[10,51],[-0.1,51.5],[12,42],[37,55],[55,25],[46,24],[77,22],[103,1.3],[104,35],[121,31],[139,36],[127,37],[151,-33],[-47,-15],[-99,19]];
function fireActivity(){if(!GL.isLive()||GL.isPaused?.()||document.hidden||!livePts.length)return;const n=2+(Math.random()*3|0);for(let i=0;i<n;i++){const s=livePts[Math.random()*livePts.length|0],h=ACT_HUBS[Math.random()*ACT_HUBS.length|0];GL.arc([s.lon,s.lat],h,["low","low","medium","high"][Math.random()*4|0])}}
const MOB=innerWidth<760||(navigator.hardwareConcurrency||8)<=4;
fetch("assets/globe-live.json",{cache:"no-store"}).then(r=>r.ok?r.json():null).then(d=>{if(d&&Array.isArray(d.points)){livePts=d.points;GL.setLive(MOB?d.points.filter((_,i)=>i%3===0):d.points);GL.liveLayer(true);clearInterval(actTimer);actTimer=setInterval(fireActivity,MOB?460:280);if(liveBtn){liveBtn.disabled=false;liveBtn.setAttribute("aria-pressed","true");liveBtn.title="Show "+d.points.length+" most-reported malicious IPs (C)"}const cap=document.getElementById("gp-actnote");if(cap){cap.hidden=false;cap.innerHTML="Tracking <b>"+d.points.length.toLocaleString()+"</b> listed malicious IPs — faint red lines show their activity flow (illustrative, not confirmed targeted attacks)."}}}).catch(()=>{});
if(liveBtn)liveBtn.onclick=()=>{const b=!GL.isLive();GL.liveLayer(b);liveBtn.setAttribute("aria-pressed",b)};
const dnBtn=$("gp-daynight");if(dnBtn)dnBtn.onclick=()=>{const b=!GL.isDayNight();GL.dayNight(b);dnBtn.setAttribute("aria-pressed",b)};
const help=$("gp-help");if(help){const hide=()=>help.hidden=true;$("gp-help-x").onclick=hide;help.addEventListener("click",e=>{if(e.target===help)hide()});}
addEventListener("keydown",e=>{const t=e.target;if(t&&/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))return;const k=e.key.toLowerCase();
 if(k===" "||e.key===" "){e.preventDefault();$("gp-pause").click()}
 else if(k==="l")$("gp-lines").click();
 else if(k==="n"&&dnBtn)dnBtn.click();
 else if(k==="c"&&liveBtn)liveBtn.click();
 else if(k==="f")fsBtn.click();
 else if(k==="r")GL.reset();
 else if(k==="a"){const seg=document.querySelector('.gp-mode button[data-m="'+(mode==="all"?"ai":"all")+'"]');if(seg)seg.click()}
 else if(e.key==="?"||(e.shiftKey&&k==="/")){if(help)help.hidden=!help.hidden}
 else if(k==="escape"){if(help&&!help.hidden)help.hidden=true;const em=$("gp-embed-modal");if(em&&!em.hidden)em.hidden=true;}});
if(!document.documentElement.requestFullscreen)fsBtn.hidden=true;
function setTpl(t){if(!["ocean","neon","command","light","sunset","arctic","redalert","royal","emerald","mono"].includes(t))t="royal";$("gp").dataset.gt=t;$("gp").classList.toggle("tv",["sunset","arctic","redalert","royal","emerald","mono"].includes(t));$("gp-tpl").value=t;GL.setTheme(t);document.querySelector('meta[name="theme-color"]').setAttribute("content",({ocean:"#06121f",neon:"#0b0418",command:"#020803",light:"#eef4fb",sunset:"#1a0812",arctic:"#071425",redalert:"#0a0203",royal:"#060c1c",emerald:"#03100d",mono:"#0a0a0a"}[t]||"#06121f"));try{localStorage.setItem("gp-template2",t)}catch{}}
$("gp-tpl").onchange=e=>setTpl(e.target.value);
let t0="royal";try{t0=new URLSearchParams(location.search).get("template")||localStorage.getItem("gp-template2")||"royal"}catch{}setTpl(t0);
})();
