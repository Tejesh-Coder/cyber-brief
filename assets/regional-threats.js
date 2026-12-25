/* Regional Threat Map: groups the site's own intelligence by region and country */
(function(){
"use strict";
const $=id=>document.getElementById(id);
const E=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=u=>/^https:\/\//i.test(u||"")?u:"#";

/* theme toggle (shared key with the rest of the site) */
const setThemeBtn=()=>{const d=document.documentElement.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};
setThemeBtn();
$("theme").onclick=()=>{const r=document.documentElement,n=r.dataset.theme==="dark"?"light":"dark";r.dataset.theme=n;try{localStorage.setItem("cyber-portal-theme",n)}catch{}setThemeBtn()};

/* region -> countries, with names, demonyms and well-known local institutions */
const REGIONS=[
 ["gcc","Middle East & GCC","🕌",{
  "Saudi Arabia":["saudi","ksa","riyadh","jeddah","sama","aramco","al rajhi","alrajhi","absher","stc pay","\\bstc\\b","\\bnca\\b"],
  "United Arab Emirates":["uae","emirati","emirates","dubai","abu dhabi","adnoc","etisalat","\\be&\\b"],
  "Qatar":["qatar","qatari","doha"],"Bahrain":["bahrain","bahraini"],"Oman":["\\boman\\b","omani","muscat"],"Kuwait":["kuwait","kuwaiti"],
  "Israel":["israel","israeli","tel aviv"],"Iran":["\\biran\\b","iranian","tehran"],"Türkiye":["turkey","türkiye","turkish","istanbul"],
  "Jordan":["jordan\\b","jordanian"],"Egypt":["egypt","egyptian","cairo"],"Lebanon":["lebanon","lebanese"],"Iraq":["\\biraq\\b","iraqi"]}],
 ["sasia","South Asia","🛕",{
  "India":["india","indian","mumbai","bengaluru","bangalore","delhi","pune","chennai","hyderabad","kolkata","cert-in","\\brbi\\b","\\bsebi\\b","\\bnpci\\b","\\bupi\\b","aadhaar","kotak","\\bsbi\\b","maharashtra","punjab & sind","csb bank","icici","hdfc"],
  "Pakistan":["pakistan","pakistani","karachi","lahore"],"Bangladesh":["bangladesh","dhaka"],"Sri Lanka":["sri lanka","sri lankan"],"Nepal":["nepal","nepali"]}],
 ["apac","Asia-Pacific","🌏",{
  "China":["china","chinese","\\bprc\\b","beijing","shanghai"],"Japan":["japan","japanese","tokyo","jpcert"],"South Korea":["south korea","korean","seoul","kisa","krcert"],
  "North Korea":["north korea","dprk","lazarus","kimsuky"],"Taiwan":["taiwan","taiwanese"],"Hong Kong":["hong kong","hkcert"],"Singapore":["singapore","singcert"],
  "Malaysia":["malaysia","malaysian"],"Indonesia":["indonesia","indonesian","jakarta"],"Philippines":["philippines","filipino","manila"],"Vietnam":["vietnam","vietnamese"],
  "Thailand":["thailand","thai\\b","bangkok"],"Australia":["australia","australian","sydney","melbourne","\\basd\\b","\\basic\\b","acsc"],"New Zealand":["new zealand","\\bnz\\b"]}],
 ["europe","Europe","🏰",{
  "United Kingdom":["united kingdom","\\buk\\b","british","britain","london","england","scotland","\\bncsc\\b(?! netherlands)"],"Germany":["germany","german","berlin","\\bbsi\\b"],
  "France":["france","french","paris","cert-fr","anssi"],"Netherlands":["netherlands","dutch","amsterdam"],"Spain":["spain","spanish","madrid","incibe"],"Italy":["italy","italian","rome","milan"],
  "Poland":["poland","polish","warsaw","cert polska"],"Greece":["greece","greek","athens","\\bdias\\b"],"Belgium":["belgium","belgian","brussels"],"Sweden":["sweden","swedish"],
  "Norway":["norway","norwegian"],"Finland":["finland","finnish"],"Denmark":["denmark","danish"],"Switzerland":["switzerland","swiss"],"Austria":["austria","austrian"],
  "Ireland":["ireland","irish","dublin"],"Portugal":["portugal","portuguese"],"Czechia":["czech"],"Romania":["romania","romanian"],"Ukraine":["ukraine","ukrainian","kyiv"],
  "Russia":["russia","russian","moscow"],"European Union":["european union","\\beu\\b","enisa","cert-eu","europol"]}],
 ["namerica","North America","🗽",{
  "United States":["united states","\\bu\\.s\\.","\\bus\\b(?!-)","american","\\bcisa\\b","\\bfbi\\b","federal","washington","new york","california","texas","kansas","wyoming","nevada","pentagon","department of war","house financial"],
  "Canada":["canada","canadian","ottawa","toronto","cyber centre"],"Mexico":["mexico","mexican"]}],
 ["latam","Latin America","🌎",{
  "Brazil":["brazil","brazilian","são paulo","sao paulo","cert.br"],"Argentina":["argentina","argentine"],"Chile":["chile","chilean"],"Colombia":["colombia","colombian"],"Peru":["\\bperu\\b","peruvian"]}],
 ["africa","Africa","🌍",{
  "Kenya":["kenya","kenyan","nairobi"],"Uganda":["uganda","ugandan","kampala"],"Nigeria":["nigeria","nigerian","lagos","ngcert"],"South Africa":["south africa","south african","johannesburg"],
  "Morocco":["morocco","moroccan"],"Ghana":["ghana","ghanaian"],"Ethiopia":["ethiopia","ethiopian"],"Tanzania":["tanzania"]}]
];
const GLOBAL={key:"global",name:"Global / multi-region",icon:"🌐"};
const MATCH=[];const C2R={};
for(const [rk,,,cs] of REGIONS)for(const [cn,al] of Object.entries(cs)){C2R[cn]=rk;MATCH.push([cn,new RegExp("(?:^|[^a-z0-9])(?:"+al.map(a=>a.replace(/^\\b/,"")).join("|")+")(?![a-z])","i")]);}
/* case-sensitive US checks so "us" in prose is never a country */
const US_RX=/(?:^|[^A-Za-z])(?:US|U\.S\.)(?![A-Za-z])/;
const REGION_INDEX=Object.fromEntries([...REGIONS.map(r=>[r[0],{key:r[0],name:r[1],icon:r[2]}]),[GLOBAL.key,GLOBAL]]);

/* authority (publisher) country, used for advisories that name no target */
const AUTHORITY=[[/^india|cert-in|nciipc|rbi|sebi/i,"India"],[/canad/i,"Canada"],[/netherlands|ncsc-nl/i,"Netherlands"],[/korea|kisa|krcert/i,"South Korea"],[/singapore|csa\b|singcert/i,"Singapore"],[/japan|jpcert/i,"Japan"],[/france|cert-fr/i,"France"],[/european union|enisa|cert-eu/i,"European Union"],[/^uk\b|united kingdom/i,"United Kingdom"],[/australia|asd|acsc/i,"Australia"],[/saudi|sama\b|\bnca\b/i,"Saudi Arabia"],[/uae|emirates/i,"United Arab Emirates"],[/germany|bsi/i,"Germany"]];

const INCIDENT_TOPICS=new Set(["breach","ransomware","fraud","phishing","malware"]);
const INCIDENT_TAGS=/ransom|breach|fraud|phish|theft|data|skimm|botnet|ddos|wiper|spyware|extortion|leak|hack|incident|outage/i;

let all=[],state={region:"",country:"",shown:40};

function countriesIn(text){
 const out=new Set();
 for(const [cn,rx] of MATCH){if(cn==="United States")continue;if(rx.test(text))out.add(cn);}
 const lower=text.toLowerCase();
 if(US_RX.test(text)||/united states|american|\bcisa\b|\bfbi\b|pentagon|department of war|house financial|federal agenc/.test(lower))out.add("United States");
 if(out.has("North Korea"))out.delete("South Korea");
 if(out.has("South Africa"))out.delete("Africa");
 return [...out];
}
function authorityCountry(s){for(const [rx,c] of AUTHORITY)if(rx.test(s||""))return c;return "";}
function dayOK(d){return /^\d{4}-\d{2}-\d{2}$/.test(d||"")}

function addRec(map,r){
 if(!r.url||!dayOK(r.date)||!r.title)return;
 const k=(r.url||"").replace(/#.*$/,"").replace(/\/$/,"").toLowerCase()+"|"+r.title.toLowerCase().replace(/[^a-z0-9]+/g," ").trim().slice(0,60);
 const prev=map.get(k);
 if(prev){prev.countries=[...new Set([...prev.countries,...r.countries])];if(r.type==="incident")prev.type="incident";return;}
 map.set(k,r);
}

function fromBriefs(b,map){
 for(const day of b||[]){
  const items=[...(day.lead?[{...day.lead,cat:"lead",tag:day.lead.kicker}]:[]),...(day.items||[])];
  for(const it of items){
   const text=[it.title,it.summary,it.why,it.source].join(" ");
   const type=it.cat==="breach"||(it.cat!=="policy"&&INCIDENT_TAGS.test(it.tag||""))?"incident":it.cat==="exploited"?"vuln":it.cat==="policy"?"policy":it.cat==="lead"?(INCIDENT_TAGS.test(text)?"incident":"research"):"research";
   addRec(map,{date:day.date,title:it.title,summary:it.summary||"",source:it.source||"Daily brief",url:safe(it.url),type,tag:it.tag||"",sev:it.sev||"",topics:[it.tag].filter(Boolean),countries:countriesIn(text),origin:"Daily brief"});
  }
 }
}
function fromWatch(w,map){
 const names=new Map((w.sources||[]).map(s=>[s.id,s]));
 for(const r of w.records||[]){
  const s=names.get(r.source)||{};const text=[r.title,r.summary,r.region].join(" ");
  const topics=r.topics||[];
  const type=r.kind==="advisory"||r.kind==="kev"||r.kind==="vendor"?"vuln":topics.some(t=>INCIDENT_TOPICS.has(t))?"incident":topics.includes("policy")?"policy":"research";
  let cs=countriesIn(text);
  if(!cs.length&&type==="vuln"&&r.kind!=="kev"){const a=authorityCountry(r.region)||authorityCountry(s.name);if(a)cs=[a];}
  addRec(map,{date:r.date,title:r.title,summary:r.summary||"",source:s.name||r.source,url:safe(r.url),type,tag:r.kind==="kev"?"CISA KEV":r.kind==="social"?"Social (X)":"",sev:r.severity||"",topics,countries:cs,origin:"Source watch"});
 }
}
function fromHistory(h,map){
 for(const r of h.records||[]){
  const text=[r.title,r.summary].join(" ");const topics=r.topics||[];
  const isNews=/news|incident|report/i.test(r.kind||"");
  const type=isNews?(topics.some(t=>INCIDENT_TOPICS.has(t))?"incident":"research"):"vuln";
  let cs=countriesIn(text);
  if(!cs.length&&!/global|us advisory/i.test(r.region||"")){const a=authorityCountry(r.region)||authorityCountry(r.source);if(a)cs=[a];}
  addRec(map,{date:r.date,title:r.title,summary:r.summary||"",source:r.source||"",url:safe(r.url),type,tag:/kev/i.test(r.kind||"")?"CISA KEV":"",sev:r.severity||"",topics,countries:cs,origin:"Six-month history"});
 }
}

const TYPE_NAME={incident:"Attack / incident",vuln:"Vulnerability / advisory",research:"Threat research",policy:"Policy"};
function regionsOf(r){return r.countries.length?[...new Set(r.countries.map(c=>C2R[c]))]:["global"];}

function filtered(skip){
 const days=+$("rt-period").value,type=$("rt-type").value,q=$("rt-q").value.trim().toLowerCase();
 const latest=all.reduce((m,r)=>r.date>m?r.date:m,"0000-00-00");
 const cut=new Date(Date.parse(latest+"T00:00:00Z")-(days-1)*864e5).toISOString().slice(0,10);
 return all.filter(r=>r.date>=cut&&(!type||r.type===type)&&(!q||[r.title,r.summary,r.source,r.tag,...r.countries,...r.topics].join(" ").toLowerCase().includes(q))
  &&(skip==="region"||!state.region||regionsOf(r).includes(state.region))
  &&(skip==="country"||skip==="region"||!state.country||r.countries.includes(state.country)));
}

function bars(list){
 const c={incident:0,vuln:0,research:0,policy:0};list.forEach(r=>c[r.type]++);const t=list.length||1;
 return '<div class="rt-bar" aria-hidden="true">'+Object.entries(c).filter(([,v])=>v).map(([k,v])=>'<i class="t-'+k+'" style="width:'+(v/t*100).toFixed(1)+'%"></i>').join("")+'</div>';
}

function renderRegions(){
 const base=filtered("region");const by={};
 for(const r of base)for(const k of regionsOf(r))(by[k]=by[k]||[]).push(r);
 const keys=[...REGIONS.map(r=>r[0]),"global"];
 $("rt-regions").innerHTML=keys.map(k=>{const R=REGION_INDEX[k],l=by[k]||[],inc=l.filter(r=>r.type==="incident").length;
  return '<button type="button" class="rt-region'+(state.region===k?" on":"")+'" data-r="'+k+'" aria-pressed="'+(state.region===k)+'"><span class="rt-ico" aria-hidden="true">'+R.icon+'</span><b>'+E(R.name)+'</b><strong>'+l.length+'</strong><small>'+inc+(inc===1?' attack / incident':' attacks / incidents')+'</small>'+bars(l)+'</button>';}).join("");
 $("rt-regions").querySelectorAll("button").forEach(b=>b.onclick=()=>{state.region=state.region===b.dataset.r?"":b.dataset.r;state.country="";state.shown=40;render();});
}

function renderCountries(){
 const wrap=$("rt-countries");
 if(!state.region||state.region==="global"){$("rt-cty-title").textContent=state.region==="global"?"Global / multi-region":"Countries";$("rt-cty-sub").textContent=state.region==="global"?"Records that name no single country":"Select a region to see its countries";
  if(!state.region){const base=filtered("region"),by={};for(const r of base)for(const c of r.countries)(by[c]=by[c]||[]).push(r);
   const top=Object.entries(by).sort((a,b)=>b[1].length-a[1].length).slice(0,12);
   $("rt-cty-title").textContent="Most mentioned countries";$("rt-cty-sub").textContent="All regions";
   wrap.innerHTML=top.map(([c,l])=>card(c,l)).join("")||'<p class="rt-empty">No country-specific records in this period.</p>';bindCards();return;}
  wrap.innerHTML="";return;}
 const R=REGION_INDEX[state.region];$("rt-cty-title").textContent=R.icon+" "+R.name;
 const base=filtered("country").filter(r=>regionsOf(r).includes(state.region));const by={};
 for(const r of base)for(const c of r.countries)if(C2R[c]===state.region)(by[c]=by[c]||[]).push(r);
 const list=Object.entries(by).sort((a,b)=>b[1].length-a[1].length);
 $("rt-cty-sub").textContent=list.length+" countries with records";
 wrap.innerHTML=list.map(([c,l])=>card(c,l)).join("")||'<p class="rt-empty">No records for this region in the selected period.</p>';bindCards();
}
function card(c,l){
 const inc=l.filter(r=>r.type==="incident").length,vul=l.filter(r=>r.type==="vuln").length;
 const tc={};l.forEach(r=>(r.topics||[]).forEach(t=>{t=String(t).toLowerCase();if(t)tc[t]=(tc[t]||0)+1}));
 const top=Object.entries(tc).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([t])=>'<span>'+E(t)+'</span>').join("");
 return '<button type="button" class="rt-country'+(state.country===c?" on":"")+'" data-c="'+E(c)+'" aria-pressed="'+(state.country===c)+'"><b>'+E(c)+'</b><strong>'+l.length+'</strong><small>'+inc+(inc===1?' incident · ':' incidents · ')+vul+(vul===1?' advisory':' advisories')+'</small>'+bars(l)+'<div class="rt-tags">'+top+'</div></button>';
}
function bindCards(){$("rt-countries").querySelectorAll("button").forEach(b=>b.onclick=()=>{const c=b.dataset.c;if(!state.region)state.region=C2R[c];state.country=state.country===c?"":c;state.shown=40;render();});}

function renderFeed(){
 const list=filtered().sort((a,b)=>b.date.localeCompare(a.date)||(a.type==="incident"?-1:1));
 const label=state.country||(state.region?REGION_INDEX[state.region].name:"All regions");
 $("rt-feed-title").textContent=label;$("rt-feed-count").textContent=list.length+" records";
 const tc={};list.forEach(r=>{tc[r.type]=(tc[r.type]||0)+1});
 $("rt-topics").innerHTML=Object.entries(TYPE_NAME).map(([k,n])=>'<span class="rt-chip t-'+k+'"><i></i>'+n+' <b>'+(tc[k]||0)+'</b></span>').join("");
 $("rt-feed").innerHTML=list.slice(0,state.shown).map(r=>'<article class="card rt-item"><div class="rt-meta"><span class="rt-type t-'+r.type+'">'+TYPE_NAME[r.type]+'</span>'+(r.tag?'<span class="rt-tag">'+E(r.tag)+'</span>':'')+(r.sev?'<span class="rt-sev">'+E(r.sev)+'</span>':'')+'<time>'+E(r.date)+'</time></div><h3>'+E(r.title)+'</h3>'+(r.summary?'<p>'+E(r.summary)+'</p>':'')+'<div class="rt-foot"><span class="rt-flags">'+(r.countries.length?r.countries.map(c=>'<button type="button" data-c="'+E(c)+'">'+E(c)+'</button>').join(""):'<em>Global</em>')+'</span><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.source||"Source")+' ↗</a></div></article>').join("")||'<p class="rt-empty">Nothing matches these filters.</p>';
 $("rt-feed").querySelectorAll(".rt-flags button").forEach(b=>b.onclick=()=>{state.country=b.dataset.c;state.region=C2R[b.dataset.c];state.shown=40;render();window.scrollTo({top:$("rt-cty-h").offsetTop-90,behavior:"smooth"});});
 $("rt-more").hidden=list.length<=state.shown;
}
function render(){shadeMap();renderTimeline();renderRegions();renderCountries();renderFeed();
 try{const p=new URLSearchParams();if(state.region)p.set("region",state.region);if(state.country)p.set("country",state.country);history.replaceState(null,"",p.toString()?"#"+p.toString():location.pathname);}catch{}}

function csv(){
 const rows=[["Date","Type","Countries","Regions","Title","Summary","Source","URL"],...filtered().map(r=>[r.date,TYPE_NAME[r.type],r.countries.join("; ")||"Global",regionsOf(r).map(k=>REGION_INDEX[k].name).join("; "),r.title,r.summary,r.source,r.url])];
 const t=rows.map(r=>r.map(v=>'"'+String(v==null?"":v).replace(/"/g,'""')+'"').join(",")).join("\r\n");
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+t],{type:"text/csv"}));a.download="regional-threats.csv";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}


/* ---------- live threat map ---------- */
const SVGNS="http://www.w3.org/2000/svg";let WORLD=null,pulseTimer=null,pulseIdx=0,newest=[];
const ALIAS={"European Union":"Germany"};
function svgEl(t,a){const e=document.createElementNS(SVGNS,t);for(const k in a)e.setAttribute(k,a[k]);return e}
function drawMap(){
 const svg=$("rt-map");if(!WORLD||!svg)return;svg.setAttribute("viewBox","0 0 "+WORLD.w+" "+WORLD.h);svg.innerHTML="";
 const defs=svgEl("defs",{});defs.innerHTML='<linearGradient id="rtscan" x1="0" x2="1"><stop offset="0" stop-color="#38e1c6" stop-opacity="0"/><stop offset=".5" stop-color="#38e1c6" stop-opacity=".35"/><stop offset="1" stop-color="#38e1c6" stop-opacity="0"/></linearGradient><linearGradient id="rtarc" x1="0" x2="1"><stop offset="0" stop-color="#38e1c6"/><stop offset="1" stop-color="#ff5a5f"/></linearGradient>';svg.appendChild(defs);
 svg.appendChild(svgEl("path",{d:WORLD.sphere,class:"sphere"}));
 const g=svgEl("g",{id:"rt-countries-g"});
 for(const c of WORLD.countries){const p=svgEl("path",{d:c.d,class:"c","data-n":c.n});p.appendChild(svgEl("title",{})).textContent=c.n;g.appendChild(p)}
 svg.appendChild(g);svg.appendChild(svgEl("rect",{x:0,y:0,width:140,height:WORLD.h,class:"scan"}));
 svg.appendChild(svgEl("g",{id:"rt-pings"}));svg.appendChild(svgEl("g",{id:"rt-arcs"}));svg.appendChild(svgEl("g",{id:"rt-pulses"}));
 g.addEventListener("click",e=>{const n=e.target.getAttribute&&e.target.getAttribute("data-n");if(n&&C2R[n]){state.region=C2R[n];state.country=n;state.shown=40;render();$("rt-cty-h").scrollIntoView({behavior:"smooth"});}});
 g.addEventListener("mousemove",e=>{const n=e.target.getAttribute&&e.target.getAttribute("data-n");if(!n)return hidePop();const k=(mapCounts[n]||[]);showPop(e,n,k.length?k.length+" record"+(k.length>1?"s":"")+" · newest: "+k[0].title:"No records in this period")});
 g.addEventListener("mouseleave",hidePop);
}
let mapCounts={};
function shadeMap(){
 if(!WORLD)return;const base=filtered("region");mapCounts={};
 for(const r of base)for(const c of r.countries){const k=ALIAS[c]&&!WORLD.centroids[c]?ALIAS[c]:c;(mapCounts[k]=mapCounts[k]||[]).push(r)}
 for(const k in mapCounts)mapCounts[k].sort((a,b)=>b.date.localeCompare(a.date));
 const max=Math.max(1,...Object.values(mapCounts).map(l=>l.length));
 document.querySelectorAll("#rt-countries-g .c").forEach(p=>{const n=p.getAttribute("data-n"),v=(mapCounts[n]||[]).length;p.setAttribute("class","c"+(v?" l"+(v/max>.5?3:v/max>.15?2:1):"")+(state.country===n?" sel":""))});
 const pings=$("rt-pings");if(pings){pings.innerHTML="";for(const n in mapCounts){const c=WORLD.centroids[n];if(c)pings.appendChild(svgEl("circle",{cx:c[0],cy:c[1],r:1.8,class:"ping"}))}}
 newest=base.filter(r=>r.type==="incident"||(r.type==="vuln"&&/exploit|kev|zero/i.test(r.title+" "+r.tag))).sort((a,b)=>b.date.localeCompare(a.date)).slice(0,15);
 if(!newest.length)newest=base.slice().sort((a,b)=>b.date.localeCompare(a.date)).slice(0,15);
 $("rt-ticker").innerHTML=newest.map((r,i)=>'<li data-i="'+i+'"><small><em>'+(r.type==="incident"?"Attack":"Exploited")+'</em><span>'+E(r.date)+'</span><span>'+E(r.countries.join(", ")||"Global")+'</span></small><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.title)+'</a></li>').join("")||'<li>No attacks in this period.</li>';
 if(typeof globeSync==="function")globeSync();
 pulseIdx=0;clearInterval(pulseTimer);pulse();pulseTimer=setInterval(pulse,2600);
}
function pulse(){
 if(!newest.length||!WORLD||document.hidden)return;const r=newest[pulseIdx%newest.length];pulseIdx++;
 document.querySelectorAll("#rt-ticker li").forEach(li=>li.classList.toggle("now",+li.dataset.i===(pulseIdx-1)%newest.length));
 if(typeof view3d!=="undefined"&&view3d){globeEvent(r)}else linesFor(r);document.querySelectorAll(".rt-tl-dot.now").forEach(d=>d.classList.remove("now"));const td=dotFor.get(r);if(td){td.classList.remove("now");void td.offsetWidth;td.classList.add("now")}
 const g=$("rt-pulses");if(!g)return;
 const spots=(r.countries.length?r.countries:["__global"]).map(c=>WORLD.centroids[c]||WORLD.centroids[ALIAS[c]]||(c==="__global"?[WORLD.w/2,WORLD.h*0.12]:null)).filter(Boolean);
 for(const c of spots){const ring=svgEl("circle",{cx:c[0],cy:c[1],r:2,class:"pulse"}),ring2=svgEl("circle",{cx:c[0],cy:c[1],r:2,class:"pulse",style:"animation-delay:.5s"}),core=svgEl("circle",{cx:c[0],cy:c[1],r:3.2,class:"core"});g.append(ring,ring2,core);setTimeout(()=>{ring.remove();ring2.remove();core.remove()},3200)}
 const c=(typeof view3d!=="undefined"&&view3d)?null:spots[0];if(c){const svg=$("rt-map"),b=svg.getBoundingClientRect(),wb=svg.parentElement.getBoundingClientRect();const x=b.left-wb.left+c[0]/WORLD.w*b.width,y=b.top-wb.top+c[1]/WORLD.h*b.height;const pop=$("rt-pop");pop.innerHTML="<b>"+E(r.countries.join(", ")||"Global")+" · "+E(r.date)+"</b>"+E(r.title);pop.style.left=Math.max(130,Math.min(wb.width-130,x))+"px";pop.style.top=Math.max(70,y)+"px";pop.hidden=false;pop.dataset.auto="1"}
}
function showPop(e,n,t){const pop=$("rt-pop"),wb=$("rt-map").parentElement.getBoundingClientRect();pop.innerHTML="<b>"+E(n)+"</b>"+E(t);pop.style.left=Math.max(130,Math.min(wb.width-130,e.clientX-wb.left))+"px";pop.style.top=Math.max(70,e.clientY-wb.top)+"px";pop.hidden=false;pop.dataset.auto=""}
function hidePop(){const p=$("rt-pop");if(p&&!p.dataset.auto)p.hidden=true}

/* ---------- attack lines, clock, timeline, full screen ---------- */
let showLines=true,prevSpot=null,tlDays=7,nextRefresh=Date.now()+300000;const dotFor=new Map();
const ACTOR=[[/russia|russian|apt28|apt29|sandworm|fancy bear|cozy bear|gru\b/i,"Russia"],[/china-nexus|chinese state|prc-nexus|\bprc\b|volt typhoon|salt typhoon|apt41|apt40|chinese hackers/i,"China"],[/north korea|dprk|lazarus|kimsuky|andariel/i,"North Korea"],[/iranian|iran-linked|muddywater|apt35|charming kitten|apt33/i,"Iran"]];
function actorOf(r){const t=r.title+" "+r.summary;for(const [rx,c] of ACTOR)if(rx.test(t)&&!r.countries.every(x=>x===c))return c;return ""}
function spotOf(c){return WORLD.centroids[c]||WORLD.centroids[ALIAS[c]]||null}
function drawArc(a,b,cls,label){
 const g=$("rt-arcs");if(!g||!a||!b)return;const dx=b[0]-a[0],dy=b[1]-a[1],dist=Math.hypot(dx,dy);if(dist<4)return;
 const mx=(a[0]+b[0])/2,my=(a[1]+b[1])/2-Math.min(140,dist*.35);
 const d="M"+a[0]+","+a[1]+" Q"+mx+","+my+" "+b[0]+","+b[1];
 const path=svgEl("path",{d,class:"arc "+(cls||"")}),head=svgEl("circle",{r:2.4,class:"arc-head"});g.append(path,head);
 const L=path.getTotalLength();path.style.strokeDasharray=cls==="attr"?"4 3":L+" "+L;if(cls!=="attr")path.style.strokeDashoffset=L;
 const t0=performance.now(),dur=1300;
 (function step(t){const k=Math.min(1,(t-t0)/dur),e=1-Math.pow(1-k,3);if(cls!=="attr")path.style.strokeDashoffset=L*(1-e);const pt=path.getPointAtLength(L*e);head.setAttribute("cx",pt.x);head.setAttribute("cy",pt.y);if(k<1)requestAnimationFrame(step);else{head.remove();
   if(label){const tx=svgEl("text",{x:b[0]+6,y:b[1]-6,class:"arc-lbl"});tx.textContent=label;g.appendChild(tx);setTimeout(()=>tx.remove(),2200)}
   setTimeout(()=>{path.setAttribute("class","trail");},1600);setTimeout(()=>path.remove(),12000)}})(t0);
}
function linesFor(r){
 if(!showLines||!WORLD)return;const tgt=(r.countries.map(spotOf).filter(Boolean)[0])||[WORLD.w/2,WORLD.h*0.12];
 if(prevSpot)drawArc(prevSpot,tgt,"",r.date);
 const act=actorOf(r);if(act){const src=spotOf(act);if(src)drawArc(src,tgt,"attr","Attributed: "+act)}
 prevSpot=tgt;
}
function tick(){
 const n=new Date(),f=o=>n.toLocaleTimeString("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",...o});
 let riy;try{riy=f({timeZone:"Asia/Riyadh"})}catch{riy=f({})}
 const left=Math.max(0,nextRefresh-Date.now()),m=Math.floor(left/60000),sec=Math.floor(left%60000/1000);
 $("rt-clock").textContent="Riyadh "+riy+" · UTC "+f({timeZone:"UTC"})+" · refresh "+m+":"+String(sec).padStart(2,"0");
}
setInterval(tick,1000);
function renderTimeline(){
 const box=$("rt-tl-dots"),axis=$("rt-tl-axis");if(!box)return;dotFor.clear();
 const base=filtered("region");const latest=all.reduce((x,r)=>r.date>x?r.date:x,"0000-00-00");
 const end=Date.parse(latest+"T23:59:59Z"),start=end-tlDays*864e5,span=end-start;
 const items=base.filter(r=>{const t=Date.parse(r.date+"T12:00:00Z");return t>=start&&t<=end&&(r.type!=="vuln"||/exploit|kev|zero/i.test(r.title+" "+r.tag))});
 const byDay={};items.forEach(r=>(byDay[r.date]=byDay[r.date]||[]).push(r));
 const lane={incident:22,vuln:46,research:66,policy:66};const C={incident:"#e5484d",vuln:"#f5a524",research:"#4f8cff",policy:"#8e6bf2"};
 box.innerHTML="";
 for(const [day,list] of Object.entries(byDay)){const d0=Date.parse(day+"T00:00:00Z");list.forEach((r,i)=>{const t=d0+(i+1)/(list.length+1)*864e5;const x=(t-start)/span*100;
   const el=document.createElement("button");el.type="button";el.className="rt-tl-dot";el.style.left=Math.min(99.4,Math.max(.6,x))+"%";el.style.top=lane[r.type]+"%";el.style.setProperty("--c",C[r.type]);el.setAttribute("aria-label",r.date+": "+r.title);
   el.onmouseenter=()=>tlTip(el,r);el.onmouseleave=()=>{const t=document.querySelector(".rt-tl-tip");if(t)t.remove()};el.onfocus=el.onmouseenter;el.onblur=el.onmouseleave;
   el.onclick=()=>window.open(r.url,"_blank","noopener");box.appendChild(el);dotFor.set(r,el)})}
 const ticks=tlDays<=2?[0,6,12,18,24,30,36,42,48].map(h=>[h/48,(h%24===0?new Date(start+h*36e5).toISOString().slice(5,10):String(h%24).padStart(2,"0")+":00")]):Array.from({length:tlDays<=7?tlDays+1:7},(_, i)=>{const k=i/((tlDays<=7?tlDays+1:7)-1);return[k,new Date(start+k*span).toISOString().slice(5,10)]});
 axis.innerHTML=ticks.map(([k,l])=>'<span style="left:'+(k*100).toFixed(2)+'%">'+l+'</span>').join("");
 if(!items.length)box.innerHTML='<p class="rt-empty" style="padding-top:28px">No attacks in this window.</p>';
}
function tlTip(el,r){const old=document.querySelector(".rt-tl-tip");if(old)old.remove();const t=document.createElement("div");t.className="rt-tl-tip";t.innerHTML="<b>"+E(r.date)+" · "+E(r.countries.join(", ")||"Global")+"</b><br>"+E(r.title);const wrap=$("rt-timeline");t.style.left=el.style.left;t.style.top=el.style.top;wrap.appendChild(t)}
document.querySelectorAll(".rt-tl-range button").forEach(b=>b.onclick=()=>{document.querySelectorAll(".rt-tl-range button").forEach(x=>x.classList.toggle("on",x===b));tlDays=+b.dataset.d;renderTimeline()});
$("rt-lines").onclick=()=>{showLines=!showLines;$("rt-lines").setAttribute("aria-pressed",showLines);if(!showLines){const g=$("rt-arcs");if(g)g.innerHTML="";prevSpot=null}};
const live=document.querySelector(".rt-live");
function fsOn(){return document.fullscreenElement===live||live.classList.contains("rt-max")}
function fsLabel(){const on=fsOn();$("rt-fs").textContent=on?"✕ Exit full screen":"⛶ Full screen";$("rt-fs").setAttribute("aria-pressed",on)}
$("rt-fs").onclick=()=>{
 if(fsOn()){if(document.fullscreenElement)document.exitFullscreen();live.classList.remove("rt-max");document.body.classList.remove("rt-lock");fsLabel();return}
 if(live.requestFullscreen){live.requestFullscreen().catch(()=>{live.classList.add("rt-max");document.body.classList.add("rt-lock");fsLabel()})}else{live.classList.add("rt-max");document.body.classList.add("rt-lock")}
 fsLabel();
};
document.addEventListener("fullscreenchange",fsLabel);
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&live.classList.contains("rt-max")){live.classList.remove("rt-max");document.body.classList.remove("rt-lock");fsLabel()}});

/* ---------- 3D globe glue ---------- */
let view3d=true,globeReady=false,prevLL=null;
function llOf(c){return window.RTGlobe&&(RTGlobe.centroid(c)||RTGlobe.centroid(ALIAS[c]))}
function setView(is3d){view3d=is3d;$("rt-globe").hidden=!is3d;$("rt-zoom").hidden=!is3d;$("rt-map").hidden=is3d;
 $("rt-v3d").classList.toggle("on",is3d);$("rt-v2d").classList.toggle("on",!is3d);$("rt-v3d").setAttribute("aria-pressed",is3d);$("rt-v2d").setAttribute("aria-pressed",!is3d);
 if(window.RTGlobe){is3d?RTGlobe.start():RTGlobe.stop()}const p=$("rt-pop");if(p){p.hidden=true;p.dataset.auto=""}
 try{localStorage.setItem("rt-view",is3d?"3d":"2d")}catch{}}
$("rt-v3d").onclick=()=>setView(true);$("rt-v2d").onclick=()=>setView(false);
$("rt-zoom").querySelectorAll("button").forEach(b=>b.onclick=()=>window.RTGlobe&&RTGlobe.zoom(+b.dataset.z));
(async()=>{if(!window.RTGlobe){setView(false);return}
 await RTGlobe.init($("rt-globe"),{onPick:(n,x,y)=>globeInfo(n,x,y),onHover:(n,x,y)=>{const pop=$("rt-pop");if(!n){pop.hidden=true;return}const l=mapCounts[n]||mapCounts[n==="Germany"?"European Union":""]||[];pop.innerHTML="<b>"+E(n)+"</b>"+(l.length?l.length+" record"+(l.length>1?"s":"")+" · newest: "+E(l[0].title):"No records in this period")+"<br><small>Click for details</small>";pop.style.left=Math.max(130,Math.min($("rt-globe").clientWidth-130,x))+"px";pop.style.top=Math.max(70,y)+"px";pop.dataset.auto="";pop.hidden=false}});
 globeReady=true;let pref="3d";try{pref=localStorage.getItem("rt-view")||"3d"}catch{}setView(pref!=="2d");globeSync();})();

function globeInfo(n,x,y){
 const box=$("rt-ginfo");const l=(mapCounts[n]||[]);const inc=l.filter(r=>r.type==="incident").length,vul=l.filter(r=>r.type==="vuln").length;
 if(window.RTGlobe)RTGlobe.select(n);
 box.innerHTML='<button type="button" class="rt-gx" aria-label="Close">✕</button><b>'+E(n)+'</b><div class="rt-gstats"><span><strong>'+l.length+'</strong>records</span><span><strong>'+inc+'</strong>attacks</span><span><strong>'+vul+'</strong>advisories</span></div>'+(l.length?'<ol>'+l.slice(0,4).map(r=>'<li><small>'+E(r.date)+' · '+E(TYPE_NAME[r.type])+'</small><a href="'+E(r.url)+'" target="_blank" rel="noopener noreferrer">'+E(r.title)+'</a></li>').join("")+'</ol>':'<p>No records in this period.</p>')+(C2R[n]?'<button type="button" class="rt-gfilter">Show all for '+E(n)+' ↓</button>':'');
 box.hidden=false;box.querySelector(".rt-gx").onclick=()=>{box.hidden=true;if(window.RTGlobe)RTGlobe.select(state.country)};
 const f=box.querySelector(".rt-gfilter");if(f)f.onclick=()=>{state.region=C2R[n];state.country=n;state.shown=40;render();box.hidden=true;$("rt-cty-h").scrollIntoView({behavior:"smooth"})};
}
function globeSync(){if(!globeReady)return;const c={};for(const k in mapCounts)c[k]=mapCounts[k].length;
 if(c["European Union"]){c["Germany"]=(c["Germany"]||0)+c["European Union"];delete c["European Union"]}RTGlobe.setData(c,state.country)}
function globeEvent(r){if(!globeReady||!view3d)return;const tgt=r.countries.map(llOf).find(Boolean)||null;
 const act=typeof actorOf==="function"?actorOf(r):"";const label=(r.countries.join(", ")||"Global")+" · "+r.title;
 RTGlobe.event(tgt||[20,30],label,showLines?prevLL:null,showLines&&act?llOf(act):null);prevLL=tgt||prevLL}

async function getJSON(p){try{const r=await fetch(p,{cache:"no-store"});return r.ok?r.json():null}catch{return null}}
async function loadAll(first){
 const [b,w,h,m]=await Promise.all([getJSON("briefs.json"),getJSON("daily-source-watch.json"),getJSON("intelligence-history.json"),first?getJSON("assets/world-map.json"):Promise.resolve(null)]);
 if(m){WORLD=m;drawMap();}
 const map=new Map();if(b)fromBriefs(b,map);if(w)fromWatch(w,map);if(h)fromHistory(h,map);
 if(map.size)all=[...map.values()];
 const latest=all.reduce((x,r)=>r.date>x?r.date:x,"");
 $("rt-status").textContent=all.length?all.length+" records · latest "+latest+" · "+new Set(all.flatMap(r=>r.countries)).size+" countries named":"Could not load intelligence data.";
 const t=new Date();$("rt-live-upd").textContent="Live · updated "+t.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})+" · latest report "+latest;
 if(first){try{const p=new URLSearchParams(location.hash.slice(1));const rg=p.get("region"),c=p.get("country");if(rg&&REGION_INDEX[rg])state.region=rg;if(c&&C2R[c]){state.country=c;state.region=C2R[c];}}catch{}}
 render();
}
loadAll(true);
setInterval(()=>{if(!document.hidden){nextRefresh=Date.now()+300000;loadAll(false)}},300000);
["rt-period","rt-type"].forEach(id=>$(id).addEventListener("change",()=>{state.shown=40;render()}));
let qt;$("rt-q").addEventListener("input",()=>{clearTimeout(qt);qt=setTimeout(()=>{state.shown=40;render()},200)});
$("rt-reset").onclick=()=>{$("rt-period").value="30";$("rt-type").value="";$("rt-q").value="";state={region:"",country:"",shown:40};render();};
$("rt-more").onclick=()=>{state.shown+=40;renderFeed()};
$("rt-csv").onclick=csv;
})();
