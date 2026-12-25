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
function render(){renderRegions();renderCountries();renderFeed();
 try{const p=new URLSearchParams();if(state.region)p.set("region",state.region);if(state.country)p.set("country",state.country);history.replaceState(null,"",p.toString()?"#"+p.toString():location.pathname);}catch{}}

function csv(){
 const rows=[["Date","Type","Countries","Regions","Title","Summary","Source","URL"],...filtered().map(r=>[r.date,TYPE_NAME[r.type],r.countries.join("; ")||"Global",regionsOf(r).map(k=>REGION_INDEX[k].name).join("; "),r.title,r.summary,r.source,r.url])];
 const t=rows.map(r=>r.map(v=>'"'+String(v==null?"":v).replace(/"/g,'""')+'"').join(",")).join("\r\n");
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+t],{type:"text/csv"}));a.download="regional-threats.csv";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}

async function getJSON(p){try{const r=await fetch(p,{cache:"no-store"});return r.ok?r.json():null}catch{return null}}
(async function(){
 const [b,w,h]=await Promise.all([getJSON("briefs.json"),getJSON("daily-source-watch.json"),getJSON("intelligence-history.json")]);
 const map=new Map();if(b)fromBriefs(b,map);if(w)fromWatch(w,map);if(h)fromHistory(h,map);
 all=[...map.values()];
 const latest=all.reduce((m,r)=>r.date>m?r.date:m,"");
 $("rt-status").textContent=all.length?all.length+" records · latest "+latest+" · "+new Set(all.flatMap(r=>r.countries)).size+" countries named":"Could not load intelligence data.";
 try{const p=new URLSearchParams(location.hash.slice(1));const rg=p.get("region"),c=p.get("country");if(rg&&REGION_INDEX[rg])state.region=rg;if(c&&C2R[c]){state.country=c;state.region=C2R[c];}}catch{}
 render();
})();
["rt-period","rt-type"].forEach(id=>$(id).addEventListener("change",()=>{state.shown=40;render()}));
let qt;$("rt-q").addEventListener("input",()=>{clearTimeout(qt);qt=setTimeout(()=>{state.shown=40;render()},200)});
$("rt-reset").onclick=()=>{$("rt-period").value="30";$("rt-type").value="";$("rt-q").value="";state={region:"",country:"",shown:40};render();};
$("rt-more").onclick=()=>{state.shown+=40;renderFeed()};
$("rt-csv").onclick=csv;
})();
