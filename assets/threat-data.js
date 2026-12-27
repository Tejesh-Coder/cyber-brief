/* Shared threat data loader: turns the site's briefs, source watch and six-month history into records tagged with countries. */
(function(){
"use strict";
const safe=u=>/^https:\/\//i.test(u||"")?u:"#";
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


function countriesIn(text){
 /* A clock time given "in Riyadh" is for readers, not where the attack happened. */
 text=String(text||"").replace(/\b\d{1,2}:\d{2}\b[^.()]{0,30}\bRiyadh(?: time)?/gi," ").replace(/\bRiyadh time\b/gi," ");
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

const ACTOR=[[/russia|russian|apt28|apt29|sandworm|fancy bear|cozy bear|gru\b/i,"Russia"],[/china-nexus|chinese state|prc-nexus|\bprc\b|volt typhoon|salt typhoon|apt41|apt40|chinese hackers/i,"China"],[/north korea|dprk|lazarus|kimsuky|andariel/i,"North Korea"],[/iranian|iran-linked|muddywater|apt35|charming kitten|apt33/i,"Iran"]];
function actorOf(r){const t=r.title+" "+r.summary;for(const [rx,c] of ACTOR)if(rx.test(t)&&!r.countries.every(x=>x===c))return c;return ""}

const TYPE_NAME={incident:"Attack / incident",vuln:"Vulnerability / advisory",research:"Threat research",policy:"Policy"};
async function getJSON(p){try{const r=await fetch(p,{cache:"no-store"});return r.ok?r.json():null}catch{return null}}
async function load(){const [b,w,h]=await Promise.all([getJSON("briefs.json"),getJSON("daily-source-watch.json"),getJSON("intelligence-history.json")]);
 const map=new Map();if(b)fromBriefs(b,map);if(w)fromWatch(w,map);if(h)fromHistory(h,map);return [...map.values()];}
window.ThreatData={load,C2R,REGION_INDEX,TYPE_NAME,actorOf,isAttack:r=>r.type==="incident"||(r.type==="vuln"&&/exploit|kev|zero/i.test(r.title+" "+r.tag))};
})();
