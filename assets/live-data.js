/* Live layer. Pages keep loading their usual files; this adds the hourly automatic data from the
   live-data branch on top. If that is slow or unavailable, pages show the published data unchanged. */
(()=>{
"use strict";
const BASE="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/",native=window.fetch.bind(window);
const withRecords=document.currentScript?.dataset.records==="yes",cache=new Map();
const live=name=>{
 const c=cache.get(name);if(c&&Date.now()-c.at<60000)return c.p;
 const a=new AbortController(),t=setTimeout(()=>a.abort(),7000);
 const p=native(BASE+name,{signal:a.signal,cache:"no-cache",credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>r.ok?r.json():null).catch(()=>null).finally(()=>clearTimeout(t));
 cache.set(name,{at:Date.now(),p});return p;
};
const day=x=>/^\d{4}-\d{2}-\d{2}$/.test(x||""),https=u=>{try{return new URL(u).protocol==="https:"}catch{return false}};
const key=u=>{try{const x=new URL(u);return x.hostname.replace(/^www\./,"")+x.pathname.replace(/\/$/,"")+x.search}catch{return u}};
const KINDS=new Set(["advisory","kev","vendor","news"]);
/* Sources that publish mainly in another language. Hidden unless the visitor asks for them. */
const OTHER=new Set(["thailand","germany","france","netherlands","sweden","norway","taiwan","spain","italy","korea","china","vietnam","indonesia","turkey","brazil","argentina","chile","colombia","morocco"]);
const foreign=r=>OTHER.has(r.source)||(r.title.match(/[\u0370-\u1fff\u3040-\ud7ff]/g)||[]).length>r.title.length*.3;
const allLangs=()=>{try{return localStorage.getItem("catdn-all-languages")==="1"}catch{return false}};
function mergeWatch(w,l){
 if(!w||!Array.isArray(w.records)||!Array.isArray(w.sources)||!w.latestScan||!Array.isArray(l?.records))return w;
 const src=new Map(w.sources.map(s=>[s.id,s])),ids=new Set(w.records.map(r=>r.id)),urls=new Set(w.records.filter(r=>r.kind!=="kev").map(r=>key(r.url)));
 const today=new Date(Date.now()+864e5).toISOString().slice(0,10),all=allLangs();let newest="",hidden=0;
 for(const r of l.records.slice(0,1500)){
  const s=src.get(r.source);
  if(!s||s.kind==="social"||!KINDS.has(r.kind)||!day(r.date)||r.date>today||!https(r.url)||typeof r.title!=="string"||typeof r.id!=="string"||ids.has(r.id))continue;
  if(r.kind!=="kev"&&urls.has(key(r.url)))continue;
  if(!all&&foreign(r)){hidden++;continue}
  ids.add(r.id);if(r.kind!=="kev")urls.add(key(r.url));
  w.records.push({...r,title:r.title+" · Automatic, not reviewed",cves:Array.isArray(r.cves)?r.cves:[],topics:Array.isArray(r.topics)?r.topics:[]});
  if(r.date>newest)newest=r.date;
 }
 w.otherLanguagesHidden=hidden;
 const at=new Date(l.generatedAt),fresh=Date.now()-at<26*36e5,read=(Array.isArray(l.read)?l.read:[]).filter(x=>src.has(x));
 if(fresh&&read.length){
  w.latestScan.checked=[...new Set([...(w.latestScan.checked||[]),...read])];
  const extra=w.latestScan.checked.filter(x=>!read.includes(x)&&src.has(x)&&src.get(x).kind!=="social"&&src.get(x).kind!=="directory").length;
  const failed=(Array.isArray(l.failed)?l.failed:[]).filter(x=>src.has(x)&&!w.latestScan.checked.includes(x));
  w.latestScan.unavailable=[...new Set([...(w.latestScan.unavailable||[]).filter(x=>!w.latestScan.checked.includes(x)),...failed])];w.latestScan.auto=read.length;w.latestScan.autoAt=l.generatedAt;
  w.latestScan.note=read.length+" sources were read automatically at "+at.toLocaleString([], {day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+(extra?", and "+extra+" more in the nightly review":"")+". "+(failed.length?failed.length+" could not be read because the site blocks automated readers, is offline or has no readable list. ":"")+"X accounts are not counted.";
 }
 if(day(w.latestScan.to)&&newest>w.latestScan.to)w.latestScan.to=newest;
 return w;
}
const json=o=>new Response(JSON.stringify(o),{status:200,headers:{"content-type":"application/json"}});
window.fetch=async(input,init)=>{
 let u;try{u=new URL(typeof input==="string"?input:input.url,location.href)}catch{return native(input,init)}
 const name=u.origin===location.origin?u.pathname.split("/").pop():"";
 if(name==="daily-source-watch.json"&&withRecords){
  const [r,l]=await Promise.all([native(input,init),live("live-feed.json")]);if(!r.ok||!l)return r;
  const copy=r.clone();try{return json(mergeWatch(await r.json(),l))}catch{return copy}
 }
 if(name==="x-iocs.json"||name==="exploit-db.json"||name==="epss.json"||name==="euvd.json"){
  /* These feeds live only on the live-data branch (no published copy in assets/),
     so go straight there and avoid a guaranteed 404 on the assets/ path. */
  const l=await live(name);
  if(Array.isArray(l?.items)&&l.items.length)return json(l);
  return native(input,init);
 }
 if(name==="globe-live.json"||name==="threat-domains.json"||name==="vendor-attacks.json"||name==="vendor-direct.json"||name==="ai-models.json"||name==="ai-discovered.json"){
  const list=name==="globe-live.json"?"points":name==="ai-models.json"?"models":"items",[r,l]=await Promise.all([native(input,init),live(name)]);
  if(!Array.isArray(l?.[list])||!l[list].length)return r;if(!r.ok)return json(l);
  const copy=r.clone();try{return String(l.updated||"")>=String((await r.json()).updated||"")?json(l):copy}catch{return copy}
 }
 return native(input,init);
};
})();
