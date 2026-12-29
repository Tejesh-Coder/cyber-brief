/* Current CVEs for the Collected IOCs and IOC Lookup pages, read when the page opens:
   the daily brief's tracker, CISA's exploited list (last 90 days) and advisories in the live feed, critical and high NVD records for
   security vendors (last 30 days), and Exploit-DB listings. */
(()=>{"use strict";
const RX=/CVE-\d{4}-\d{4,7}/g,day=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||""),https=u=>/^https:\/\//i.test(u||"")?u:"";
const get=async p=>{try{const r=await fetch(p,{cache:"no-store"});return r.ok?await r.json():null}catch{return null}};
const STATUS={"zero-day":"exploited, zero-day","exploited":"exploited","suspected":"exploitation suspected","poc":"public exploit","not-exploited":"no known exploitation"};
window.liveCVEs=async()=>{
 const [briefs,kev,watch,edb,vend,eu,epss]=await Promise.all([get("briefs.json"),get("assets/vendor-attacks.json"),get("daily-source-watch.json"),get("assets/exploit-db.json"),get("assets/vendor-direct.json"),get("assets/euvd.json"),get("assets/epss.json")]);
 const out=new Map(),since=new Date(Date.now()-90*864e5).toISOString().slice(0,10);
 const put=(id,e)=>{const k=id.toUpperCase(),o=out.get(k);if(!o)out.set(k,{v:k,type:"cve",x:false,...e});else{if(e.date>o.date)o.date=e.date;if(e.kev)o.kev=true}};
 const latest=(Array.isArray(briefs)?briefs:[]).find(b=>Array.isArray(b.vulns)&&b.vulns.length);
 for(const v of latest?.vulns||[])for(const id of String(v.cve||"").match(RX)||[])if(day(v.seen))put(id,{malware:String(v.product||"").slice(0,90)+(STATUS[v.status]?" ("+STATUS[v.status]+")":""),source:"Daily brief",url:https(v.url),date:v.seen,kev:/KEV/i.test(v.kev||"")});
 for(const x of kev?.items||[])if(day(x.added)&&x.added>=since)for(const id of String(x.cve||"").match(RX)||[])put(id,{malware:(x.vendor+" "+x.product).slice(0,90)+" (exploited)",source:"CISA KEV",url:"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+id,date:x.added,kev:true});
 for(const x of eu?.items||[])if(day(x.date)&&x.date>=since)for(const id of (x.cves||[]).join(" ").match(RX)||[]){put(id,{malware:(x.product||x.title||"").slice(0,90)+" (exploited)",source:"EUVD (ENISA)",url:https(x.url),date:x.date});out.get(id).eu=true}
 const scores=epss?.scores||{};
 window.epssChip=id=>{const s=scores[String(id).toUpperCase()];if(!Array.isArray(s))return"";const p=s[0]*100;return '<span title="EPSS by FIRST: estimated chance of exploitation in the next 30 days. Higher than '+Math.floor(s[1]*100)+'% of all CVEs.">EPSS '+(p<1?"under 1":p>99?"over 99":Math.round(p))+'%</span>'};
 const names=new Map((watch?.sources||[]).map(s=>[s.id,s.name]));
 for(const r of watch?.records||[])if(day(r.date)&&r.date>=since)for(const id of new Set((r.cves||[]).join(" ").match(RX)||[]))put(id,{malware:String(r.title||"").replace(/ · Automatic, not reviewed$/,"").replace(/^CVE-\d{4}-\d+:?\s*/,"").slice(0,90),source:names.get(r.source)||r.source,url:https(r.url),date:r.date,kev:r.kind==="kev"});
 const month=new Date(Date.now()-30*864e5).toISOString().slice(0,10);
 for(const r of vend?.items||[])if(String(r.src||"").startsWith("nvd:")&&day(r.date)&&r.date>=month&&/^(critical|high)$/.test(r.severity||""))for(const id of (r.cves||[]).join(" ").match(RX)||[])put(id,{malware:(r.vendor+": "+String(r.title||"")).slice(0,110)+" ("+r.severity+")",source:"NVD",url:"https://nvd.nist.gov/vuln/detail/"+id,date:r.date});
 /* A public exploit is a reason to patch sooner, not proof of attacks. */
 const exploits=new Map();
 for(const x of edb?.items||[]){const url=/^https:\/\/www\.exploit-db\.com\/exploits\/\d+$/.test(x.url||"")?x.url:"";if(!url||!day(x.date))continue;
  for(const id of (x.cves||[]).join(" ").match(RX)||[]){if(!exploits.has(id))exploits.set(id,url);if(x.date>=since)put(id,{malware:String(x.title||"").slice(0,90),source:"Exploit-DB",url,date:x.date})}}
 /* The brief also tracks public exploits that Exploit-DB does not list yet. */
 for(const v of latest?.vulns||[])if(v.status==="poc"&&https(v.url))for(const id of String(v.cve||"").match(RX)||[])if(!exploits.has(id))exploits.set(id,v.url);
 window.exploitFor=id=>exploits.get(String(id).toUpperCase())||"";
 return [...out.values()];
};
/* Opens the newest posts on X that mention the CVE. Nothing is copied from X. */
window.exploitLink=id=>{const u=window.exploitFor?.(id);return u?'<a href="'+u+'" target="_blank" rel="noopener noreferrer" title="A public exploit is reported. Not proof of attacks.">⚠ Public exploit</a>':""};
window.xPosts=id=>'<a href="https://x.com/search?q='+encodeURIComponent('"'+id+'"')+'&f=live" target="_blank" rel="noopener noreferrer" title="Newest posts on X that mention '+id+'">𝕏 posts</a>';
})();
