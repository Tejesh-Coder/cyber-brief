/* Current CVEs for the Collected IOCs and IOC Lookup pages, read when the page opens:
   the daily brief's tracker, CISA's exploited list (last 90 days) and advisories in the live feed. */
(()=>{"use strict";
const RX=/CVE-\d{4}-\d{4,7}/g,day=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||""),https=u=>/^https:\/\//i.test(u||"")?u:"";
const get=async p=>{try{const r=await fetch(p,{cache:"no-store"});return r.ok?await r.json():null}catch{return null}};
const STATUS={"zero-day":"exploited, zero-day","exploited":"exploited","suspected":"exploitation suspected","poc":"public exploit","not-exploited":"no known exploitation"};
window.liveCVEs=async()=>{
 const [briefs,kev,watch]=await Promise.all([get("briefs.json"),get("assets/vendor-attacks.json"),get("daily-source-watch.json")]);
 const out=new Map(),since=new Date(Date.now()-90*864e5).toISOString().slice(0,10);
 const put=(id,e)=>{const k=id.toUpperCase(),o=out.get(k);if(!o)out.set(k,{v:k,type:"cve",x:false,...e});else{if(e.date>o.date)o.date=e.date;if(e.kev)o.kev=true}};
 const latest=(Array.isArray(briefs)?briefs:[]).find(b=>Array.isArray(b.vulns)&&b.vulns.length);
 for(const v of latest?.vulns||[])for(const id of String(v.cve||"").match(RX)||[])if(day(v.seen))put(id,{malware:String(v.product||"").slice(0,90)+(STATUS[v.status]?" ("+STATUS[v.status]+")":""),source:"Daily brief",url:https(v.url),date:v.seen,kev:/KEV/i.test(v.kev||"")});
 for(const x of kev?.items||[])if(day(x.added)&&x.added>=since)for(const id of String(x.cve||"").match(RX)||[])put(id,{malware:(x.vendor+" "+x.product).slice(0,90)+" (exploited)",source:"CISA KEV",url:"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+id,date:x.added,kev:true});
 const names=new Map((watch?.sources||[]).map(s=>[s.id,s.name]));
 for(const r of watch?.records||[])if(day(r.date)&&r.date>=since)for(const id of new Set((r.cves||[]).join(" ").match(RX)||[]))put(id,{malware:String(r.title||"").replace(/ · Automatic, not reviewed$/,"").replace(/^CVE-\d{4}-\d+:?\s*/,"").slice(0,90),source:names.get(r.source)||r.source,url:https(r.url),date:r.date,kev:r.kind==="kev"});
 return [...out.values()];
};
/* Opens the newest posts on X that mention the CVE. Nothing is copied from X. */
window.xPosts=id=>'<a href="https://x.com/search?q='+encodeURIComponent('"'+id+'"')+'&f=live" target="_blank" rel="noopener noreferrer" title="Newest posts on X that mention '+id+'">𝕏 posts</a>';
})();
