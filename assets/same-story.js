/* Joins the same news story from several outlets into one entry, and drops repeats of one source's own headline.
   Careful by design: two stories join only when they share the names in them, not just words like "breach". */
(()=>{"use strict";
const COMMON=new Set("a an the and or of in on at to for from by with as is are was be it its into after before over under behind via than then that this these those new more most many no not without who what how why when which their his her your our has have had will can could may says said say saying tells warns warning confirms confirmed discloses disclosed discloses reveals reports reported report alleged claims urges urge asks ask adds added takes take taken pulls hits hit hitting targets targeting target used using use uses lets let allows allow makes make gives give gets get finds found shows show data breach breached breaches hack hacked hackers hacker attack attacks attackers attacker cyberattack cyberattacks cyber security incident flaw flaws bug bugs vulnerability vulnerabilities exploit exploited exploits exploiting malware ransomware phishing customers customer users user credentials credential rotate stolen stole steal theft leak leaked online offline service services system systems software company companies firm firms group groups campaign critical zero-day patch patches patched update updates fix fixes code tool tools ai million billion week weekly day days year years 2026 2027 cve us uk u.s".split(" "));
const words=t=>[...new Set(String(t||"").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[’']s\b/g,"").match(/[a-z0-9][a-z0-9.\-]*[a-z0-9]|[a-z0-9]/g)||[])];
const near=(a,b)=>Math.abs(Date.parse(a)-Date.parse(b))<=3*864e5,flat=t=>String(t||"").toLowerCase().replace(/ · automatic, not reviewed$/,"").replace(/[^a-z0-9]+/g,"");
/* get: item -> {title,date,source,news}. Returns the kept items in order; each has .also = the other outlets' items. */
window.groupStories=(list,get)=>{
 const M=list.map(r=>{const g=get(r);return {r,g,f:flat(g.title),w:words(g.title.replace(/ · Automatic, not reviewed$/,"")).filter(w=>!COMMON.has(w)&&(w.length>2||/\d/.test(w)))}}),df=new Map();
 for(const m of M)for(const w of m.w)df.set(w,(df.get(w)||0)+1);
 const idf=w=>Math.log((M.length+1)/df.get(w)),sum=A=>A.reduce((s,w)=>s+idf(w),0),out=[];
 for(const m of M){
  const same=out.find(o=>near(o.g.date,m.g.date)&&(o.g.source===m.g.source&&o.f===m.f||(o.g.news&&m.g.news&&(()=>{const s=m.w.filter(w=>o.w.includes(w));return s.length>=2&&sum(s)/Math.min(sum(m.w),sum(o.w))>=.5||s.length===1&&Math.min(m.w.length,o.w.length)===1&&df.get(s[0])<=6})())));
  if(!same){m.r.also=[];out.push(m)}else if(same.g.source!==m.g.source&&!same.r.also.some(x=>get(x).source===m.g.source))same.r.also.push(m.r);
 }
 return out.map(o=>o.r);
};
})();
