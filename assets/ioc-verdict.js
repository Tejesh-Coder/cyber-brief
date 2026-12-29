/* Shared, DOM-free offline reputation/verdict for indicators. No network enrichment:
   verdicts use built-in heuristics plus the site's own KEV / vulnerability ledger.
   window.IOCVerdict.ready() loads site intel; .assess(v,type) returns {verdict,tags}; .pivots(v,type). */
(()=>{"use strict";
const CLOUD=/amazon|aws|google|microsoft|azure|cloudflare|digitalocean|ovh|hetzner|linode|akamai|vultr|oracle|alibaba|tencent|choopa|contabo|leaseweb|scaleway|fastly|m247|datacamp|ionos|godaddy|hostinger|namecheap/i;
const BRANDS=["microsoft","office365","outlook","onedrive","sharepoint","paypal","google","gmail","apple","icloud","amazon","netflix","facebook","instagram","whatsapp","linkedin","dhl","fedex","ups","docusign","adobe","dropbox","binance","coinbase","metamask","alrajhi","alinma","snb","riyadbank","stc","absher","tawakkalna","aramco","emirates","etisalat"];
const PHISH_WORDS=/login|log-in|signin|sign-in|verify|verification|secure|update|account|support|billing|invoice|wallet|recover|unlock|confirm|webscr|auth|password|reset/i;
const RISKY_TLD=new Set(["zip","mov","top","xyz","click","link","icu","buzz","rest","cfd","sbs","lol","quest","country","work","gq","tk","ml","cf","ga"]);
const FREE_MAIL=new Set(["gmail.com","outlook.com","hotmail.com","live.com","yahoo.com","proton.me","protonmail.com","icloud.com","aol.com","gmx.com","mail.com","yandex.ru","zoho.com"]);
const KNOWN_HASH={"44d88612fea8a8f36de82e1278abb02f":"EICAR test file","3395856ce81f2b7382dee72602f798b642f14140":"EICAR test file","275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":"EICAR test file"};
const RESOLVERS=new Set(["8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220","64.6.64.6"]);
const unleet=x=>x.replace(/0/g,"o").replace(/1/g,"l").replace(/3/g,"e").replace(/4/g,"a").replace(/5/g,"s").replace(/7/g,"t").replace(/rn/g,"m").replace(/vv/g,"w");
const PRIV=/^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;
const typ=t=>["md5","sha1","sha256"].includes(t)?"hash":(t==="ipv4"||t==="ipv6")?"ip":t;
let intel=null;
async function getJSON(p){try{const r=await fetch(p,{cache:"no-store"});return r.ok?r.json():null}catch{return null}}
async function ready(){
 if(intel)return intel;intel={kev:new Set(),ledger:new Map()};
 const b=await getJSON("briefs.json");(Array.isArray(b)?b:[]).forEach(e=>(e.vulns||[]).forEach(v=>String(v.cve||"").split(/[,\s]+/).forEach(c=>{if(/^CVE-/i.test(c))intel.ledger.set(c.toUpperCase(),v.status)})));
 const h=await getJSON("intelligence-history.json");(h?.records||[]).forEach(r=>{if(r.kind==="kev")(r.cves||[]).forEach(c=>intel.kev.add(String(c).toUpperCase()))});
 return intel;
}
function domainTags(host){
 const t=[];host=host.toLowerCase();const labels=host.split("."),tld=labels[labels.length-1],sld=labels.slice(-2).join(".");
 const flat=unleet(host.replace(/[-.]/g,""));const brand=BRANDS.find(b=>flat.includes(b));
 if(brand&&!host.split(/[.-]/).includes(brand)&&!new RegExp("(^|\\.)"+brand+"\\.(com|net|org|sa|ae|co)$").test(host))t.push(["Brand look-alike: "+brand,"bad"]);
 else if(brand&&PHISH_WORDS.test(host))t.push(["Brand + login words","bad"]);
 if(PHISH_WORDS.test(host))t.push(["Phishing keywords","warn"]);
 if(RISKY_TLD.has(tld))t.push(["High-abuse TLD (."+tld+")","warn"]);
 if((host.match(/-/g)||[]).length>=3||labels.length>=5)t.push(["Unusual structure","warn"]);
 if(FREE_MAIL.has(sld))t.push(["Free email provider","info"]);
 return t;
}
function assess(v,type){
 v=String(v||"").trim();const g=typ(type),t=[];
 if(g==="ip"){
  if(PRIV.test(v))return{verdict:["Internal / reserved","info"],tags:[["Private / reserved","info"]]};
  if(RESOLVERS.has(v))return{verdict:["Likely benign","ok"],tags:[["Public DNS resolver","ok"]]};
  return{verdict:["Run full check","muted"],tags:[["Needs live lookup (geo, ports, C2)","muted"]]};
 }
 if(g==="domain")t.push(...domainTags(v));
 if(g==="url"){try{const u=new URL(/^[a-z]+:\/\//i.test(v)?v:"http://"+v);if(/^\d+(\.\d+){3}$/.test(u.hostname))t.push(["IP-based URL","warn"]);t.push(...domainTags(u.hostname).filter(x=>!/Free email/.test(x[0])));if(/\.(exe|scr|js|vbs|hta|iso|img|zip|rar|msi|lnk|ps1)(\?|$)/i.test(u.pathname))t.push(["Downloads an executable/archive","warn"]);if(u.username)t.push(["Credentials in URL","bad"])}catch{}}
 if(g==="email")t.push(...domainTags((v.split("@")[1]||"")));
 if(g==="hash"){if(KNOWN_HASH[v.toLowerCase()])return{verdict:["Harmless test file","ok"],tags:[[KNOWN_HASH[v.toLowerCase()]+" (antivirus test)","info"]]};return{verdict:["Check with pivots","muted"],tags:[["No static reputation; use pivot links","muted"]]}}
 if(g==="cve"){const c=v.toUpperCase();if(intel?.kev.has(c))return{verdict:["Known exploited (KEV)","bad"],tags:[["In CISA KEV","bad"]]};const st=intel?.ledger.get(c);if(st)return{verdict:["zero-day","exploited"].includes(st)?["Exploited","bad"]:["Tracked","warn"],tags:[["In site ledger: "+st,["zero-day","exploited"].includes(st)?"bad":"warn"]]};return{verdict:["Check NVD / KEV","muted"],tags:[["Not in KEV or site ledger","info"]]}}
 const seen=new Set(),tags=t.filter(([l])=>!seen.has(l)&&seen.add(l));
 const bad=tags.some(x=>x[1]==="bad"),warn=tags.some(x=>x[1]==="warn");
 let verdict=bad?["Suspicious","bad"]:warn?["Review","warn"]:tags.length?["Low risk","info"]:["No static flags","muted"];
 return{verdict,tags};
}
function pivots(v,type){
 const e=encodeURIComponent(v),L=(h,t)=>`<a href="${h}" target="_blank" rel="noopener noreferrer">${t}</a>`,g=typ(type);
 if(g==="ip")return [L(`https://www.virustotal.com/gui/ip-address/${e}`,"VT"),L(`https://www.abuseipdb.com/check/${e}`,"AbuseIPDB"),L(`https://viz.greynoise.io/ip/${e}`,"GreyNoise"),L(`https://www.shodan.io/host/${e}`,"Shodan")].join(" ");
 if(g==="domain")return [L(`https://www.virustotal.com/gui/domain/${e}`,"VT"),L(`https://urlscan.io/search/#domain:${e}`,"urlscan"),L(`https://otx.alienvault.com/indicator/domain/${e}`,"OTX")].join(" ");
 if(g==="url")return [L(`https://www.virustotal.com/gui/search/${e}`,"VT"),L(`https://urlhaus.abuse.ch/browse.php?search=${e}`,"URLhaus")].join(" ");
 if(g==="hash")return [L(`https://www.virustotal.com/gui/file/${e}`,"VT"),L(`https://bazaar.abuse.ch/browse.php?search=${type}%3A${e}`,"MalwareBazaar"),L(`https://www.hybrid-analysis.com/search?query=${e}`,"Hybrid")].join(" ");
 if(g==="cve")return [L(`https://nvd.nist.gov/vuln/detail/${e}`,"NVD"),L(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${e}`,"KEV"),L(`https://x.com/search?q=%22${e}%22&f=live`,"𝕏 posts")].join(" ");
 return "";
}
window.IOCVerdict={ready,assess,pivots};
})();
