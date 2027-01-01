/* Bulk IOC lookup: extraction runs locally; enrichment calls free public sources from the visitor's browser. */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

/* ---------- theme toggle (shared key with the rest of the site) ---------- */
const setThemeBtn=()=>{const d=document.documentElement.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};
setThemeBtn();
$("theme").onclick=()=>{const r=document.documentElement,n=r.dataset.theme==="dark"?"light":"dark";r.dataset.theme=n;try{localStorage.setItem("site-theme",n)}catch{}setThemeBtn()};

/* ---------- extraction ---------- */
const LIMITS={ip:1000,domain:500,hash:500};
const MAXCH=5000000;
const LONG_TLD=new Set("com net org info biz name pro edu gov mil int aero coop museum mobi asia tel travel jobs cat xyz top online site club shop store tech cloud live app dev ai io page blog news link click space website icu buzz fun host press digital network agency email solutions services support center company group world today life media one zone global social tools systems software security cyber bank finance capital money tokyo moscow london berlin paris amazon google microsoft apple run work loan win bid date men party review stream download racing science accountant faith trade webcam cricket gdn kim ltd ink wiki design studio art photo pics gallery market sale deals best vip lol xxx porn sex rocks ninja guru expert legal law health care help hosting domains report".split(" "));
const FILE_EXT=new Set("exe dll sys bat cmd ps1 psm1 vbs log txt json xml csv tsv zip rar 7z gz tar png jpg jpeg gif bmp svg pdf doc docx xls xlsx ppt pptx html htm php asp aspx jsp cfg ini tmp dat bin py sh md yml yaml conf lnk msi iso img js css map so dylib jar class".split(" "));
function refang(t){
 return t.replace(/hxxp/gi,"http").replace(/\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}/gi,".").replace(/\[:\]/g,":").replace(/\[@\]|\(at\)|\[at\]/gi,"@").replace(/\[\/\]/g,"/");
}
const RE={
 url:/\bhttps?:\/\/[^\s"'<>`)\]]+/gi,
 email:/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}\b/gi,
 cidr:/\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/(?:3[0-2]|[12]?\d)\b/g,
 ipv4:/\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
 cidr6:/(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\/(?:12[0-8]|1[01]\d|\d{1,2})\b/gi,
 ipv6:/(?<![\w:.])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|(?:[0-9a-f]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![\w:.])/gi,
 sha256:/\b[a-f0-9]{64}\b/gi, sha1:/\b[a-f0-9]{40}\b/gi, md5:/\b[a-f0-9]{32}\b/gi,
 cve:/\bCVE-\d{4}-\d{4,7}\b/gi,
 domain:/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b/gi
};
const validV6=x=>{try{new URL("http://["+x+"]");return x.includes(":")&&!/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(x)}catch{return false}};
function extract(text){
 const t=refang(text),out=new Map(),add=(v,type)=>{const k=type+"|"+v;if(!out.has(k))out.set(k,{v,type})};
 const urls=t.match(RE.url)||[];urls.forEach(u=>add(u.replace(/[.,;:]+$/,""),"url"));
 const emails=t.match(RE.email)||[];emails.forEach(e=>add(e.toLowerCase(),"email"));
 (t.match(RE.sha256)||[]).forEach(h=>add(h.toLowerCase(),"sha256"));
 const noSha256=t.replace(RE.sha256," ");
 (noSha256.match(RE.sha1)||[]).forEach(h=>add(h.toLowerCase(),"sha1"));
 (noSha256.replace(RE.sha1," ").match(RE.md5)||[]).forEach(h=>add(h.toLowerCase(),"md5"));
 (t.match(RE.cve)||[]).forEach(c=>add(c.toUpperCase(),"cve"));
 (t.match(RE.cidr6)||[]).forEach(c=>{if(validV6(c.split("/")[0]))add(c.toLowerCase(),"cidr6")});
 let tip=t.replace(RE.cidr6," ");
 (tip.match(RE.ipv6)||[]).forEach(i=>{if(validV6(i))add(i.toLowerCase(),"ipv6")});
 tip=tip.replace(RE.ipv6," ");
 (tip.match(RE.cidr)||[]).forEach(c=>add(c,"cidr"));
 (tip.replace(RE.cidr," ").match(RE.ipv4)||[]).forEach(i=>add(i,"ipv4"));
 const emailHosts=new Set(emails.map(e=>e.split("@")[1].toLowerCase()));
 const stripped=t.replace(RE.email," ");
 (stripped.match(RE.domain)||[]).forEach(d=>{d=d.toLowerCase().replace(/\.$/,"");const tld=d.split(".").pop();
  if(FILE_EXT.has(tld)||!(tld.length===2||LONG_TLD.has(tld)||tld.startsWith("xn--"))||/^\d+(\.\d+)+$/.test(d)||emailHosts.has(d))return;add(d,"domain")});
 urls.forEach(u=>{try{const h=new URL(u).hostname.toLowerCase();if(h&&!/^\d+(\.\d+){3}$/.test(h)&&!h.includes(":"))add(h,"domain")}catch{}});
 return [...out.values()];
}

/* ---------- private / reserved ranges ---------- */
const v4n=ip=>ip.split(".").reduce((a,o)=>a*256+ +o,0);
const R4=[["0.0.0.0",8,"This network"],["10.0.0.0",8,"Private (RFC 1918)"],["100.64.0.0",10,"Carrier-grade NAT"],["127.0.0.0",8,"Loopback"],["169.254.0.0",16,"Link-local"],["172.16.0.0",12,"Private (RFC 1918)"],["192.0.0.0",24,"IETF protocol"],["192.0.2.0",24,"Documentation"],["192.168.0.0",16,"Private (RFC 1918)"],["198.18.0.0",15,"Benchmarking"],["198.51.100.0",24,"Documentation"],["203.0.113.0",24,"Documentation"],["224.0.0.0",4,"Multicast"],["240.0.0.0",4,"Reserved"]];
function reserved(v,type){
 if(type==="cidr")return reserved(v.split("/")[0],"ipv4");
 if(type==="cidr6")return reserved(v.split("/")[0],"ipv6");
 if(type==="ipv4"){const n=v4n(v);for(const [b,m,l] of R4){const s=2**(32-m),bn=v4n(b);if(n>=bn&&n<bn+s)return l}return ""}
 if(type==="ipv6"){const x=v.toLowerCase();if(x==="::1")return "Loopback";if(/^fe[89ab]/.test(x))return "Link-local";if(/^f[cd]/.test(x))return "Unique local";if(/^ff/.test(x))return "Multicast";if(/^2001:db8/.test(x))return "Documentation";if(x==="::")return "Unspecified";}
 return "";
}

/* ---------- enrichment ---------- */
async function getJSON(url,opt){const ac=new AbortController(),tm=setTimeout(()=>ac.abort(),9000);let r;try{r=await fetch(url,{...opt,cache:"no-store",signal:ac.signal})}finally{clearTimeout(tm)}if(r.status===404)return {__404:true};if(!r.ok)throw new Error(r.status);return r.json()}
const BAD_TAGS=new Set(["malware","c2","compromised","botnet"]),WATCH_TAGS=new Set(["tor","scanner","proxy","vpn","honeypot","starlink"]);
async function enrichIP(row,opt){
 const q=(row.type==="cidr"||row.type==="cidr6")?row.v.split("/")[0]:row.v;
 if(opt.geo){
  let ok=false;
  try{const g=await getJSON(`https://ipwho.is/${encodeURIComponent(q)}?fields=success,country_code,city,region,connection`);
   if(g&&g.success!==false&&!g.__404){row.country=g.country_code||"";row.city=[g.city,g.region].filter(Boolean).join(", ");const c=g.connection||{};row.org=[c.asn?"AS"+c.asn:"",c.org||c.isp||""].filter(Boolean).join(" ");ok=true}}catch{}
  if(!ok){try{const g=await getJSON(`https://ipinfo.io/${encodeURIComponent(q)}/json`);if(!g.__404){row.country=g.country||"";row.city=[g.city,g.region].filter(Boolean).join(", ");row.org=g.org||"";row.host=g.hostname||"";if(g.bogon)row.reserved="Bogon";ok=true}}catch{}}
  if(!ok)row.errs.push("geo");
 }
 if(opt.ports&&row.type!=="cidr"&&row.type!=="cidr6"){try{const s=await getJSON(`https://internetdb.shodan.io/${encodeURIComponent(q)}`);if(!s.__404){row.ports=s.ports||[];row.tags=s.tags||[];row.vulns=s.vulns||[];if(!row.host&&s.hostnames?.length)row.host=s.hostnames[0]}else row.ports=[]}catch(e){row.errs.push("ports")}}
 const tags=row.tags||[];
 if(tags.some(t=>BAD_TAGS.has(t)))row.verdict=["Suspicious","bad"];
 else if(tags.some(t=>WATCH_TAGS.has(t)))row.verdict=["Watch: "+tags.filter(t=>WATCH_TAGS.has(t)).join(", "),"warn"];
 else if((row.vulns||[]).length)row.verdict=[`Exposed: ${row.vulns.length} CVE${row.vulns.length>1?"s":""}`,"warn"];
 else if(row.errs.length===2)row.verdict=["Lookup failed","muted"];
 else row.verdict=["No flags in free sources","ok"];
}
async function enrichDomain(row){
 try{const d=await getJSON(`https://dns.google/resolve?name=${encodeURIComponent(row.v)}&type=A`);
  if(d.Status===3)row.verdict=["Does not resolve","muted"];
  else{const ips=(d.Answer||[]).filter(a=>a.type===1).map(a=>a.data);row.resolved=ips;row.verdict=ips.length?["Resolves","ok"]:["No A record","muted"]}
 }catch{row.errs.push("dns");row.verdict=["Lookup failed","muted"]}
}
async function enrichHash(row){
 const algo=row.type==="sha1"?"sha1":row.type;
 try{const r=await fetch(`https://hashlookup.circl.lu/lookup/${algo}/${row.v.toUpperCase()}`,{cache:"no-store",headers:{accept:"application/json"}});
  if(r.status===404){row.verdict=["Not in known-good sets","warn"];return}
  if(!r.ok)throw new Error(r.status);
  const h=await r.json();
  row.verdict=["Known good","ok"];
  row.org=[h.FileName,h.ProductCode&&h.ProductCode.ProductName,h.source].filter(x=>x&&typeof x==="string").slice(0,2).join(" · ")||"Known software";
 }catch{
  /* the service omits browser (CORS) headers on "not found" replies, so a blocked reply almost always means the hash is not in its known-good sets */
  row.verdict=["Not in known-good sets","warn"];row.note="no match (or source unreachable)";
 }
}
async function pool(items,n,fn,onDone){let i=0;const w=async()=>{while(i<items.length){const it=items[i++];await fn(it);onDone()}};await Promise.all(Array.from({length:Math.min(n,items.length)},w))}


/* ---------- reputation tags (local knowledge + source signals) ---------- */
const RESOLVERS=new Set(["8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220","94.140.14.14","94.140.15.15","2001:4860:4860::8888","2001:4860:4860::8844","2606:4700:4700::1111","2606:4700:4700::1001","2620:fe::fe"]);
const CLOUD=/amazon|aws|google|microsoft|azure|cloudflare|digitalocean|ovh|hetzner|linode|akamai|vultr|oracle|alibaba|tencent|cloud\.ru|choopa|contabo|leaseweb|scaleway|fastly|m247|datacamp|ionos|godaddy|hostinger|namecheap/i;
const ITAG={tor:["Tor exit node","warn"],vpn:["VPN endpoint","warn"],proxy:["Proxy","warn"],scanner:["Internet scanner","warn"],honeypot:["Honeypot","info"],c2:["Command & control","bad"],malware:["Malware host","bad"],compromised:["Compromised host","bad"],botnet:["Botnet","bad"],cdn:["CDN","info"],cloud:["Cloud","info"],"self-signed":["Self-signed TLS","info"],"eol-os":["End-of-life OS","warn"],"eol-product":["End-of-life software","warn"],database:["Exposed database","warn"],ics:["Exposed ICS/OT","warn"],iot:["IoT device","info"],starlink:["Satellite ISP","info"],vulnerable:["Vulnerable","warn"]};
const BRANDS=["microsoft","office365","outlook","onedrive","sharepoint","paypal","google","gmail","apple","icloud","amazon","netflix","facebook","instagram","whatsapp","linkedin","dhl","fedex","ups","docusign","adobe","dropbox","binance","coinbase","metamask","alrajhi","alinma","snb","riyadbank","stc","absher","tawakkalna","aramco","emirates","etisalat"];
const PHISH_WORDS=/login|log-in|signin|sign-in|verify|verification|secure|update|account|support|billing|invoice|wallet|recover|unlock|confirm|webscr|auth|password|reset/i;
const RISKY_TLD=new Set(["zip","mov","top","xyz","click","link","icu","buzz","rest","cfd","sbs","lol","quest","country","work","gq","tk","ml","cf","ga"]);
const FREE_MAIL=new Set(["gmail.com","outlook.com","hotmail.com","live.com","yahoo.com","proton.me","protonmail.com","icloud.com","aol.com","gmx.com","mail.com","yandex.ru","zoho.com"]);
const KNOWN_HASH={"44d88612fea8a8f36de82e1278abb02f":"EICAR test file","3395856ce81f2b7382dee72602f798b642f14140":"EICAR test file","275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f":"EICAR test file"};
const unleet=x=>x.replace(/0/g,"o").replace(/1/g,"l").replace(/3/g,"e").replace(/4/g,"a").replace(/5/g,"s").replace(/7/g,"t").replace(/rn/g,"m").replace(/vv/g,"w");
let siteIntel=null;
async function loadSiteIntel(){
 if(siteIntel)return siteIntel;siteIntel={kev:new Set(),ledger:new Map()};
 try{const b=await getJSON("briefs.json");(Array.isArray(b)?b:[]).slice(0,30).forEach(e=>(e.vulns||[]).forEach(v=>String(v.cve||"").split(/[,\s]+/).forEach(c=>{if(/^CVE-/i.test(c)&&!siteIntel.ledger.has(c.toUpperCase()))siteIntel.ledger.set(c.toUpperCase(),v.status)})))}catch{}
 try{const h=await getJSON("intelligence-history.json");(h.records||[]).forEach(r=>{if(r.kind==="kev")(r.cves||[]).forEach(c=>siteIntel.kev.add(String(c).toUpperCase()))})}catch{}
 return siteIntel;
}
function domainTags(d,resolvedNone){
 const t=[],host=d.toLowerCase(),labels=host.split("."),tld=labels[labels.length-1],sld=labels.slice(-2).join(".");
 const flat=unleet(host.replace(/[-.]/g,""));
 const brand=BRANDS.find(b=>flat.includes(b));
 if(brand&&!host.split(/[.-]/).includes(brand)&&!new RegExp("(^|\\.)"+brand+"\\.(com|net|org|sa|ae|co)$").test(host))t.push(["Brand look-alike: "+brand,"bad"]);
 else if(brand&&PHISH_WORDS.test(host)&&!new RegExp("(^|\\.)"+brand+"\\.(com|net|org)$").test(host))t.push(["Brand + login words","bad"]);
 if(PHISH_WORDS.test(host))t.push(["Phishing keywords","warn"]);
 if(RISKY_TLD.has(tld))t.push(["High-abuse TLD (."+tld+")","warn"]);
 if((host.match(/-/g)||[]).length>=3||labels.length>=5)t.push(["Unusual structure","warn"]);
 if(resolvedNone)t.push(["Not resolving (new, parked or taken down)","info"]);
 if(FREE_MAIL.has(sld))t.push(["Free email provider","info"]);
 return t;
}
function reputation(r){
 const t=[];
 if(r.reserved&&r.reserved!=="Bogon")return [["Internal / reserved","info"]];
 if(r.type==="ipv4"||r.type==="ipv6"||r.type==="cidr"||r.type==="cidr6"){
  if(r.type==="cidr"){const m=+r.v.split("/")[1];t.push([`IPv4 range · ${(2**(32-m)).toLocaleString()} address${m===32?"":"es"}`,"info"]);}
  if(r.type==="cidr6")t.push([`IPv6 range · /${r.v.split("/")[1]}`,"info"]);
  if(RESOLVERS.has(r.v))t.push(["Public DNS resolver","ok"]);
  if(r.org&&CLOUD.test(r.org))t.push(["Cloud / hosting provider","info"]);
  (r.tags||[]).forEach(x=>{if(ITAG[x])t.push(ITAG[x])});
  if(r.vulns?.length)t.push([`Vulnerable: ${r.vulns.length} CVE${r.vulns.length>1?"s":""}`,"warn"]);
  const p=new Set(r.ports||[]);
  if([23,3389,5900,445,135].some(x=>p.has(x)))t.push(["Risky service exposed ("+[23,3389,5900,445,135].filter(x=>p.has(x)).join(", ")+")","warn"]);
  else if(p.has(22))t.push(["SSH exposed","info"]);
  if(r.reserved==="Bogon")t.push(["Bogon (should not be routed)","warn"]);
 }
 if(r.type==="domain")t.push(...domainTags(r.v,r.verdict?.[0]==="Does not resolve"));
 if(r.type==="url"){try{const u=new URL(r.v);if(/^\d+(\.\d+){3}$/.test(u.hostname))t.push(["IP-based URL","warn"]);t.push(...domainTags(u.hostname,false).filter(x=>!/Free email/.test(x[0])));if(/\.(exe|scr|js|vbs|hta|iso|img|zip|rar|msi|lnk|ps1)(\?|$)/i.test(u.pathname))t.push(["Downloads an executable/archive","warn"]);if(u.username||u.password)t.push(["Credentials in URL","bad"])}catch{}}
 if(r.type==="email"){const dom=r.v.split("@")[1]||"";t.push(...domainTags(dom,false))}
 if(["md5","sha1","sha256"].includes(r.type)&&KNOWN_HASH[r.v])t.push([KNOWN_HASH[r.v]+" (harmless, used to test antivirus)","info"]);
 if(r.type==="cve"&&siteIntel){if(siteIntel.kev.has(r.v))t.push(["In CISA KEV (known exploited)","bad"]);const st=siteIntel.ledger.get(r.v);if(st)t.push(["In our vulnerability ledger: "+st,["zero-day","exploited"].includes(st)?"bad":"warn"]);if(!t.length)t.push(["Not in KEV or our ledger","info"])}
 const seen=new Set();return t.filter(([l])=>!seen.has(l)&&seen.add(l));
}
function applyReputation(r){
 r.rep=reputation(r);
 if(r.reserved&&r.reserved!=="Bogon")return;
 const bad=r.rep.filter(x=>x[1]==="bad"),warn=r.rep.filter(x=>x[1]==="warn");
 if(r.type==="cve"){r.verdict=bad.length?["Known exploited","bad"]:warn.length?["Tracked","warn"]:["Check NVD / KEV","muted"];return}
 if(KNOWN_HASH[r.v]){r.verdict=["Harmless test file","ok"];return}
 if(bad.length)r.verdict=["Suspicious","bad"];
 else if(!r.verdict||["Not checked","Check with pivot links"].includes(r.verdict[0])){
  if(warn.length)r.verdict=["Review","warn"];
  else if(r.rep.some(x=>x[1]==="ok"))r.verdict=["Likely benign","ok"];
 }
}

/* ---------- pivots ---------- */
function pivots(r){
 const v=encodeURIComponent(r.v),L=(h,t)=>`<a href="${h}" target="_blank" rel="noopener noreferrer">${t}</a>`;
 if(r.type==="cidr"||r.type==="cidr6"){const net=encodeURIComponent(r.v);return [L(`https://www.abuseipdb.com/check-block/${net}`,"AbuseIPDB"),L(`https://www.shodan.io/search?query=net%3A${net}`,"Shodan"),L(`https://viz.greynoise.io/query?gnql=${net}`,"GreyNoise"),L(`https://search.censys.io/search?resource=hosts&q=ip%3A${net}`,"Censys"),L(`https://stat.ripe.net/app/launchpad/${net}`,"RIPEstat"),L(`https://bgp.he.net/net/${r.v}`,"bgp.he.net")].join(" ");}
 if(r.type==="ipv4"||r.type==="ipv6")return [L(`https://www.virustotal.com/gui/ip-address/${v}`,"VT"),L(`https://www.abuseipdb.com/check/${v}`,"AbuseIPDB"),L(`https://viz.greynoise.io/ip/${v}`,"GreyNoise"),L(`https://www.shodan.io/host/${v}`,"Shodan"),L(`https://talosintelligence.com/reputation_center/lookup?search=${v}`,"Talos"),L(`https://otx.alienvault.com/indicator/ip/${v}`,"OTX"),L(`https://search.censys.io/hosts/${v}`,"Censys"),L(`https://isc.sans.edu/ipinfo/${v}`,"SANS DShield"),L(`https://stat.ripe.net/app/launchpad/${v}`,"RIPEstat"),L(`https://www.blocklist.de/en/search.html?ip=${v}`,"Blocklist.de")].join(" ");
 if(r.type==="domain")return [L(`https://www.virustotal.com/gui/domain/${v}`,"VT"),L(`https://urlscan.io/search/#domain:${v}`,"urlscan"),L(`https://otx.alienvault.com/indicator/domain/${v}`,"OTX"),L(`https://talosintelligence.com/reputation_center/lookup?search=${v}`,"Talos"),L(`https://crt.sh/?q=${v}`,"crt.sh"),L(`https://rdap.org/domain/${v}`,"RDAP")].join(" ");
 if(r.type==="url")return [L(`https://www.virustotal.com/gui/search/${encodeURIComponent(v)}`,"VT"),L(`https://urlhaus.abuse.ch/browse.php?search=${v}`,"URLhaus"),L(`https://urlscan.io/search/#${v}`,"urlscan")].join(" ");
 if(["md5","sha1","sha256"].includes(r.type))return [L(`https://www.virustotal.com/gui/file/${v}`,"VT"),L(`https://bazaar.abuse.ch/browse.php?search=${r.type}%3A${v}`,"MalwareBazaar"),L(`https://www.hybrid-analysis.com/search?query=${v}`,"Hybrid Analysis"),L(`https://app.any.run/submissions/#filehash:${v}`,"ANY.RUN"),L(`https://www.joesandbox.com/search?q=${v}`,"Joe Sandbox"),L(`https://otx.alienvault.com/indicator/file/${v}`,"OTX")].join(" ");
 if(r.type==="cve")return [L(`https://nvd.nist.gov/vuln/detail/${v}`,"NVD"),L(`https://www.cve.org/CVERecord?id=${v}`,"CVE.org"),L(`https://vulnerability.circl.lu/vuln/${v}`,"CIRCL"),L(`https://security-tracker.debian.org/tracker/${v}`,"Debian"),L(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${v}`,"CISA KEV"),L(`https://x.com/search?q=%22${v}%22&f=live`,"𝕏 posts")].join(" ");
 if(r.type==="email")return L(`https://haveibeenpwned.com/`,"HIBP");
 return "";
}

/* ---------- state + render ---------- */
let rows=[],filter="all",running=false;
const TYPE={ipv4:"IPv4",ipv6:"IPv6",cidr:"IPv4 range",cidr6:"IPv6 range",domain:"Domain",url:"URL",email:"Email",md5:"MD5",sha1:"SHA-1",sha256:"SHA-256",cve:"CVE"};
const group=t=>t==="ipv4"||t==="ipv6"||t==="cidr"||t==="cidr6"?"ip":["md5","sha1","sha256"].includes(t)?"hash":t;
const excluded=()=>new Set(($("opt-cc").value||"").toUpperCase().split(/[^A-Z]+/).filter(Boolean));
function visible(){
 const ex=excluded(),q=$("ioc-q").value.trim().toLowerCase();
 return rows.filter(r=>(filter==="all"||group(r.type)===filter)&&!(r.country&&ex.has(r.country))&&!($("opt-private").checked&&r.reserved&&r.reserved!=="Bogon"?true:false)&&(!q||JSON.stringify(r).toLowerCase().includes(q)));
}
function intel(r){
 const b=[];
 if(r.reserved&&r.reserved!=="Bogon")b.push(`<span class="chip">Internal address: check your CMDB, DHCP and EDR logs</span>`);
 if(r.ports?.length)b.push(`<span class="chip">Ports ${E(r.ports.slice(0,8).join(", "))}${r.ports.length>8?" …":""}</span>`);
 (r.tags||[]).forEach(t=>b.push(`<span class="chip ${BAD_TAGS.has(t)?"bad":WATCH_TAGS.has(t)?"warn":""}">${E(t)}</span>`));
 if(r.vulns?.length)b.push(`<span class="chip warn">${E(r.vulns.slice(0,3).join(", "))}${r.vulns.length>3?` +${r.vulns.length-3}`:""}</span>`);
 if(r.resolved?.length)b.push(`<span class="chip">→ ${E(r.resolved.slice(0,3).join(", "))}${r.resolved.length>3?" …":""}</span>`);
 if(r.host)b.push(`<span class="chip">${E(r.host)}</span>`);
 if(r.errs?.length)b.push(`<span class="chip muted">${r.errs.length>1?"sources":"source"} unavailable: ${E(r.errs.join(", "))}</span>`);
 return b.join(" ")||'<span class="muted">—</span>';
}
function render(){
 const list=visible();
 $("ioc-rows").innerHTML=list.map(r=>`<tr><td class="ioc-v"><code>${E(r.v)}</code></td><td>${TYPE[r.type]}</td><td><span class="verdict ${r.verdict?.[1]||"muted"}">${E(r.reserved&&r.reserved!=="Bogon"?r.reserved:r.verdict?.[0]||(r.pending?"Checking…":"Not checked"))}</span></td><td>${(r.rep||[]).length?`<div class="rep">${r.rep.map(([l,c])=>`<span class="rtag ${c}">${E(l)}</span>`).join("")}</div>`:`<span class="muted">—</span>`}</td><td>${E([r.city,r.country].filter(Boolean).join(", "))}${r.org?`<span class="sub">${E(r.org)}</span>`:""}</td><td>${intel(r)}</td><td class="ioc-piv">${pivots(r)}</td></tr>`).join("")||(()=>{const hid=rows.filter(r=>r.reserved&&r.reserved!=="Bogon").length;return hid&&$("opt-private").checked?`<tr><td colspan="7" class="muted">${hid} private or reserved address${hid>1?"es are":" is"} hidden. <button type="button" class="btn" id="ioc-showpriv">Show them</button></td></tr>`:`<tr><td colspan="7" class="muted">Nothing matches this filter.</td></tr>`})();
 $("ioc-showpriv")?.addEventListener("click",()=>{$("opt-private").checked=false;render()});
 const c=k=>rows.filter(r=>k==="all"||group(r.type)===k).length;
 $("ioc-filter").innerHTML=[["all","All"],["ip","IPs"],["domain","Domains"],["url","URLs"],["hash","Hashes"],["email","Emails"],["cve","CVEs"]].filter(([k])=>k==="all"||c(k)).map(([k,l])=>`<button class="pill" type="button" data-f="${k}" aria-pressed="${filter===k}">${l} ${c(k)}</button>`).join("");
 $("ioc-filter").querySelectorAll(".pill").forEach(b=>b.onclick=()=>{filter=b.dataset.f;render()});
 const bad=rows.filter(r=>r.verdict?.[1]==="bad").length,warn=rows.filter(r=>r.verdict?.[1]==="warn").length,priv=rows.filter(r=>r.reserved&&r.reserved!=="Bogon").length;
 const asn={};rows.forEach(r=>{if(r.org&&group(r.type)==="ip"){const a=r.org.split(" ")[0];asn[a]=(asn[a]||0)+1}});
 const top=Object.entries(asn).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([a,n])=>`${a} (${n})`).join(", ");
 const cc={};rows.forEach(r=>{if(r.country)cc[r.country]=(cc[r.country]||0)+1});
 const topc=Object.entries(cc).sort((a,b)=>b[1]-a[1]).slice(0,4).map(([a,n])=>`${a} ${n}`).join(" · ");
 $("ioc-summary").innerHTML=[["Indicators",rows.length],["Suspicious",bad,"bad"],["Watch / exposed",warn,"warn"],["Private / reserved",priv]].map(([l,n,c])=>`<div class="ioc-tile ${c||""}"><span>${l}</span><strong>${n}</strong></div>`).join("")+(top||topc?`<p class="ioc-mix">${topc?`Top countries: ${E(topc)}`:""}${top&&topc?" · ":""}${top?`Top ASNs: ${E(top)}`:""}</p>`:"");
 for(const id of ["ioc-copy","ioc-xlsx","ioc-csv"])$(id).disabled=!list.length;
 window.HuntQ?.update();
}

async function run(){
 if(running)return;
 const text=$("ioc-input").value;if(!text.trim()){$("ioc-status").textContent="Paste some text first.";return}
 running=true;$("ioc-run").disabled=true;
 const found=extract(text.slice(0,MAXCH));if(text.length>MAXCH)$("ioc-status").textContent=`Only the first ${MAXCH.toLocaleString()} characters were scanned.`;
 rows=found.map(x=>({...x,reserved:reserved(x.v,x.type),errs:[]}));
 rows.forEach(applyReputation);
 $("ioc-results").hidden=false;filter="all";render();
 const opt={geo:$("opt-geo").checked,ports:$("opt-ports").checked};
 const ips=rows.filter(r=>group(r.type)==="ip"&&!r.reserved).slice(0,LIMITS.ip);
 const doms=$("opt-dns").checked?rows.filter(r=>r.type==="domain").slice(0,LIMITS.domain):[];
 const hashes=[];rows.filter(r=>group(r.type)==="hash").forEach(r=>r.verdict=["Check with pivot links","muted"]);
 const jobs=[...((opt.geo||opt.ports)?ips.map(r=>["ip",r]):[]),...doms.map(r=>["dom",r]),...hashes.map(r=>["hash",r])];
 jobs.forEach(([,r])=>r.pending=true);
 const cut=rows.filter(r=>group(r.type)==="ip"&&!r.reserved).length>LIMITS.ip;
 let done=0;const prog=document.querySelector(".ioc-progress");prog.hidden=!jobs.length;
 const tick=()=>{done++;$("ioc-bar").style.width=(done/jobs.length*100).toFixed(1)+"%";$("ioc-status").textContent=`Checked ${done} of ${jobs.length}…`;if(done%5===0||done===jobs.length)render()};
 $("ioc-status").textContent=`Found ${rows.length} indicators. Checking ${jobs.length}…`;
 await pool(jobs,4,async([k,r])=>{try{if(k==="ip")await enrichIP(r,opt);else if(k==="dom")await enrichDomain(r);else await enrichHash(r)}finally{r.pending=false}},tick);

 if(rows.some(r=>r.type==="cve"))await loadSiteIntel();
 rows.forEach(applyReputation);
 const net=jobs.filter(([k])=>k!=="hash"),tried=net.length,failed=net.filter(([,r])=>r.errs?.length&&r.verdict?.[0]==="Lookup failed").length;
 if(tried&&failed===tried)$("ioc-status").dataset.warn="1";else delete $("ioc-status").dataset.warn;
 prog.hidden=true;running=false;$("ioc-run").disabled=false;
 $("ioc-status").textContent=`Done: ${rows.length} indicators${jobs.length?`, ${jobs.length} checked`:""}${cut?` (first ${LIMITS.ip} public IPs enriched)`:""}.`;
 if($("ioc-status").dataset.warn)$("ioc-status").textContent+=" Online lookups were blocked, probably by your network or browser. Reputation tags from built-in checks are still shown; try from another network for geo, ports and DNS.";
 render();
}

/* ---------- export ---------- */
const HEAD=["Indicator","Type","Verdict","Reputation tags","Country","City / region","Owner / ASN","Hostname","Open ports","Tags","CVEs","Resolves to","Private / reserved"];
const rowOf=r=>[r.v,TYPE[r.type],r.verdict?.[0]||"",(r.rep||[]).map(x=>x[0]).join("; "),r.country||"",r.city||"",r.org||"",r.host||"",(r.ports||[]).join(" "),(r.tags||[]).join(" "),(r.vulns||[]).join(" "),(r.resolved||[]).join(" "),r.reserved||""];
function download(blob,name){const a=document.createElement("a"),u=URL.createObjectURL(blob);a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)}
const stamp=()=>new Date().toISOString().slice(0,10);
$("ioc-csv").onclick=()=>{const cell=x=>{let t=String(x??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};download(new Blob(["\ufeff"+[HEAD,...visible().map(rowOf)].map(r=>r.map(cell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}),`ioc-lookup-${stamp()}.csv`)};
$("ioc-copy").onclick=e=>{const b=e.currentTarget,t=[HEAD,...visible().map(rowOf)].map(r=>r.map(x=>{let s=String(x??"");return /^[\s]*[=+@-]/.test(s)?"'"+s:s}).join("\t")).join("\n");const ok=()=>{const o=b.textContent;b.textContent="Copied ✓";setTimeout(()=>b.textContent=o,1600)};if(navigator.clipboard?.writeText)navigator.clipboard.writeText(t).then(ok,()=>{b.textContent="Copy blocked"});else{const ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);ta.select();try{document.execCommand("copy");ok()}catch{}ta.remove()}};
const CRC=(()=>{const t=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc32=b=>{let c=0xFFFFFFFF;for(let i=0;i<b.length;i++)c=CRC[(c^b[i])&255]^(c>>>8);return (c^0xFFFFFFFF)>>>0};
function zip(files){const enc=new TextEncoder(),parts=[],central=[];let off=0;
 for(const [name,str] of files){const n=enc.encode(name),d=enc.encode(str),c=crc32(d);
  const h=new DataView(new ArrayBuffer(30));h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint32(14,c,true);h.setUint32(18,d.length,true);h.setUint32(22,d.length,true);h.setUint16(26,n.length,true);parts.push(new Uint8Array(h.buffer),n,d);
  const ch=new DataView(new ArrayBuffer(46));ch.setUint32(0,0x02014b50,true);ch.setUint16(4,20,true);ch.setUint16(6,20,true);ch.setUint16(8,0x0800,true);ch.setUint32(16,c,true);ch.setUint32(20,d.length,true);ch.setUint32(24,d.length,true);ch.setUint16(28,n.length,true);ch.setUint32(42,off,true);central.push(new Uint8Array(ch.buffer),n);off+=30+n.length+d.length}
 const size=central.reduce((a,x)=>a+x.length,0),e=new DataView(new ArrayBuffer(22));e.setUint32(0,0x06054b50,true);e.setUint16(8,files.length,true);e.setUint16(10,files.length,true);e.setUint32(12,size,true);e.setUint32(16,off,true);
 return new Blob([...parts,...central,new Uint8Array(e.buffer)],{type:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})}
$("ioc-xlsx").onclick=()=>{
 const X=v=>String(v??"").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
 const col=i=>{let s="";i++;while(i){const m=(i-1)%26;s=String.fromCharCode(65+m)+s;i=Math.floor((i-1)/26)}return s};
 const data=[HEAD,...visible().map(rowOf)],W=[42,10,22,40,8,22,34,30,22,24,30,30,20];
 const sheet='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>'+W.map((w,i)=>`<col min="${i+1}" max="${i+1}" width="${w}" customWidth="1"/>`).join("")+'</cols><sheetData>'+data.map((r,ri)=>`<row r="${ri+1}">`+r.map((v,ci)=>`<c r="${col(ci)}${ri+1}" t="inlineStr" s="${ri?2:1}"><is><t xml:space="preserve">${X(v)}</t></is></c>`).join("")+"</row>").join("")+`</sheetData><autoFilter ref="A1:${col(HEAD.length-1)}${data.length}"/></worksheet>`;
 const styles='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF0F766E"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
 download(zip([["[Content_Types].xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>'],
  ["_rels/.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
  ["xl/workbook.xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="IOC lookup" sheetId="1" r:id="rId1"/></sheets></workbook>'],
  ["xl/_rels/workbook.xml.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'],
  ["xl/styles.xml",styles],["xl/worksheets/sheet1.xml",sheet]]),`ioc-lookup-${stamp()}.xlsx`);
};

/* ---------- wiring ---------- */
const SAMPLE=`2026-12-24T08:12:41Z sshd[2211]: Failed password for root from 185.220.101.4 port 51122 ssh2
2026-12-24T08:12:45Z sshd[2211]: Failed password for admin from 45.155.205.233 port 40210 ssh2
fw: ALLOW TCP 10.20.4.17:51544 -> 8.8.8.8:53
proxy: user j.doe GET hxxps://login-micros0ft-support[.]com/auth?id=88 (blocked)
EDR: suspicious file invoice_2026.exe SHA256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
EDR: test file eicar.com MD5 44d88612fea8a8f36de82e1278abb02f
netstat: ESTABLISHED 192.168.1.20:49832 1.1.1.1:443  2001:4860:4860::8888
ticket: user reported email from billing@invoices-update[.]net about CVE-2026-131524`;
$("ioc-sample").onclick=()=>{$("ioc-input").value=SAMPLE;$("ioc-input").dispatchEvent(new Event("input"))};
$("ioc-clear").onclick=()=>{$("ioc-input").value="";rows=[];$("ioc-results").hidden=true;$("ioc-status").textContent="";$("ioc-input").dispatchEvent(new Event("input"));window.HuntQ?.update()};
$("ioc-run").onclick=run;
const chars=()=>{const n=$("ioc-input").value.length;$("ioc-chars").textContent=n?`(${n.toLocaleString()} of ${MAXCH.toLocaleString()} characters${n>MAXCH?", the rest is ignored":""})`:`(up to ${MAXCH.toLocaleString()} characters)`};
$("ioc-input").addEventListener("input",chars);chars();
$("ioc-file").addEventListener("change",async e=>{const fs=[...e.target.files];if(!fs.length)return;e.target.value="";const st=$("ioc-status"),parts=[],ok=[],bad=[];
 for(const f of fs){
  if(f.size>50e6){bad.push(`${f.name}: over 50 MB`);continue}
  st.textContent=`Reading ${f.name}…`;
  try{const r=window.FileText?await FileText.read(f,(i,n)=>st.textContent=`Reading ${f.name}: page ${i} of ${n}…`):{text:await f.text(),kind:"text"};
   if(!r.text.trim()){bad.push(`${f.name}: no text found`);continue}
   parts.push(`### ${f.name}\n${r.text}`);ok.push(`${f.name} (${r.kind})`)}
  catch(err){bad.push(`${f.name}: ${err?.message||"could not be read"}`)}
 }
 if(parts.length){const cur=$("ioc-input").value;$("ioc-input").value=(cur?cur+"\n":"")+parts.join("\n");chars()}
 st.textContent=(ok.length?`Loaded ${ok.join(", ")}. Press Extract & check.`:"")+(bad.length?` Skipped ${bad.join("; ")}.`:"");
});
window.HuntQ?.attach(()=>rows);
$("ioc-input").addEventListener("keydown",e=>{if((e.ctrlKey||e.metaKey)&&e.key==="Enter")run()});
for(const id of ["opt-private","opt-cc"])$(id).addEventListener("input",()=>rows.length&&render());
$("ioc-q").addEventListener("input",()=>rows.length&&render());
window.iocExtract=extract;

/* ---------- auto-collect indicators from the site's own threat feed ---------- */
const esc=s=>String(s).toLowerCase().replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
const isX=r=>/social|\(x\)|twitter/i.test((r.tag||"")+" "+(r.source||""));
const cutoffDate=days=>{if(!days||days==="all")return "0000";const t=new Date();t.setUTCDate(t.getUTCDate()-(+days));return t.toISOString().slice(0,10)};
async function feedText(terms,xOnly,days){
 if(!window.ThreatData)return{text:"",n:0,src:""};
 let recs=[];try{recs=await ThreatData.load()}catch{return{text:"",n:0,src:""}}
 let rx=null;if(terms&&terms.length)rx=new RegExp("(?:^|[^a-z0-9])(?:"+terms.map(esc).join("|")+")(?:[^a-z0-9]|$)","i");
 const since=cutoffDate(days);
 const hits=recs.filter(r=>(!rx||rx.test((r.title||"")+" "+(r.summary||"")+" "+(r.topics||[]).join(" ")))&&(!xOnly||isX(r))&&(r.date||"")>=since);
 const srcs=new Set();
 // Use title + summary only; the article URL is the source, not an indicator.
 const text=hits.map(r=>{if(r.source)srcs.add(r.source);return [r.title,r.summary].filter(Boolean).join(" ")}).join("\n");
 return{text,n:hits.length,src:[...srcs].slice(0,6).join(", ")};
}
/* stored on-site IOC collection (assets/family-iocs.json), maintained by scripts/build_family_iocs.py */
async function storedIOCs(famId,xOnly,days){
 try{const r=await fetch("assets/family-iocs.json",{cache:"no-store"});const d=await r.json();
  let list=famId?(d.families?.[famId]?.iocs||[]):(d.all||[]);
  if(xOnly)list=list.filter(x=>x.x);
  if(days&&days!=="all"){const since=cutoffDate(days);list=list.filter(x=>(x.date||"")>=since)}
  return list.map(x=>x.v);
 }catch{return[]}
}
async function loadFeed(terms,label,famId,xOnly){
 const st=$("ioc-status");st.textContent=xOnly?"Searching X / Twitter intel for indicators…":"Collecting indicators…";
 const days=$("ioc-feed-range")?.value||"all";
 const win=days==="all"?"":` · last ${days==="1"?"24 hours":days+" days"}`;
 const [{text,n,src},stored]=await Promise.all([feedText(terms,xOnly,days),storedIOCs(famId,xOnly,days)]);
 const tag=xOnly?"from 𝕏 / Twitter intel":"";
 const pieces=[];
 if(stored.length)pieces.push(`# Collected indicators${famId?" for "+label:""} ${tag} (${stored.length} stored on this site)\n`+stored.join("\n"));
 if(n)pieces.push(`# ${xOnly?"Posted on 𝕏 / Twitter intel":"Mentioned in "+(label||"the site threat feed")} (${n} ${xOnly?"post":"report"}${n===1?"":"s"}${win}${src?"; sources: "+src:""})\n`+text);
 if(!pieces.length){st.textContent=xOnly?"No indicators found in the X / Twitter intel feed yet. The daily scan adds them as researchers post IOCs.":`No indicators collected${label?" for "+label:""} yet. As the daily brief grows, they'll appear here automatically.`;return}
 const cur=$("ioc-input").value;$("ioc-input").value=(cur?cur+"\n":"")+pieces.join("\n");chars();
 await run();
 setTimeout(()=>$("ioc-results")?.scrollIntoView({behavior:"smooth",block:"start"}),300);
}
$("ioc-feed")?.addEventListener("click",()=>loadFeed(null,"the site threat feed",null,false));
$("ioc-xfeed")?.addEventListener("click",()=>loadFeed(null,"X intel",null,true));

/* prefill from the Collected IOCs page (?prefill=1 reads sessionStorage) */
try{const u=new URLSearchParams(location.search);
 if(u.get("prefill")==="1"){const t=sessionStorage.getItem("ioc-prefill");if(t){sessionStorage.removeItem("ioc-prefill");$("ioc-input").value=t;chars();setTimeout(run,200);}}
}catch{}

/* URL params: ?family=NAME&fa=alias1,alias2[&ioc=1][&fid=id] — auto-load that family's indicators, on this page */
try{const u=new URLSearchParams(location.search);const fam=u.get("family");
 if(fam){const terms=[fam,...((u.get("fa")||"").split(",").map(s=>s.trim()).filter(Boolean))];
  if(u.get("ioc")==="1"||u.get("ioc")==="")setTimeout(()=>loadFeed(terms,fam,u.get("fid")||null),300);
 }}catch{}
window.iocLoadFeed=loadFeed;

/* ---------- Collected indicators panel (assets/collected-iocs.json), auto-displayed ---------- */
(async function collected(){
 const body=$("col-rows");if(!body)return;
 let data=[];
 try{const r=await fetch("assets/collected-iocs.json",{cache:"no-store"});const d=await r.json();data=d.iocs||[]}
 catch{try{const r=await fetch("assets/family-iocs.json",{cache:"no-store"});const d=await r.json();data=(d.all||[]).map(e=>({v:e.v,type:e.type,malware:"",source:e.source||"",url:"",date:e.date||"",x:!!e.x}))}catch{}}
 const have=new Set(data.map(e=>String(e.v).toLowerCase()));
 // current CVEs from the brief, CISA and the live feed; newer details replace the older stored entry
 try{const at=new Map(data.map((e,i)=>[String(e.v).toUpperCase(),i]));
  for(const c of (await window.liveCVEs?.())||[]){const i=at.get(c.v);if(i===undefined){have.add(c.v.toLowerCase());data.push(c)}else if(c.date>=(data[i].date||""))data[i]={...data[i],...c};else{if(c.kev)data[i].kev=true;if(c.eu)data[i].eu=true}}
 }catch{}
 // indicators researchers posted on X (TweetFeed), refreshed by the live collector
 try{const r=await fetch("assets/x-iocs.json",{cache:"no-store"});const g=await r.json();
  for(const it of (g.items||[])){const v=String(it.v).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:it.v,type:it.type,malware:it.malware||"",source:(it.source||"")+" · unverified",url:/^https:\/\/x\.com\//.test(it.url||"")?it.url:"",date:it.date||"",x:true})}}
 }catch{}
 try{const r=await fetch("assets/globe-live.json",{cache:"no-store"});const g=await r.json();
  for(const p of (g.points||[])){const v=String(p.ip).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:p.ip,type:"ipv4",malware:"",source:"IPsum blocklists ("+p.score+" lists)",url:"https://github.com/stamparm/ipsum",date:g.updated||"",x:false})}}
 }catch{}
 try{const r=await fetch("assets/threat-domains.json",{cache:"no-store"});const g=await r.json();
  for(const it of (g.items||[])){const v=String(it.v).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:it.v,type:"domain",malware:it.cat||"",source:it.source||"blocklist",url:it.url||"",date:it.date||g.updated||"",x:false})}}
 }catch{}
 const grp=t=>["md5","sha1","sha256"].includes(t)?"hash":(t==="ipv4"||t==="ipv6"||t==="cidr"||t==="cidr6")?"ipv4":t;
 const draw=()=>{
  const ty=$("col-type").value,xo=$("col-x").checked,q=($("col-q").value||"").trim().toLowerCase();
  const rows=data.filter(e=>(ty==="all"||grp(e.type)===ty)&&(!xo||e.x)&&(!q||(e.v+" "+(e.malware||"")+" "+(e.source||"")).toLowerCase().includes(q)))
   .sort((a,b)=>(b.date||"").localeCompare(a.date||""));
  $("col-meta").textContent=`${rows.length} indicator${rows.length===1?"":"s"}${data.some(e=>e.x)?` · ${data.filter(e=>e.x).length} from 𝕏`:""}`;
  body.innerHTML=rows.slice(0,300).map(e=>`<tr><td><code>${E(e.v)}</code></td><td>${E(TYPE[e.type]||e.type)}</td><td>${E(e.malware||"—")}</td><td>${e.x?'<span class="tm-x">𝕏 </span>':""}${E(e.source||"—")}${e.type==="cve"&&window.xPosts?" · "+window.xPosts(E(e.v))+(window.exploitLink?.(e.v)?" · "+window.exploitLink(e.v):"")+(window.epssChip?.(e.v)?" · "+window.epssChip(e.v):""):""}</td><td>${E(e.date||"")}</td></tr>`).join("")||`<tr><td colspan="5" style="color:var(--mute);padding:14px">No collected indicators yet. The daily IOC task adds them here.</td></tr>`;
  window._colShown=rows;
 };
 for(const id of ["col-type","col-x","col-q"])$(id)?.addEventListener("input",draw);
 $("col-check")?.addEventListener("click",()=>{const rows=window._colShown||[];if(!rows.length)return;
  const cur=$("ioc-input").value;$("ioc-input").value=(cur?cur+"\n":"")+`# Collected indicators (${rows.length})\n`+rows.map(e=>e.v).join("\n");chars();run();
  setTimeout(()=>$("ioc-results")?.scrollIntoView({behavior:"smooth",block:"start"}),300);});
 $("col-csv")?.addEventListener("click",()=>{const rows=window._colShown||[];const cell=x=>'"'+String(x??"").replace(/"/g,'""')+'"';
  const csv=["Indicator,Type,Malware,Source,Date,FromX",...rows.map(e=>[e.v,e.type,e.malware,e.source,e.date,e.x?"yes":""].map(cell).join(","))].join("\r\n");
  const a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+csv],{type:"text/csv"}));a.href=u;a.download="collected-iocs.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)});
 draw();
})();
})();
