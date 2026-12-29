/* Collected IOCs page: loads assets/collected-iocs.json, computes an offline verdict per
   indicator with IOCVerdict, and shows a filterable table. It also adds current CVEs (live-cves.js) and indicators posted on X. */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const TYPE={ipv4:"IPv4",ipv6:"IPv6",domain:"Domain",url:"URL",email:"Email",md5:"MD5",sha1:"SHA-1",sha256:"SHA-256",cve:"CVE"};
const grp=t=>["md5","sha1","sha256"].includes(t)?"hash":(t==="ipv4"||t==="ipv6")?"ipv4":t;
const days=d=>{if(!d||d==="all")return "0000";const t=new Date();t.setUTCDate(t.getUTCDate()-(+d));return t.toISOString().slice(0,10)};
let data=[];
async function init(){
 const body=$("ci-rows");if(!body)return;
 await (window.IOCVerdict?.ready?.()||Promise.resolve());
 try{const r=await fetch("assets/collected-iocs.json",{cache:"no-store"});const d=await r.json();
  data=(d.iocs||[]);if(d.updated)$("ci-updated").textContent="Updated "+d.updated;}
 catch{body.innerHTML='<tr><td colspan="7" style="padding:16px;color:var(--mute)">Could not load the collected indicators.</td></tr>';return}
 const have=new Set(data.map(e=>String(e.v).toLowerCase()));
 // current CVEs from the brief, CISA and the live feed; newer details replace the older stored entry
 try{const at=new Map(data.map((e,i)=>[String(e.v).toUpperCase(),i]));
  for(const c of (await window.liveCVEs?.())||[]){const i=at.get(c.v);if(i===undefined){have.add(c.v.toLowerCase());data.push(c)}else if(c.date>=(data[i].date||""))data[i]={...data[i],...c};else{if(c.kev)data[i].kev=true;if(c.eu)data[i].eu=true}}
 }catch{}
 // indicators researchers posted on X (TweetFeed), refreshed by the live collector
 try{const r=await fetch("assets/x-iocs.json",{cache:"no-store"});const g=await r.json();
  for(const it of (g.items||[])){const v=String(it.v).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:it.v,type:it.type,malware:it.malware||"",source:(it.source||"")+" · unverified",url:/^https:\/\/x\.com\//.test(it.url||"")?it.url:"",date:it.date||"",x:true})}}
  if(g.updated&&$("ci-xinfo"))$("ci-xinfo").textContent=" X posts last read "+new Date(g.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+".";
 }catch{}
 // SSL Blacklist, Feodo Tracker and Botvrij.eu, whose terms allow reuse
 try{const r=await fetch("https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/open-iocs.json",{credentials:"omit"});const g=await r.json();
  for(const it of (g.items||[])){const v=String(it.v).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:it.v,type:it.type,malware:it.malware||"",source:it.source||"",url:/^https:\/\//.test(it.url||"")?it.url:"",date:it.date||"",x:false})}}
 }catch{}
 // merge the globe's daily malicious-IP feed (IPsum) so those IPs are checkable here too
 try{const r=await fetch("assets/globe-live.json",{cache:"no-store"});const g=await r.json();
  for(const p of (g.points||[])){const v=String(p.ip).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:p.ip,type:"ipv4",malware:"",source:"IPsum blocklists ("+p.score+" lists)",url:"https://github.com/stamparm/ipsum",date:g.updated||"",x:false})}}
 }catch{}
 // merge daily malicious domains (phishing + malware blocklists)
 try{const r=await fetch("assets/threat-domains.json",{cache:"no-store"});const g=await r.json();
  for(const it of (g.items||[])){const v=String(it.v).toLowerCase();if(!have.has(v)){have.add(v);data.push({v:it.v,type:"domain",malware:it.cat||"",source:it.source||"blocklist",url:it.url||"",date:it.date||g.updated||"",x:false})}}
 }catch{}
 // precompute verdicts
 for(const e of data){const a=window.IOCVerdict?window.IOCVerdict.assess(e.v,e.type):{verdict:["",""],tags:[]};e._v=e.kev?["Known exploited (KEV)","bad"]:e.eu?["Exploited (EUVD)","bad"]:a.verdict;e._cls=e._v[1];}
 for(const id of ["ci-range","ci-type","ci-verdict","ci-x","ci-ex","ci-q"])$(id)?.addEventListener("input",draw);
 $("ci-check")?.addEventListener("click",check);
 $("ci-csv")?.addEventListener("click",csv);
 draw();
}
function shown(){
 const since=days($("ci-range").value),ty=$("ci-type").value,vd=$("ci-verdict").value,xo=$("ci-x").checked,q=($("ci-q").value||"").trim().toLowerCase();
 return data.filter(e=>(e.date||"")>=since&&(ty==="all"||grp(e.type)===ty)&&(vd==="all"||e._cls===vd)&&(!xo||e.x)&&(!$("ci-ex")?.checked||(e.type==="cve"&&window.exploitFor?.(e.v)))
   &&(!q||(e.v+" "+(e.malware||"")+" "+(e.source||"")).toLowerCase().includes(q)))
  .sort((a,b)=>(b.date||"").localeCompare(a.date||""));
}
function draw(){
 const rows=shown();
 const c={bad:0,warn:0,ok:0,muted:0,info:0};data.forEach(e=>c[e._cls]=(c[e._cls]||0)+1);
 $("ci-count").textContent=`${rows.length} shown of ${data.length}`;
 $("ci-summary").innerHTML=[["Suspicious",c.bad,"bad"],["Review",c.warn,"warn"],["Needs check",c.muted,"muted"],["Benign / low",c.ok+c.info,"ok"],["From 𝕏",data.filter(e=>e.x).length,"x"]]
  .map(([l,n,cl])=>`<button class="ci-tile ci-${cl}" data-f="${cl}" type="button"><strong>${n}</strong><span>${l}</span></button>`).join("");
 $("ci-summary").querySelectorAll("[data-f]").forEach(b=>b.onclick=()=>{const f=b.dataset.f;if(f==="x"){$("ci-x").checked=!$("ci-x").checked}else{$("ci-verdict").value=$("ci-verdict").value===f?"all":f}draw()});
 const V={bad:"v-bad",warn:"v-warn",ok:"v-ok",info:"v-ok",muted:"v-muted"};
 body().innerHTML=rows.slice(0,600).map(e=>`<tr>
  <td><code${e.type==="cve"?' style="white-space:nowrap"':""}>${E(e.v)}</code></td>
  <td>${E(TYPE[e.type]||e.type)}</td>
  <td><span class="ci-vd ${V[e._cls]||"v-muted"}">${E(e._v[0])}</span></td>
  <td>${E(e.malware||"—")}${e.type==="cve"&&window.exploitLink?.(e.v)?"<br>"+window.exploitLink(e.v):""}${e.type==="cve"&&window.epssChip?.(e.v)?"<br><small>"+window.epssChip(e.v)+"</small>":""}</td>
  <td>${e.x?'<span class="tm-x">𝕏 </span>':""}${e.url?`<a href="${E(e.url)}" target="_blank" rel="noopener noreferrer">${E(e.source||"source")}</a>`:E(e.source||"—")}</td>
  <td style="white-space:nowrap">${E(e.date||"")}</td>
  <td class="ci-piv">${window.IOCVerdict?window.IOCVerdict.pivots(e.v,e.type):""}</td></tr>`).join("")
  ||`<tr><td colspan="7" style="padding:16px;color:var(--mute)">No indicators match. Try a longer window or clear the filters.</td></tr>`;
}
const body=()=>$("ci-rows");
function check(){const rows=shown();if(!rows.length)return;
 const txt="# Collected indicators ("+rows.length+")\n"+rows.map(e=>e.v).join("\n");
 try{sessionStorage.setItem("ioc-prefill",txt)}catch{}
 location.href="ioc-lookup.html?prefill=1";
}
function csv(){const rows=shown(),cell=x=>'"'+String(x??"").replace(/"/g,'""')+'"';
 const out=["Indicator,Type,Verdict,Malware,Source,URL,Date,FromX,PublicExploit",...rows.map(e=>[e.v,e.type,e._v[0],e.malware,e.source,e.url,e.date,e.x?"yes":"",e.type==="cve"?window.exploitFor?.(e.v)||"":""].map(cell).join(","))].join("\r\n");
 const a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+out],{type:"text/csv"}));a.href=u;a.download="collected-iocs.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500);}
init();
})();
