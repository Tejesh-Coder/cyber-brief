/* Source watch is separate from curated editions and the fixed historical archive. */
(()=>{
"use strict";
const $=id=>document.getElementById(id), E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=x=>{try{const u=new URL(x);return u.protocol==="https:"?u.href:""}catch{return ""}};
const kindName={advisory:"Official advisory",kev:"CISA KEV",vendor:"Vendor research / advisory",news:"Reported news"};
let data,pending,context="",filtered=[],selectedDay="";
const validDate=x=>/^\d{4}-\d{2}-\d{2}$/.test(x||"");
function load(){
 if(data)return Promise.resolve(data);
 if(!pending)pending=fetch("daily-source-watch.json?v="+Date.now(),{cache:"no-store"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()}).then(d=>{
   if(!Array.isArray(d.sources)||!Array.isArray(d.records)||!validDate(d.latestScan?.date))throw Error("Invalid source watch");
   d.sources=d.sources.filter(x=>x.id&&x.name&&safe(x.url));d.sourceMap=new Map(d.sources.map(x=>[x.id,x]));
   const unique=new Map();
   for(const r of d.records)if(r.id&&kindName[r.kind]&&validDate(r.date)&&r.title&&safe(r.url)&&d.sourceMap.has(r.source)&&!unique.has(r.id))unique.set(r.id,r);
   d.records=[...unique.values()];data=d;return d;
 }).catch(e=>{pending=null;throw e});
 return pending;
}
function tiles(id,arr){$(id).innerHTML=arr.map(([label,n,href])=>'<a href="'+E(href)+'"><span>'+E(label)+'</span><strong>'+E(n)+'</strong></a>').join("")}
const archiveTiles=(x={},day="")=>{const h=k=>"#"+(day?day+"/":"")+k;return [["Archive records",x.total??"—",h("advisories/all")],["CISA KEV CVEs",x.kev??"—",h("advisories/cisa")],["CERT-In documents",x.cert??"—",h("advisories/india")],["Archived news",x.news??"—",h("news/history")]]};
const activeSources=d=>d.sources.filter(s=>s.kind!=="directory");
const checkedCount=d=>activeSources(d).filter(s=>(d.latestScan.checked||[]).includes(s.id)).length;
function dailyTiles(d,day=""){
 const scanned=!!d&&(!day||(day>=d.latestScan.from&&day<=d.latestScan.to));
 const x=d?.records.filter(r=>day?r.date===day:(r.date>=d.latestScan.from&&r.date<=d.latestScan.to))||[], known=!!d;
 const n=k=>known?x.filter(r=>r.kind===k).length:"—";
 const h=k=>"#"+(day?day+"/":"")+k;
 return [["Official advisories",n("advisory"),h("advisories/daily")],["CISA KEV additions",n("kev"),h("advisories/daily-cisa")],["News / research",known?x.filter(r=>r.kind==="news"||r.kind==="vendor").length:"—",h("news/daily")],["Sources checked",known?(scanned?checkedCount(d)+"/"+activeSources(d).length:"Not scanned"):"—","#tools/daily"]];
}
function numbers(day=""){
 const nice=x=>new Date(x+"T00:00:00Z").toLocaleDateString(undefined,{weekday:"short",day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
 if($("archive-number-label"))$("archive-number-label").textContent=day?"Archive records for this day":"Six-month archive";
 if($("daily-number-label"))$("daily-number-label").textContent=day?"Daily source watch for this day":"Daily source watch";
 tiles("archive-number-grid",archiveTiles({},day));tiles("daily-number-grid",dailyTiles(null,day));
 if(day){
  window.intelHistory?.day(day).then(x=>{tiles("archive-number-grid",archiveTiles(x,day));$("archive-number-period").textContent=nice(day);}).catch(()=>{});
  load().then(d=>{tiles("daily-number-grid",dailyTiles(d,day));const inScan=day>=d.latestScan.from&&day<=d.latestScan.to;$("number-scan-date").textContent=nice(day)+(inScan?" · "+(d.latestScan.status==="partial"?"partial review":"latest review"):" · outside the latest source scan");}).catch(()=>{$("number-scan-date").textContent="Source watch unavailable"});
  return;
 }
 window.intelHistory?.summary().then(x=>{tiles("archive-number-grid",archiveTiles(x));$("archive-number-period").textContent=x.from+" to "+x.to;}).catch(()=>{});
 load().then(d=>{tiles("daily-number-grid",dailyTiles(d));$("number-scan-date").textContent=d.latestScan.from+" to "+d.latestScan.to+" · "+(d.latestScan.status==="partial"?"partial review":"latest review");}).catch(()=>{$("number-scan-date").textContent="Source watch unavailable"});
}
const sel=(id,values,first)=>{$(id).innerHTML='<option value="">'+E(first)+'</option>'+values.map(([v,l])=>'<option value="'+E(v)+'">'+E(l)+'</option>').join("")};
function base(r){
 const [v,s]=context.split("/");
 if(s==="daily-india")return r.region==="India"||data.sourceMap.get(r.source)?.region==="India";
 if(s==="daily-cisa")return r.kind==="kev";
 if(v==="news")return r.kind==="news"||r.kind==="vendor";
 if(v==="vulnerabilities")return r.kind==="kev"||(r.topics||[]).includes("vulnerabilities");
 if(v==="threats")return (r.topics||[]).some(t=>["exploitation","malware","phishing","ransomware","supply","identity","fraud","breach","ai"].includes(t));
 if(v==="ai")return (r.topics||[]).includes("ai");
 if(v==="industry")return !!r.sector;
 if(v==="advisories")return r.kind==="advisory"||r.kind==="kev"||r.kind==="vendor";
 return true;
}
function updateOptions(){
 sel("watch-date",[...new Set([...data.records.map(r=>r.date),...(selectedDay?[selectedDay]:[])])].sort().reverse().map(d=>[d,d]),"All publication dates");
 sel("watch-region",[...new Set(data.records.map(r=>r.region).filter(Boolean))].sort().map(x=>[x,x]),"All regions");
 sel("watch-source",data.sources.filter(s=>s.kind!=="directory").sort((a,b)=>a.name.localeCompare(b.name)).map(s=>[s.id,s.name]),"All sources");
}
function directory(){
 const d=data,checked=new Set(d.latestScan.checked||[]),unavailable=new Set(d.latestScan.unavailable||[]);
 $("watch-directory-count").textContent=checkedCount(d)+"/"+activeSources(d).length+" checked";
 $("watch-directory-note").textContent="Latest review: "+d.latestScan.date+". Configured public source pages are checked on a best-effort basis; not checked and unavailable are explicit. FIRST and ITU directories guide expansion.";
 $("watch-source-grid").innerHTML=[...d.sources].sort((a,b)=>a.kind.localeCompare(b.kind)||a.region.localeCompare(b.region)||a.name.localeCompare(b.name)).map(s=>'<div><a href="'+E(safe(s.url))+'" target="_blank" rel="noopener noreferrer">'+E(s.name)+' · '+E(s.region)+'</a><span class="check-tag '+(checked.has(s.id)?"checked":unavailable.has(s.id)?"unavailable":"")+'">'+E(s.kind==="directory"?"Directory":checked.has(s.id)?"Checked":unavailable.has(s.id)?"Unavailable":"Not checked")+'</span></div>').join("");
}
function sourceLink(r){
 const source=data.sourceMap.get(r.source);
 return '<a target="_blank" rel="noopener noreferrer" href="'+E(safe(r.url))+'">'+E(source.name)+' ↗</a>';
}
function card(r){
 const archive=r.archiveId?'<a href="'+(r.kind==="news"?"#news/history":r.kind==="kev"?"#advisories/cisa":"#advisories/india")+'">Six-month archive ↗</a>':"";
 const cves=(r.cves||[]).join(", ");
 return '<article class="history-item card"><div class="history-item-meta"><span class="history-kind '+E(r.kind)+'">'+E(kindName[r.kind])+'</span>'+ (r.severity?'<span class="history-severity '+E(r.severity==='known exploited'?'exploited':r.severity)+'">'+E(r.severity)+'</span>':"")+'<span>'+E(r.date)+'</span></div><div class="history-item-id">'+E(r.region)+' · '+E(r.kind==="kev"||r.kind==="advisory"?r.id:data.sourceMap.get(r.source).name)+'</div><h3>'+E(r.title)+'</h3>'+(r.summary?'<p class="history-summary">'+E(r.summary)+'</p>':"")+(cves?'<p class="history-cve"><b>CVEs:</b> '+E(cves)+'</p>':"")+'<div class="history-tags">'+(r.topics||[]).map(t=>'<span>'+E(t)+'</span>').join("")+(r.sector?'<span>'+E(r.sector)+'</span>':"")+'</div><div class="history-item-footer">'+sourceLink(r)+archive+'</div></article>';
}
function render(){
 if(!data||$("source-watch-panel").hidden)return;
 const rows=data.records.filter(base), q=$("watch-q").value.toLowerCase().trim(),date=$("watch-date").value,region=$("watch-region").value,source=$("watch-source").value,kind=$("watch-kind").value;
 filtered=rows.filter(r=>(!date||r.date===date)&&(!region||r.region===region)&&(!source||r.source===source)&&(!kind||r.kind===kind)&&(!q||[r.id,r.title,r.summary,r.region,r.sector,data.sourceMap.get(r.source).name,...(r.cves||[])].join(" ").toLowerCase().includes(q))).sort((a,b)=>b.date.localeCompare(a.date)||a.id.localeCompare(b.id));
 const m=[["Records in view",rows.length],["Official advisories",rows.filter(r=>r.kind==="advisory").length],["CISA KEV CVEs",rows.filter(r=>r.kind==="kev").length],["News / research",rows.filter(r=>r.kind==="news"||r.kind==="vendor").length]];
 $("watch-metrics").innerHTML=m.map(([l,n])=>'<div><span>'+E(l)+'</span><strong>'+n+'</strong></div>').join("");
 $("watch-count").textContent=filtered.length+" matching records"+(filtered.length>120?" · showing newest 120; use filters or CSV for all":"");
 $("watch-grid").innerHTML=filtered.length?filtered.slice(0,120).map(card).join(""):'<div class="catalog-empty"><h3>No matching verified records</h3><p>Try another date or source. This does not mean there were no threats.</p></div>';
 $("watch-export").disabled=!filtered.length;
}
function reset(){
 for(const id of ["watch-q","watch-date","watch-region","watch-source","watch-kind"])$(id).value="";
 render()
}
function exportCSV(){
 const cell=x=>{let t=String(x??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
 const rows=[["ID","Published date","Source","Type","Region","Title","Severity","CVEs","Topics","Sector","Summary","URL"],...filtered.map(r=>[r.id,r.date,data.sourceMap.get(r.source).name,kindName[r.kind],r.region,r.title,r.severity,(r.cves||[]).join(";"),(r.topics||[]).join(";"),r.sector,r.summary,r.url])];
 const a=document.createElement("a"),u=URL.createObjectURL(new Blob([rows.map(r=>r.map(cell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="daily-source-watch.csv";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
}
for(const id of ["watch-date","watch-region","watch-source","watch-kind"])$(id).addEventListener("change",render);
$("watch-q").addEventListener("input",render);$("watch-reset").addEventListener("click",reset);$("watch-export").addEventListener("click",exportCSV);
window.sourceWatch={numbers,show(v,s,date=""){
 const next=v+"/"+s, changed=context!==next||selectedDay!==date;context=next;selectedDay=date;
 $("watch-title").textContent=s==="daily-india"?"India daily source watch":s==="daily-cisa"?"CISA daily KEV watch":v==="tools"?"Worldwide source coverage":v==="news"?"Daily news source watch":v==="ai"?"Daily AI security watch":v==="industry"?"Daily industry intelligence":v==="vulnerabilities"?"Daily vulnerability watch":v==="threats"?"Daily threat watch":"Worldwide daily advisories";
 $("watch-status").textContent="Loading source coverage…";
 const key=context;
 load().then(d=>{if(key!==context||$("source-watch-panel").hidden)return;$("watch-status").textContent="Latest review: "+d.latestScan.date+" · "+checkedCount(d)+"/"+activeSources(d).length+" configured publication sources checked · "+(d.latestScan.note||"");if(changed){updateOptions();reset();$("watch-date").value=selectedDay}directory();render()}).catch(()=>{$("watch-status").textContent="Source watch unavailable. Reload to retry."});
}};
})();
