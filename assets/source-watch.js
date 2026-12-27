/* Source watch is separate from curated editions and the fixed historical archive. */
(()=>{
"use strict";
const $=id=>document.getElementById(id), E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=x=>{try{const u=new URL(x);return u.protocol==="https:"?u.href:""}catch{return ""}};
const kindName={advisory:"Official advisory",kev:"CISA KEV",vendor:"Vendor research / advisory",news:"Reported news",social:"Social media (unverified)"};
function remediation(r){
 if(r.action)return r.action;
 const t=(r.title+" "+(r.summary||"")).toLowerCase(),cv=(r.cves||[]).length?" ("+r.cves.join(", ")+")":"";
 if(r.kind==="kev")return "Known exploited: patch or apply the vendor mitigation"+cv+" now, prioritising internet-facing systems. If no fix is available, follow the vendor workaround or take the product offline. Hunt for signs of compromise on exposed instances.";
 if(r.kind==="advisory"){
  if(/ransomware/.test(t))return "Check offline backups are recent and restorable, enforce MFA on remote access, and review the advisory's indicators against EDR and network logs.";
  if(/phish|social engineering|scam/.test(t))return "Warn users about the lure, block the listed domains and senders, and enforce phishing-resistant MFA.";
  return "Read the advisory, identify affected products and versions in your estate, and apply the listed fixes"+cv+". Prioritise internet-facing and critical systems; apply workarounds where patches are not yet available.";
 }
 if(r.kind==="social")return "Early social-media signal: confirm it against the vendor advisory or original research before acting, then check your exposure"+cv+".";
 if(r.kind==="vendor")return "Apply the vendor's update or mitigation"+cv+", confirm affected versions in your inventory, and monitor for exploitation attempts.";
 if(/breach|leak|stolen|exposed/.test(t))return "Check whether you use the affected service or vendor, rotate exposed credentials or keys, and watch for follow-on phishing and fraud.";
 if(/ransomware/.test(t))return "Verify offline backups, restrict remote access with MFA, and hunt for the group's known tools and techniques.";
 if(/ai|llm|model|agent/.test(t))return "Review AI tools and integrations in use, restrict model and agent permissions, and log prompts, tool calls and data access.";
 return "Review the report, check whether your organisation uses the affected products or services, and apply vendor guidance.";
}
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
const activeSources=d=>d.sources.filter(s=>s.kind!=="directory"&&s.kind!=="social");
const checkedCount=d=>activeSources(d).filter(s=>(d.latestScan.checked||[]).includes(s.id)).length;
function dailyTiles(d,day=""){
 const scanned=!!d&&(!day||(day>=d.latestScan.from&&day<=d.latestScan.to));
 const x=d?.records.filter(r=>day?r.date===day:(r.date>=d.latestScan.from&&r.date<=d.latestScan.to))||[], known=!!d;
 const n=k=>known?x.filter(r=>r.kind===k).length:"—";
 const h=k=>"#"+(day?day+"/":"")+k;
 return [["Official advisories",n("advisory"),h("advisories/daily")],["CISA KEV additions",n("kev"),h("advisories/daily-cisa")],["News / research",known?x.filter(r=>r.kind==="news"||r.kind==="social"||r.kind==="vendor").length:"—",h("news/daily")],["Sources checked",known?(scanned?checkedCount(d)+"/"+activeSources(d).length:"Not scanned"):"—","#analytics/coverage"]];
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
 if(v==="news")return r.kind==="news"||r.kind==="vendor"||r.kind==="social";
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
 $("watch-directory-note").textContent="Latest review: "+d.latestScan.date+". Unavailable means the site blocks automated readers, is offline or has no readable list. X accounts and directories are listed for reference and not counted.";
 $("watch-source-grid").innerHTML=[...d.sources].sort((a,b)=>a.kind.localeCompare(b.kind)||a.region.localeCompare(b.region)||a.name.localeCompare(b.name)).map(s=>'<div><a href="'+E(safe(s.url))+'" target="_blank" rel="noopener noreferrer">'+E(s.name)+' · '+E(s.region)+'</a><span class="check-tag '+(checked.has(s.id)?"checked":unavailable.has(s.id)?"unavailable":"")+'">'+E(s.kind==="directory"?"Directory":s.kind==="social"?"X account, not counted":checked.has(s.id)?"Checked":unavailable.has(s.id)?"Unavailable":"Not checked")+'</span></div>').join("");
}
function sourceLink(r){
 const source=data.sourceMap.get(r.source);
 return '<a target="_blank" rel="noopener noreferrer" href="'+E(safe(r.url))+'">'+E(source.name)+' ↗</a>';
}
function card(r){
 const archive=r.archiveId?'<a href="'+(r.kind==="news"?"#news/history":r.kind==="kev"?"#advisories/cisa":"#advisories/india")+'">Six-month archive ↗</a>':"";
 const cves=(r.cves||[]).join(", ");
 return '<article class="history-item card"><div class="history-item-meta"><span class="history-kind '+E(r.kind)+'">'+E(kindName[r.kind])+'</span>'+ (r.severity?'<span class="history-severity '+E(r.severity==='known exploited'?'exploited':r.severity)+'">'+E(r.severity)+'</span>':"")+'<span>'+E(r.date)+'</span></div><div class="history-item-id">'+E(r.region)+' · '+E(r.kind==="kev"||r.kind==="advisory"?r.id:data.sourceMap.get(r.source).name)+'</div><h3>'+E(r.title)+'</h3>'+(r.summary?'<p class="history-summary">'+E(r.summary)+'</p>':"")+(cves?'<p class="history-cve"><b>CVEs:</b> '+E(cves)+'</p>':"")+'<div class="history-tags">'+(r.topics||[]).map(t=>'<span>'+E(t)+'</span>').join("")+(r.sector?'<span>'+E(r.sector)+'</span>':"")+'</div><details class="history-action"><summary>Remediation</summary><p>'+E(remediation(r))+'</p></details><div class="history-item-footer">'+sourceLink(r)+archive+'</div></article>';
}
let kevTotal=0;
function render(){
 if(!data||$("source-watch-panel").hidden)return;
 const rows=data.records.filter(base), q=$("watch-q").value.toLowerCase().trim(),date=$("watch-date").value,region=$("watch-region").value,source=$("watch-source").value,kind=$("watch-kind").value;
 filtered=rows.filter(r=>(!date||r.date===date)&&(!region||r.region===region)&&(!source||r.source===source)&&(!kind||r.kind===kind)&&(!q||[r.id,r.title,r.summary,r.region,r.sector,data.sourceMap.get(r.source).name,...(r.cves||[])].join(" ").toLowerCase().includes(q))).sort((a,b)=>b.date.localeCompare(a.date)||a.id.localeCompare(b.id));
 const m=[["Records in view",rows.length],["Official advisories",rows.filter(r=>r.kind==="advisory").length],["New CISA KEV CVEs",rows.filter(r=>r.kind==="kev"&&r.date>=daysAgo(30)).length],["News / research",rows.filter(r=>r.kind==="news"||r.kind==="social"||r.kind==="vendor").length]];
 const kevNote='<small class="watch-metric-note">'+'Last 30 days. '+(kevTotal?'<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener">'+kevTotal.toLocaleString()+' in CISA\'s full list ↗</a> · ':"")+'<a href="#advisories/cisa">Last six months</a></small>';
 $("watch-metrics").innerHTML=m.map(([l,n])=>'<div><span>'+E(l)+'</span><strong>'+n+'</strong>'+(l==="New CISA KEV CVEs"?kevNote:"")+'</div>').join("");
 $("watch-count").textContent=filtered.length+" matching records"+(filtered.length>120?" · showing newest 120; use filters or CSV for all":"");
 $("watch-grid").innerHTML=filtered.length?filtered.slice(0,120).map(card).join(""):'<div class="catalog-empty"><h3>No matching verified records</h3><p>Try another date or source. This does not mean there were no threats.</p></div>';
 for(const id of ["watch-export","watch-copy","watch-xlsx"])$(id).disabled=!filtered.length;
}
function reset(){
 for(const id of ["watch-q","watch-date","watch-region","watch-source","watch-kind"])$(id).value="";
 render()
}
const HEAD=["ID","Published date","Source","Type","Region","Title","Severity","CVEs","Remediation","Summary","Topics","Sector","URL"];
const rowOf=r=>[r.id,r.date,data.sourceMap.get(r.source).name,kindName[r.kind],r.region||"",r.title,r.severity||"",(r.cves||[]).join("; "),remediation(r),r.summary||"",(r.topics||[]).join("; "),r.sector||"",safe(r.url)];
const fname=ext=>"source-coverage"+($("watch-date").value?"-"+$("watch-date").value:selectedDay?"-"+selectedDay:"")+"."+ext;
function download(blob,name){const a=document.createElement("a"),u=URL.createObjectURL(blob);a.href=u;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)}
function flash(btn,msg){const t=btn.textContent;btn.textContent=msg;setTimeout(()=>{btn.textContent=t},1800)}
function exportCSV(){
 const cell=x=>{let t=String(x??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
 const rows=[HEAD,...filtered.map(rowOf)];
 download(new Blob(["\ufeff"+rows.map(r=>r.map(cell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}),fname("csv"));
}
function copyRows(e){
 const btn=e.currentTarget;
 const text=filtered.map((r,i)=>{const x=rowOf(r);return (i+1)+". "+x[5]+"\n   "+x[1]+" · "+x[2]+" · "+x[3]+(x[6]?" · "+x[6]:"")+(x[7]?"\n   CVEs: "+x[7]:"")+"\n   Remediation: "+x[8]+"\n   Source: "+x[12]}).join("\n\n");
 const header="Cyber AI Threat Daily News · source coverage"+($("watch-date").value?" · "+$("watch-date").value:"")+" · "+filtered.length+" records\n\n";
 const done=()=>flash(btn,"Copied ✓"),fail=()=>flash(btn,"Copy blocked");
 if(navigator.clipboard?.writeText)navigator.clipboard.writeText(header+text).then(done,fail);
 else{const ta=document.createElement("textarea");ta.value=header+text;document.body.appendChild(ta);ta.select();try{document.execCommand("copy");done()}catch{fail()}ta.remove()}
}
/* Minimal .xlsx writer: one sheet, inline strings, stored (uncompressed) zip. */
const CRC=(()=>{const t=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc32=b=>{let c=0xFFFFFFFF;for(let i=0;i<b.length;i++)c=CRC[(c^b[i])&255]^(c>>>8);return (c^0xFFFFFFFF)>>>0};
function zip(files){
 const enc=new TextEncoder(),parts=[],central=[];let off=0;
 for(const [name,str] of files){
  const n=enc.encode(name),d=enc.encode(str),c=crc32(d);
  const h=new DataView(new ArrayBuffer(30));h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint32(14,c,true);h.setUint32(18,d.length,true);h.setUint32(22,d.length,true);h.setUint16(26,n.length,true);
  parts.push(new Uint8Array(h.buffer),n,d);
  const ch=new DataView(new ArrayBuffer(46));ch.setUint32(0,0x02014b50,true);ch.setUint16(4,20,true);ch.setUint16(6,20,true);ch.setUint16(8,0x0800,true);ch.setUint32(16,c,true);ch.setUint32(20,d.length,true);ch.setUint32(24,d.length,true);ch.setUint16(28,n.length,true);ch.setUint32(42,off,true);
  central.push(new Uint8Array(ch.buffer),n);off+=30+n.length+d.length;
 }
 const size=central.reduce((a,x)=>a+x.length,0),e=new DataView(new ArrayBuffer(22));
 e.setUint32(0,0x06054b50,true);e.setUint16(8,files.length,true);e.setUint16(10,files.length,true);e.setUint32(12,size,true);e.setUint32(16,off,true);
 return new Blob([...parts,...central,new Uint8Array(e.buffer)],{type:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"});
}
function exportXLSX(){
 const X=v=>String(v??"").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
 const col=i=>{let s="";i++;while(i){const m=(i-1)%26;s=String.fromCharCode(65+m)+s;i=Math.floor((i-1)/26)}return s};
 const rows=[HEAD,...filtered.map(rowOf)];
 const widths=[24,13,22,18,14,50,14,26,70,60,24,16,50];
 const sheet='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>'+widths.map((w,i)=>'<col min="'+(i+1)+'" max="'+(i+1)+'" width="'+w+'" customWidth="1"/>').join("")+'</cols><sheetData>'+
  rows.map((r,ri)=>'<row r="'+(ri+1)+'">'+r.map((v,ci)=>'<c r="'+col(ci)+(ri+1)+'" t="inlineStr"'+(ri===0?' s="1"':' s="2"')+'><is><t xml:space="preserve">'+X(v)+'</t></is></c>').join("")+'</row>').join("")+
  '</sheetData><autoFilter ref="A1:'+col(HEAD.length-1)+rows.length+'"/></worksheet>';
 const styles='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF0F766E"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
 download(zip([
  ["[Content_Types].xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>'],
  ["_rels/.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'],
  ["xl/workbook.xml",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Source coverage" sheetId="1" r:id="rId1"/></sheets><definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">\'Source coverage\'!$A$1:$'+col(HEAD.length-1)+'$'+rows.length+'</definedName></definedNames></workbook>'],
  ["xl/_rels/workbook.xml.rels",'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>'],
  ["xl/styles.xml",styles],["xl/worksheets/sheet1.xml",sheet]
 ]),fname("xlsx"));
}
for(const id of ["watch-date","watch-region","watch-source","watch-kind"])$(id).addEventListener("change",render);
$("watch-q").addEventListener("input",render);$("watch-reset").addEventListener("click",reset);$("watch-export").addEventListener("click",exportCSV);$("watch-copy").addEventListener("click",copyRows);$("watch-xlsx").addEventListener("click",exportXLSX);
/* Visitor sync: two feeds that allow browser access are read live; everything else is our latest published review. */
const LIVE_KEV="https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
const LIVE_GHSA="https://api.github.com/advisories?type=reviewed&severity=critical&sort=published&direction=desc&per_page=30";
const daysAgo=n=>new Date(Date.now()-n*864e5).toISOString().slice(0,10);
const liveJSON=async u=>{const c=new AbortController(),t=setTimeout(()=>c.abort(),25000);try{const r=await fetch(u,{signal:c.signal,cache:"no-cache",credentials:"omit",referrerPolicy:"no-referrer"});if(!r.ok)throw Error(r.status);return await r.json()}finally{clearTimeout(t)}};
async function liveKEV(){
 const j=await liveJSON(LIVE_KEV);if(!Array.isArray(j.vulnerabilities))throw Error("Invalid KEV");
 kevTotal=j.vulnerabilities.length;
 return j.vulnerabilities.filter(v=>/^CVE-\d{4}-\d+$/.test(v.cveID||"")&&v.dateAdded>=daysAgo(30)).map(v=>({id:v.cveID,date:v.dateAdded,source:"cisa-kev",kind:"kev",title:v.vulnerabilityName||v.cveID,url:"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="+v.cveID,topics:["exploitation","vulnerabilities"],region:"United States",sector:"",severity:"known exploited",summary:v.shortDescription||"",cves:[v.cveID]}));
}
async function liveGHSA(){
 const j=await liveJSON(LIVE_GHSA);if(!Array.isArray(j))throw Error("Invalid advisories");
 return j.filter(a=>a.ghsa_id&&!a.withdrawn_at&&(a.published_at||"").slice(0,10)>=daysAgo(3)).map(a=>({id:a.ghsa_id,date:a.published_at.slice(0,10),source:"github-advisory",kind:"advisory",title:a.summary||a.ghsa_id,url:a.html_url,topics:["vulnerabilities","supply"],region:"Global",sector:"",severity:"critical",summary:"Critical open-source package advisory in the GitHub Advisory Database. Not evidence of exploitation.",cves:a.cve_id?[a.cve_id]:[]}));
}
function addLive(rows){
 let n=0;
 for(const r of rows){
  if(!data.sourceMap.has(r.source)||!validDate(r.date)||!safe(r.url))continue;
  if(data.records.some(x=>x.id===r.id||(r.kind==="kev"&&x.kind==="kev"&&(x.cves||[]).includes(r.id))))continue;
  data.records.push(r);n++;
 }
 return n;
}
let syncing=false;
async function syncNow(auto=false){
 if(syncing)return;syncing=true;
 const btn=$("watch-sync"),label=$("watch-sync-label"),out=$("watch-sync-result"),ids=["watch-date","watch-region","watch-source","watch-kind"];
 btn.disabled=true;btn.classList.add("busy");label.textContent="Syncing…";out.textContent="";
 const old=data,msg=[];
 try{
  data=null;pending=null;
  const [rev,kev,gh]=await Promise.allSettled([load(),liveKEV(),liveGHSA()]);
  if(rev.status==="rejected"){if(!old)throw Error("No data");data=old;pending=null}
  const live=(name,r)=>{if(r.status==="rejected")return name+": could not be reached";const n=addLive(r.value),last=r.value.map(x=>x.date).sort().pop();return name+": "+(n?n+" recent "+(n===1?"entry":"entries")+" added to this view":"nothing to add")+(last?", newest dated "+last:"")};
  msg.push(live("CISA KEV",kev),live("GitHub advisories",gh));
  msg.push(rev.status==="fulfilled"?checkedCount(data)+" of "+activeSources(data).length+" sources checked"+(data.latestScan.autoAt?", last collected "+new Date(data.latestScan.autoAt).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}):""):"Other sources: could not refresh, showing the earlier review");
  const keep=ids.map(id=>$(id).value);updateOptions();ids.forEach((id,i)=>{$(id).value=keep[i];if($(id).selectedIndex<0)$(id).value=""});
  directory();render();numbers(selectedDay);
  out.textContent="Synced at "+new Date().toLocaleTimeString([], {hour:"2-digit",minute:"2-digit"})+". "+msg.join(" · ")+".";
 }catch{data=old||null;pending=null;out.textContent="Sync failed. Check your connection and try again."}
 btn.classList.remove("busy");label.textContent="Synced ✓";
 if(out.textContent.startsWith("Sync failed"))label.textContent="Try again";
 setTimeout(()=>{btn.disabled=false;label.textContent="Sync now";syncing=false},auto===true||out.textContent.startsWith("Sync failed")?3000:30000);
}
$("watch-sync").addEventListener("click",()=>syncNow());
/* Language switch: the choice applies to every page, so reload to rebuild all views. */
const lang=$("watch-lang");
try{lang.checked=localStorage.getItem("catdn-all-languages")==="1"}catch{}
lang.addEventListener("change",()=>{try{localStorage.setItem("catdn-all-languages",lang.checked?"1":"0");location.reload()}catch{lang.checked=false;$("watch-lang-count").textContent=" (your browser blocks saved settings)"}});
const langCount=()=>{const n=data?.otherLanguagesHidden;$("watch-lang-count").textContent=n?" ("+n+" hidden)":""};
load().then(langCount).catch(()=>{});
/* Update by itself on opening and every 15 minutes while the page is on screen, unless the visitor is saving data. */
if(!navigator.connection?.saveData){setTimeout(()=>syncNow(true),4000);setInterval(()=>{if(!document.hidden)syncNow(true)},9e5)}
window.sourceWatch={numbers,show(v,s,date=""){
 const next=v+"/"+s, changed=context!==next||selectedDay!==date;context=next;selectedDay=date;
 $("watch-title").textContent=s==="daily-india"?"India daily source watch":s==="daily-cisa"?"CISA daily KEV watch":v==="tools"?"Worldwide source coverage":v==="news"?"Daily news source watch":v==="ai"?"Daily AI security watch":v==="industry"?"Daily industry intelligence":v==="vulnerabilities"?"Daily vulnerability watch":v==="threats"?"Daily threat watch":"Worldwide daily advisories";
 $("watch-status").textContent="Loading source coverage…";
 const key=context;
 load().then(d=>{if(key!==context||$("source-watch-panel").hidden)return;$("watch-status").textContent="Latest review: "+d.latestScan.date+" · "+checkedCount(d)+"/"+activeSources(d).length+" sources checked · "+(d.latestScan.note||"");if(changed){updateOptions();reset();$("watch-date").value=selectedDay}directory();render()}).catch(()=>{$("watch-status").textContent="Source watch unavailable. Reload to retry."});
}};
})();
