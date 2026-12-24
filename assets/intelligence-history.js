/* A dated, source-attributed historical intelligence archive. Daily editions are untouched. */
(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const E = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const safeLink = s => { try { const u = new URL(s); return u.protocol === "https:" ? u.href : ""; } catch { return ""; } };
  const labels = {
    ai:"AI security", ransomware:"Ransomware", phishing:"Phishing", identity:"Identity & credentials", malware:"Malware & botnets", supply:"Supply chain", exploitation:"Exploitation", vulnerabilities:"Vulnerabilities", network:"Network & edge", cloud:"Cloud & infrastructure", fraud:"Financial fraud", policy:"Governance & policy", breach:"Data breaches", research:"Threat research"
  };
  const sectors = {finance:"Banking & fintech", government:"Government & public services", health:"Healthcare", technology:"Technology & cloud", energy:"Energy & utilities", telecom:"Telecommunications", retail:"Retail", manufacturing:"Manufacturing"};
  const kindLabel = {kev:"CISA KEV",advisory:"Official advisory","vulnerability-note":"CERT-In vulnerability note",news:"News / threat research",vendor:"Vendor advisory / research"};
  let monthLabels = {};
  const sortOptions = ["newest","oldest","due","priority"];
  const controls = ["history-q","history-month","history-kind","history-region","history-topic","history-sector","history-severity","history-sort"];
  const defaultState = () => ({q:"",month:"",kind:"",region:"",topic:"",sector:"",severity:"",scope:"all",sort:"newest",page:1});
  let state = defaultState(), dataset = null, loadPromise = null, key = "", context = {view:"advisories",sub:"all"}, filtered = [];
  const pageSize = 24;
  const isIndia = r => r.region.startsWith("India");
  const isCisa = r => r.kind === "kev";
  const has = (r,t) => r.topics.includes(t);
  const inSector = (r,t) => r.sectors.includes(t);
  const isAdvisory = r => ["kev","advisory","vulnerability-note","vendor"].includes(r.kind);
  const rank=r=>isCisa(r)?0:/critical/i.test(r.severity)?1:/high/i.test(r.severity)?2:3;
  const isPatch=r=>isCisa(r)||(isAdvisory(r)&&has(r,"vulnerabilities")&&rank(r)<=2);
  const isCert = r => r.source === "CERT-In";
  const isThreat = r => r.topics.some(t => ["ransomware","phishing","identity","malware","supply","exploitation","ai","fraud","breach"].includes(t));
  function baseMatch(r,v,s) {
    if(v==="advisories"){
      if(s==="india")return isCert(r);
      if(s==="europe")return r.source==="CERT-EU"&&isAdvisory(r);
      if(s==="cisa")return isCisa(r);
      if(s==="bfsi")return isIndia(r)&&inSector(r,"finance");
      if(s==="network")return isAdvisory(r)&&(has(r,"network")||has(r,"cloud"));
      if(s==="ai")return isAdvisory(r)&&has(r,"ai");
      if(s==="ransomware")return has(r,"ransomware");
      return isAdvisory(r);
    }
    if(v==="overview"&&s==="patch")return isPatch(r);
    if(v==="news")return (r.kind==="news"||r.kind==="vendor")&&(s==="all"||s==="history"||has(r,s==="exploited"?"exploitation":s));
    if(v==="threats")return (s==="all"||s==="history")?isThreat(r):has(r,s);
    if(v==="vulnerabilities"){
      const vuln=isCisa(r)||r.kind==="vulnerability-note"||has(r,"vulnerabilities");if(!vuln)return false;
      if(s==="all"||s==="history")return true;
      if(s==="exploited")return isCisa(r);
      if(s==="critical")return false; // This tab is CVSS 9+, not source severity. Archive does not assume a numeric CVSS.
      if(s==="zero-day")return /zero.day/i.test(r.title);
      if(s==="suspected")return /suspected exploitation/i.test(r.title);
      if(s==="poc")return /proof.of.concept|public exploit/i.test(r.title);
      if(s==="not-exploited")return /not known exploited|no (?:known|public) exploitation/i.test(r.title);
      return false;
    }
    if(v==="ai")return has(r,"ai")&&((s==="all"||s==="history")||s==="attacks"&&isThreat(r)||s==="defence"&&has(r,"research")||s==="industry"&&has(r,"policy"));
    if(v==="industry")return s==="all"||s==="history"?r.sectors.length>0:inSector(r,s==="supply"?"retail":s);
    return true;
  }
  const titleFor=(v,s)=> v==="advisories"?({
    all:"Official advisory archive",europe:"CERT-EU · European advisories",india:"India · CERT-In",cisa:"CISA Known Exploited Vulnerabilities",bfsi:"India · Banking, Financial Services & Insurance",network:"Network, edge & cloud advisories",ai:"AI security advisories",ransomware:"Ransomware intelligence"
  }[s]||"Official advisory archive"):({overview:({dashboard:"Historical daily briefing",executive:"Executive intelligence analysis",patch:"Historical patch priority queue",history:"Six-month intelligence pulse"}[s]||"Six-month intelligence pulse"),news:"Historical cyber news",threats:"Historical threat themes",vulnerabilities:"Historical vulnerabilities & KEV",ai:"Historical AI security",industry:"Historical industry watch",analytics:"Six-month source trends",tools:"Historical intelligence export",archive:"Six-month intelligence archive"}[v]||"Historical intelligence");
  const iso=x=>/^\d{4}-\d{2}-\d{2}$/.test(x||"");
  const dateLabel=x=>new Date(x+"T00:00:00Z").toLocaleDateString(undefined,{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
  function periodStart(end){const [y,m,d]=end.split("-").map(Number),target=new Date(Date.UTC(y,m-7,1));const last=new Date(Date.UTC(target.getUTCFullYear(),target.getUTCMonth()+1,0)).getUTCDate();target.setUTCDate(Math.min(d,last));return target.toISOString().slice(0,10)}
  function monthsFor(from,to){const out={};let x=new Date(from.slice(0,7)+"-01T00:00:00Z");for(let i=0;i<240&&x.toISOString().slice(0,10)<=to;i++){out[x.toISOString().slice(0,7)]=x.toLocaleDateString(undefined,{month:"short",year:"numeric",timeZone:"UTC"});x.setUTCMonth(x.getUTCMonth()+1)}return out}
  const canonical=u=>{try{const x=new URL(u);x.hash="";for(const k of [...x.searchParams.keys()])if(/^utm_|^trk$|^m$|^hl$/i.test(k))x.searchParams.delete(k);return x.href.replace(/\/$/,"")}catch{return u}};
  function validRecord(r){return r&&r.id&&iso(r.date)&&r.title&&Array.isArray(r.topics)&&Array.isArray(r.sectors)&&safeLink(r.url)}
  async function mergeWatch(d){
    const byId=new Map(d.records.filter(validRecord).map(r=>[r.id,r])),byURL=new Set([...byId.values()].filter(r=>r.kind!=="kev").map(r=>canonical(r.url)));
    let newest=d.to;
    try{
      const f=await fetch("daily-source-watch.json?v="+Date.now(),{cache:"no-store"});if(!f.ok)throw Error(f.status);
      const w=await f.json(),src=new Map((w.sources||[]).map(x=>[x.id,x]));
      if(iso(w.latestScan?.to)&&w.latestScan.to>newest)newest=w.latestScan.to;
      for(const r of w.records||[]){
        if(!r.id||byId.has(r.id)||(r.archiveId&&byId.has(r.archiveId))||!iso(r.date)||!safeLink(r.url)||!r.title||!kindLabel[r.kind]||!src.has(r.source))continue;
        const k=canonical(r.url);if(r.kind!=="kev"&&byURL.has(k))continue;
        const s=src.get(r.source),cert=/^certin/.test(r.source),kind=cert&&r.id.startsWith("CIVN-")?"vulnerability-note":r.kind;
        byId.set(r.id,{id:r.id,date:r.date,source:cert?"CERT-In":r.kind==="kev"?"CISA KEV":s.name,kind,region:r.region||s.region||"Global",title:r.title,severity:r.severity||"Not rated",cves:r.cves||[],topics:r.topics||[],sectors:r.sector?[r.sector]:[],summary:r.summary||"",action:"Review the original source and apply organization-specific defensive guidance.",url:r.url});
        if(r.kind!=="kev")byURL.add(k);if(r.date>newest)newest=r.date;
      }
    }catch{/* Historical snapshot remains usable if the separate source watch is unavailable. */}
    d.records=[...byId.values()];d.to=newest;d.from=d.records.map(r=>r.date).filter(Boolean).sort()[0]||d.from;d.rangeFrom=periodStart(newest);if(d.rangeFrom<d.from)d.rangeFrom=d.from;monthLabels=monthsFor(d.from,d.to);return d;
  }
  function load(){
    if(dataset)return Promise.resolve(dataset);
    if(!loadPromise){
      loadPromise=fetch("intelligence-history.json?v=20261224-v7",{cache:"default"}).then(r=>{if(!r.ok)throw new Error("HTTP "+r.status);return r.json()}).then(async d=>{
        if(!Array.isArray(d.records)||!(d.from&&d.to))throw new Error("Invalid archive");
        dataset=await mergeWatch(d);options();return dataset;
      }).catch(e=>{loadPromise=null;throw e});
    }return loadPromise;
  }
  const periodRows=d=>d.records.filter(r=>r.date>=d.rangeFrom&&r.date<=d.to);
  function scopeRows(d){const date=context.date||d.to;if(state.scope==="day")return d.records.filter(r=>r.date===date);if(state.scope==="month")return d.records.filter(r=>r.date.startsWith(date.slice(0,7)));return periodRows(d)}
  const selectors = {scope:"history-scope",month:"history-month",kind:"history-kind",region:"history-region",topic:"history-topic",sector:"history-sector",severity:"history-severity",sort:"history-sort"};
  function sync(){
    $("history-q").value=state.q;
    for(const [k,id] of Object.entries(selectors))$(id).value=state[k];
  }
  function options(){
    const opt=(val,label)=>'<option value="'+E(val)+'">'+E(label)+'</option>';
    $("history-month").innerHTML=opt("","All months")+Object.entries(monthLabels).map(([v,l])=>opt(v,l)).join("");
    $("history-topic").innerHTML=opt("","All themes")+Object.entries(labels).map(([v,l])=>opt(v,l)).join("");
    $("history-sector").innerHTML=opt("","All sectors / unassigned")+Object.entries(sectors).map(([v,l])=>opt(v,l)).join("");
  }
  function severityMatches(r,k){
    if(!k)return true;
    const s=String(r.severity).toLowerCase();
    return k==="unrated"?!["critical","high","medium","low"].includes(s):s===k;
  }
  function matches(r){
    const q=state.q.trim().toLowerCase(),text=[r.id,r.title,r.product,r.source,r.region,r.summary,r.date,(r.cves||[]).join(" "),r.topics.map(x=>labels[x]||x).join(" "),r.sectors.map(x=>sectors[x]||x).join(" ")].join(" ").toLowerCase();
    return (!q||q.split(/\s+/).every(w=>text.includes(w)))&&(!state.month||r.date.startsWith(state.month))&&(!state.kind||r.kind===state.kind)&&(!state.region||(state.region==="india"?isIndia(r):state.region==="eu"?r.region==="European Union"||r.source==="CERT-EU":state.region==="us"?isCisa(r)||r.region==="United States":!isIndia(r)))&&(!state.topic||has(r,state.topic))&&(!state.sector||inSector(r,state.sector))&&severityMatches(r,state.severity);
  }
  function sort(a,b){
    if(state.sort==="priority")return rank(a)-rank(b)||b.date.localeCompare(a.date)||a.id.localeCompare(b.id);
    if(state.sort==="due")return (a.due||"9999").localeCompare(b.due||"9999")||b.date.localeCompare(a.date)||a.id.localeCompare(b.id);
    return (state.sort==="oldest"?a.date.localeCompare(b.date):b.date.localeCompare(a.date))||a.id.localeCompare(b.id);
  }
  function metric(base){
    const vals=[["Records",base.length],["CISA KEV CVEs",base.filter(isCisa).length],["CERT-In documents",base.filter(isCert).length],["Critical / KEV records",base.filter(r=>rank(r)<=1).length]];
    $("history-metrics").innerHTML=vals.map(([l,n])=>'<div><span>'+E(l)+'</span><strong>'+n.toLocaleString()+'</strong></div>').join("");
  }
  function chart(rows){
    const months=state.scope==="all"?monthsFor(dataset.rangeFrom,dataset.to):monthsFor(context.date||dataset.to,context.date||dataset.to);
    const groups=Object.entries(months).map(([m,l])=>{const x=rows.filter(r=>r.date.startsWith(m));return {m,l,kev:x.filter(isCisa).length,cert:x.filter(isCert).length,other:x.filter(r=>!isCisa(r)&&!isCert(r)).length}});
    const max=Math.max(1,...groups.map(x=>x.kev+x.cert+x.other));
    $("history-chart").innerHTML='<h3>Monthly intelligence volume</h3><p class="note">Separate counts by source category · records, not unique incidents or risk scores.</p><div class="history-legend"><span class="kev-dot">CISA KEV</span><span class="cert-dot">CERT-In</span><span class="other-dot">Other reporting</span></div>'+groups.map(g=>{const total=g.kev+g.cert+g.other;return '<div class="history-chart-row"><span>'+E(g.l)+'</span><div class="history-track" aria-label="'+E(g.l)+': '+total+' records"><i class="kev-bar" style="width:'+(100*g.kev/max)+'%"></i><i class="cert-bar" style="width:'+(100*g.cert/max)+'%"></i><i class="other-bar" style="width:'+(100*g.other/max)+'%"></i></div><b>'+total+'</b></div>'}).join("");
  }
  function link(u,label){const safe=safeLink(u);return safe?'<a href="'+E(safe)+'" target="_blank" rel="noopener noreferrer">'+E(label)+' ↗</a>':""}
  function card(r){
    const rating=String(r.severity||"Not rated"),rated=/^(critical|high|medium|low)$/i.test(rating),sev=rated?rating.toLowerCase():"";
    const dateLabel=r.kind==="kev"?"Added":r.kind==="news"?"Published":"Issued";
    const tags=[...r.topics,...r.sectors].map(x=>labels[x]||sectors[x]||x).slice(0,5);
    const cves=(r.cves||[]).filter(x=>x!==r.id);
    const showSummary=!(r.kind==="vulnerability-note"||r.summary?.startsWith("CERT-In published a security notice")||r.summary?.startsWith("CERT-In identifies security weaknesses"));
    const summary=showSummary&&r.summary?'<p class="history-summary">'+E(r.summary)+'</p>':"";
    const due=r.due?'<span><b>CISA due:</b> '+E(r.due)+'</span>':"";
    const forensic=r.forensic&&r.forensic!=="Not specified"?'<span><b>Forensic triage:</b> '+E(r.forensic)+'</span>':"";
    const ransomware=r.ransomware?'<span><b>Ransomware use:</b> '+E(r.ransomware)+'</span>':"";
    const details=r.action?'<details class="history-action"><summary>Defensive action'+(r.kind==="kev"?' · CISA':' / analyst guidance')+'</summary><p>'+E(r.action)+'</p></details>':"";
    const related=r.related?.length?'<p class="history-related">Related advisory: '+r.related.map(id=>E(id)).join(", ")+'</p>':"";
    return '<article class="history-item card"><div class="history-item-meta"><span class="history-kind '+E(r.kind)+'">'+E(kindLabel[r.kind]||r.kind)+'</span>'+(r.kind==="kev"?'<span class="history-severity exploited">Known exploited</span>':rated?'<span class="history-severity '+E(sev)+'">'+E(rating)+'</span>':'')+'<span>'+E(dateLabel+" "+r.date)+'</span></div><div class="history-item-id">'+E(r.id)+(isIndia(r)?' · India':'')+'</div><h3>'+E(r.title)+'</h3>'+summary+(cves.length?'<p class="history-cve"><b>Referenced CVEs:</b> '+E(cves.join(", "))+'</p>':'')+((due||forensic||ransomware)?'<div class="history-facts">'+due+forensic+ransomware+'</div>':'')+(tags.length?'<div class="history-tags">'+tags.map(t=>'<span>'+E(t)+'</span>').join("")+'</div>':'')+related+details+'<div class="history-item-footer">'+link(r.url,r.source)+(r.kind==="kev"?link("https://nvd.nist.gov/vuln/detail/"+r.id,"CVE details"):'')+'</div></article>';
  }
  function render(){
    if(!dataset||$("history-panel").hidden)return;
    const scope=scopeRows(dataset),base=scope.filter(r=>baseMatch(r,context.view,context.sub));
    const range=state.scope==="day"?dateLabel(context.date||dataset.to):state.scope==="month"?monthLabels[(context.date||dataset.to).slice(0,7)]||dateLabel(context.date||dataset.to):dateLabel(dataset.rangeFrom)+" – "+dateLabel(dataset.to);
    $("history-period").textContent=range+(context.noEdition&&state.scope==="day"?" · archived records; no curated daily edition":" · source publication dates");
    $("history-status").textContent=scope.length+" distinct records in the selected period · "+new Set(scope.map(r=>r.date)).size+" publication dates · verified backfill + daily source watch (partial coverage)";
    const extra=$("history-overview-extra"),overview=context.view==="overview"&&["executive","patch","history","dashboard"].includes(context.sub);
    extra.hidden=!overview;
    if(overview){
      const cves=new Set(scope.flatMap(r=>r.cves||[])),priority=scope.filter(isPatch).length,top=[...new Set(scope.map(r=>r.source))].map(source=>[source,scope.filter(r=>r.source===source).length]).sort((a,b)=>b[1]-a[1]).slice(0,4);
      const reason=context.sub==="patch"?"Historical priority list: CISA KEV first, then source-rated critical and high vulnerability documents. This is not a list of your organization's outstanding patches.":context.sub==="executive"?"Source-backed executive analysis of the selected period. Counts indicate publication volume, not the number of attacks or your organizational risk.":"The archive shows dated public intelligence; missing dates are not evidence of safety.";
      extra.innerHTML='<div class="card history-exec"><p>'+E(reason)+'</p><div class="history-exec-metrics"><div><b>'+cves.size+'</b><span>Distinct CVEs referenced</span></div><div><b>'+priority+'</b><span>Priority vulnerability records</span></div><div><b>'+new Set(scope.map(r=>r.source)).size+'</b><span>Publishing sources</span></div></div><div class="history-publisher-strip">'+top.map(([s,n])=>'<span>'+E(s)+' <b>'+n+'</b></span>').join("")+'</div></div>';
    }
    filtered=base.filter(matches).sort(sort);
    metric(filtered);
    const total=filtered.length,pages=Math.max(1,Math.ceil(total/pageSize));state.page=Math.max(1,Math.min(pages,state.page));
    const start=(state.page-1)*pageSize,shown=filtered.slice(start,start+pageSize);
    $("history-count").textContent=total.toLocaleString()+" matching records"+(total?" · "+(start+1)+"–"+(start+shown.length):"")+" of "+base.length.toLocaleString()+" in this view";
    $("history-grid").innerHTML=shown.length?shown.map(card).join(""):'<div class="catalog-empty"><h3>No verified records for this selection</h3><p>Choose another date or the full six-month window. Missing records do not mean there were no threats.</p></div>';
    $("history-page").textContent="Page "+state.page+" of "+pages;
    $("history-prev").disabled=state.page<=1;$("history-next").disabled=state.page>=pages;
    $("history-pagination").hidden=pages<=1;
    $("history-export").disabled=!total;
    const showChart=(context.view==="overview"&&context.sub!=="patch"&&context.sub!=="dashboard")||context.view==="analytics";
    $("history-chart").hidden=!showChart;if(showChart)chart(filtered);
  }
  function reset(){
    state=defaultState();state.scope=context.scope||"all";state.sort=context.sub==="patch"?"priority":"newest";sync();render();
  }
  function exportCSV(){
    if(!filtered.length)return;
    const csv=v=>{let t=String(v??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
    const rows=[["Record ID","Date","Source","Type","Geography","Title","Severity","CVEs","Topics","Sectors","CISA Due Date","CISA ransomware status","CISA forensic triage","Summary","Action","Source URL"],...filtered.map(r=>[r.id,r.date,r.source,kindLabel[r.kind],r.region,r.title,r.severity,(r.cves||[]).join("; "),r.topics.map(x=>labels[x]||x).join("; "),r.sectors.map(x=>sectors[x]||x).join("; "),r.due,r.ransomware,r.forensic,r.summary,r.action,r.url])];
    const a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\uFEFF"+rows.map(x=>x.map(csv).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="cyber-intelligence-"+(context.date||dataset.to)+".csv";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
  }
  options();
  $("history-q").addEventListener("input",()=>{state.q=$("history-q").value;state.page=1;render()});
  for(const [k,id] of Object.entries(selectors))$(id).addEventListener("change",()=>{const val=$(id).value;state[k]=k==="sort"&&!sortOptions.includes(val)?"newest":val;state.page=1;render()});
  $("history-reset").addEventListener("click",reset);
  $("history-prev").addEventListener("click",()=>{state.page--;render();$("history-count").scrollIntoView({block:"start"})});
  $("history-next").addEventListener("click",()=>{state.page++;render();$("history-count").scrollIntoView({block:"start"})});
  $("history-export").addEventListener("click",exportCSV);
  window.intelHistory={
    day:date=>load().then(d=>{const r=d.records.filter(x=>x.date===date);return {date,total:r.length,kev:r.filter(isCisa).length,cert:r.filter(isCert).length,news:r.filter(x=>x.kind==="news"||x.kind==="vendor").length}}),
    summary:()=>load().then(d=>{const r=periodRows(d);return {from:d.rangeFrom,to:d.to,total:r.length,kev:r.filter(isCisa).length,cert:r.filter(isCert).length,news:r.filter(x=>x.kind==="news"||x.kind==="vendor").length}}),
    calendar:()=>load().then(d=>{const counts={};for(const r of d.records)counts[r.date]=(counts[r.date]||0)+1;return {from:d.from,to:d.to,counts}}),
    show(view,sub,options={}){
      const newKey=view+"/"+sub+"/"+(options.date||"")+"/"+(options.scope||"all");if(key!==newKey){key=newKey;context={view,sub,date:options.date,scope:options.scope||"all",noEdition:!!options.noEdition};state=defaultState();state.scope=context.scope;state.sort=sub==="patch"?"priority":"newest";sync()}
      $("history-title").textContent=titleFor(view,sub);
      if(dataset){render();return}
      $("history-period").textContent="Loading intelligence…";$("history-status").textContent="Loading the source-attributed archive…";$("history-export").disabled=true;
      load().then(()=>{sync();render()}).catch(()=>{$("history-status").innerHTML='Could not load the archive. <button class="btn" id="history-retry" type="button">Retry</button>';$("history-retry").onclick=()=>window.intelHistory.show(context.view,context.sub,context)});
    }
  };
})();
