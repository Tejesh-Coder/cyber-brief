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
  const kindLabel = {kev:"CISA KEV",advisory:"Official advisory","vulnerability-note":"CERT-In vulnerability note",news:"Reported news"};
  const monthLabels = {"2026-06":"Jun 24–30","2026-07":"July","2026-08":"August","2026-09":"September","2026-10":"October","2026-11":"November","2026-12":"Dec 1–24"};
  const sortOptions = ["newest","oldest","due"];
  const controls = ["history-q","history-month","history-kind","history-region","history-topic","history-sector","history-severity","history-sort"];
  const defaultState = () => ({q:"",month:"",kind:"",region:"",topic:"",sector:"",severity:"",sort:"newest",page:1});
  let state = defaultState(), dataset = null, loadPromise = null, key = "", context = {view:"advisories",sub:"all"}, filtered = [];
  const pageSize = 24;
  const isIndia = r => r.region.startsWith("India");
  const isCisa = r => r.kind === "kev";
  const has = (r,t) => r.topics.includes(t);
  const inSector = (r,t) => r.sectors.includes(t);
  const isAdvisory = r => r.kind !== "news";
  const isCert = r => r.source === "CERT-In";
  const isThreat = r => r.topics.some(t => ["ransomware","phishing","identity","malware","supply","exploitation","ai","fraud","breach"].includes(t));
  function baseMatch(r,v,s) {
    if(v==="advisories"){
      if(s==="india")return isCert(r);
      if(s==="cisa")return isCisa(r);
      if(s==="bfsi")return isIndia(r)&&inSector(r,"finance");
      if(s==="network")return isAdvisory(r)&&(has(r,"network")||has(r,"cloud"));
      if(s==="ai")return isAdvisory(r)&&has(r,"ai");
      if(s==="ransomware")return has(r,"ransomware");
      return isAdvisory(r);
    }
    if(v==="news")return r.kind==="news";
    if(v==="threats")return isThreat(r);
    if(v==="vulnerabilities")return isCisa(r)||r.kind==="vulnerability-note"||has(r,"vulnerabilities");
    if(v==="ai")return has(r,"ai");
    if(v==="industry")return r.sectors.length>0;
    return true;
  }
  const titleFor=(v,s)=> v==="advisories"?({
    all:"Official advisory archive",india:"India · CERT-In",cisa:"CISA Known Exploited Vulnerabilities",bfsi:"India · Banking, Financial Services & Insurance",network:"Network, edge & cloud advisories",ai:"AI security advisories",ransomware:"Ransomware intelligence"
  }[s]||"Official advisory archive"):({overview:"Six-month intelligence pulse",news:"Historical cyber news",threats:"Historical threat themes",vulnerabilities:"Historical vulnerabilities & KEV",ai:"Historical AI security",industry:"Historical industry watch",analytics:"Six-month source trends",tools:"Historical intelligence export",archive:"Six-month intelligence archive"}[v]||"Historical intelligence");
  function load(){
    if(dataset)return Promise.resolve(dataset);
    if(!loadPromise){
      loadPromise=fetch("intelligence-history.json?v=20261224",{cache:"default"}).then(r=>{if(!r.ok)throw new Error("HTTP "+r.status);return r.json()}).then(d=>{
        if(!Array.isArray(d.records)||!(d.from&&d.to))throw new Error("Invalid archive");
        const byId=new Map();
        for(const r of d.records)if(r&&r.id&&r.date>=d.from&&r.date<=d.to&&r.title&&Array.isArray(r.topics)&&Array.isArray(r.sectors)&&safeLink(r.url))byId.set(r.id,r);
        d.records=[...byId.values()];dataset=d;return d;
      }).catch(e=>{loadPromise=null;throw e});
    }return loadPromise;
  }
  const selectors = {month:"history-month",kind:"history-kind",region:"history-region",topic:"history-topic",sector:"history-sector",severity:"history-severity",sort:"history-sort"};
  function sync(){
    $("history-q").value=state.q;
    for(const [k,id] of Object.entries(selectors))$(id).value=state[k];
  }
  function options(){
    const opt=(val,label)=>'<option value="'+E(val)+'">'+E(label)+'</option>';
    $("history-month").innerHTML=opt("","All months")+Object.entries(monthLabels).map(([v,l])=>opt(v,l+" 2026")).join("");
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
    return (!q||q.split(/\s+/).every(w=>text.includes(w)))&&(!state.month||r.date.startsWith(state.month))&&(!state.kind||r.kind===state.kind)&&(!state.region||(state.region==="india"?isIndia(r):!isIndia(r)))&&(!state.topic||has(r,state.topic))&&(!state.sector||inSector(r,state.sector))&&severityMatches(r,state.severity);
  }
  function sort(a,b){
    if(state.sort==="due")return (a.due||"9999").localeCompare(b.due||"9999")||b.date.localeCompare(a.date)||a.id.localeCompare(b.id);
    return (state.sort==="oldest"?a.date.localeCompare(b.date):b.date.localeCompare(a.date))||a.id.localeCompare(b.id);
  }
  function metric(base){
    const vals=[["Records",base.length],["CISA KEV CVEs",base.filter(isCisa).length],["CERT-In documents",base.filter(isCert).length],["India-related records",base.filter(isIndia).length]];
    $("history-metrics").innerHTML=vals.map(([l,n])=>'<div><span>'+E(l)+'</span><strong>'+n.toLocaleString()+'</strong></div>').join("");
  }
  function chart(rows){
    const groups=Object.entries(monthLabels).map(([m,l])=>{const x=rows.filter(r=>r.date.startsWith(m));return {m,l,kev:x.filter(isCisa).length,cert:x.filter(isCert).length,other:x.filter(r=>!isCisa(r)&&!isCert(r)).length}});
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
    const base=dataset.records.filter(r=>baseMatch(r,context.view,context.sub));
    metric(base);
    filtered=base.filter(matches).sort(sort);
    const total=filtered.length,pages=Math.max(1,Math.ceil(total/pageSize));state.page=Math.max(1,Math.min(pages,state.page));
    const start=(state.page-1)*pageSize,shown=filtered.slice(start,start+pageSize);
    $("history-count").textContent=total.toLocaleString()+" matching records"+(total?" · "+(start+1)+"–"+(start+shown.length):"")+" of "+base.length.toLocaleString()+" in this view";
    $("history-grid").innerHTML=shown.length?shown.map(card).join(""):'<div class="catalog-empty"><h3>No records match these filters</h3><p>Try a different month, source or search term.</p></div>';
    $("history-page").textContent="Page "+state.page+" of "+pages;
    $("history-prev").disabled=state.page<=1;$("history-next").disabled=state.page>=pages;
    $("history-pagination").hidden=pages<=1;
    $("history-export").disabled=!total;
    const showChart=context.view==="overview"||context.view==="analytics";
    $("history-chart").hidden=!showChart;if(showChart)chart(filtered);
  }
  function reset(){
    state=defaultState();sync();render();
  }
  function exportCSV(){
    if(!filtered.length)return;
    const csv=v=>{let t=String(v??"");if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
    const rows=[["Record ID","Date","Source","Type","Geography","Title","Severity","CVEs","Topics","Sectors","CISA Due Date","CISA ransomware status","CISA forensic triage","Summary","Action","Source URL"],...filtered.map(r=>[r.id,r.date,r.source,kindLabel[r.kind],r.region,r.title,r.severity,(r.cves||[]).join("; "),r.topics.map(x=>labels[x]||x).join("; "),r.sectors.map(x=>sectors[x]||x).join("; "),r.due,r.ransomware,r.forensic,r.summary,r.action,r.url])];
    const a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\uFEFF"+rows.map(x=>x.map(csv).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="cyber-intelligence-2026-06-24-to-2026-12-24.csv";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
  }
  options();
  $("history-q").addEventListener("input",()=>{state.q=$("history-q").value;state.page=1;render()});
  for(const [k,id] of Object.entries(selectors))$(id).addEventListener("change",()=>{const val=$(id).value;state[k]=k==="sort"&&!sortOptions.includes(val)?"newest":val;state.page=1;render()});
  $("history-reset").addEventListener("click",reset);
  $("history-prev").addEventListener("click",()=>{state.page--;render();$("history-count").scrollIntoView({block:"start"})});
  $("history-next").addEventListener("click",()=>{state.page++;render();$("history-count").scrollIntoView({block:"start"})});
  $("history-export").addEventListener("click",exportCSV);
  window.intelHistory={
    summary:()=>load().then(d=>({total:d.records.length,kev:d.records.filter(isCisa).length,cert:d.records.filter(isCert).length,news:d.records.filter(r=>r.kind==="news").length})),
    show(view,sub){
      const newKey=view+"/"+sub;if(key!==newKey){key=newKey;context={view,sub};state=defaultState();sync()}
      $("history-title").textContent=titleFor(view,sub);
      $("history-period").textContent="24 June – 24 December 2026 · historical snapshot";
      if(dataset){render();return}
      $("history-status").textContent="Loading the source-attributed archive…";$("history-export").disabled=true;
      load().then(d=>{
        $("history-status").textContent=d.records.length+" distinct records in the snapshot · CISA catalog version "+d.kevCatalogVersion+" · CERT-In advisory and vulnerability-note selection · selected news";
        render();
      }).catch(()=>{$("history-status").innerHTML='Could not load the archive. <button class="btn" id="history-retry" type="button">Retry</button>';$("history-retry").onclick=()=>window.intelHistory.show(context.view,context.sub)});
    }
  };
})();
