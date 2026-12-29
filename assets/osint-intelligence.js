'use strict';
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const n=document.createElement(tag); if(text!==undefined)n.textContent=text; if(cls)n.className=cls; return n; };
const https = url => { try { const u=new URL(url); return u.protocol==='https:' && !u.username && !u.password ? u.href : ''; } catch { return ''; } };
const link = (url,label,cls) => { const href=https(url); if(!href)return el('span',label,cls); const a=el('a',label,cls); a.href=href;a.target='_blank';a.rel='noopener noreferrer';return a; };
const list = x => Array.isArray(x)?x:[];
const norm = x => String(x??'').toLowerCase().replace(/\[\.\]/g,'.').replace(/^hxxp/,'http').trim();
const matches = (obj,q) => !q || norm(Object.values(obj).flat().join(' ')).includes(q);
const defang = (v,t) => ['domain','url','ipv4','cidr'].includes(t) ? String(v).replace(/^https?:/i,m=>m.toLowerCase().replace('http','hxxp')).replace(/\./g,'[.]') : String(v);
const labels = {ipv4:'IPv4',ipv6:'IPv6',cidr:'CIDR',domain:'Domain',url:'URL',sha256:'SHA-256',sha1:'SHA-1',md5:'MD5'};
const states = {'auth-required':'Credentials required','link-only':'Provider link only','index-reviewed':'Public index reviewed','publication-reviewed':'Publication reviewed','unavailable':'Unavailable','unverified':'Not reviewed'};
const tabs = {
 overview:['All reports','Newest first. Select a headline to read the original.'],
 iocs:['Indicators','Historical public observations, with original sources and context. Search raw or defanged indicators.'],
 banking:['Banking threats','Banking, financial services and payment-related intelligence.'],
 phishing:['Phishing & fraud','Phishing, credential theft, scams and social engineering.'],
 cloud:['Cloud & AI','Cloud security, APIs, AI and model supply-chain threats.'],
 regional:['India & GCC','Public intelligence relevant to India and GCC countries.'],
 sources:['Sources','Review status and access requirements, not a live feed connectivity test.']
};
/* sources that publish one notice per flaw: those belong in the vulnerability search */
const FLAWS=new Set(['nvd','ubuntu','debian','rustsec','kubernetes','gcp']);
let snapshot=null, watch=null, reportData=[], sourceMap=new Map(), active='overview', page=1, filtered=[];
const size=18;
const dateSort=(a,b)=>String(b.date||'').localeCompare(String(a.date||''));
const canonical=url=>{try{const u=new URL(url);u.hash='';for(const k of [...u.searchParams.keys()])if(/^utm_|^fbclid$|^gclid$/i.test(k))u.searchParams.delete(k);return u.toString().replace(/\/$/,'');}catch{return String(url);}};
function reportCard(r){
 const card=el('article',undefined,'record');
 const meta=el('div',undefined,'meta');meta.append(el('span',r.date||'Date not stated'),el('span',r.sourceName||r.source),el('span',r.origin));card.append(meta,el('h3',r.title));
 const tags=el('div',undefined,'tags'); for(const v of [...new Set([...list(r.topics),...list(r.cves),r.region,r.sector,r.actor].filter(Boolean))])tags.append(el('span',v,'tag'));if(tags.childNodes.length)card.append(tags);
 if(r.summary)card.append(el('p',r.summary));else if(r.archiveId)card.append(el('p','Archived reference — see original source.'));
 card.append(link(r.url,'Original publication ↗'));return card;
}
/* reports read as a timeline: one block per day */
function timeline(rows){
 const days=new Map();for(const r of rows){const d=r.date||'';if(!days.has(d))days.set(d,[]);days.get(d).push(r);}
 return [...days].map(([d,L])=>{const box=el('div',undefined,'day'),m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(d),h=el('h3',m?(+m[3])+' '+MON[+m[2]-1].slice(0,3):'No date');if(m)h.append(el('small',new Date(d+'T12:00:00Z').toLocaleDateString('en-GB',{weekday:'long',timeZone:'UTC'})));
  const ol=el('ol');for(const r of L){const li=el('li'),t=el('h4');t.append(link(r.url,r.title));li.append(t);if(r.summary)li.append(el('p',r.summary));const by=el('p',undefined,'by');by.append(el('b',r.sourceName||r.source));const x=[r.origin==='Curated OSINT'?'picked by hand':'',r.actor,r.region&&r.region!=='Global'?r.region:'',...list(r.cves).slice(0,3)].filter(Boolean);if(x.length)by.append(document.createTextNode(', '+x.join(', ')));li.append(by);if(r.also?.length){const p=el('p','Also reported by ','by also');r.also.forEach((a,i)=>{if(i)p.append(document.createTextNode(', '));p.append(link(a.url,a.sourceName||a.source));});li.append(p);}ol.append(li);}
  box.append(h,ol);return box;});
}
function sourceCard(s){
 const card=el('article',undefined,'source-card');card.append(el('span',states[s.status]||'Not reviewed','state'),el('h3',s.name),el('div',s.category+' · '+s.mode,'meta'),el('p','Last review: '+(s.lastChecked||'Not recorded')),el('p',s.note||''),link(s.url,'Provider / documentation ↗'));if(s.terms)card.append(link(s.terms,'Access / usage terms ↗','terms'));return card;
}
function table(rows){
 const sc=el('div',undefined,'table-scroll'),t=el('table'),head=el('thead'),tr=el('tr');
 for(const v of ['Indicator (defanged)','Type','Publication date','Context / status','Source'])tr.append(el('th',v));head.append(tr);t.append(head);
 const body=el('tbody');for(const r of rows){const tr=el('tr'),v=el('td');v.append(el('code',defang(r.value,r.type)));tr.append(v,el('td',labels[r.type]||r.type),el('td',r.date),el('td',r.context+' · '+r.status));const td=el('td');td.append(link(r.url,sourceMap.get(r.source)||r.source));tr.append(td);body.append(tr);}t.append(body);sc.append(t);return sc;
}
function subset(r){
 const text=[...list(r.topics),r.title,r.sector].join(' ').toLowerCase();
 switch(active){
 case 'banking':return /bank|financ|bfsi|payment|\brbi\b|\bsebi\b|\bsama\b/.test(text);
 case 'phishing':return /phish|fraud|scam|social.engineer|credential.theft|smish/.test(text);
 case 'malware':return /malware|ransom|exploit|backdoor|botnet|trojan/.test(text);
 case 'cloud':return /cloud|\bai\b|artificial.intelligence|\bapi\b|kubernetes|model.ingestion|llm/.test(text);
 case 'actors':return Boolean(r.actor);
 case 'regional':return /\bindia\b|\bsaudi\b|\briyadh\b|\bgcc\b|\buae\b|\bemirates\b|\bqatar\b|\bkuwait\b|\bbahrain\b|\boman\b|cert.in|\brbi\b|\bsebi\b/.test([r.region,r.sourceName,r.title].join(' ').toLowerCase());
 default:return true;
 }
}
const MON=['January','February','March','April','May','June','July','August','September','October','November','December'];
const niceDate=d=>{const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(String(d||''));return m?(+m[3])+' '+MON[+m[2]-1]+' '+m[1]:String(d||'');};
function populateDates(base,sel){
 const dates=[...new Set(base.map(x=>String(x.date||'')).filter(s=>/^\d{4}-\d{2}-\d{2}$/.test(s)))].sort().reverse();
 const sig=dates.join(',');if(sel.dataset.sig===sig)return;sel.dataset.sig=sig;
 const cur=sel.value;
 sel.replaceChildren();const all=new Option('All dates','');sel.append(all);
 for(const d of dates)sel.append(new Option(niceDate(d),d));
 sel.value=dates.includes(cur)?cur:'';
}
function render(){
 const [title,desc]=tabs[active]; $('section-title').textContent=title;$('section-description').textContent=desc;
 const isIOC=active==='iocs',isSource=active==='sources';$('type-filter').hidden=!isIOC;$('export').hidden=!isIOC;
 $('search').placeholder=isIOC?'Search IP, domain, URL or hash…':isSource?'Search provider, status or category…':'Search title, CVE, source or topic…';
 const q=norm($('search').value),type=$('type-filter').value;
 const base=isIOC?list(snapshot?.indicators):isSource?list(snapshot?.sources):reportData.filter(subset);
 const df=$('date-filter');df.hidden=isSource;if(isSource)df.value='';else populateDates(base,df);
 const date=df.hidden?'':df.value;
 filtered=base.filter(x=>(!isIOC||!type||x.type===type)&&(!date||String(x.date||'')===date)&&matches(isIOC?{...x,sourceName:sourceMap.get(x.source),defanged:defang(x.value,x.type)}:isSource?{...x,statusLabel:states[x.status]}:x,q));
 if(isIOC)filtered.sort(dateSort);
 const pages=Math.max(1,Math.ceil(filtered.length/size));page=Math.min(page,pages);
 $('result-count').textContent=filtered.length+' of '+base.length+' '+(isIOC?'indicators':isSource?'sources':'reports');
 $('result-context').textContent=isIOC?'Historical, not live verdicts':isSource?'Directory review status':watch?'Curated + read-only context':'Curated reports only';
 $('export').disabled=!filtered.length;$('pagination').hidden=pages<=1;$('page-label').textContent='Page '+page+' of '+pages;$('prev').disabled=page<=1;$('next').disabled=page>=pages;
 const rows=filtered.slice((page-1)*size,page*size),result=$('results');result.replaceChildren();
 if(!rows.length){result.append(el('div',snapshot===null&&(isIOC||isSource)?'OSINT snapshot unavailable. Try again later.':q||type?'No matching results. Try another search.':'No verified entries in this category yet.','empty'));return;}
 if(isIOC)result.append(table(rows));else if(!isSource)result.append(...timeline(rows));else{const grid=el('div',undefined,isSource?'source-grid':'report-grid');for(const row of rows)grid.append(isSource?sourceCard(row):reportCard(row));result.append(grid);}
}
function selectTab(t,clear=true){if(t==='malware'||t==='actors'){location.replace(t==='malware'?'trending-malware.html':'threat-actors.html');return;}active=Object.hasOwn(tabs,t)?t:'overview';page=1;if(clear){$('search').value='';$('type-filter').value='';$('date-filter').value='';}for(const btn of $('tabs').querySelectorAll('button'))btn.setAttribute('aria-pressed',String(btn.dataset.tab===active));render();}
function combine(){
 sourceMap=new Map(list(snapshot?.sources).map(s=>[s.id,s.name]));
 const curated=list(snapshot?.reports).map(r=>({...r,sourceName:sourceMap.get(r.source)||r.source,origin:'Curated OSINT'}));
 const wnames=new Map(list(watch?.sources).map(s=>[s.id,s.name]));
 const known=new Set(curated.map(r=>canonical(r.url))),context=[];
 for(const r of list(watch?.records)){const key=canonical(r.url);if(!https(r.url)||known.has(key))continue;known.add(key);context.push({...r,sourceName:wnames.get(r.source)||r.source,origin:'Daily source watch'});}
 const all=[...curated,...context.filter(r=>r.kind!=='kev'&&!FLAWS.has(r.source))].sort(dateSort);reportData=window.groupStories?window.groupStories(all,r=>({title:r.title,date:r.date,source:r.source,news:r.kind==='news'})):all;
 $('metric-iocs').textContent=snapshot?list(snapshot.indicators).length:'—';$('metric-reports').textContent=snapshot?curated.length:'—';$('metric-sources').textContent=snapshot?list(snapshot.sources).length:'—';$('metric-watch').textContent=watch?context.length:'—';
 (()=>{const d=snapshot?.latestScan?.date;let out='Unavailable';if(d){const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(d);if(m){const M=['January','February','March','April','May','June','July','August','September','October','November','December'];out=(+m[3])+' '+M[+m[2]-1]+' '+m[1];}else out=d;}$('scan-date').textContent=out;})();$('scan-status').textContent=snapshot?.latestScan?.status==='complete'?'Review complete':snapshot?'Partial review':'Snapshot unavailable';
 $('scan-note').textContent=(snapshot?.latestScan?.note||'The OSINT snapshot could not be read.')+(watch?'':' Daily source-watch context could not be loaded.');
 render();
}
async function getJSON(path){const r=await fetch(path,{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);return r.json();}
$('tabs').addEventListener('click',e=>{const b=e.target.closest('button[data-tab]');if(!b)return;selectTab(b.dataset.tab);history.replaceState(null,'','#'+active);});
window.addEventListener('hashchange',()=>selectTab(location.hash.slice(1)));
$('search').addEventListener('input',()=>{page=1;render();});$('type-filter').addEventListener('change',()=>{page=1;render();});$('date-filter').addEventListener('change',()=>{page=1;render();});
$('reset').addEventListener('click',()=>{$('search').value='';$('type-filter').value='';$('date-filter').value='';page=1;render();});
$('prev').addEventListener('click',()=>{page--;render();});$('next').addEventListener('click',()=>{page++;render();});
function csvCell(v){let s=String(v??'');if(/^[\s]*[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';}
$('export').addEventListener('click',()=>{if(active!=='iocs'||!filtered.length)return;const rows=[['Indicator (defanged)','Type','Publication date','Source','Context','Status','Original source URL'],...filtered.map(r=>[defang(r.value,r.type),labels[r.type]||r.type,r.date,sourceMap.get(r.source)||r.source,r.context,r.status,r.url])];const blob=new Blob([rows.map(r=>r.map(csvCell).join(',')).join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'}),url=URL.createObjectURL(blob),a=el('a');a.href=url;a.download='osint-iocs-'+(snapshot?.latestScan?.date||'export')+'.csv';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);});
function setTheme(t){document.documentElement.dataset.theme=t;$('theme').textContent=t==='dark'?'Light':'Dark';$('theme').setAttribute('aria-label','Switch to '+(t==='dark'?'light':'dark')+' theme');}
try{setTheme(localStorage.getItem('site-theme')==='dark'?'dark':'light');}catch{setTheme('light');}
$('theme').addEventListener('click',()=>{const t=document.documentElement.dataset.theme==='dark'?'light':'dark';setTheme(t);try{localStorage.setItem('site-theme',t);}catch{}});
selectTab(location.hash.slice(1),false);
Promise.allSettled([getJSON('osint-intelligence.json'),getJSON('daily-source-watch.json')]).then(([a,b])=>{if(a.status==='fulfilled'&&a.value?.schema===1&&Array.isArray(a.value.sources)&&Array.isArray(a.value.reports)&&Array.isArray(a.value.indicators))snapshot=a.value;if(b.status==='fulfilled'&&Array.isArray(b.value?.records))watch=b.value;combine();});
