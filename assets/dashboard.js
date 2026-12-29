new MutationObserver(()=>{for(const c of document.querySelectorAll('.stack td:not([data-l])')){let i=0,p=c;while(p=p.previousElementSibling)i+=p.colSpan;c.dataset.l=c.closest('table').rows[0].cells[i]?.textContent||''}}).observe(document,{childList:true,subtree:true});
{
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const url=u=>/^https:\/\//.test(String(u||''))?String(u):'';
const CATS=[['exploited','Exploited and patch now','Exploited','var(--hot)'],['breach','Breaches','Breaches','var(--warm)'],['ai','AI and agents','AI','var(--acc)'],['research','Research and threat intel','Research','#7c8aa5'],['policy','Policy, regulation and quantum','Policy','#a78bfa']];
const VST={'zero-day':['Zero-day',0],exploited:['Exploited',1],suspected:['Suspected',2],poc:['Public exploit',3],'not-exploited':['Not known exploited',4]};
const VF=[['all','All'],['zero-day','Zero-days'],['exploited','Exploited'],['suspected','Suspected'],['poc','Public exploit'],['critical','CVSS 9+'],['not-exploited','Not yet exploited']];
let briefs=[],cur=null,cat='all',q='',vf='all',vq='',selectedDate='',dateScoped=false,archiveCalendar={from:'',to:'',counts:{}},calendarDays=[];
const dt=d=>{const [y,m,dd]=String(d).split('-').map(Number);return new Date(y,(m||1)-1,dd||1)};
const fmt=d=>{const x=dt(d);return isNaN(x)?String(d):x.toLocaleDateString(undefined,{weekday:'long',day:'numeric',month:'long',year:'numeric'})};
const short=d=>{const x=dt(d);return isNaN(x)?String(d):x.toLocaleDateString(undefined,{day:'numeric',month:'short'})};
const link=(u,s)=>url(u)?`<a href="${esc(url(u))}" target="_blank" rel="noopener">${esc(s||'Source')} ↗</a>`:esc(s||'');
function buildCalendar(){
  const all=[...briefs.map(b=>b.date),archiveCalendar.from,archiveCalendar.to].filter(Boolean).sort();
  const lo=all[0],hi=all.at(-1);calendarDays=[];if(!lo||!hi)return;
  for(let d=new Date(lo+'T00:00:00Z'),end=new Date(hi+'T00:00:00Z');d<=end;d.setUTCDate(d.getUTCDate()+1))calendarDays.push(d.toISOString().slice(0,10));calendarDays.reverse();
}
function pickers(){
  const o=(v,t,sel)=>`<option value="${esc(v)}"${sel?' selected':''}>${esc(t)}</option>`;
  if(!calendarDays.length){$('#py').innerHTML=o('','Year');$('#pm').innerHTML=o('','Month');$('#pd').innerHTML=o('','Date');return}
  const y=selectedDate.slice(0,4),ym=selectedDate.slice(0,7);
  const ys=[...new Set(calendarDays.map(d=>d.slice(0,4)))],ms=[...new Set(calendarDays.filter(d=>d.startsWith(y)).map(d=>d.slice(0,7)))],ds=calendarDays.filter(d=>d.startsWith(ym));
  const published=new Set(briefs.map(b=>b.date));
  $('#py').innerHTML=ys.map(v=>o(v,v,v===y)).join('');
  $('#pm').innerHTML=ms.map(v=>o(v,dt(v+'-01').toLocaleDateString(undefined,{month:'long'}),v===ym)).join('');
  $('#pd').innerHTML=ds.map(d=>{const c=archiveCalendar.counts[d]||0;return o(d,dt(d).toLocaleDateString(undefined,{weekday:'short',day:'numeric'})+(published.has(d)?'':c?' · '+c+' records':' · no records'),d===selectedDate)}).join('');
  const i=calendarDays.indexOf(selectedDate);$('#prev').disabled=i<0||i>=calendarDays.length-1;$('#next').disabled=i<=0;
  for(const id of ['#py','#pm','#pd'])$(id).disabled=false;
}
const months=()=>{const g=new Map();briefs.forEach(b=>{const d=dt(b.date),k=isNaN(d)?'Undated':d.toLocaleDateString(undefined,{month:'long',year:'numeric'});if(!g.has(k))g.set(k,[]);g.get(k).push(b)});return [...g]};
const posts=()=>{const p=cur?.posts;if(Array.isArray(p)&&p.length)return p;return cur?.post?.hook?[cur.post]:[]};
const vulns=()=>{const v=cur?.vulns;if(Array.isArray(v)&&v.length)return v;return (cur?.patch||[]).map(p=>({cve:p.cve,product:p.product,flaw:'',cvss:'',status:/not known/i.test(p.status||'')?'not-exploited':/exploit/i.test(p.status||'')?'exploited':'poc',kev:'',fix:p.fix,seen:cur.date}))};

function chips(){$('#chips').innerHTML=[['all','All topics'],...CATS].map(([k,l])=>`<button data-c="${k}" aria-pressed="${cat===k}">${esc(l)}</button>`).join('')}
function radar(items){
  const C=200,R=124,n=CATS.length;
  let g='';
  [1,.66,.33].forEach((f,i)=>g+=`<circle class="t-ring${i?' in':''}" cx="${C}" cy="${C}" r="${R*f}"/>`);
  CATS.forEach(([k,,s],i)=>{
    const a0=-Math.PI/2+i*2*Math.PI/n,am=a0+Math.PI/n;
    g+=`<line class="t-spoke" x1="${C}" y1="${C}" x2="${C+R*Math.cos(a0)}" y2="${C+R*Math.sin(a0)}"/>`;
    g+=`<text class="t-lab" x="${C+(R+42)*Math.cos(am)}" y="${C+(R+42)*Math.sin(am)}" text-anchor="middle" dominant-baseline="middle">${esc(s)}</text>`;
  });
  g+=`<circle class="t-bull" cx="${C}" cy="${C}" r="9"/>`;
  CATS.forEach(([k],i)=>{
    const xs=items.map((x,j)=>[x,j]).filter(([x])=>x.cat===k),a0=-Math.PI/2+i*2*Math.PI/n,w=2*Math.PI/n;
    xs.forEach(([x,j],m)=>{
      const a=a0+w*(m+1)/(xs.length+1),f=x.sev==='critical'?.22:x.sev==='high'?.50:.78,r=R*(f+(m%3)*.035);
      g+=`<circle class="t-dot ${x.sev==='critical'?'critical':x.sev==='high'?'high':'info'}" tabindex="0" role="button" aria-label="${esc(x.title)}" data-i="${j}" cx="${C+r*Math.cos(a)}" cy="${C+r*Math.sin(a)}" r="9"><title>${esc(x.title)}</title></circle>`;
    });
  });
  $('#radar').innerHTML=g;
}
function pick(){const {d}=route();dateScoped=!!d&&calendarDays.includes(d);selectedDate=dateScoped?d:(briefs[0]?.date||calendarDays[0]||'');cur=briefs.find(b=>b.date===selectedDate)||null;}
function render(){
  chips();
  const i=briefs.indexOf(cur);
  pickers();
  if(!cur){$('#issue').textContent='Daily threat intelligence';$('#dd').textContent=selectedDate?fmt(selectedDate):'No briefings';$('#share').disabled=!selectedDate;$('#lead').innerHTML='<h2>No daily briefing for this date</h2><p class="sum">Source-attributed historical records are available in the archive where collected.</p>';$('#trend').innerHTML='';$('#vstat').innerHTML='';['#feed','#vtable','#arch','#stats','#post','#top'].forEach(s=>$(s).innerHTML='');radar([]);renderWorkspace();return}
  const x=dt(cur.date);
  $('#issue').textContent='Daily threat intelligence';
  $('#dd').textContent=isNaN(x)?String(cur.date):x.toLocaleDateString(undefined,{weekday:'long',day:'numeric',month:'long',year:'numeric'});
  const items=cur.items||[],crit=items.filter(y=>y.sev==='critical').length;
  const lvl=crit>=3?'Severe':crit>=1?'High':'Guarded';
  $('#dm').textContent='Threat level: '+lvl;$('#dm').className='lvl '+(lvl!=='Guarded'?'sev':'guarded');$('#share').disabled=false;
  const L=cur.lead||{};
  $('#lead').innerHTML=`<figure class="feature-visual"><img src="assets/editorial-datacenter.webp" alt="Illustrative enterprise data centre" width="1180" height="666"><figcaption>Editorial illustration</figcaption></figure><div class="feature-copy"><span class="kicker">${esc(L.kicker||'Lead story')}</span><h2>${esc(L.title)}</h2><p class="sum">${esc(L.summary)}</p>${cur.note?`<div class="ed"><b>Editor's note · Venkata Tejesh Reddy Boreddy</b><p>${esc(cur.note)}</p></div>`:''}<div class="why"><div><b>Why it matters</b>${esc(L.why)}</div><div><b class="r">What to do</b>${esc(L.action)}</div></div>${window.attackChain?window.attackChain({...L,tag:L.kicker,cat:'lead'},{open:true}):''}<div class="src">${link(L.url,L.source)}</div></div>`;
  const sv={critical:0,high:1},xs=items.map((y,j)=>[y,j]).sort((a,b)=>(sv[a[0].sev]??2)-(sv[b[0].sev]??2)).slice(0,5);
  $('#latest').innerHTML=`<div class="rail-heading"><h2>Top stories</h2><span>${items.length} reports</span></div><div class="latest-list">${xs.map(([y,j])=>`<button data-j="${j}" data-sev="${esc(y.sev||'')}"><small>${esc(y.tag||'News')}</small><strong>${esc(y.title)}</strong><span class="story-arrow" aria-hidden="true">↗</span></button>`).join('')||'<p class="empty">No additional stories.</p>'}</div><a class="view-all" href="#${esc(cur.date)}/news/all">View all stories <span aria-hidden="true">→</span></a>`;
  radar(items);
  const cnt=k=>items.filter(y=>y.cat===k).length,V=vulns();
  const pv=briefs[i+1],PV=pv?(Array.isArray(pv.vulns)?pv.vulns:[]):null,pc=k=>pv?(pv.items||[]).filter(y=>y.cat===k).length:null;
  const K=[['r','Zero-days tracked',V.filter(y=>y.status==='zero-day').length,PV&&PV.filter(y=>y.status==='zero-day').length],['','Exploited flaws',V.filter(y=>y.status==='exploited').length,PV&&PV.filter(y=>y.status==='exploited').length],['','Breach reports',cnt('breach'),pc('breach')],['','AI and agent stories',cnt('ai'),pc('ai')]];
  $('#stats').innerHTML=K.map(([c,l,n,p])=>{const d=p==null?null:n-p;return `<div class="fig ${c}"><span>${esc(l)}</span><b>${n}</b><em class="${d>0?'up':d<0?'down':''}">${d==null?'first day':d===0?'no change':(d>0?'▲ ':'▼ ')+Math.abs(d)+' vs previous'}</em></div>`}).join('');
  charts(i);
  vrender();
  const rk=x=>(VST[x.status]||['',9])[1];
  const top=V.slice().sort((a,b)=>(rk(a)-rk(b))||String(b.seen||'').localeCompare(String(a.seen||''))).slice(0,4);
  $('#top').innerHTML=top.length?'<h3>Priority patch queue</h3>'+top.map(x=>`<a href="#${esc(cur.date)}/vulnerabilities/all"><b>${esc(x.product)}</b><span class="pill ${esc(x.status||'')}">${esc((VST[x.status]||[x.status])[0])}</span><small>${esc(x.cve)} · ${esc(x.fix)}</small></a>`).join(''):'';
  const PS=posts();
  $('#post').innerHTML=PS.map((p,k)=>`<article class="pc">${p.format?`<span class="fmt">${esc(p.format)}</span>`:''}<h3 class="hook">${esc(p.hook)}</h3><p>${esc(p.angle)}</p>${p.story?`<p class="from">Based on: ${esc(p.story)}</p>`:''}${p.tags?`<div class="tags">${esc(p.tags)}</div>`:''}<button class="copy" data-k="${k}">Copy idea</button></article>`).join('')||'<p class="empty">No post ideas for this day.</p>';
  const t=q.toLowerCase();
  const show=items.map((y,j)=>[y,j]).filter(([y])=>(cat==='all'||y.cat===cat)&&(!t||[y.title,y.summary,y.action,y.source].join(' ').toLowerCase().includes(t)));
  $('#ncount').textContent=show.length+' of '+items.length+' stories';
  $('#feed').innerHTML=CATS.filter(([k])=>cat==='all'||cat===k).map(([k,l,,col])=>{const xs=show.filter(([y])=>y.cat===k);if(!xs.length)return '';return `<section class="sec" style="--c:${col}"><h2><i></i>${esc(l)}</h2><div class="items">${xs.map(([y,j])=>`<article class="it" id="it-${j}">${y.tag?`<span class="tag ${esc(y.sev||'')}">${esc(y.tag)}</span>`:''}<h3>${esc(y.title)}</h3><p>${esc(y.summary)}</p>${y.action?`<p class="act"><b>Do:</b> ${esc(y.action)}</p>`:''}<div class="src">${link(y.url,y.source)}</div></article>`).join('')}</div></section>`}).join('')||'<p class="empty">Nothing matches that filter.</p>';
  renderEditionLibrary();
  renderWorkspace();
}
function renderEditionLibrary(){
  $('#arch').innerHTML=months().map(([m,bs])=>{const zd=new Set(bs.flatMap(b=>(b.vulns||[]).filter(v=>v.status==='zero-day').map(v=>v.cve))).size,ex=new Set(bs.flatMap(b=>(b.vulns||[]).filter(v=>v.status==='exploited').map(v=>v.cve))).size,st=bs.reduce((n,b)=>n+(b.items||[]).length,0);return `<section class="mon"><div class="mh"><h3>${esc(m)}</h3><p>${bs.length} issue${bs.length>1?'s':''} · ${st} stories · ${zd} zero-day${zd===1?'':'s'} · ${ex} exploited flaws</p></div><ol>${bs.map(b=>{const d=dt(b.date);return `<li><a href="#${esc(b.date)}" aria-current="${b===cur}"><b>${esc(isNaN(d)?'':d.getDate())}</b><span><small>${esc(d.toLocaleDateString(undefined,{weekday:'long'}))} · ${(b.items||[]).length} stories</small>${esc(b.lead?.title||'')}</span></a></li>`}).join('')}</ol></section>`}).join('');
}
function charts(i){
  const days=briefs.slice(i,i+7).reverse(),max=Math.max(1,...days.map(b=>(b.items||[]).length));
  $('#trend').innerHTML=`<div class="bars">${days.map(b=>`<button class="bar${b===cur?' on':''}" data-d="${esc(b.date)}" data-count="${(b.items||[]).length}" aria-label="${esc(short(b.date))}: ${(b.items||[]).length} stories" style="height:${(b.items||[]).length/max*100}%">${CATS.map(([k,,,c])=>{const n=(b.items||[]).filter(y=>y.cat===k).length;return n?`<i style="height:${n/((b.items||[]).length||1)*100}%;background:${c}"></i>`:''}).join('')}</button>`).join('')}</div><div class="bx">${days.map(b=>`<span>${esc(dt(b.date).toLocaleDateString(undefined,{day:'numeric',month:'short'}))}</span>`).join('')}</div><div class="lg">${CATS.map(([,l,,c])=>`<span style="--c:${c}">${esc(l)}</span>`).join('')}</div>`;
  const V=vulns(),S=[['zero-day','Zero-day','var(--hot)'],['exploited','Exploited','color-mix(in srgb,var(--hot) 55%,transparent)'],['suspected','Suspected','var(--warm)'],['poc','Public exploit','var(--acc)'],['not-exploited','Not exploited','var(--ok)']],vm=Math.max(1,...S.map(([k])=>V.filter(v=>v.status===k).length));
  $('#vstat').innerHTML=S.map(([k,l,c])=>{const n=V.filter(v=>v.status===k).length;return `<div style="--c:${c}"><span>${esc(l)}</span><span class="track"><i style="width:${n?n/vm*100:0}%"></i></span><b>${n}</b></div>`}).join('');
}
const vMatch=(x,k)=>k==='all'||(k==='critical'?parseFloat(x.cvss)>=9:x.status===k);
function filteredVulns(){
  const cv=x=>parseFloat(x.cvss)||0,rk=x=>(VST[x.status]||['',9])[1],term=vq.trim().toLowerCase();
  return vulns().filter(x=>vMatch(x,vf)&&(!term||[x.cve,x.product,x.flaw,x.fix,x.kev,x.status].join(' ').toLowerCase().includes(term))).sort((a,b)=>rk(a)-rk(b)||String(b.seen||'').localeCompare(String(a.seen||''))||cv(b)-cv(a));
}
function vrender(){
  $('#vf').innerHTML=VF.map(([k,l])=>`<button data-v="${k}" aria-pressed="${vf===k}">${esc(l)}<span>${vulns().filter(x=>vMatch(x,k)).length}</span></button>`).join('');
  const rows=filteredVulns(),cv=x=>parseFloat(x.cvss)||0;
  $('#vcount').textContent=rows.length+' of '+vulns().length+' vulnerabilities';
  $('#export').disabled=!rows.length;
  $('#vtable').innerHTML=rows.map(x=>{const st=VST[x.status]||[x.status||'Unknown'];return `<tr><td><span class="pill ${esc(x.status||'')}">${esc(st[0])}</span>${x.kev?`<span class="kev">${esc(x.kev)}</span>`:''}</td><td class="cve">${url(x.url)?`<a href="${esc(url(x.url))}" target="_blank" rel="noopener">${esc(x.cve||'No CVE')}</a>`:esc(x.cve||'No CVE')}</td><td class="prod"><b>${esc(x.product)}</b><span>${esc(x.flaw)}</span></td><td class="cvss${cv(x)>=9?' c':''}">${esc(x.cvss||'–')}</td><td>${esc(x.fix)}</td><td class="when">${esc(x.seen?short(x.seen):'')}</td></tr>`}).join('')||'<tr><td colspan="6">Nothing matches that filter.</td></tr>';
}
function jump(j){
  const x=(cur.items||[])[j];if(!x)return;
  history.replaceState(null,'','#'+routeDate()+'/news/all');switchView('news','all',{scroll:false});
  catalogQuery='';$('#catalog-q').value='';renderCatalog();
  const el=document.getElementById('story-'+j);if(!el)return;
  el.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth'});
  el.classList.add('flash');setTimeout(()=>el.classList.remove('flash'),1600);
  $('#tip').innerHTML='<b>'+esc(x.title)+'</b>';
}
function go(d){const i=calendarDays.indexOf(selectedDate)+d;if(calendarDays[i])navigate(view,subview,calendarDays[i])}
function go2(list){if(list[0])navigate(view,subview,list[0])}
$('#py').addEventListener('change',e=>go2(calendarDays.filter(d=>d.startsWith(e.target.value))));
$('#pm').addEventListener('change',e=>go2(calendarDays.filter(d=>d.startsWith(e.target.value))));
$('#pd').addEventListener('change',e=>{if(e.target.value)navigate(view,subview,e.target.value)});
$('#prev').addEventListener('click',()=>go(1));
$('#next').addEventListener('click',()=>go(-1));
$('#chips').addEventListener('click',e=>{const b=e.target.closest('button');if(b){cat=b.dataset.c;render()}});
$('#vf').addEventListener('click',e=>{const b=e.target.closest('button');if(b){if(view==='vulnerabilities')navigate(view,b.dataset.v);else{vf=b.dataset.v;vrender()}}});
$('#q').addEventListener('input',e=>{q=e.target.value;render()});
$('#vq').addEventListener('input',e=>{vq=e.target.value;vrender()});
$('#export').addEventListener('click',()=>{
  if(!cur)return;
  const cell=v=>{let t=String(v??'');if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
  const rows=[['Status','CVE','Product','Flaw','CVSS','Fix','Seen','Source'],...filteredVulns().map(x=>[(VST[x.status]||[x.status])[0],x.cve,x.product,x.flaw,x.cvss,x.fix,x.seen,x.url])];
  const blob=new Blob(['\uFEFF'+rows.map(r=>r.map(cell).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'});
  const a=document.createElement('a'),u=URL.createObjectURL(blob);a.href=u;a.download='cyber-threats-'+cur.date+'.csv';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
});
const themeBtn=$('#theme');
function setTheme(t){document.documentElement.dataset.theme=t;themeBtn.querySelector('.theme-label').textContent=t==='light'?'Dark':'Light';themeBtn.querySelector('.theme-glyph').textContent=t==='light'?'☾':'☀';themeBtn.setAttribute('aria-label','Switch to '+(t==='light'?'dark':'light')+' theme');try{localStorage.setItem('site-theme',t)}catch{}}
let saved='light';try{saved=localStorage.getItem('site-theme')||'light'}catch{}
setTheme(saved==='light'?'light':'dark');themeBtn.addEventListener('click',()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark'));
$('#share').disabled=true;
$('#share').addEventListener('click',async()=>{
  if(!selectedDate)return;
  const target=new URL(location.href);target.hash=[dateScoped?selectedDate:'',view,subview].filter(Boolean).join('/');
  try{await navigator.clipboard.writeText(target.href);$('#share').textContent='Link copied';setTimeout(()=>{$('#share').textContent='Share'},1800)}
  catch{prompt('Copy this link:',target.href)}
});
$('#trend').addEventListener('click',e=>{const b=e.target.closest('[data-d]');if(b)navigate(view,subview,b.dataset.d)});
$('#latest').addEventListener('click',e=>{const b=e.target.closest('[data-j]');if(b)jump(+b.dataset.j)});
$('#radar').addEventListener('click',e=>{const c=e.target.closest('[data-i]');if(c)jump(+c.dataset.i)});
$('#radar').addEventListener('keydown',e=>{const c=e.target.closest('[data-i]');if(c&&(e.key==='Enter'||e.key===' ')){e.preventDefault();jump(+c.dataset.i)}});
$('#post').addEventListener('click',async e=>{const b=e.target.closest('[data-k]');if(!b)return;const P=posts()[+b.dataset.k];if(!P)return;try{await navigator.clipboard.writeText([P.hook,P.angle,P.tags].filter(Boolean).join('\n\n'));b.textContent='Copied'}catch{b.textContent='Copy blocked: select the text instead'}});
addEventListener('hashchange',()=>{
  const {v,s}=route(),previous=selectedDate;pick();
  const focused=document.activeElement?.id||'';switchView(v,s,{dateChanged:previous!==selectedDate});
  if(focused.startsWith('tab-'))document.getElementById('tab-'+view)?.focus({preventScroll:true});
  else if(focused.startsWith('sub-'))document.getElementById('sub-'+view+'-'+subview)?.focus({preventScroll:true});
});
/* Intelligence workspaces. All content comes from the selected edition and its existing archive. */
const TABS=[
  ['analytics','Analytics',[['coverage','Global source coverage'],['all','Overview'],['history','Six-month trends'],['export','Briefing export'],['histexport','Historical export']]],
  ['overview','Overview',[['dashboard','Daily brief'],['executive','Executive analysis'],['patch','Patch priorities'],['history','Six-month pulse']]],
  ['news','Cyber news',[['all','All news'],['exploited','Vulnerabilities'],['breach','Breaches'],['research','Threat research'],['policy','Policy & regulation'],['ai','AI & agents'],['daily','Daily source watch'],['history','Six-month news']]],
  ['threats','Threat themes',[['all','All themes'],['ransomware','Ransomware'],['phishing','Phishing & social engineering'],['malware','Malware & botnets'],['identity','Identity & credentials'],['supply','Supply chain'],['exploitation','Active exploitation'],['daily','Daily source watch'],['history','Six-month threats']]],
  ['vulnerabilities','Vulnerabilities',[['all','All vulnerabilities'],['zero-day','Zero-days'],['exploited','Known exploited'],['suspected','Suspected exploitation'],['poc','Public exploit'],['critical','CVSS 9+'],['not-exploited','Not known exploited'],['daily','Daily source watch'],['history','Six-month CVEs']]],
  ['advisories','Advisories',[['all','All advisories'],['europe','CERT-EU'],['daily','Worldwide daily watch'],['daily-india','Daily India'],['daily-cisa','Daily CISA KEV'],['india','India / CERT-In'],['cisa','CISA KEV'],['bfsi','India BFSI'],['network','Network & cloud'],['ai','AI security'],['ransomware','Ransomware']]],
  ['ai','AI security',[['all','All AI security'],['attacks','AI-enabled attacks'],['defence','AI defence & research'],['industry','Industry & governance'],['daily','Daily source watch'],['history','Six-month AI']]],
  ['industry','Industry watch',[['all','All sectors'],['finance','Banking & fintech'],['government','Government & public services'],['health','Healthcare'],['technology','Technology & cloud'],['energy','Energy & utilities'],['telecom','Telecom & communications'],['supply','Retail & third-party services'],['daily','Daily source watch'],['history','Six-month sectors']]],
  ['tools','Resources',[['posts','LinkedIn post ideas'],['sources','Source directory']]],
  ['archive','Archives',[['editions','Daily library'],['search','Search the archive'],['history','Six-month archive']]]
];
const TAB_LOOKUP=Object.fromEntries(TABS.map(([id,title,subs])=>[id,{title,subs}]));
const THEME_TERMS={
 ransomware:/\bransomware\b|\bextortion\b|\bransom\b/i,
 phishing:/\bphishing\b|social engineering|\bscam\b|fake (job|login|document)|impersonat|\blure\b/i,
 malware:/\bmalware\b|\bbotnet\b|\bspyware\b|\bbackdoor\b|\bweb shells?\b|\btrojan\b|malicious (package|code|plugin)/i,
 identity:/\bMFA\b|\bcredential[s]?\b|\bpassword[s]?\b|\badmin tokens?\b|account takeover|authentication bypass|identity broker|stolen tokens?/i,
 supply:/supply[- ]chain|third[- ]party|\bvendor breach\b|software updater|malicious (package|dependency)|publishing pipeline|project's own pipeline/i,
 exploitation:/\bzero[- ]day\b|actively exploited|active attack|known exploited|under attack|exploited in the wild|exploitation (attempts|confirmed)/i
};
const SECTOR_TERMS={
 finance:/\bbank(s|ing)?\b|\bfintech\b|financial (services|crime|institution)|\bpayment[s]?\b|\bcredit card[s]?\b|\bKYC\b|\bCoinbase\b|\bEtherscan\b|\bMoneyGram\b|\bcrypto(currency| exchange)?\b|\binsurer[s]?\b|\binsurance\b/i,
 government:/\bgovernment\b|\bpublic services?\b|\bpublic sector\b|\bfederal agenc|\bpolice\b|\bmunicipal\b|\bcounty\b|\bstate agencies\b|social security administration|\bhome affairs\b|\bgovernment bodies\b/i,
 health:/\bhealthcare\b|\bhealth care\b|\bhospital[s]?\b|\bmedical\b|\bpatient[s]?\b|\bclinic[s]?\b/i,
 technology:/\bcloud\b|\bsoftware\b|\bSaaS\b|\bITSM\b|\bdata center[s]?\b|\bdata centre[s]?\b|\bIT services\b|\bplatform\b|\bcontainer[s]?\b|\bfirewall[s]?\b/i,
 energy:/\benergy\b|\belectric utilities\b|\belectricity\b|\bpower grid\b|\bwater plant\b|wastewater|\butilities\b|\bcritical infrastructure\b|\bOrlen\b|\bTauron\b/i,
 telecom:/\btelecom(munication)?[s]?\b|\bcommunications provider\b|\bnetwork operator\b|\bmobile operator\b|\bMitel\b|\bVoIP\b/i,
 supply:/\bretail\b|\bretailer[s]?\b|\bthird[- ]party\b|\bvendor breach\b|\bservice provider\b|\bGuitar Center\b|\bHostelworld\b|\bAldi\b|\bKmart\b/i
};
let view='analytics',subview='all',catalogQuery='',archiveQuery='',archiveKind='all';
const routeDate=()=>selectedDate||briefs[0]?.date||'';
const validDate=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||'');
function route(){
  const raw=location.hash.slice(1),p=raw.split('/');
  const old={overview:['overview','dashboard'],analytics:['analytics','all'],vulns:['vulnerabilities','all'],news:['news','all'],posts:['tools','posts'],archive:['archive','editions']};
  let d=validDate(p[0])?p.shift():'',v=p[0],s=p[1];
  if(old[raw]&&!d){[v,s]=old[raw]}
  if(v==='tools'&&({daily:'coverage',export:'export',history:'histexport'})[s]){s=({daily:'coverage',export:'export',history:'histexport'})[s];v='analytics'}
  if(!TAB_LOOKUP[v]){v='overview';s='dashboard'}
  if(!TAB_LOOKUP[v].subs.some(([k])=>k===s))s=TAB_LOOKUP[v].subs[0][0];
  return {d,v,s};
}
function navigate(v,s,d=dateScoped?selectedDate:''){
  if(!TAB_LOOKUP[v])return;
  if(!TAB_LOOKUP[v].subs.some(([k])=>k===s))s=TAB_LOOKUP[v].subs[0][0];
  const h=[d,v,s].filter(Boolean).join('/');
  if(location.hash.slice(1)===h){switchView(v,s);return}
  location.hash=h;
}
function storyRecords(b=cur){
  if(!b)return [];
  const x=b.lead&&b.lead.title?[{...b.lead,tag:b.lead.kicker||'Lead story',isLead:true,cat:'lead',date:b.date}]:[];
  return x.concat((b.items||[]).map((r,i)=>({...r,date:b.date,index:i})));
}
const storyText=x=>[x.title,x.tag,x.kicker,x.summary,x.action,x.why].filter(Boolean).join(' ');
const aiRelevant=x=>x.cat==='ai'||/\bAI\b|\bLLM[s]?\b|agentic|artificial intelligence|AI agent|machine learning/i.test(storyText(x));
function matchesCatalog(x,v,s){
  const t=storyText(x);
  if(v==='news'){
    if(s==='all')return true;
    if(!x.isLead)return x.cat===s;
    const leadCat={exploited:/zero[- ]day|\bCVE\b|firewall flaw|exploited/i,breach:/breach|ransomware|data theft|data stolen/i,ai:/\bAI\b|agentic/i,research:/research|spyware|botnet|phishing/i,policy:/regulation|quantum|law enforcement|policy/i};
    return leadCat[s]?.test(t)||false;
  }
  if(v==='threats')return s==='all'?Object.values(THEME_TERMS).some(rx=>rx.test(t)):!!THEME_TERMS[s]?.test(t);
  if(v==='industry')return s==='all'?Object.values(SECTOR_TERMS).some(rx=>rx.test(t)):!!SECTOR_TERMS[s]?.test(t);
  if(v==='ai'){
    if(!aiRelevant(x))return false;
    if(s==='all')return true;
    if(s==='attacks')return /attacks?|attackers?|abuse|malicious|exploitation|hijack|supply chain|threat/i.test(t);
    if(s==='defence')return /defen[cs]e|security controls|oversight|research|detect|protect|mitigat|vulnerability research|security tools/i.test(t);
    if(s==='industry')return /industry|acquir|legislation|regulation|guidance|government|policy|launch|announc|bill|standard/i.test(t);
  }
  return false;
}
function countSub(v,s){
  if(v==='advisories'||s==='history'||s.startsWith('daily')||(v==='overview'&&['executive','patch'].includes(s)))return null;
  if(v==='vulnerabilities')return vulns().filter(x=>vMatch(x,s)).length;
  if(['news','threats','ai','industry'].includes(v))return storyRecords().filter(x=>matchesCatalog(x,v,s)).length;
  return null;
}
function renderNav(){
  $('#primary-tabs').setAttribute('aria-orientation',matchMedia('(min-width: 1101px)').matches?'vertical':'horizontal');
  $('#primary-tabs').innerHTML=TABS.map(([id,title])=>`<button id="tab-${id}" type="button" role="tab" aria-controls="workspace" aria-selected="${view===id}" tabindex="${view===id?0:-1}" data-view="${id}">${esc(title)}</button>`).join('');
  $('#sub-tabs').innerHTML=TAB_LOOKUP[view].subs.map(([id,title])=>{const n=cur?countSub(view,id):null;return `<button id="sub-${view}-${id}" type="button" role="tab" aria-controls="workspace" aria-selected="${subview===id}" tabindex="${subview===id?0:-1}" data-sub="${id}">${esc(title)}${n===null?'':`<span>${n}</span>`}</button>`}).join('');
  for(const id of ['#primary-tabs','#sub-tabs']){const rail=$(id),active=rail.querySelector('[aria-selected=true]');if(active){const a=active.getBoundingClientRect(),r=rail.getBoundingClientRect();if(a.left<r.left)rail.scrollLeft-=r.left-a.left+6;else if(a.right>r.right)rail.scrollLeft+=a.right-r.right+6}}
}
const visible=(s,on)=>{const x=$(s);if(x)x.hidden=!on};
const ANALYTICS_ALIAS={coverage:['tools','daily'],export:['tools','export'],histexport:['tools','history']};
function renderWorkspace(){
  renderNav();
  const al=view==='analytics'&&ANALYTICS_ALIAS[subview];
  if(!al)return renderWorkspaceInner();
  const v0=view,s0=subview;[view,subview]=al;
  try{renderWorkspaceInner()}finally{view=v0;subview=s0}
  $('#workspace').setAttribute('aria-labelledby','tab-analytics');
  if(subview!=='coverage')$('#workspace-title').textContent='Analytics';
}
function renderWorkspaceInner(){
  const watch=subview.startsWith('daily');
  const archiveOnly=!cur&&dateScoped&&!['tools','archive'].includes(view);
  const historicalOverview=view==='overview'&&['executive','patch','history'].includes(subview);
  const historic=!watch&&(view==='advisories'||subview==='history'||historicalOverview||archiveOnly);
  const independent=watch||historic;
  visible('#source-watch-panel',watch);visible('#history-panel',historic);
  const overviewNumbers=!independent&&view==='overview'&&subview==='dashboard'&&!!cur;
  visible('#history-launch',overviewNumbers);
  if(overviewNumbers)window.sourceWatch?.numbers(selectedDate);
  visible('#dm',!independent&&!!cur);
  if(independent){
    $('#workspace').setAttribute('aria-labelledby','tab-'+view);
    for(const id of ['.hero','#analytics','#insights','#vulns','#news','.feed','#catalog','#posts','#resource-panel','#brief-export','#archive','#archive-search'])visible(id,false);
    if(watch){$('#workspace-title').textContent='Daily source watch';$('#dd').textContent=dateScoped?fmt(selectedDate):'Worldwide public cybersecurity sources';window.sourceWatch?.show(view,subview,dateScoped?selectedDate:'');return;}
    $('#workspace-title').textContent=view==='advisories'?'Security advisories':view==='overview'?({dashboard:'Historical daily briefing',executive:'Executive analysis',patch:'Patch priorities',history:'Six-month pulse'}[subview]||'Intelligence'):TAB_LOOKUP[view].title;
    const sixMonth=subview==='history',dayScope=dateScoped&&!sixMonth;
    $('#dd').textContent=dayScope?fmt(selectedDate):'Rolling six-month intelligence · accumulated daily';
    if(window.intelHistory)window.intelHistory.show(view,subview,{date:selectedDate,scope:dayScope?'day':'all',noEdition:dayScope&&archiveOnly});return;
  }
  const overview=view==='overview',full=overview&&subview==='dashboard',executive=overview&&subview==='executive',patch=overview&&subview==='patch';
  const isAnalytics=view==='analytics',isVuln=view==='vulnerabilities',isCatalog=['news','threats','ai','industry'].includes(view);
  const archive=view==='archive',tools=view==='tools';
  $('#workspace').setAttribute('aria-labelledby','tab-'+view);
  $('#workspace-title').textContent=overview?'Daily threat briefing':TAB_LOOKUP[view].title;
  if(!cur&&selectedDate)$('#dd').textContent=fmt(selectedDate)+' · no daily briefing';
  visible('.hero',overview);
  $('.hero').classList.toggle('patch-view',patch);
  visible('#lead',!patch);visible('#latest',full);visible('.vsc',true);visible('#stats',true);
  visible('#analytics',executive||isAnalytics&&['all','trend','radar'].includes(subview));
  visible('.trend',!isAnalytics||subview!=='radar');visible('.target',!isAnalytics||subview!=='trend');
  $('#analytics').classList.toggle('single-chart',isAnalytics&&['trend','radar'].includes(subview));
  visible('#insights',isAnalytics&&['all','topics','status'].includes(subview));
  visible('#vulns',patch||isVuln);
  $('#vulns').classList.toggle('focused-ledger',isVuln);
  visible('#news',false);visible('.feed',false);
  visible('#catalog',isCatalog);
  visible('#posts',tools&&subview==='posts');
  visible('#resource-panel',tools&&subview==='sources');
  visible('#brief-export',tools&&subview==='export');
  visible('#archive',archive&&subview==='editions');
  visible('#archive-search',archive&&subview==='search');
  if(!cur){if(archive&&subview==='search')renderArchiveSearch();if(archive&&subview==='editions')renderEditionLibrary();if(tools&&subview==='sources')renderSources();if(tools&&subview==='export'){$('#export-preview').textContent='No daily briefing exists for this date. Open the historical export for available source records.';$('#export-summary').textContent='Historical date — select a briefing day to export.';}return;}
  if(isVuln){vf=subview;vrender()}
  if(patch){vf='all';vrender()}
  if(isCatalog)renderCatalog();
  if(isAnalytics)renderInsights();
  if(tools&&subview==='sources')renderSources();
  if(tools&&subview==='export')renderBriefExport();
  if(archive&&subview==='search')renderArchiveSearch();
}
function switchView(v,s,opts={}){
  if(!TAB_LOOKUP[v])return;
  const changed=view!==v||opts.dateChanged;
  view=v;subview=TAB_LOOKUP[v].subs.some(([k])=>k===s)?s:TAB_LOOKUP[v].subs[0][0];
  if(changed){catalogQuery='';$('#catalog-q').value='';vq='';$('#vq').value='';archiveQuery='';$('#archive-q').value='';archiveKind='all';$('#archive-topic').value='all';}
  vf='all';cat='all';q='';$('#q').value='';
  render();
  const workspace=$('#workspace');workspace.classList.remove('view-enter');requestAnimationFrame(()=>workspace.classList.add('view-enter'));
  if(opts.scroll!==false)scrollTo({top:0,behavior:'instant'});
}
function storyCard(x,{includeDate=false}={}){
  const category=CATS.find(([key])=>key===x.cat)?.[1]||'Headline';
  return `<article class="it catalog-card"${!includeDate&&!x.isLead&&Number.isInteger(x.index)?` id="story-${x.index}"`:''} style="--c:${x.isLead?'var(--acc)':CATS.find(([key])=>key===x.cat)?.[3]||'var(--line)'}">
    <div class="story-meta"><span class="tag ${esc(x.sev||'')}">${esc(x.tag||category)}</span>${x.isLead?'<span class="lead-label">Lead story</span>':''}${includeDate?`<span class="story-date">${esc(short(x.date))}</span>`:''}</div>
    <h3>${esc(x.title)}</h3><p>${esc(x.summary||'')}</p>
    ${x.why?`<p class="catalog-why"><strong>Why it matters:</strong> ${esc(x.why)}</p>`:''}${x.action?`<p class="act"><b>Recommended action:</b> ${esc(x.action)}</p>`:''}${window.attackChain?window.attackChain(x):''}
    <div class="catalog-footer"><div class="src">${link(x.url,x.source)}</div>${includeDate?`<a href="#${esc(x.date)}/overview/dashboard" class="edition-link">Open day</a>`:''}</div></article>`;
}
function renderCatalog(){
  const rows=storyRecords().filter(x=>matchesCatalog(x,view,subview));
  const q=catalogQuery.trim().toLowerCase(),filtered=rows.filter(x=>!q||[storyText(x),x.source].join(' ').toLowerCase().includes(q));
  const title=TAB_LOOKUP[view].subs.find(([k])=>k===subview)?.[1]||'Stories';
  $('#catalog-title').textContent=title;
  $('#catalog-desc').textContent=view==='industry'?'Keyword-matched sector coverage for the selected day; not a verified map of affected organisations.':view==='threats'?'Keyword-matched threat themes for the selected day. Stories may appear under multiple themes.':view==='ai'?'AI-related stories and keyword-matched subtopics for the selected day.':'Published stories and the lead briefing for this day.';
  $('#catalog-count').textContent=filtered.length+' of '+rows.length+' matching stories';
  $('#catalog-grid').innerHTML=filtered.length?filtered.map(x=>storyCard(x)).join(''):'<div class="catalog-empty"><h3>No matching stories for this day</h3><p>Choose another subtab or date, clear your search, or search across the archive.</p><button class="btn" data-archive-search>Search the archive</button></div>';
}
function renderInsights(){
  const records=cur.items||[],V=vulns(),n=records.length;
  const topic=CATS.map(([k,l,,color])=>({label:l,n:records.filter(r=>r.cat===k).length,color}));
  const status=Object.entries(VST).map(([k,[label]])=>({label,n:V.filter(r=>r.status===k).length,color:k==='zero-day'?'var(--hot)':k==='exploited'?'#e38a8a':k==='suspected'?'var(--warm)':k==='poc'?'var(--acc)':'var(--ok)'}));
  const list=(rows,max)=>rows.map(r=>`<div class="insight-row"><div><span>${esc(r.label)}</span><b>${r.n}</b></div><span class="insight-track"><i style="width:${max?r.n/max*100:0}%;background:${r.color}"></i></span></div>`).join('');
  $('#topic-insight').innerHTML=`<h2>Story topic breakdown <small>${n} articles on this day (excluding lead story)</small></h2>${list(topic,n)}`;
  $('#status-insight').innerHTML=`<h2>Vulnerability status breakdown <small>${V.length} ledger entries, not unique global CVEs</small></h2>${list(status,V.length)}`;
  visible('#topic-insight',subview!=='status');visible('#status-insight',subview!=='topics');
  $('#insights').classList.toggle('single-chart',subview!=='all');
}
function renderSources(){
  const by=new Map();
  for(const x of storyRecords()){
    if(!url(x.url))continue;const name=x.source||new URL(x.url).hostname;const k=name.toLowerCase();
    if(!by.has(k))by.set(k,{name,links:[]});
    by.get(k).links.push(x);
  }
  $('#resource-count').textContent=by.size+' sources for this day';
  $('#resource-grid').innerHTML=[...by.values()].sort((a,b)=>b.links.length-a.links.length||a.name.localeCompare(b.name)).map(({name,links})=>`<article class="card source-card"><h3>${esc(name)}</h3><p>${links.length} referenced ${links.length===1?'story':'stories'}</p><ul>${links.map(x=>`<li>${link(x.url,x.title)}</li>`).join('')}</ul></article>`).join('')||'<p class="empty">No source links for this day.</p>';
}
function briefingText(){
  if(!cur)return '';
  const L=cur.lead||{},md=v=>String(v??'').replace(/\r/g,'');
  return [`# Cyber AI Threat Daily News — ${cur.date}`,'Curated by Venkata Tejesh Reddy Boreddy. Check the original sources before acting.',`## Lead story — ${md(L.title)}`,md(L.summary),`Why it matters: ${md(L.why)}`,`Recommended action: ${md(L.action)}`,`Source: ${url(L.url)||''}`,'## Stories',...(cur.items||[]).flatMap(x=>[`### ${md(x.title)}`,md(x.summary),x.action?`Recommended action: ${md(x.action)}`:'',`Source: ${url(x.url)||''}`]),'## Vulnerability ledger',...vulns().map(x=>`- ${md(x.cve)} | ${md(x.product)} | ${md((VST[x.status]||[x.status])[0])} | CVSS: ${md(x.cvss)} | Fix: ${md(x.fix)} | ${url(x.url)||''}`)].filter(Boolean).join('\n\n');
}
function renderBriefExport(){
  $('#export-summary').textContent=`${fmt(cur.date)} · ${(cur.items||[]).length} news stories · ${vulns().length} vulnerability entries`;
  $('#export-preview').textContent=briefingText();
}
function downloadBrief(){
  if(!cur)return;const blob=new Blob([briefingText()],{type:'text/markdown;charset=utf-8'}),u=URL.createObjectURL(blob),a=document.createElement('a');
  a.href=u;a.download='cyber-threat-brief-'+cur.date+'.md';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
}
function renderArchiveSearch(){
  const term=archiveQuery.trim().toLowerCase();
  const out=briefs.flatMap(b=>storyRecords(b).filter(x=>(archiveKind==='all'||x.cat===archiveKind)&&(!term||[storyText(x),x.source,x.date].join(' ').toLowerCase().includes(term))));
  $('#archive-count').textContent=out.length+' stories across '+briefs.length+' published days';
  $('#archive-results').innerHTML=out.length?out.slice(0,120).map(x=>storyCard(x,{includeDate:true})).join(''):'<div class="catalog-empty"><h3>No matching archived stories</h3><p>Try a different search term or topic.</p></div>';
  if(out.length>120)$('#archive-count').textContent+=' · Showing first 120; narrow the search to see others.';
}
function handleTabs(e,kind){
  const button=e.target.closest('button');if(!button)return;
  if(kind==='primary')navigate(button.dataset.view);
  else navigate(view,button.dataset.sub);
}
function keyboardTabs(e,kind){
  if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End'].includes(e.key))return;
  const buttons=[...e.currentTarget.querySelectorAll('[role="tab"]')],i=buttons.indexOf(e.target);if(i<0)return;e.preventDefault();
  const j=e.key==='Home'?0:e.key==='End'?buttons.length-1:(i+(['ArrowLeft','ArrowUp'].includes(e.key)?-1:1)+buttons.length)%buttons.length;
  const b=buttons[j];b.click();setTimeout(()=>document.getElementById(b.id)?.focus(),80);
}
$('#primary-tabs').addEventListener('click',e=>handleTabs(e,'primary'));
$('#sub-tabs').addEventListener('click',e=>handleTabs(e,'sub'));
$('#primary-tabs').addEventListener('keydown',e=>keyboardTabs(e,'primary'));
$('#sub-tabs').addEventListener('keydown',e=>keyboardTabs(e,'sub'));
$('#catalog-q').addEventListener('input',e=>{catalogQuery=e.target.value;renderCatalog()});
$('#catalog-grid').addEventListener('click',e=>{if(e.target.closest('[data-archive-search]'))navigate('archive','search')});
$('#archive-q').addEventListener('input',e=>{archiveQuery=e.target.value;renderArchiveSearch()});
$('#archive-topic').addEventListener('change',e=>{archiveKind=e.target.value;renderArchiveSearch()});
$('#download-brief').addEventListener('click',downloadBrief);
$('#copy-brief').addEventListener('click',async()=>{if(!cur)return;try{await navigator.clipboard.writeText(briefingText());$('#copy-brief').textContent='Copied';setTimeout(()=>$('#copy-brief').textContent='Copy briefing',1800)}catch{$('#copy-brief').textContent='Copy blocked — use download'}});
$('#export-ledger-link').addEventListener('click',()=>navigate('vulnerabilities','all'));

renderNav();chips();radar([]);
(async()=>{
  const timer=setTimeout(()=>{$('#issue').textContent='Still loading, try reloading'},10000);
  try{
    const r=await fetch('briefs.json?v='+Date.now(),{cache:'no-store'});
    if(!r.ok)throw new Error(r.status);
    const data=await r.json();clearTimeout(timer);
    briefs=(Array.isArray(data)?data:[]).filter(b=>b&&b.date).sort((a,b)=>String(b.date).localeCompare(String(a.date)));
    try{archiveCalendar=await window.intelHistory?.calendar()||archiveCalendar}catch{}
    buildCalendar();pick();const initial=route();view=initial.v;subview=initial.s;render();
  }catch(e){clearTimeout(timer);$('#issue').textContent='Could not load the briefing, try reloading';$('#lead').innerHTML='<h2>Unable to load the briefing</h2><p class="sum">Check your connection and refresh the page.</p><button class="btn" id="reload">Reload</button>';$('#reload').onclick=()=>location.reload()}
})();
}