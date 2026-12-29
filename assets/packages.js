/* Malicious open source packages, from the OpenSSF database through this site's collector. */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const day=d=>new Date(d+"T12:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",timeZone:"UTC"});let D,eco="",shown=15;
function draw(){
 const q=$("pk-q").value.trim().toLowerCase(),L=D.items.filter(p=>(!eco||p.e===eco)&&(!q||(p.n+" "+p.t).toLowerCase().includes(q)));
 $("pk-eco").innerHTML=["",...Object.keys(D.total).filter(e=>D.items.some(p=>p.e===e))].map(e=>`<button type="button" data-e="${E(e)}" aria-pressed="${e===eco}">${e||"All"} ${D.items.filter(p=>!e||p.e===e).length}</button>`).join("");
 $("pk-n").innerHTML=L.length?`${L.length} recent packages${q?" match":""}. The full database holds ${Object.values(D.total).reduce((a,b)=>a+b,0).toLocaleString("en")} reports.`:`“${E(q)}” is not among the recent reports. Older reports are not listed here, so that does not mean it is safe. <a href="https://osv.dev/list?q=${encodeURIComponent(q)}" target="_blank" rel="noopener noreferrer">Search all of OSV.dev</a>`;
 $("pk-list").innerHTML=L.slice(0,shown).map(p=>`<tr><td><b>${E(p.n)}</b><small>${E(p.v)}</small></td><td>${E(p.e)}</td><td>${day(p.d)}</td><td>${E(p.t&&!p.t.startsWith("Any computer that has this package")?p.t:"Contains malware. The report gives no more detail.")}</td><td><a href="https://osv.dev/vulnerability/${E(p.id)}" target="_blank" rel="noopener noreferrer">Report</a></td></tr>`).join("");
 $("pk-more").hidden=L.length<=shown;$("pk-tbl").hidden=!L.length;
}
fetch("https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/live-data/packages.json",{credentials:"omit",referrerPolicy:"no-referrer"}).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{D=d;
 $("pk-at").textContent="Read "+new Date(d.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+" your time.";let t;
 $("pk-q").oninput=()=>{clearTimeout(t);t=setTimeout(()=>{shown=15;draw()},120)};$("pk-eco").onclick=e=>{const b=e.target.closest("button");if(b){eco=b.dataset.e;shown=15;draw()}};$("pk-more").onclick=()=>{shown+=30;draw()};draw();if(location.hash==="#packages")$("packages").scrollIntoView();
}).catch(()=>{$("pk-n").textContent="The package list could not be loaded. Reload the page to try again."});
})();
