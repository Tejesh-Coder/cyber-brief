/* All AI incidents page: theme button, search and topics */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const day=d=>new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});let I=[],m=50;
const g=()=>{const q=$("al-q").value.trim().toLowerCase(),t=$("al-t").value,L=I.filter(r=>(!t||r[3]===t)&&(!q||r[2].toLowerCase().includes(q)));
 $("al-n").textContent=L.length?`${L.length} of ${I.length} incidents, newest first. Showing ${Math.min(L.length,m)}.`:"No incident matches. Try another word.";$("al-more").hidden=L.length<=m;
 $("al-rows").innerHTML=L.slice(0,m).map(r=>`<tr><td><b>${E(r[2])}</b></td><td data-l="Topic">${E(r[3])}</td><td data-l="Date">${day(r[1])}</td><td data-l="Source"><a href="https://incidentdatabase.ai/cite/${+r[0]}/" target="_blank" rel="noopener noreferrer">Entry ${+r[0]} ↗</a></td></tr>`).join("")};
fetch("assets/ai-incidents-all.json").then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{I=d.items;for(const k of["al-q","al-t"])$(k).addEventListener("input",()=>{m=50;g()});$("al-more").addEventListener("click",()=>{m+=100;g()});g()}).catch(()=>{$("al-n").textContent="The list could not be loaded. Reload the page to try again."});
})();
