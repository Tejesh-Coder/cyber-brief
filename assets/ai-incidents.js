/* AI incidents page: theme button and table filters */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
const R=[...document.querySelectorAll("#ai-rows tr")],f=()=>{const q=$("ai-q").value.trim().toLowerCase(),t=$("ai-t").value,b=$("ai-b").value;let n=0;
 for(const r of R){const ok=(!t||r.dataset.t===t)&&(!b||r.dataset.b===b)&&(!q||r.textContent.toLowerCase().includes(q));r.hidden=!ok;n+=ok}
 $("ai-n").textContent=n?`${n} of ${R.length} incidents, newest first.`:"No incident matches. Try another word."};
for(const k of["ai-q","ai-t","ai-b"])$(k).addEventListener("input",f);
const B=[...document.querySelectorAll("#db-rows tr")];let m=25;const g=()=>{const q=$("db-q").value.trim().toLowerCase(),t=$("db-t").value;let n=0;
 for(const r of B){const ok=(!t||r.dataset.t===t)&&(!q||r.textContent.toLowerCase().includes(q));n+=ok;r.hidden=!ok||n>m}
 $("db-n").textContent=n?`${n} of ${B.length} incidents, newest first. Showing ${Math.min(n,m)}.`:"No incident matches. Try another word.";$("db-more").hidden=n<=m};
for(const k of["db-q","db-t"])$(k).addEventListener("input",()=>{m=25;g()});$("db-more").addEventListener("click",()=>{m+=50;g()});g();
})();
