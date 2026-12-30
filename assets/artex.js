/* ARTEX page: theme button and indicator table. Data: assets/artex.json */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
let I=[],n=25;const safe=x=>/^(IP address|Domain)$/.test(x.t)?x.v.replace(/\.(?=[^.]*$)/,"[.]"):x.v;
const day=d=>new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});
const list=()=>{const q=$("ax-q").value.trim().toLowerCase().replace(/\[\.\]/g,"."),t=$("ax-t").value,s=$("ax-s").value;return I.filter(x=>(!t||x.t===t)&&(!s||x.s===s)&&(!q||(x.v+" "+x.c+" "+x.s).toLowerCase().includes(q)))};
function draw(){const L=list();$("ax-n").textContent=L.length?`${L.length} of ${I.length} indicators. Addresses are shown with [.] so nobody opens them by accident.`:"No indicator matches. Try another word.";
 $("ax-rows").innerHTML=L.slice(0,n).map(x=>`<tr><td><code>${E(safe(x))}</code></td><td data-l="Type">${E(x.t)}</td><td data-l="What it is">${E(x.c)}</td><td data-l="Source"><a href="${E(x.u)}" target="_blank" rel="noopener noreferrer">${E(x.s)} ↗</a></td><td data-l="Reported">${day(x.d)}</td></tr>`).join("");$("ax-more").hidden=L.length<=n}
fetch("assets/artex.json",{cache:"no-cache"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()}).then(d=>{
 I=d.items.filter(x=>/^https:\/\//.test(x.u));
 for(const[id,k]of[["ax-t","t"],["ax-s","s"]])$(id).insertAdjacentHTML("beforeend",[...new Set(I.map(x=>x[k]))].map(v=>`<option>${E(v)}</option>`).join(""));
 draw();for(const k of["ax-q","ax-t","ax-s"])$(k).oninput=()=>{n=25;draw()};$("ax-more").onclick=()=>{n+=50;draw()};
 $("ax-copy").onclick=async()=>{const b=$("ax-copy"),L=list();try{await navigator.clipboard.writeText(L.map(x=>x.v).join("\n"));b.textContent=`Copied ${L.length}`}catch{b.textContent="Could not copy"}setTimeout(()=>b.textContent="Copy shown",2000)};
 $("ax-csv").onclick=()=>{const q=v=>{v=String(v??"");if(/^[=+\-@\t\r]/.test(v))v="'"+v;return'"'+v.replace(/"/g,'""')+'"'},a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+[["Indicator","Type","What it is","Source","Reported","Link"],...list().map(x=>[x.v,x.t,x.c,x.s,x.d,x.u])].map(r=>r.map(q).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="artex-indicators.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),2000)};
}).catch(()=>{$("ax-n").textContent="The indicators could not be loaded. Reload the page to try again."});
})();
