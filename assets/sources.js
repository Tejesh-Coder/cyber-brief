/* Source directory */
(()=>{"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));let I=[],st="";
const TXT={Used:"Used on this site",Linked:"We link to it",Reference:"For reference"};
function draw(){
 const q=$("sr-q").value.trim().toLowerCase(),L=I.filter(x=>(!st||x.s===st)&&(!q||(x.n+" "+x.c+" "+x.t).toLowerCase().includes(q))),G=new Map();for(const x of L){if(!G.has(x.c))G.set(x.c,[]);G.get(x.c).push(x)}
 $("sr-f").innerHTML=[["","All"],...Object.entries(TXT)].map(([k,t])=>`<button type="button" class="sr-${k||"All"}" data-s="${k}" aria-pressed="${k===st}">${t} ${I.filter(x=>!k||x.s===k).length}</button>`).join("");
 $("sr-n").textContent=L.length?`${L.length} of ${I.length} sources`:"No source matches. Try another word.";
 $("sr-l").innerHTML=[...G].map(([c,A])=>`<section><h2>${E(c)}</h2><ul>${A.map(x=>`<li class="sr-${x.s}"><a href="${E(x.u)}" target="_blank" rel="noopener noreferrer">${E(x.n)}</a><span>${E(x.t)}</span></li>`).join("")}</ul></section>`).join("");
}
fetch("assets/source-directory.json",{cache:"no-cache"}).then(r=>r.json()).then(d=>{I=d.items.filter(x=>/^https:\/\//.test(x.u));draw();$("sr-q").oninput=draw;$("sr-f").onclick=e=>{const b=e.target.closest("button");if(b){st=b.dataset.s;draw()}}}).catch(()=>{$("sr-n").textContent="The list could not be loaded. Reload the page to try again."});
})();
