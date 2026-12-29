/* Vendor attacks page: every known flaw for the picked vendor or search, from the same data as the OpenVAS page. */
(()=>{"use strict";
const $=id=>document.getElementById(id),box=$("vf"),V=window.VulnSearch;let L=[],who="",shown=8,asked=0,t,last="";
function draw(){
 const only=$("vf-only").checked,R=L.filter(o=>!only||(o.rank===1&&!o.shared));if($("vf-sort").value==="new")R.sort((a,b)=>b.date.localeCompare(a.date)||a.rank-b.rank);else R.sort(V.best);
 $("vf-list").innerHTML=R.slice(0,shown).map(o=>V.item(o,false)).join("");$("vf-more").hidden=R.length<=shown;
}
async function show(d){
 const me=++asked,key=d.vendor||d.q;if(!key||d.hidden||(!d.vendor&&key.length<3)){box.hidden=true;last="";return}
 if(key===last){box.hidden=false;return}
 last=key;who=d.name||key;box.hidden=false;$("vf-h").textContent=d.vendor?"All known flaws in "+who+" products":"All known flaws for “"+who+"”";$("vf-n").textContent="Loading…";$("vf-list").innerHTML="";$("vf-bar").hidden=$("vf-more").hidden=true;
 const D=await V.load();if(me!==asked)return;
 L=d.vendor?V.vendor(D,key):V.find(D,key);shown=8;const x=L.filter(o=>o.rank===1&&!o.shared).length;
 $("vf-n").textContent=(L.length?`${L.length} ${L.length===1?"flaw":"flaws"}, ${x} used in attacks. This covers all years, not only the period chosen above, but not every CVE.`:"None in our lists. That does not mean the product is safe.")+(D.miss.length?` Could not load ${D.miss.join(", ")}, so some may be missing.`:"");
 $("vf-bar").hidden=!L.length;$("vf-open").href="openvas.html?q="+encodeURIComponent(key.replace(/\s*\(.*\)/,""));draw();if(D.miss.length)last="";
}
addEventListener("va-pick",e=>{clearTimeout(t);t=setTimeout(()=>show(e.detail),e.detail.vendor?0:350)});
$("vf-only").onchange=$("vf-sort").onchange=()=>{shown=8;draw()};$("vf-more").onclick=()=>{shown+=20;draw()};
})();
