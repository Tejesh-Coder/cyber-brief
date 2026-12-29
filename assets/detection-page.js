/* Independent initialization; no daily-news dataset requests. */
(()=>{
"use strict";
const el=document.getElementById("theme");
function setTheme(t){
 document.documentElement.dataset.theme=t;
 el.querySelector(".theme-label").textContent=t==="light"?"Dark":"Light";
 el.querySelector(".theme-glyph").textContent=t==="light"?"☾":"☀";
 el.setAttribute("aria-label","Switch to "+(t==="light"?"dark":"light")+" theme");
 try{localStorage.setItem("site-theme",t)}catch{}
}
setTheme(document.documentElement.dataset.theme==="dark"?"dark":"light");
el.addEventListener("click",()=>setTheme(document.documentElement.dataset.theme==="dark"?"light":"dark"));
window.detectionQueryLibrary?.show();
const q=new URLSearchParams(location.search).get("q"),box=document.getElementById("query-search");
if(q&&box){box.value=q.slice(0,120);const f=document.getElementById("query-search-form"),go=()=>f.requestSubmit();go();const st=document.getElementById("query-source-status");if(st)new MutationObserver(go).observe(st,{childList:true,characterData:true,subtree:true})}
if(["#open-models","#prompt-builder","#platform-support"].includes(location.hash)){
 history.replaceState(null,"","#detection-query-library");
}
})();
