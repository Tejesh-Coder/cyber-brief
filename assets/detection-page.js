/* Independent initialization; no daily-news dataset requests. */
(()=>{
"use strict";
const el=document.getElementById("theme");
function setTheme(t){
 document.documentElement.dataset.theme=t;
 el.querySelector(".theme-label").textContent=t==="light"?"Dark":"Light";
 el.querySelector(".theme-glyph").textContent=t==="light"?"☾":"☀";
 el.setAttribute("aria-label","Switch to "+(t==="light"?"dark":"light")+" theme");
 try{localStorage.setItem("cyber-portal-theme",t)}catch{}
}
setTheme(document.documentElement.dataset.theme==="dark"?"dark":"light");
el.addEventListener("click",()=>setTheme(document.documentElement.dataset.theme==="dark"?"light":"dark"));
window.detectionQueryLibrary.show();
if(["#open-models","#prompt-builder","#platform-support"].includes(location.hash)){
 history.replaceState(null,"","#detection-query-library");
}
})();
