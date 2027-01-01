/* AI models page: Hugging Face models by function, with checks built only from published facts. */
(()=>{
"use strict";
const $=id=>document.getElementById(id),E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const CAT={chat:["Chat and text","Write, answer questions and reason in text. This is what most people mean by an LLM."],vision:["Image and text","Read images as well as text, and answer in text."],code:["Coding","Write and explain software."],safety:["Safety filters","Spot harmful content or prompt injection before or after another model runs."],embed:["Search and embeddings","Turn text into numbers so systems can search and compare it. Used in RAG."],rerank:["Search ranking","Put search results in a better order."],speech:["Speech to text","Turn recordings into text."],voice:["Text to speech","Read text aloud."],image:["Image creation","Create or edit pictures."],video:["Video creation","Create video from text or pictures."],translate:["Translation","Translate between languages."],summary:["Summaries","Shorten long text."],classify:["Classification","Label text, such as sentiment, names or topics."],qa:["Question answering","Find an answer inside a given text."]};
const SCAN={clean:"Clean",caution:"Flagged: suspicious",unsafe:"Flagged: unsafe",pending:"Not finished",unknown:"Not checked yet"},LK={open:"Open",custom:"Custom terms",noncommercial:"Non-commercial",none:"Not stated"};
const big=n=>n>=1e9?(n/1e9).toFixed(1)+"B":n>=1e6?(n/1e6).toFixed(1)+"M":n>=1e3?Math.round(n/1e3)+"K":String(n);
const pct=(a,b)=>{if(!b)return "–";const p=100*a/b;return p>=.1?p.toFixed(1)+"%":"under 0.1%"};
const day=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||"")?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"–";
let D=null,cat="",shown=40,rows=[];
const okId=i=>/^[\w.\-]+(\/[\w.\-]+)?$/.test(i||"");
function check(m){
 const c=[],r=[];
 if(m.scan==="unsafe"||m.scan==="caution")c.push("Scan flagged a file");
 if(m.unfiltered)c.push("Safety limits removed");
 if(m.code)c.push("Includes custom code");
 if(m.lk==="none")r.push("No licence stated");else if(m.lk==="noncommercial")r.push("Non-commercial licence");else if(m.lk==="custom")r.push("Custom licence");
 if(m.gated)r.push("Access on request");
 if(m.scan==="pending")r.push("Scan not finished");else if(m.scan==="unknown")r.push("Scan not checked yet");
 if(!m.safe&&!m.gguf)r.push("Not Safetensors or GGUF");
 return c.length?["caution","Caution",[...c,...r]]:r.length?["review","Review first",r]:["pass","Passed",[]];
}
function cats(){
 const all=Object.entries(D.categories).filter(([k])=>CAT[k]).sort((a,b)=>b[1].d30-a[1].d30),max=all[0]?.[1].d30||1;
 $("am-cats").innerHTML='<button type="button" data-c="" aria-pressed="'+!cat+'"><span>All functions</span><b>100%</b></button>'+all.map(([k,v])=>'<button type="button" data-c="'+k+'" aria-pressed="'+(cat===k)+'"><span>'+E(CAT[k][0])+'</span><b>'+pct(v.d30,D.total30)+'</b><i style="width:'+Math.max(1,100*v.d30/max).toFixed(1)+'%"></i></button>').join("");
}
function render(){
 const q=$("am-q").value.toLowerCase().trim(),f=$("am-check").value,s=$("am-sort").value;
 cats();$("am-title").textContent=cat?CAT[cat][0]:"All functions";$("am-what").textContent=cat?CAT[cat][1]+" "+D.categories[cat].n.toLocaleString("en-GB")+" models tracked, "+D.models.filter(m=>m.cat===cat).length+" listed.":"The 100 most downloaded of each function, plus the main models of major AI makers.";
 rows=D.models.filter(m=>(!cat||m.cat===cat)&&(!f||m.chk[0]===f)&&(!q||(m.id+" "+m.license+" "+CAT[m.cat][0]).toLowerCase().includes(q))).sort((a,b)=>s==="updated"?b.updated.localeCompare(a.updated):b[s]-a[s]);
 $("am-count").textContent=rows.length+" models"+(rows.length>shown?", showing "+shown:"");
 $("am-rows").innerHTML=rows.slice(0,shown).map(m=>'<tr><td data-l="Model"><a target="_blank" rel="noopener noreferrer" href="https://huggingface.co/'+E(m.id)+'">'+E(m.id)+' ↗</a></td><td data-l="Function">'+E(CAT[m.cat][0])+'</td><td data-l="Downloads, 30 days" class="n">'+big(m.d30)+'</td><td data-l="Share of its function" class="n">'+pct(m.d30,D.categories[m.cat].d30)+'</td><td data-l="Basic checks"><span class="am-chk '+m.chk[0]+'">'+m.chk[1]+'</span>'+(m.chk[2].length?'<small>'+E(m.chk[2].join(", "))+'</small>':"")+'</td><td data-l="Licence">'+E(LK[m.lk])+(m.license?'<small>'+E(m.license)+'</small>':"")+'</td><td data-l="Security scan">'+E(SCAN[m.scan]||SCAN.unknown)+'</td><td data-l="File format">'+(m.safe?"Safetensors":m.gguf?"GGUF":"Other")+'</td><td data-l="Size" class="n">'+(m.params?big(m.params)+" parameters":"–")+'</td><td data-l="Updated">'+day(m.updated)+'</td></tr>').join("")||'<tr><td colspan="10">No models match. Try another function or clear the search.</td></tr>';
 $("am-more").hidden=rows.length<=shown;
 const n1=q?D.services.filter(m=>svcText(m).includes(q)).length:0,n2=q?D.security.filter(r=>toolText(r).includes(q)).length:0,n3=q?ATK.items.filter(t=>atkText(t).includes(q)).length:0;
 $("am-cross").innerHTML=(n3?'<button type="button" class="am-more" data-x="attacks">See '+n3+' matching attack report'+(n3===1?"":"s")+'</button>':"")+(n1?'<button type="button" class="am-more" data-x="commercial">See '+n1+' matching commercial model'+(n1===1?"":"s")+'</button>':"")+(n2?'<button type="button" class="am-more" data-x="security">See '+n2+' matching AI security tool'+(n2===1?"":"s")+'</button>':"");
}
const CO={openai:"OpenAI",anthropic:"Anthropic (Claude)",google:"Google","x-ai":"xAI (Grok)",microsoft:"Microsoft",amazon:"Amazon",meta:"Meta",mistralai:"Mistral",cohere:"Cohere",perplexity:"Perplexity",deepseek:"DeepSeek",qwen:"Qwen",moonshotai:"Moonshot (Kimi)","z-ai":"Z.ai (GLM)",minimax:"MiniMax",nvidia:"NVIDIA"};
const OUT={text:"Text",image:"Images",speech:"Speech",audio:"Audio",video:"Video",embeddings:"Embeddings",transcription:"Transcripts",rerank:"Search ranking",decisions:"Decisions"},IN={text:"Text",image:"Images",audio:"Audio",video:"Video",file:"Files"};
const word=(o,k)=>o[k]||k.charAt(0).toUpperCase()+k.slice(1),coOf=m=>m.by==="meta-llama"?"meta":m.by,svcText=m=>(m.name+" "+m.id+" "+(CO[coOf(m)]||"")).toLowerCase();
let co="",sshown=40;
const usd=(v,m)=>typeof v==="number"&&v>0&&m.out.includes("text")?"$"+v.toFixed(3).replace(/0$/,""):"–";
function services(){
 const q=$("am-sq").value.toLowerCase().trim(),o=$("am-sout").value;
 $("am-cos").innerHTML=[["","All companies"],...Object.entries(CO).filter(([k])=>D.services.some(m=>coOf(m)===k))].map(([k,n])=>'<button type="button" data-k="'+E(k)+'" aria-pressed="'+(co===k)+'">'+E(n)+'</button>').join("");
 const r=D.services.filter(m=>(!co||coOf(m)===co)&&(!o||m.out.includes(o))&&(!q||svcText(m).includes(q)));
 $("am-scount").textContent=r.length+" models, newest first"+(r.length>sshown?", showing "+sshown:"");
 $("am-srows").innerHTML=r.slice(0,sshown).map(m=>'<tr><td data-l="Model"><a target="_blank" rel="noopener noreferrer" href="https://openrouter.ai/'+E(m.id)+'">'+E(m.name||m.id)+' ↗</a></td><td data-l="Makes">'+E(m.out.map(x=>word(OUT,x)).join(", ")||"–")+'</td><td data-l="Accepts">'+E(m.in.map(x=>word(IN,x)).join(", ")||"–")+'</td><td data-l="Context size" class="n">'+(m.ctx?big(m.ctx)+" tokens":"–")+'</td><td data-l="Price in, per 1M" class="n">'+usd(m.pin,m)+'</td><td data-l="Price out, per 1M" class="n">'+usd(m.pout,m)+'</td><td data-l="Public download">'+(okId(m.hf)?'<a target="_blank" rel="noopener noreferrer" href="https://huggingface.co/'+E(m.hf)+'">Hugging Face ↗</a>':"None listed")+'</td><td data-l="Added">'+day(m.added)+'</td></tr>').join("")||'<tr><td colspan="8">No models match. Try another company or clear the search.</td></tr>';
 $("am-smore").hidden=r.length<=sshown;
}
const TYPE=[["MCP and tools",/\bmcp\b/i],["Coding assistant",/coding|code-?(assistant|agent|review)|copilot|claude-code|codex|\bide\b|vibe/i],["Agents",/agent|crewai|autogpt/i],["Runs models",/inference|serving|llama|ollama|vllm|local-?(llm|ai)|quantiz/i],["Search and RAG",/\brag\b|vector|retriev|knowledge|search/i],["Training",/fine-?tun|training|lora|rlhf|pytorch|deep-?learning/i],["Learning",/course|tutorial|awesome|prompts?|learn|book|guide/i],["Image and video",/image|diffusion|video/i],["Chat app",/chat|ui\b|assistant/i]];
const typeOf=r=>(TYPE.find(([,x])=>x.test(r.name+" "+(r.topics||[]).slice(0,6).join(" ")))||TYPE.find(([,x])=>x.test(r.desc))||["Other AI project"])[0];
const isNamed=r=>/\/(artex(-global|-ultra)?|cairn|pentagi|hexstrike(-ai)?|cyberstrikeai)$/i.test(r.name),isSeen=r=>/\/(strix|pentestcode|hermes-agent)$/i.test(r.name),toolText=r=>(r.name+" "+r.desc+" "+(r.topics||[]).join(" ")).toLowerCase();
const repoRow=r=>'<tr><td data-l="Project">'+(isNamed(r)?'<b>'+E(r.name)+'</b> <span class="am-chk caution">Tool named by CISA in attacks</span>':'<a target="_blank" rel="noopener noreferrer" href="https://github.com/'+E(r.name)+'">'+E(r.name)+' ↗</a>'+(isSeen(r)?' <span class="am-chk review">Also used by attackers</span>':""))+(r.desc?'<small>'+E(r.desc)+'</small>':"")+'</td><td data-l="Type">'+(r.kind?(r.kind==="attack"?"Attack testing":"Defence and AI testing"):E(typeOf(r)))+'</td><td data-l="Stars" class="n">'+big(r.stars)+'</td><td data-l="Forks" class="n">'+big(r.forks)+'</td><td data-l="Licence">'+E(!r.license?"Not stated":r.license==="NOASSERTION"?"Custom terms":r.license)+'</td><td data-l="Security score" class="n">'+(typeof r.score==="number"?r.score.toFixed(1)+" / 10":"Not published")+'</td><td data-l="Last code change">'+day(r.pushed)+'</td></tr>';
const ATK=window.AI_ATTACK_TOOLS||{items:[]},GR={framework:"AI hacking tool",assistant:"AI assistant that was misused",malware:"AI malware",chatbot:"Criminal chatbots"},atkText=t=>(t.name+" "+t.what+" "+GR[t.group]+" "+t.did.map(d=>d[0]+" "+d[1]).join(" ")).toLowerCase();
function attacks(){
 if(ATK.updated)$("am-afresh").textContent="Cases last updated "+ATK.updated+"; every entry last checked "+ATK.checked+".";
 const q=$("am-aq").value.toLowerCase().trim(),g=$("am-ag").value,l=$("am-al").value,r=ATK.items.filter(t=>(!g||t.group===g)&&(!l||t.level===l)&&(!q||atkText(t).includes(q)));
 const n=r.filter(t=>t.level==="attack").length;$("am-acount").textContent=r.length?n+" used in real attacks, "+(r.length-n)+" on the watch list":"";
 $("am-alist").innerHTML=r.map(t=>'<article class="card am-tool '+t.level+'"><h3>'+E(t.name)+'</h3><p class="am-tags"><span class="am-chk '+(t.level==="attack"?"caution":"review")+'">'+(t.level==="attack"?"Used in real attacks":"Watch list")+'</span>'+(t.cisa?'<span class="am-chk">Named by CISA</span>':"")+'<span class="va-small">'+GR[t.group]+'</span></p><p>'+E(t.what)+'</p><ul>'+t.did.map(d=>'<li>'+E(d[0])+' <a target="_blank" rel="noopener noreferrer" href="'+E(d[2])+'">'+E(d[1])+' ↗</a></li>').join("")+'</ul></article>').join("")||'<p>No tools match. Try another word.</p>';
}
function tools(){
 const q=$("am-tq").value.toLowerCase().trim(),k=$("am-tk").value,r=D.security.filter(x=>okId(x.name)&&(!k||x.kind===k)&&(!q||toolText(x).includes(q)));
 $("am-tcount").textContent=r.length+" projects, by GitHub stars";$("am-tools").innerHTML=r.map(repoRow).join("")||'<tr><td colspan="7">No tools match. Try another word.</td></tr>';
}
function other(){
 $("am-pub").innerHTML=D.publishers.filter(p=>okId(p.name)).map(p=>'<tr><td><a target="_blank" rel="noopener noreferrer" href="https://huggingface.co/'+E(p.name)+'">'+E(p.name)+' ↗</a></td><td class="n">'+big(p.d30)+'</td><td class="n">'+pct(p.d30,D.total30)+'</td><td class="n">'+p.n+'</td></tr>').join("");
 $("am-repos").innerHTML=D.repos.filter(r=>okId(r.name)).map(repoRow).join("");
}
function csv(){
 const c=x=>{let t=String(x??"");if(/^\s*[=+@-]/.test(t))t="'"+t;return '"'+t.replace(/"/g,'""')+'"'};
 const out=[["Model","Function","Downloads 30 days","Downloads all time","Share of its function %","Basic checks","Reasons","Licence","Licence type","Security scan","File format","Parameters","Updated","URL"],...rows.map(m=>[m.id,CAT[m.cat][0],m.d30,m.all,(100*m.d30/D.categories[m.cat].d30).toFixed(2),m.chk[1],m.chk[2].join("; "),m.license,LK[m.lk],SCAN[m.scan],m.safe?"Safetensors":m.gguf?"GGUF":"Other",m.params||"",m.updated,"https://huggingface.co/"+m.id])];
 const a=document.createElement("a"),u=URL.createObjectURL(new Blob(["\ufeff"+out.map(r=>r.map(c).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}));a.href=u;a.download="ai-models.csv";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500);
}
const tab=t=>{["models","commercial","attacks","security","publishers","github"].forEach(x=>{$("am-"+x).hidden=x!==t});$("am-tabs").querySelectorAll("button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.t===t))};
const setHash=h=>history.replaceState(null,"",h?"#"+h:location.pathname);
$("am-tabs").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;tab(b.dataset.t);setHash(b.dataset.t==="models"?cat:b.dataset.t)});
$("am-cats").addEventListener("click",e=>{const b=e.target.closest("button");if(!b||!D)return;cat=b.dataset.c;shown=40;setHash(cat);render()});
for(const id of ["am-check","am-sort"])$(id).addEventListener("change",()=>{shown=40;if(D)render()});
$("am-q").addEventListener("input",()=>{shown=40;if(D)render()});$("am-cos").addEventListener("click",e=>{const b=e.target.closest("button");if(!b||!D)return;co=b.dataset.k;sshown=40;services()});
$("am-sq").addEventListener("input",()=>{sshown=40;if(D)services()});$("am-sout").addEventListener("change",()=>{sshown=40;if(D)services()});$("am-smore").addEventListener("click",()=>{sshown+=60;services()});
$("am-cross").addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;const t=b.dataset.x;if(t==="commercial"){$("am-sq").value=$("am-q").value;co="";sshown=40;services()}else if(t==="attacks"){$("am-aq").value=$("am-q").value;attacks()}else{$("am-tq").value=$("am-q").value;tools()}tab(t);setHash(t);$("am-tabs").scrollIntoView({block:"center"})});
$("am-aq").addEventListener("input",attacks);for(const id of["am-ag","am-al"])$(id).addEventListener("change",attacks);
$("am-tq").addEventListener("input",()=>{if(D)tools()});$("am-tk").addEventListener("change",()=>{if(D)tools()});
$("am-more").addEventListener("click",()=>{shown+=60;render()});$("am-csv").addEventListener("click",()=>{if(D)csv()});
const root=document.documentElement,paint=()=>{const d=root.dataset.theme==="dark";$("theme").querySelector(".theme-glyph").textContent=d?"☀":"☾";$("theme").querySelector(".theme-label").textContent=d?"Light":"Dark"};paint();
$("theme").addEventListener("click",()=>{root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("site-theme",root.dataset.theme)}catch{}paint()});
function fromHash(){const h=location.hash.slice(1);if(["commercial","attacks","security","publishers","github"].includes(h))tab(h);else if(CAT[h]&&D.categories[h]){cat=h;tab("models")}}
addEventListener("hashchange",()=>{if(D){fromHash();render()}});
fetch("assets/ai-models.json",{cache:"no-store"}).then(r=>{if(!r.ok)throw Error(r.status);return r.json()}).then(d=>{
 if(!Array.isArray(d.models)||!d.categories)throw Error("Invalid data");
 d.models=d.models.filter(m=>okId(m.id)&&CAT[m.cat]&&d.categories[m.cat]);d.models.forEach(m=>{m.chk=check(m)});d.publishers=d.publishers||[];d.repos=d.repos||[];d.security=d.security||[];[...d.repos,...d.security].forEach(r=>{r.desc=String(r.desc||"").replace(/[\u2e80-\u9fff\uac00-\ud7af\uff00-\uffef]+/g," ").replace(/\s+/g," ").replace(/^[^\p{L}\p{N}]+/u,"").trim();if(!/[A-Za-z]{3}.*[A-Za-z]{3}/.test(r.desc))r.desc=""});d.services=(d.services||[]).filter(m=>/^[\w.\-]+\/[\w.\-]+$/.test(m.id||"")).map(m=>({...m,in:m.in||[],out:m.out||[]}));D=d;
 $("am-sout").insertAdjacentHTML("beforeend",[...new Set(d.services.flatMap(m=>m.out))].map(k=>'<option value="'+E(k)+'">'+E(word(OUT,k))+"</option>").join(""));
 const n=k=>d.models.filter(m=>m.chk[0]===k).length;
 $("am-updated").textContent="Read from Hugging Face and GitHub on "+new Date(d.updated).toLocaleString("en-GB",{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"})+" · refreshes about every 6 hours";
 $("am-nums").innerHTML=[["Models tracked",d.tracked.toLocaleString("en-GB")],["Their downloads, 30 days",big(d.total30)],["Commercial and hosted models",d.services.length.toLocaleString("en-GB")],["Listed: passed basic checks",n("pass")+" of "+d.models.length],["Listed: caution",n("caution")]].map(([l,v])=>'<div><span>'+l+'</span><b>'+E(v)+'</b></div>').join("");
 fromHash();render();services();tools();attacks();other();
}).catch(()=>{$("am-updated").textContent="The data could not be loaded. Reload the page to try again."});
})();
