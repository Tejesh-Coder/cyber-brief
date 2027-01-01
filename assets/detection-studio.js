/* Local prompt building and curated detection library; no network transmission or deployment. */
(()=>{
"use strict";
const $=id=>document.getElementById(id), E=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const models=[
["Qwen2.5-Coder 7B Instruct","Apache-2.0","Recommended for local CPU / 32 GB RAM","Start with a 4-bit quantized model. Suitable for drafting Sigma YAML, detection descriptions, and simple native queries. Larger models can improve complex logic; validate every output.","ollama run qwen2.5-coder:7b","https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct","https://ollama.com/library/qwen2.5-coder"],
["Qwen3-Coder 30B-A3B Instruct","Apache-2.0","More capable, larger memory footprint","Mixture-of-experts coding model for multi-platform rules and schema-grounded reasoning. Prefer GPU/server inference for responsive results; 30B is total parameters, not RAM for only the active parameters.","Use a trusted quantized build or Hugging Face weights","https://huggingface.co/Qwen/Qwen3-Coder-30B-A3B-Instruct",""],
["Devstral Small 2 24B","Apache-2.0","Larger coding / review model","Useful for rule repository changes, conversion adapters, test cases and code review. A stronger workstation or GPU is recommended; exact memory depends on quantization and context.","Use the official model weights in your approved runtime","https://huggingface.co/mistralai/Devstral-Small-2-24B-Instruct-2512",""]
];
const targets=[
["Vendor-neutral (Sigma)","Sigma YAML","Native Sigma specification; validate syntax and logsource"],
["Splunk Enterprise Security","SPL / detection search","pySigma Splunk backend; map CIM or raw field names"],
["Microsoft Sentinel","KQL analytics rule query","pySigma Kusto/Sentinel backend; map tables and ASIM schema"],
["Elastic Security","EQL / Elasticsearch query","pySigma Elasticsearch backend; validate ECS and rule type"],
["IBM QRadar","AQL / CRE rule specification","pySigma QRadar backend for AQL; validate CRE correlation separately"],
["OpenSearch Security Analytics","Lucene / monitor rule","pySigma OpenSearch backend; validate detector and data mappings"],
["CrowdStrike Falcon LogScale","LogScale query","pySigma backend; map event fields and test against local parser"],
["Grafana Loki","LogQL","pySigma Loki backend; map labels and parsed fields"],
["Palo Alto Cortex XSIAM / XDR","XQL / correlation rule specification","Custom mapping and native query validation; do not assume a universal backend"],
["LogRhythm SIEM","AI Engine rule blocks, filters and thresholds","Custom implementation; map MPE fields and validate rule blocks in test environment"],
["FortiSIEM","Correlation rule conditions and subpatterns","Custom implementation; verify event types, attributes and aggregation"],
["Google SecOps (Chronicle)","YARA-L 2.0 rule or UDM search","Version-specific Sigma backend if available; otherwise custom UDM mapping and native validation"],
["Wazuh","Decoder / Wazuh rule XML","Custom native rules; validate decoder fields and rule testing"],
["Rapid7 InsightIDR","LEQL / detection query","pySigma InsightIDR backend; confirm log set and parsing"],
["Other SIEM / SOAR","Vendor-neutral logic + native rule specification","Custom adapter and field mapping; syntax and operational validation required"]
];
let result="";
function show(){
 window.detectionQueryLibrary?.show();
 if($("studio-models").children.length)return;
 $("studio-models").innerHTML=models.map(([name,license,fit,description,command,url,run])=>'<article class="card studio-model"><div class="studio-model-top"><span class="studio-license">'+E(license)+'</span></div><h3>'+E(name)+'</h3><p class="studio-fit">'+E(fit)+'</p><p>'+E(description)+'</p><code>'+E(command)+'</code><div class="history-item-footer"><a href="'+E(url)+'" target="_blank" rel="noopener noreferrer">Model card ↗</a>'+(run?'<a href="'+E(run)+'" target="_blank" rel="noopener noreferrer">Local runtime ↗</a>':"")+'</div></article>').join("");
 $("studio-target").innerHTML=targets.map(([l],i)=>'<option value="'+i+'">'+E(l)+'</option>').join("");
 $("studio-platforms").innerHTML=targets.map(([name,out,how])=>'<tr><td>'+E(name)+'</td><td>'+E(out)+'</td><td>'+E(how)+'</td></tr>').join("");
}
function build(){
 const goal=$("studio-objective").value.trim();if(!goal){$("studio-feedback").textContent="Enter a detection objective first.";$("studio-objective").focus();return}
 const t=targets[Number($("studio-target").value)]||targets[0],logs=$("studio-log").value,fields=$("studio-fields").value.trim()||"No exact field mapping supplied. Ask for required schema; use explicit placeholders rather than inventing fields.";
 const seed=window.detectionQueryLibrary?.contextFor(goal,$("studio-target").value,logs);
 result=[
 "Act as a defensive SOC detection engineer. Draft a detection use case for an authorized environment; do not provide exploit implementation or offensive automation.",
 "Detection objective: "+goal,
 "Telemetry source: "+logs,
 "Target platform: "+t[0],
 "Expected output: "+t[1],
 "Available sanitized fields: "+fields,
 ...(seed?["","Curated starting query or rule specification (verify before using):",seed.code,"Mapping notes: "+seed.notes,"Detection logic: "+seed.logic]:[]),
 "",
 "Deliver:",
 "1. Detection name, summary, risk, severity recommendation and assumptions.",
 "2. MITRE ATT&CK technique/sub-technique or state unknown; cite the official technique.",
 "3. Required data sources, event IDs if confirmed, exact field mapping and missing fields.",
 "4. A valid Sigma YAML draft using verified logsource/detection/condition, references, false positives, level and tags; use placeholders where the mapping is unknown.",
 "5. A "+t[1]+" draft, or manual native-rule implementation steps if conversion is unsupported. "+t[2]+". Do not fabricate tables, functions, field names, or vendor import formats.",
 "6. Correlation window, threshold, grouping, exclusions, severity rationale and tuning guidance; distinguish a single event from multi-event correlation.",
 "7. Sanitized benign and matching test fixtures, replay procedure and expected results; no real credentials or attack execution.",
 "8. False-positive review, performance/cardinality constraints, deployment/rollback and analyst triage SOP.",
 "9. Validation checklist: parse Sigma, run the applicable pySigma backend, verify field mapping against sample logs, test native syntax and replay, measure detection quality, seek human approval.",
 "Use official vendor and MITRE documentation supplied in your approved knowledge base. Flag unsupported assumptions and do not claim the rule is production-ready."
 ].join("\n");
 $("studio-result").textContent=result;$("studio-copy").disabled=false;$("studio-download").disabled=false;$("studio-feedback").textContent="Prompt ready. Review data fields before using it.";
}
$("studio-build").addEventListener("click",build);
$("studio-copy").addEventListener("click",async()=>{if(!result)return;try{await navigator.clipboard.writeText(result);$("studio-feedback").textContent="Copied."}catch{$("studio-feedback").textContent="Copy blocked: select the prompt text or download."}});
$("studio-download").addEventListener("click",()=>{if(!result)return;const a=document.createElement("a"),u=URL.createObjectURL(new Blob([result],{type:"text/plain;charset=utf-8"}));a.href=u;a.download="detection-engineering-prompt.txt";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)});
window.detectionStudio={show};
})();
