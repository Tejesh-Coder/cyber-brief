/* Attack lifecycle: turns a story into a simple step-by-step attack chain readers can follow.
   Stages describe how this TYPE of attack usually unfolds; the final step is the story's own defensive action.
   A story can override the chain with a `lifecycle` array of {stage, text} in briefs.json. */
(()=>{"use strict";
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const cveOf=t=>{const m=String(t||"").match(/CVE-\d{4}-\d{4,}/g);return m?[...new Set(m)].slice(0,2).join(", "):""};

const MODELS=[
 {id:"spyware",label:"Zero-click spyware",test:/zero-click|spyware|candiru|pegasus/i,steps:[
  ["Pick a target","A specific person is chosen, often a journalist, official or executive."],
  ["Deliver the exploit","A message, call or request triggers the flaw with no click needed."],
  ["Take over the device","The exploit chain gains full control silently."],
  ["Install spyware","Hidden implant reads messages, mic, camera and location."],
  ["Spy and exfiltrate","Data is sent out quietly over weeks or months."]]},
 {id:"supply",label:"Software supply chain attack",test:/supply chain|pypi|npm|package|pull request|skills?\b|updater|pipeline|dependency|plugin marketplace|pymilvus/i,steps:[
  ["Compromise the source","Attackers hijack a maintainer account, build pipeline or marketplace listing."],
  ["Publish poisoned code","A trusted-looking package, update or AI skill carries hidden malware."],
  ["Victims install it","Developers and build systems pull it in automatically."],
  ["Code runs inside","It executes in builds, laptops or production with trusted access."],
  ["Steal secrets, plant backdoors","API keys, cloud tokens and source code are taken."]]},
 {id:"ransomware",label:"Ransomware attack",test:/ransomware|extortion|encrypt|everest|inc ransom|lockbit|akira/i,steps:[
  ["Get in","Via phishing, stolen VPN logins or an unpatched internet-facing system."],
  ["Steal credentials","Attackers dump passwords and escalate to admin."],
  ["Spread","They move across servers and disable backups and security tools."],
  ["Steal data","Sensitive files are copied out for extra leverage."],
  ["Encrypt and extort","Systems are locked and the victim is named on a leak site."]]},
 {id:"phish",label:"Phishing and credential theft",test:/phish|lure|fake (login|sign)|adobe sign|scam|social engineering|whatsapp|teams|help-desk|helpdesk|vishing|fake job/i,steps:[
  ["Send the lure","A convincing email, chat, call or job offer reaches the victim."],
  ["Fake login or task","The victim opens a fake page or runs a 'test' file."],
  ["Capture access","Passwords, MFA codes or session cookies are stolen."],
  ["Use the account","Attackers log in to mail, cloud or internal tools as the victim."],
  ["Fraud or deeper attack","Payments are diverted, data stolen or more staff targeted."]]},
 {id:"identity",label:"Credential and identity attack",test:/credential|mfa|account takeover|password reset|token|saml|sso|keycloak|identity|rotate|secrets/i,steps:[
  ["Obtain credentials","Stolen, leaked or abused keys, tokens or passwords."],
  ["Bypass controls","Weak MFA, reset flows or login flaws let them through."],
  ["Take over accounts","Attackers act as real users or admins."],
  ["Persist","New tokens, keys or rogue admins keep access after resets."],
  ["Reach data and systems","Mailboxes, cloud consoles and data stores are accessed."]]},
 {id:"botnet",label:"Botnet infection",test:/botnet|android devices|iot|routers?|mirai|ddos/i,steps:[
  ["Scan the internet","Bots search for exposed devices and services."],
  ["Break in","Default passwords or known flaws give access."],
  ["Install the bot","Malware is dropped and survives reboots."],
  ["Join command server","The device takes orders from the operator."],
  ["Abuse at scale","DDoS, fraud, proxy traffic or further infections."]]},
 {id:"ot",label:"Industrial (OT) attack",test:/\bOT\b|\bICS\b|scada|wastewater|water plant|\bplc\b|\bhmi\b|industrial control|energy grid|power plant/,steps:[
  ["Find exposed controls","Remote access or HMIs reachable from the internet."],
  ["Get in","Weak passwords or unpatched remote tools."],
  ["Learn the process","Attackers study how the plant is controlled."],
  ["Change settings","Pumps, valves or alarms are manipulated."],
  ["Disrupt operations","Physical process failure or forced shutdown."]]},
 {id:"ai",label:"AI-assisted attack",test:/\bai\b|agent|llm|agentic|model/i,steps:[
  ["Set the goal","An operator gives an AI agent targets and simple instructions."],
  ["Recon at machine speed","The agent scans, maps and picks weak spots in minutes."],
  ["Exploit and log in","It chains known flaws or stolen keys to get access."],
  ["Collect and move","It gathers data and credentials and reaches more systems."],
  ["Impact","One person achieves what used to need a team, much faster."]]},
 {id:"breach",label:"Data breach",test:/breach|stolen|exposed|leak|kyc|card data|customers'/i,steps:[
  ["Find a way in","A vendor, exposed system, stolen login or tricked employee."],
  ["Reach the data","Attackers locate customer databases or file stores."],
  ["Collect records","Personal, card or identity data is gathered."],
  ["Exfiltrate","Data is copied out, often unnoticed for days."],
  ["Sell, leak or defraud","Data is sold, published or used for scams."]]},
 {id:"vuln",label:"Exploited vulnerability",test:/exploit|zero-day|kev|flaw|rce|remote code|vulnerab|cve-|patch/i,steps:[
  ["Find exposed systems","Attackers scan the internet for the vulnerable product."],
  ["Exploit the flaw","A crafted request triggers the bug{cve}."],
  ["Run code or gain admin","They execute commands or create admin accounts."],
  ["Persist","Web shells, rogue users or implants survive patching."],
  ["Steal data or pivot","Credentials and data are taken; other systems follow."]]}
];
const SKIP_TAG=/regulation|legislation|law enforcement|industry|defence|defense|guidance|government/i;

function modelFor(x){
 if(Array.isArray(x.lifecycle)&&x.lifecycle.length)return {id:"custom",label:"Attack lifecycle",steps:x.lifecycle.map(s=>[s.stage,s.text])};
 const text=[x.title,x.tag,x.kicker,x.summary].filter(Boolean).join(" ");
 if(x.cat==="policy"||SKIP_TAG.test(x.tag||"")&&!/attack|exploit|breach|ransom/i.test(x.title||""))return null;
 const byId=id=>MODELS.find(m=>m.id===id),tag=String(x.tag||x.kicker||"");
 const TAG=[[/\bOT\b|\bICS\b|industrial|critical infrastructure/i,"ot"],[/spyware/i,"spyware"],[/supply/i,"supply"],[/ransom/i,"ransomware"],[/phish|social eng/i,"phish"],[/botnet/i,"botnet"],[/ai attack/i,"ai"]];
 for(const [re,id] of TAG)if(re.test(tag))return byId(id);
 const orders={
  exploited:["spyware","supply","ransomware","botnet","ot","vuln","identity","phish","ai","breach"],
  breach:["ransomware","phish","supply","breach","identity","vuln","ai"],
  ai:["supply","spyware","ransomware","phish","vuln","identity","ai","breach"]};
 const order=orders[x.cat]||MODELS.map(m=>m.id);
 for(const id of order){const m=byId(id);if(m&&m.test.test(text))return m}
 return null;
}

function chain(x,{open=false}={}){
 const m=modelFor(x);if(!m)return "";
 const cve=cveOf([x.title,x.summary].join(" "));
 const steps=m.steps.map(([h,t])=>[h,t.replace("{cve}",cve?" ("+cve+")":"")]);
 const act=x.action||"";
 return `<details class="atk"${open?" open":""}><summary><span class="atk-ico" aria-hidden="true">⛓</span>Attack lifecycle <span class="atk-type">${E(m.label)}</span></summary>
 <ol class="atk-steps">${steps.map(([h,t],i)=>`<li class="atk-s s${i+1}"><span class="atk-n">${i+1}</span><b>${E(h)}</b><span class="atk-t">${E(t)}</span></li>`).join("")}
 ${act?`<li class="atk-s atk-def"><span class="atk-n">✓</span><b>Break the chain</b><span class="atk-t">${E(act)}</span></li>`:""}</ol>
 <p class="atk-note">${m.id==="custom"?"Stages written for this story.":"How this type of attack usually unfolds. Check the source for what was confirmed in this case."}</p></details>`;
}
window.attackChain=chain;
})();
