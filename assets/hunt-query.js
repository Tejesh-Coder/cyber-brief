/* Threat-hunting query builder: turns the extracted IOCs into ready-to-run hunts for common SIEM / EDR platforms. */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const CAP=1000;
const GOOD=new Set(["Harmless test file","Known good","Public DNS resolver"]);
const PLATFORMS=[
 ["splunk","Splunk SPL"],["sentinel","Microsoft Sentinel"],["defender","Defender XDR"],["qradar","QRadar AQL"],
 ["elastic","Elastic KQL"],["s1","SentinelOne"],["secops","Google SecOps"],["cs","CrowdStrike"]];
const RANGE={"1d":["24 hours","-24h","1d","LAST 24 HOURS","24h"],"7d":["7 days","-7d","7d","LAST 7 DAYS","7d"],"30d":["30 days","-30d","30d","LAST 30 DAYS","30d"],"90d":["90 days","-90d","90d","LAST 90 DAYS","90d"]};
let platform="splunk",getRows=()=>[];
try{platform=localStorage.getItem("hunt-platform")||"splunk"}catch{}
if(!PLATFORMS.some(p=>p[0]===platform))platform="splunk";

/* quoting helpers */
const dq=v=>'"'+String(v).replace(/\\/g,"\\\\").replace(/"/g,'\\"')+'"';
const sq=v=>"'"+String(v).replace(/'/g,"''")+"'";
const list=(a,q=dq,sep=", ")=>a.map(q).join(sep);
const re=v=>String(v).replace(/[.*+?^${}()|[\]\\/]/g,"\\$&");
const hostOf=u=>{try{return new URL(/^[a-z]+:\/\//i.test(u)?u:"http://"+u).hostname.toLowerCase()}catch{return""}};

/* Nothing pasted yet: start from the newest indicators in the site's own feed, so every platform has queries to copy. */
let FEED=[],feedDate="",feedSrc=[],feedState="idle";
const FEED_MAX={ipv4:25,ipv6:5,domain:25,url:15,hash:25,cve:10};
async function loadFeed(){
 if(feedState!=="idle")return;feedState="loading";
 try{const r=await fetch("assets/collected-iocs.json");if(!r.ok)throw Error(r.status);const d=await r.json(),n={};
  FEED=[...(d.iocs||[])].filter(x=>x&&x.v&&!x.x).sort((a,b)=>String(b.date).localeCompare(String(a.date))).filter(x=>{const k=/^(md5|sha1|sha256)$/.test(x.type)?"hash":x.type;n[k]=(n[k]||0)+1;return n[k]<=(FEED_MAX[k]||0)}).map(x=>({v:x.v,type:x.type,src:x.source,feed:true,verdict:["Reported","bad"],rep:[]}));
  feedDate=d.updated||"";feedSrc=[...new Set(FEED.map(x=>x.src).filter(Boolean))].sort();feedState="ready"}catch{feedState="failed"}
 build();
}
const usingFeed=()=>!getRows().length&&!nameTerms.length&&FEED.length>0;
const niceDay=x=>/^\d{4}-\d{2}-\d{2}$/.test(x)?new Date(x+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"long",year:"numeric",timeZone:"UTC"}):"";

function collect(){
 const scope=$("hq-scope").value,priv=$("hq-priv").checked,good=$("hq-good").checked;
 const s={ip:new Set(),domain:new Set(),url:new Set(),md5:new Set(),sha1:new Set(),sha256:new Set(),email:new Set(),cve:new Set()};
 for(const r of usingFeed()?FEED:getRows()){
  if(priv&&r.reserved)continue;
  if(good&&(GOOD.has(r.verdict?.[0])||(r.rep||[]).some(t=>GOOD.has(t[0]))))continue;
  if(scope==="flagged"&&!["bad","warn"].includes(r.verdict?.[1])&&!(r.rep||[]).some(t=>t[1]==="bad"||t[1]==="warn"))continue;
  const v=String(r.v).trim();if(!v)continue;
  if(r.type==="ipv4"||r.type==="ipv6")s.ip.add(v);
  else if(r.type==="domain")s.domain.add(v.toLowerCase());
  else if(r.type==="url"){s.url.add(v);/* a reported link can sit on a normal website, so the feed does not turn it into a domain search */if(r.feed)continue;const h=hostOf(v);if(h&&!/^[\d.:\[\]]+$/.test(h))s.domain.add(h)}
  else if(s[r.type])s[r.type].add(r.type==="cve"?v.toUpperCase():v.toLowerCase());
 }
 const o={};let cut=false;for(const k in s){const a=[...s[k]];if(a.length>CAP)cut=true;o[k]=a.slice(0,CAP)}
 o.hash=[...o.md5,...o.sha1,...o.sha256];o.cut=cut;return o;
}

/* ---------- query builders: each returns [{t:title,q:query,n:note}] ---------- */
const B={
splunk(I,R){const out=[],f=[];
 if(I.ip.length){const l=list(I.ip);f.push(`src_ip IN (${l}) OR dest_ip IN (${l}) OR src IN (${l}) OR dest IN (${l})`)}
 if(I.domain.length){const l=list(I.domain);f.push(`query IN (${l}) OR dest_host IN (${l}) OR url_domain IN (${l}) OR site IN (${l})`)}
 if(I.url.length)f.push(`url IN (${list(I.url.map(u=>u.replace(/^[a-z]+:\/\//i,"*")))})`);
 if(I.hash.length){const l=list(I.hash);f.push(`file_hash IN (${l}) OR md5 IN (${l}) OR sha1 IN (${l}) OR sha256 IN (${l})`)}
 if(I.email.length){const l=list(I.email);f.push(`sender IN (${l}) OR src_user IN (${l}) OR recipient IN (${l})`)}
 if(f.length)out.push({t:"All indicators, CIM field names",q:`index=* earliest=${R[1]} latest=now\n( ${f.join("\n  OR ")} )\n| eval ioc_hit=coalesce(src_ip,dest_ip,query,url,file_hash,sender)\n| stats count min(_time) AS first_seen max(_time) AS last_seen values(sourcetype) AS sourcetypes values(host) AS hosts values(user) AS users BY index ioc_hit\n| convert ctime(first_seen) ctime(last_seen)\n| sort - count`,n:"Uses Splunk CIM field names. Replace index=* with your own indexes to keep the search fast."});
 const terms=[...I.ip,...I.domain,...I.hash,...I.email];
 if(terms.length)out.push({t:"Raw-text sweep (works without field extractions)",q:`index=* earliest=${R[1]} latest=now\n( ${terms.map(dq).join(" OR ")} )\n| stats count min(_time) AS first_seen max(_time) AS last_seen BY index sourcetype host\n| convert ctime(first_seen) ctime(last_seen)\n| sort - count`,n:"Slower, but finds the indicators in any log, even when fields aren't parsed."});
 if(I.cve.length)out.push({t:"Vulnerability scan results for the CVEs",q:`index=* earliest=${R[1]} (sourcetype=*nessus* OR sourcetype=*qualys* OR sourcetype=*tenable* OR tag=vulnerability)\n( cve IN (${list(I.cve)}) OR signature IN (${list(I.cve.map(c=>"*"+c+"*"))}) )\n| stats latest(_time) AS last_seen values(dest) AS hosts dc(dest) AS host_count BY cve\n| convert ctime(last_seen)`,n:"Needs vulnerability scanner data in Splunk."});
 return out},
sentinel(I,R){const lb=`let lookback = ${R[2]};`,out=[],br=[];const L=[];
 if(I.ip.length)L.push(`let iocIPs = dynamic([${list(I.ip)}]);`);
 if(I.domain.length)L.push(`let iocDomains = dynamic([${list(I.domain)}]);`);
 if(I.url.length)L.push(`let iocUrls = dynamic([${list(I.url)}]);`);
 if(I.hash.length)L.push(`let iocHashes = dynamic([${list(I.hash)}]);`);
 if(I.email.length)L.push(`let iocEmails = dynamic([${list(I.email)}]);`);
 const P=(tbl,where,src,dst,dev,det)=>`(${tbl}\n  | where TimeGenerated > ago(lookback)\n  | where ${where}\n  | project TimeGenerated, Table="${tbl}", Indicator=${src}, Other=${dst}, Device=${dev}, Detail=${det})`;
 if(I.ip.length){
  br.push(P("CommonSecurityLog","SourceIP in (iocIPs) or DestinationIP in (iocIPs)","iif(SourceIP in (iocIPs), SourceIP, DestinationIP)","iif(SourceIP in (iocIPs), DestinationIP, SourceIP)","DeviceName","strcat(DeviceVendor, \" \", Activity)"));
  br.push(P("SigninLogs","IPAddress in (iocIPs)","IPAddress","UserPrincipalName","AppDisplayName","strcat(\"ResultType \", ResultType)"));
  br.push(P("DeviceNetworkEvents","RemoteIP in (iocIPs) or LocalIP in (iocIPs)","iif(RemoteIP in (iocIPs), RemoteIP, LocalIP)","RemoteUrl","DeviceName","InitiatingProcessFileName"));
  br.push(P("AzureActivity","CallerIpAddress in (iocIPs)","CallerIpAddress","Caller","ResourceGroup","OperationNameValue"));
  br.push(P("OfficeActivity","ClientIP in (iocIPs)","ClientIP","UserId","OfficeWorkload","Operation"));
 }
 if(I.domain.length){
  br.push(P("DnsEvents","Name has_any (iocDomains)","Name","ClientIP","Computer","IPAddresses"));
  br.push(P("DeviceNetworkEvents","RemoteUrl has_any (iocDomains)","RemoteUrl","RemoteIP","DeviceName","InitiatingProcessFileName"));
  br.push(P("CommonSecurityLog","RequestURL has_any (iocDomains) or DestinationHostName has_any (iocDomains)","coalesce(DestinationHostName, RequestURL)","SourceIP","DeviceName","strcat(DeviceVendor, \" \", Activity)"));
 }
 if(I.url.length)br.push(P("UrlClickEvents","Url in (iocUrls)","Url","AccountUpn","Workload","ActionType"));
 if(I.hash.length){
  br.push(P("DeviceFileEvents","SHA256 in (iocHashes) or SHA1 in (iocHashes) or MD5 in (iocHashes)","coalesce(SHA256, SHA1, MD5)","FolderPath","DeviceName","strcat(ActionType, \" \", FileName)"));
  br.push(P("DeviceProcessEvents","SHA256 in (iocHashes) or SHA1 in (iocHashes) or MD5 in (iocHashes)","coalesce(SHA256, SHA1, MD5)","ProcessCommandLine","DeviceName","FileName"));
  br.push(P("SecurityEvent","FileHash has_any (iocHashes)","FileHash","Account","Computer","Activity"));
 }
 if(I.email.length)br.push(P("EmailEvents","SenderFromAddress in~ (iocEmails) or SenderMailFromAddress in~ (iocEmails) or RecipientEmailAddress in~ (iocEmails)","SenderFromAddress","RecipientEmailAddress","\"Exchange Online\"","strcat(Subject, \" | \", DeliveryAction)"));
 if(br.length)out.push({t:"All indicators across Sentinel tables",q:`${lb}\n${L.join("\n")}\nunion isfuzzy=true\n ${br.join(",\n ")}\n| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Devices=make_set(Device, 20), Details=make_set(Detail, 10) by Indicator, Table\n| sort by Hits desc`,n:"isfuzzy=true skips tables you don't collect, so the query still runs."});
 if(I.ip.length)out.push({t:"Matches already raised as alerts",q:`${lb}\n${L.find(x=>x.includes("iocIPs"))}\nSecurityAlert\n| where TimeGenerated > ago(lookback)\n| where Entities has_any (iocIPs)\n| project TimeGenerated, AlertName, AlertSeverity, ProviderName, CompromisedEntity, Entities\n| sort by TimeGenerated desc`});
 return out},
defender(I,R){const out=[],ago=`Timestamp > ago(${R[2]})`;
 if(I.ip.length)out.push({t:"Network connections to or from the IPs",q:`let iocIPs = dynamic([${list(I.ip)}]);\nDeviceNetworkEvents\n| where ${ago}\n| where RemoteIP in (iocIPs) or LocalIP in (iocIPs)\n| summarize Connections=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Ports=make_set(RemotePort, 20), Processes=make_set(InitiatingProcessFileName, 20) by DeviceName, RemoteIP\n| sort by Connections desc`});
 if(I.ip.length)out.push({t:"Sign-ins from the IPs",q:`let iocIPs = dynamic([${list(I.ip)}]);\nIdentityLogonEvents\n| where ${ago}\n| where IPAddress in (iocIPs)\n| project Timestamp, AccountUpn, IPAddress, ActionType, Application, LogonType, DeviceName\n| sort by Timestamp desc`});
 if(I.domain.length)out.push({t:"Connections and DNS lookups for the domains",q:`let iocDomains = dynamic([${list(I.domain)}]);\nDeviceNetworkEvents\n| where ${ago}\n| where RemoteUrl has_any (iocDomains)\n| summarize Hits=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Processes=make_set(InitiatingProcessFileName, 20) by DeviceName, RemoteUrl, RemoteIP\n| union (DeviceEvents\n  | where ${ago} and ActionType == "DnsQueryResponse"\n  | extend Query=tostring(parse_json(AdditionalFields).DnsQueryString)\n  | where Query has_any (iocDomains)\n  | summarize Hits=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by DeviceName, RemoteUrl=Query)\n| sort by Hits desc`});
 if(I.hash.length)out.push({t:"Files and processes matching the hashes",q:`let iocHashes = dynamic([${list(I.hash)}]);\nunion DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents\n| where ${ago}\n| where SHA256 in (iocHashes) or SHA1 in (iocHashes) or MD5 in (iocHashes)\n| summarize Hits=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Paths=make_set(FolderPath, 10), Actions=make_set(ActionType) by DeviceName, FileName, SHA256\n| sort by Hits desc`});
 if(I.url.length||I.domain.length)out.push({t:"Emails and clicks carrying the URLs or domains",q:`let iocUrls = dynamic([${list(I.url)}]);\nlet iocDomains = dynamic([${list(I.domain)}]);\nEmailUrlInfo\n| where ${ago}\n| where Url in (iocUrls) or UrlDomain in~ (iocDomains)\n| join kind=inner (EmailEvents | where ${ago}) on NetworkMessageId\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, Url, DeliveryAction\n| union (UrlClickEvents | where ${ago} | where Url in (iocUrls) or Url has_any (iocDomains) | project Timestamp, RecipientEmailAddress=AccountUpn, Url, DeliveryAction=ActionType)\n| sort by Timestamp desc`});
 if(I.email.length)out.push({t:"Mail from or to the addresses",q:`let iocEmails = dynamic([${list(I.email)}]);\nEmailEvents\n| where ${ago}\n| where SenderFromAddress in~ (iocEmails) or SenderMailFromAddress in~ (iocEmails) or RecipientEmailAddress in~ (iocEmails)\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction, DeliveryLocation\n| sort by Timestamp desc`});
 if(I.cve.length)out.push({t:"Devices exposed to the CVEs",q:`DeviceTvmSoftwareVulnerabilities\n| where CveId in (${list(I.cve)})\n| summarize Devices=dcount(DeviceName), DeviceList=make_set(DeviceName, 50) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel\n| sort by Devices desc`,n:"Needs Defender Vulnerability Management."});
 return out},
qradar(I,R){const out=[],eqs=(f,a)=>a.map(v=>`${f} = ${sq(v)}`).join(" OR ");
 if(I.ip.length){out.push({t:"Events to or from the IPs",q:`SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time", LOGSOURCENAME(logsourceid) AS "Log source", QIDNAME(qid) AS "Event", sourceip, destinationip, destinationport, username\nFROM events\nWHERE ${eqs("sourceip",I.ip)}\n   OR ${eqs("destinationip",I.ip)}\nORDER BY starttime DESC\n${R[3]}`});
  out.push({t:"Network flows for the IPs",q:`SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time", sourceip, destinationip, destinationport, PROTOCOLNAME(protocolid) AS "Protocol", SUM(sourcebytes+destinationbytes) AS "Bytes"\nFROM flows\nWHERE ${eqs("sourceip",I.ip)}\n   OR ${eqs("destinationip",I.ip)}\nGROUP BY sourceip, destinationip, destinationport\nORDER BY "Bytes" DESC\n${R[3]}`})}
 const t=[...I.domain,...I.hash,...I.email,...I.url.map(u=>u.replace(/^[a-z]+:\/\//i,""))];
 if(t.length)out.push({t:"Domains, URLs, hashes and emails in event payloads",q:`SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time", LOGSOURCENAME(logsourceid) AS "Log source", QIDNAME(qid) AS "Event", sourceip, destinationip, username\nFROM events\nWHERE ${t.map(v=>`UTF8(payload) ILIKE ${sq("%"+v+"%")}`).join("\n   OR ")}\nORDER BY starttime DESC\n${R[3]}`,n:"Payload searches are slow. Add a LOGSOURCETYPENAME(devicetype) filter, or use your own URL / File Hash custom properties if you have them."});
 return out},
elastic(I,R){const f=[];const g=a=>"("+a.map(dq).join(" or ")+")";
 if(I.ip.length)f.push(`source.ip : ${g(I.ip)}`,`destination.ip : ${g(I.ip)}`,`client.ip : ${g(I.ip)}`);
 if(I.domain.length)f.push(`dns.question.name : ${g(I.domain)}`,`url.domain : ${g(I.domain)}`,`destination.domain : ${g(I.domain)}`);
 if(I.url.length)f.push(`url.full : ${g(I.url)}`,`url.original : ${g(I.url)}`);
 if(I.md5.length)f.push(`file.hash.md5 : ${g(I.md5)}`,`process.hash.md5 : ${g(I.md5)}`);
 if(I.sha1.length)f.push(`file.hash.sha1 : ${g(I.sha1)}`,`process.hash.sha1 : ${g(I.sha1)}`);
 if(I.sha256.length)f.push(`file.hash.sha256 : ${g(I.sha256)}`,`process.hash.sha256 : ${g(I.sha256)}`);
 if(I.email.length)f.push(`email.from.address : ${g(I.email)}`,`email.to.address : ${g(I.email)}`,`user.email : ${g(I.email)}`);
 const out=[];if(f.length)out.push({t:"All indicators, ECS field names (Discover / Security)",q:f.join("\n  or "),n:`Set the time picker to the last ${R[0]}.`});
 if(I.cve.length)out.push({t:"Vulnerability findings for the CVEs",q:`vulnerability.id : ${g(I.cve)}`});
 return out},
s1(I,R){const f=[];const g=a=>"("+a.map(dq).join(", ")+")";
 if(I.ip.length)f.push(`SrcIP In ${g(I.ip)}`,`DstIP In ${g(I.ip)}`);
 if(I.domain.length)f.push(`DNSRequest In Contains Anycase ${g(I.domain)}`,`Url In Contains Anycase ${g(I.domain)}`);
 if(I.url.length)f.push(`Url In Contains Anycase ${g(I.url.map(u=>u.replace(/^[a-z]+:\/\//i,"")))}`);
 if(I.sha256.length)f.push(`TgtFileSha256 In ${g(I.sha256)}`,`SrcProcImageSha256 In ${g(I.sha256)}`);
 if(I.sha1.length)f.push(`TgtFileSha1 In ${g(I.sha1)}`,`SrcProcImageSha1 In ${g(I.sha1)}`);
 if(I.md5.length)f.push(`TgtFileMd5 In ${g(I.md5)}`,`SrcProcImageMd5 In ${g(I.md5)}`);
 return f.length?[{t:"Deep Visibility, all indicators (S1QL)",q:f.join("\nOR "),n:`Set the date range to the last ${R[0]}. Email addresses and CVEs aren't EDR telemetry, so they are left out.`}]:[]},
secops(I,R){const f=[];const eq=(k,a)=>a.map(v=>`${k} = ${dq(v)}`);
 if(I.ip.length)f.push(...eq("principal.ip",I.ip),...eq("target.ip",I.ip));
 if(I.domain.length)f.push(...I.domain.map(d=>`network.dns.questions.name = /${re(d)}$/ nocase`),...eq("target.hostname",I.domain));
 if(I.url.length)f.push(...eq("target.url",I.url));
 if(I.sha256.length)f.push(...eq("target.file.sha256",I.sha256),...eq("principal.process.file.sha256",I.sha256));
 if(I.sha1.length)f.push(...eq("target.file.sha1",I.sha1));
 if(I.md5.length)f.push(...eq("target.file.md5",I.md5));
 if(I.email.length)f.push(...eq("network.email.from",I.email),...eq("network.email.to",I.email));
 return f.length?[{t:"UDM search, all indicators",q:f.join(" OR\n"),n:`Set the time range to the last ${R[0]}.`}]:[]},
cs(I,R){const out=[],v=a=>"["+a.map(dq).join(", ")+"]";
 if(I.ip.length)out.push({t:"Network connections to the IPs",q:`#event_simpleName=/^NetworkConnectIP[46]$/\n| in(field="RemoteAddressIP4", values=${v(I.ip.filter(x=>!x.includes(":")))})\n| groupBy([ComputerName, RemoteAddressIP4, RemotePort], function=[count(), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])`,n:I.ip.some(x=>x.includes(":"))?"IPv6 addresses are in RemoteAddressIP6; run a copy with that field.":""});
 if(I.domain.length)out.push({t:"DNS requests for the domains",q:`#event_simpleName=DnsRequest\n| in(field="DomainName", values=${v(I.domain)}, ignoreCase=true)\n| groupBy([ComputerName, DomainName], function=[count(), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])`});
 if(I.sha256.length)out.push({t:"Processes matching the SHA-256 hashes",q:`#event_simpleName=ProcessRollup2\n| in(field="SHA256HashData", values=${v(I.sha256)})\n| groupBy([ComputerName, FileName, SHA256HashData], function=[count(), collect([CommandLine], limit=5)])`});
 if(I.md5.length)out.push({t:"Processes matching the MD5 hashes",q:`#event_simpleName=ProcessRollup2\n| in(field="MD5HashData", values=${v(I.md5)})\n| groupBy([ComputerName, FileName, MD5HashData], function=count())`});
 out.forEach(o=>o.n=(o.n?o.n+" ":"")+`Falcon LogScale (CQL). Set the time range to the last ${R[0]}.`);
 return out}
};

/* ---------- name / behaviour hunts for a malware family ---------- */
function BN(terms,R){
 const T=terms.filter(Boolean),out=[];if(!T.length)return out;
 const or=(f,q=dq)=>T.map(t=>`${f} ${q(t)}`);
 if(platform==="splunk")out.push({t:`Keyword hunt for "${T[0]}"`,q:`index=* earliest=${R[1]} latest=now\n( ${T.map(dq).join(" OR ")} )\n| stats count min(_time) AS first_seen max(_time) AS last_seen values(sourcetype) AS sourcetypes values(host) AS hosts BY index\n| convert ctime(first_seen) ctime(last_seen)\n| sort - count`,n:`Searches every log for the family name and aliases. A hit is a lead to investigate, not proof. Add your EDR / proxy / AV indexes to narrow it.`});
 else if(platform==="sentinel")out.push({t:`Keyword hunt for "${T[0]}"`,q:`let terms = dynamic([${T.map(dq).join(", ")}]);\nlet lookback = ${R[2]};\nunion isfuzzy=true\n (DeviceProcessEvents | where TimeGenerated > ago(lookback) | where ProcessCommandLine has_any (terms) or FileName has_any (terms) | project TimeGenerated, Table="DeviceProcessEvents", Device=DeviceName, Detail=ProcessCommandLine),\n (DeviceFileEvents | where TimeGenerated > ago(lookback) | where FileName has_any (terms) or FolderPath has_any (terms) | project TimeGenerated, Table="DeviceFileEvents", Device=DeviceName, Detail=FolderPath),\n (SecurityAlert | where TimeGenerated > ago(lookback) | where AlertName has_any (terms) or Description has_any (terms) | project TimeGenerated, Table="SecurityAlert", Device=CompromisedEntity, Detail=AlertName)\n| sort by TimeGenerated desc`,n:`Looks for the family name in process command lines, file paths and existing alerts. isfuzzy skips tables you don't have.`});
 else if(platform==="defender")out.push({t:`Keyword hunt for "${T[0]}"`,q:`let terms = dynamic([${T.map(dq).join(", ")}]);\nunion DeviceProcessEvents, DeviceFileEvents\n| where Timestamp > ago(${R[2]})\n| where ProcessCommandLine has_any (terms) or FileName has_any (terms) or FolderPath has_any (terms)\n| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName\n| sort by Timestamp desc\n| union (AlertInfo | where Timestamp > ago(${R[2]}) | where Title has_any (terms) | project Timestamp, Title, Severity, Category)`,n:`Also check Microsoft's own detection name for the family if it has one.`});
 else if(platform==="qradar")out.push({t:`Keyword hunt for "${T[0]}"`,q:`SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time", LOGSOURCENAME(logsourceid) AS "Log source", QIDNAME(qid) AS "Event", sourceip, destinationip, username\nFROM events\nWHERE ${T.map(t=>`UTF8(payload) ILIKE ${sq("%"+t+"%")}`).join("\n   OR ")}\nORDER BY starttime DESC\n${R[3]}`,n:`Payload search is slow; add a device-type filter for your AV / EDR logs.`});
 else if(platform==="elastic")out.push({t:`Keyword hunt for "${T[0]}"`,q:[...or("process.command_line :",dq),...or("file.name :",dq),...or("file.path :",dq),...or("rule.name :",dq),...or("threat.software.name :",dq)].join("\n  or "),n:`Set the time picker to the last ${R[0]}. Uses ECS field names.`});
 else if(platform==="s1")out.push({t:`Keyword hunt for "${T[0]}"`,q:[`TgtProcCmdLine In Contains Anycase (${T.map(dq).join(", ")})`,`TgtFilePath In Contains Anycase (${T.map(dq).join(", ")})`,`SrcProcCmdLine In Contains Anycase (${T.map(dq).join(", ")})`].join("\nOR "),n:`Deep Visibility. Set the range to the last ${R[0]}.`});
 else if(platform==="secops")out.push({t:`Keyword hunt for "${T[0]}"`,q:[...T.map(t=>`target.process.command_line = /${re(t)}/ nocase`),...T.map(t=>`target.file.full_path = /${re(t)}/ nocase`),...T.map(t=>`security_result.threat_name = /${re(t)}/ nocase`)].join(" OR\n"),n:`UDM search. Set the time range to the last ${R[0]}.`});
 else if(platform==="cs")out.push({t:`Keyword hunt for "${T[0]}"`,q:`#event_simpleName=/ProcessRollup2|PeFileWritten|NewExecutableWritten/\n| CommandLine=/${T.map(re).join("|")}/i OR FileName=/${T.map(re).join("|")}/i OR FilePath=/${T.map(re).join("|")}/i\n| groupBy([ComputerName, FileName], function=[count(), collect([CommandLine], limit=5)])`,n:`Falcon LogScale. Set the range to the last ${R[0]}.`});
 return out;
}

function build(){
 if(!getRows().length&&!nameTerms.length)loadFeed();
 const fed=usingFeed(),I=collect(),R=RANGE[$("hq-range").value]||RANGE["7d"];
 const qs=[...BN(nameTerms,R),...B[platform](I,R)];
 const cnt=[["IP",I.ip],["domain",I.domain],["URL",I.url],["hash",I.hash],["email",I.email],["CVE",I.cve]].filter(([,a])=>a.length).map(([l,a])=>`${a.length} ${l}${a.length>1?(l==="hash"?"es":"s"):""}`);
 $("hq-meta").textContent=(fed?`Using the newest indicators from our IOC feed${niceDay(feedDate)?`, updated ${niceDay(feedDate)}`:""}. Paste your own above to replace them. · `:"")+(nameTerms.length?`Hunting for the ${nameTerms[0]} family by name · `:"")+(cnt.length?`Built from ${cnt.join(", ")} · `:"")+`last ${R[0]}${I.cut?` · capped at ${CAP} per type`:""}`;
 $("hq-out").innerHTML=qs.length?qs.map((x,i)=>`<article class="hq-card"><header><h3>${E(x.t)}</h3><button class="btn" type="button" data-copy="${i}">Copy</button></header><pre tabindex="0"><code>${E(x.q)}</code></pre>${x.n?`<p>${E(x.n)}</p>`:""}</article>`).join(""):`<p class="hq-empty">${getRows().length?"Your indicators were all left out by the options above. Set <b>Use</b> to “All indicators”, or untick a box.":feedState==="loading"?"Loading the newest indicators…":"Paste logs or indicators in the box above and press <b>Extract &amp; check</b>. The queries are built from what is found."}</p>`;
 $("hq-out").querySelectorAll("[data-copy]").forEach(b=>b.onclick=()=>copy(qs[+b.dataset.copy].q,b));
 $("hq-copyall").disabled=$("hq-dl").disabled=!qs.length;
 $("hq-copyall").onclick=e=>copy(all(qs),e.currentTarget);
 $("hq-dl").onclick=()=>{const a=document.createElement("a"),u=URL.createObjectURL(new Blob([all(qs)],{type:"text/plain"}));a.href=u;a.download=`hunt-${platform}-${new Date().toISOString().slice(0,10)}.txt`;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)};
}
const all=qs=>`${PLATFORMS.find(p=>p[0]===platform)[1]} hunting queries, generated ${new Date().toISOString().slice(0,16).replace("T"," ")} UTC by cyberaithreatdailynews.news/ioc-lookup.html\nReview before running.\n${usingFeed()?`Indicators: newest from the site\'s IOC feed, updated ${feedDate}. Reported by ${feedSrc.join(", ")}.\n`:""}\n`+qs.map(x=>`==== ${x.t} ====\n${x.q}${x.n?`\n-- Note: ${x.n}`:""}`).join("\n\n");
function copy(t,b){const ok=()=>{const o=b.textContent;b.textContent="Copied ✓";setTimeout(()=>b.textContent=o,1500)};
 if(navigator.clipboard?.writeText)navigator.clipboard.writeText(t).then(ok,()=>{b.textContent="Copy blocked"});
 else{const ta=document.createElement("textarea");ta.value=t;document.body.appendChild(ta);ta.select();try{document.execCommand("copy");ok()}catch{}ta.remove()}}

let nameTerms=[];
try{const u=new URLSearchParams(location.search);const f=u.get("family");if(f){nameTerms=[f,...((u.get("fa")||"").split(",").map(s=>s.trim()).filter(Boolean))].slice(0,6)}}catch{}

function init(){
 const tabs=$("hq-tabs");if(!tabs)return;
 tabs.innerHTML=PLATFORMS.map(([k,l])=>`<button class="pill" type="button" role="tab" data-p="${k}" aria-selected="${k===platform}">${l}</button>`).join("");
 tabs.querySelectorAll("[data-p]").forEach(b=>b.onclick=()=>{platform=b.dataset.p;try{localStorage.setItem("hunt-platform",platform)}catch{}tabs.querySelectorAll("[data-p]").forEach(x=>x.setAttribute("aria-selected",x===b));build()});
 for(const id of ["hq-range","hq-scope","hq-priv","hq-good"])$(id).addEventListener("change",build);
 build();
 if(nameTerms.length)setTimeout(()=>document.getElementById("hunt")?.scrollIntoView({behavior:"smooth",block:"start"}),400);
}
window.HuntQ={init,attach(fn){getRows=fn},update(){if($("hq-out"))build()}};
init();
})();
