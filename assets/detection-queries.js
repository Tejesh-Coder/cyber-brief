/* Curated defensive detection templates. No network requests or production rule deployment. */
(()=>{
"use strict";
const $=id=>document.getElementById(id), E=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const winDoc="https://learn.microsoft.com/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor";
const docs={
0:["Sigma YAML","https://sigmahq.io/docs/basics/rules.html","yaml"],
1:["SPL","https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference","spl"],
2:["KQL","https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent","kql"],
3:["EQL / ES|QL","https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax","txt"],
4:["AQL","https://www.ibm.com/docs/en/qradar-on-cloud?topic=structure-sample-aql-queries","aql"],
5:["Sigma for OpenSearch","https://docs.opensearch.org/latest/security-analytics/usage/rules/","yaml"],
6:["LogScale","https://library.humio.com/logscale-gdo/writing-queries-operations.html","txt"],
7:["LogQL","https://grafana.com/docs/loki/latest/query/","logql"],
8:["XQL","https://live.paloaltonetworks.com/t5/cortex-xdr-videos/cortex-xdr-customer-success-webinar-advanced-xql-workshop/ta-p/540388","xql"],
9:["AI Engine rule configuration","https://docs.logrhythm.com/lrsiem/7.20.0/create-new-ai-engine-rules","txt"],
10:["FortiSIEM rule configuration","https://docs.fortinet.com/document/fortisiem/7.3.5/user-guide/619185/creating-rules","txt"],
11:["YARA-L 2.0","https://docs.cloud.google.com/chronicle/docs/yara-l/yara-l-2-0-examples","yaral"],
12:["Wazuh rule XML","https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html","xml"],
13:["LEQL","https://docs.rapid7.com/insightidr/components-for-building-a-query/","leql"],
14:["Implementation specification","https://sigmahq.io/docs/basics/rules.html","txt"],
15:["YARA rule","https://yara.readthedocs.io/en/stable/writingrules.html","yar"],
16:["Suricata rule","https://docs.suricata.io/en/latest/rules/index.html","rules"],
17:["Falco rule","https://falco.org/docs/concepts/rules/","yaml"],
18:["UDM search","https://docs.cloud.google.com/chronicle/docs/investigation/udm-search","txt"]
};
const platforms=["Sigma (vendor-neutral)","Splunk Enterprise Security","Microsoft Sentinel","Elastic Security","IBM QRadar","OpenSearch Security Analytics","CrowdStrike Falcon LogScale","Grafana Loki","Cortex XSIAM / XDR","LogRhythm SIEM","FortiSIEM","Google SecOps (Chronicle) rules","Wazuh","Rapid7 InsightIDR","Other SIEM / SOAR","YARA (files)","Suricata (network)","Falco (containers)","Google SecOps (Chronicle) search"];
const windows=[
["win-failed","Repeated Windows logon failures","Identity / AD","high","T1110.001",[4625],"Repeated bad credentials can indicate guessing; identify repeated failures on the same account and host.","At least 10 failures per account and host within 5 minutes.","Exclude approved authentication tests; review expired service-account passwords, lockout policy and source IP.","Verify ten matching failed logons in five minutes, then nine and an unrelated account. Confirm alert grouping and investigate source and subsequent successful logon.","Windows Security / Sysmon",true],
["win-account","New Windows user account","Identity / AD","medium","T1136",[4720],"Identify account creation that does not match an approved provisioning workflow.","One account creation; check against IAM/PAM tickets.","Approved provisioning and lab accounts; enrich with creator, target account, domain and approval.","Replay event 4720 and unrelated 4722; confirm the target and creator are available.","Windows Security / Sysmon"],
["win-group","Security group member added","Identity / AD","high","T1098.007",[4728,4732,4756],"Identify membership additions to global, local or universal security groups. Prioritize privileged groups after SID enrichment.","One addition; restrict alerts to your monitored privileged group SIDs if required.","Expected IAM changes and role assignments. These event IDs also include nonprivileged groups; do not assume all additions are privilege escalation.","Replay a group-add event and a legitimate group removal; verify group SID and member identity.","Windows Security / Sysmon"],
["win-clear","Windows Security audit log cleared","Endpoint / EDR","high","T1070.001",[1102],"Detect clearing of the Security audit log, which can impair investigation.","One matching Security log event.","Approved maintenance or reimaging; investigate initiator and adjacent telemetry gaps.","Replay 1102 and normal log rotation; confirm only the former matches.","Windows Security / Sysmon"],
["win-policy","Windows audit policy changed","Endpoint / EDR","high","T1562.002",[4719],"Detect audit-policy changes; inspect whether logging was weakened.","One modification; verify old/new audit settings.","Authorized GPO refresh and security baseline deployment; distinguish increased from reduced auditing.","Replay 4719 and a regular policy event; confirm account and subcategory are populated.","Windows Security / Sysmon"],
["win-service","Windows service installed","Endpoint / EDR","medium","T1543.003",[4697],"Identify service installation and investigate unexpected service paths or accounts.","One Security event 4697; prioritize unusual paths and unsigned or unapproved binaries.","Approved software and updates; enrich with service name, executable path, signer and change ticket.","Replay event 4697 and a normal service start; check that the service details appear.","Windows Security / Sysmon"],
["win-task","Scheduled task created","Endpoint / EDR","medium","T1053.005",[4698],"Identify newly created scheduled tasks; prioritize suspicious task actions and unapproved owners.","One task creation; enrich with task XML and author.","Maintenance tasks, management agents and deployment tooling.","Replay event 4698 and a normal task execution; verify task XML where collected.","Windows Security / Sysmon"],
["win-lockout","Windows account locked out","Identity / AD","medium","T1110",[4740],"Monitor lockouts as a possible authentication attack or stale credential indicator, not proof of guessing.","One lockout; prioritize repeated lockouts and privileged users.","Stale mobile, mapped drives, service accounts and password changes.","Replay 4740 and an unrelated authentication failure; check caller computer and account.","Windows Security / Sysmon"],
["win-enable","Windows account enabled","Identity / AD","medium","T1098",[4722],"Identify enabled accounts that may have been disabled previously.","One account enabled; prioritize privileged and dormant accounts.","Approved HR and service-account changes; compare with IAM tickets.","Replay 4722 and 4725; only the enable event matches.","Windows Security / Sysmon"],
["win-reset","Password reset attempted","Identity / AD","medium","T1098",[4724],"Review account password resets that could be used for account takeover.","One reset attempt; inspect outcome and actor, especially privileged accounts.","Help desk, self-service password workflows and automated rotations.","Replay 4724 with both success and failure outcomes; review the result.","Windows Security / Sysmon"],
["win-disable-delete","Account disabled or deleted","Identity / AD","high","T1531",[4725,4726],"Identify account removal or disabling that may affect availability.","One account disable/delete; prioritize service accounts and administrators.","HR offboarding, lifecycle automation and approved emergency actions.","Replay 4725 and 4726 plus a normal logon; confirm target identity.","Windows Security / Sysmon"],
["win-sidhistory","SID history added to account","Identity / AD","high","T1134.005",[4765],"Detect SID history addition and investigate whether privilege boundaries changed.","One SID history add event; compare source and target SID.","Approved domain migration and identity consolidation.","Replay 4765 and verify the subject and target SID.","Windows Security / Sysmon"],
["win-trust","Trusted domain information modified","Identity / AD","high","T1484.002",[4716],"Detect changes to Active Directory domain trust information.","One trust modification; confirm trust direction, attributes and change authorization.","Approved AD trust upgrades and maintenance windows.","Replay 4716 and an unrelated event; inspect trust details.","Windows Security / Sysmon"],
["win-domain-policy","Domain policy changed","Identity / AD","high","T1484",[4739],"Flag domain-policy changes that may alter authentication or security controls.","One policy change; inspect actual changed attributes.","Approved password policy, domain settings and change tickets.","Replay 4739 and review the changed policy fields.","Windows Security / Sysmon"],
["win-firewall-rule","Windows firewall rule modified","Network / NDR","medium","T1562.004",[4946,4947,4948],"Monitor local firewall rule additions, edits or removals; verify whether filtering was weakened.","One firewall rule operation; prioritize changes on sensitive hosts.","GPO updates, approved application installation and endpoint maintenance.","Replay all three IDs and verify rule operation and actor if available.","Windows Security / Sysmon"],
["win-task-delete","Scheduled task deleted","Endpoint / EDR","medium","T1053.005",[4699],"Identify task deletions for review of persistence cleanup or disruption of expected tasks.","One deletion; enrich task name and actor.","Scheduled maintenance and legitimate cleanup.","Replay 4699 and 4698 to differentiate deletion from creation.","Windows Security / Sysmon"]

];
const make=(id,title,category,severity,mitre,description,logic,tune,test,log,variants,source)=>({id,title,category,severity,mitre,description,logic,tune,test,log,variants,source});
const variant=(code,fields,notes,mode="Query template",ref)=>({code,fields,notes,mode,ref});
const cases=windows.map(([id,title,category,severity,mitre,ids,description,logic,tune,test,log,threshold])=>{
 const or=ids.map(n=>"EventCode="+n).join(" OR "), kql=ids.join(", "), strings=ids.map(n=>'"'+n+'"').join(", "), eq=ids.map(n=>"action_evtlog_event_id = "+n).join(" or "), match=ids.join("|"), aql=ids.map(n=>'"Windows Event ID" = '+n).join(" OR ");
 const yaml=['title: '+title,'status: experimental','description: '+JSON.stringify(description),'logsource:','    product: windows','    service: security','detection:','    selection:','        EventID:'].concat(ids.map(n=>'            - '+n),['    condition: selection','falsepositives:','    - '+JSON.stringify(tune),'level: '+severity,'tags:','    - attack.'+mitre.toLowerCase(),'references:','    - '+winDoc]).join("\n");
 const v={};
 const gate=threshold?"This is the base event filter; enable a native 10-in-5-minute threshold grouped by target account and host.":"Investigate the matching event; confirm original Windows Security source.";
 v[0]=variant(yaml,"EventID; target account, computer, source IP (for correlation)",gate,"Sigma rule template");
 v[5]=variant(yaml,"Map EventID and target account/host to the detector’s Windows fields.",gate+" Import the Sigma YAML in Security Analytics; confirm mappings.","Sigma detector template");
 v[1]=variant('index=<windows_index> sourcetype="XmlWinEventLog:Security" ('+or+')'+(threshold?'\n| eval target=coalesce(TargetUserName, user), host=coalesce(Computer,host)\n| where isnotnull(target)\n| bin _time span=5m\n| stats count as failures by _time host target\n| where failures>=10':'\n| table _time host EventCode SubjectUserName TargetUserName'),'EventCode, host, SubjectUserName, TargetUserName; Computer, user where mapped',"Replace <windows_index>; confirm sourcetype and XML field extractions. "+(threshold?"Fixed five-minute bins; schedule every five minutes with ingestion delay and suppress duplicates.":"Use a bounded lookback and alert on matching events."));
 v[2]=variant('SecurityEvent\n| where TimeGenerated > ago('+(threshold?'5m':'15m')+')\n| where EventID in ('+kql+')'+(threshold?'\n| where isnotempty(TargetUserName)\n| summarize Failures=count(), Sources=make_set(IpAddress, 20) by Computer, TargetUserName\n| where Failures >= 10':'\n| project TimeGenerated, Computer, EventID, Account, Activity, TargetUserName'),'SecurityEvent: TimeGenerated, EventID, Computer, Account, TargetUserName, IpAddress, Activity',"Windows Security Events connector; verify TargetUserName is populated. Use scheduled analytics with the same lookback and account/host entity mapping.");
 v[3]=variant('any where event.code in ('+strings+')','ECS event.code, @timestamp, host.name, user.name',"Limit selected data streams to Windows Security. "+gate+(threshold?" Use Elastic Threshold rule with KQL event.code:4625, group host.name and user.name, count ≥10, lookback 5m; EQL below is only the base hunt.":""),"EQL hunt template");
 v[4]=variant('SELECT '+(threshold?'username, destinationip, SUM(eventcount) AS failures':'starttime, QIDNAME(qid) AS event_name, username, sourceip, destinationip')+'\nFROM events\nWHERE ('+aql+')'+(threshold?'\nGROUP BY username, destinationip\nHAVING failures >= 10\nLAST 5 MINUTES':'\nLAST 15 MINUTES'),'"Windows Event ID" custom property (numeric), username, destinationip, eventcount',"Create or replace the custom property with your DSM’s actual extracted event ID; restrict to approved Windows Security log sources. "+(threshold?"Sum coalesced eventcount. Verify username=target and destinationip=host. Configure CRE threshold separately.":"AQL is investigation; configure CRE rule separately."));
 v[6]=variant('(EventID='+ids.join(' OR EventID=')+')'+(threshold?'\n| groupBy([Computer, TargetUserName], function=count(as=failures))\n| failures >= 10':''),'EventID, Computer, TargetUserName',"Example parser fields; select the Windows Security repository and "+(threshold?"a five-minute range.":"a 15-minute range."));
 v[7]=variant(threshold?'sum by (Computer, TargetUserName) (count_over_time({job="windows-security"} | json | __error__="" | EventID="4625" [5m])) >= 10':'{job="windows-security"} | json | __error__="" | EventID=~"'+match+'"','job label; parsed JSON EventID, Computer, TargetUserName',"Example JSON pipeline and stream label; replace them with actual collector labels/fields. "+(threshold?"Confirm extracted labels and alert evaluation interval; avoid high cardinality.":"Select a 15-minute range."));
 v[8]=variant('dataset = xdr_data\n| filter event_type = ENUM.EVENT_LOG and ('+eq+')\n| fields _time, agent_hostname, action_evtlog_event_id, action_evtlog_message','xdr_data: event_type, action_evtlog_event_id, action_evtlog_message, agent_hostname, _time',"Windows Event Collector or endpoint event log telemetry required. "+gate+(threshold?" Extract target user from actual event data; group by host and target user in a correlation rule.":" Confirm Security channel."),"XQL hunt template");
 if(threshold)v[8]=variant('dataset = xdr_data\n| filter event_type = ENUM.EVENT_LOG and action_evtlog_event_id = 4625\n| alter target_user = json_extract_scalar(action_evtlog_data_fields, "$.TargetUserName")\n| filter target_user != null and target_user != ""\n| comp count(target_user) as failures by agent_hostname, target_user\n| filter failures >= 10','xdr_data: event_type, action_evtlog_event_id, action_evtlog_data_fields.TargetUserName, agent_hostname',"Set a five-minute query or correlation window. Confirm target user JSON mapping and host; review source IP separately.","XQL query template","https://live.paloaltonetworks.com/t5/cortex-xdr-discussions/password-spraying/td-p/1242725");
 v[9]=variant('Deployment Manager > AI Engine > Rules\nRule block: '+(threshold?'Threshold Observed':'Log Observed')+'\nInclude: Windows Security log sources\nFilter: parsed Windows Event ID IN ('+kql+')\n'+(threshold?'Group by: target account + destination host\nThreshold: 10 qualifying logs within 5 minutes':'Threshold: 1 qualifying log')+'\nOutput: incident context, account, host and event ID','Windows MPE event identifier, target account, host, source IP',"Use the MPE metadata and common-event mapping from actual sample logs. This is GUI configuration, not a query or import file.","Native rule specification");
 v[10]=variant('Analytics > New Search > Structured\nFilter: Windows Security event types mapped to ID(s) '+kql+'\n'+(threshold?'Group By: target user + reporting host\nAggregate: COUNT(Matched Events) >= 10\nWindow: 300 seconds':'Group By: reporting host + relevant target user\nAggregate: COUNT(Matched Events) >= 1\nWindow: 60 seconds')+'\nActions > Create Rule; review incident fields','FortiSIEM event type and parsed user/host attributes',"Choose actual parsed Event Types (names vary by parser) and verify target user vs initiator. GUI configuration, not SQL or deployable import.","Native rule specification");
 const yrules=ids.map(n=>'$e.metadata.product_event_type = "'+n+'"').join(" or ");
 v[11]=variant('rule '+id.replaceAll('-','_')+' {\n  meta:\n    author = "Cyber AI Threat Daily News"\n    description = '+JSON.stringify(title)+'\n  events:\n    ('+yrules+')'+(threshold?'\n    $host = $e.principal.hostname\n    $user = $e.target.user.userid\n  match:\n    $host, $user over 5m\n  condition:\n    #e >= 10':'\n  condition:\n    $e')+'\n}','UDM metadata.product_event_type, principal.hostname, target.user.userid',"Scope to your Windows Security parser using its verified vendor/product field filters; confirm product_event_type is numeric text and the correct target/host UDM mapping. "+(threshold?"Test five-minute correlation and nonempty match keys.":"Review single-event detection."),"YARA-L rule template");
 v[18]=variant((ids.length>1?"(":"")+yrules.replaceAll("$e.","")+(ids.length>1?")":"")+(threshold?'\n$host = principal.hostname\n$user = target.user.userid\n\nmatch:\n  $host, $user by 5m\n\noutcome:\n  $failures = count(metadata.id)':''),'UDM metadata.product_event_type, principal.hostname, target.user.userid',"Paste it into Google SecOps search and set a short time range. Confirm your Windows parser puts the event ID in product_event_type. "+(threshold?"Look for 10 or more failures in one row.":""),"UDM search template");
 v[12]=variant('<group name="local,windows,">\n  <rule id="'+(100100+windows.findIndex(w=>w[0]===id))+'" level="'+(severity==="high"?10:6)+'">\n    <decoded_as>windows_eventchannel</decoded_as>\n    <field name="win.system.channel">^Security$</field>\n    <field name="win.system.eventID">^('+match+')$</field>\n    <description>'+title+'</description>\n    <mitre><id>'+mitre+'</id></mitre>\n  </rule>\n</group>','windows_eventchannel decoder: win.system.channel, win.system.eventID',"Use an unused local rule ID (the shown example ID is in the 100000–120000 custom range); verify decoder/parent rules with wazuh-logtest. "+gate,"XML rule template");
 v[13]=variant('where('+ids.map(n=>'event_id = "'+n+'"').join(' OR ')+')'+(threshold?' groupby(target_user, host) calculate(count) having(count>=10)':''),'Example normalized event_id, target_user and host keys',"Choose Windows Security log set. Replace example keys with your observed LEQL parser keys and confirm ID type. "+(threshold?"Set Log Search time range to five minutes.":"Set a bounded lookback."));
 v[14]=variant('Source: Windows Security log\nMatch: Event ID IN ('+kql+')\n'+logic+'\nRequired enrichment: target account, host, initiator and source IP where relevant\nValidation: '+test,'Event ID, timestamp, account, host',"Translate to your product’s documented query/correlation interface.","Native rule specification");
 return make(id,title,category,severity,mitre,description,logic,tune,test,log,v,winDoc);
});
const extras=[
make("entra-spray","Entra ID suspected password spray","Identity / AD","high","T1110.003","One source generates invalid-credential failures for many distinct users.","At least 10 distinct users with invalid credentials from one IP in 10 minutes.","Corporate VPN/NAT, security testing and shared gateways. Investigate user distribution and subsequent successful sign-ins; do not assume source IP is a single person.","Replay 10 distinct users from one IP, then ten attempts against one user; only distinct-user case should match.","Active Directory / Entra ID",{
2:variant('SigninLogs\n| where TimeGenerated > ago(10m)\n| where ResultType == "50126" and isnotempty(IPAddress) and isnotempty(UserPrincipalName)\n| summarize Users=dcount(tolower(UserPrincipalName)), Attempts=count() by IPAddress\n| where Users >= 10','SigninLogs: TimeGenerated, ResultType, IPAddress, UserPrincipalName',"Entra sign-in connector; verify failure code 50126 and review additional failure codes separately. Schedule 10-minute lookback.","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs"),
1:variant('index=<entra_index> ResultType=50126 IPAddress=* UserPrincipalName=*\n| eval user=lower(UserPrincipalName)\n| stats dc(user) as users count as attempts by IPAddress\n| where users>=10','ResultType, IPAddress, UserPrincipalName',"Replace index and map fields from Entra JSON parser. Set rolling search range to 10 minutes."),
9:variant('AI Engine > Threshold Observed\nFilter: Entra sign-in failures; ResultType = 50126\nGroup by: source IP\nDistinct target users >= 10 within 10 minutes\nIf distinct-count condition is unsupported, use a separate aggregate report or supported correlation block.','Parsed Entra result code, source IP, target user',"Confirm supported distinct aggregation in installed version.","Native rule specification"),
10:variant('Analytics > Structured Search\nFilter: Entra error code = 50126\nGroup By: source IP\nAggregate: COUNT DISTINCT(target user) >= 10\nWindow: 600 seconds\nCreate Rule and include source IP + target list in incident.','Entra parser result code, source IP, target user',"Verify actual FortiSIEM attribute names.","Native rule specification")
},"https://learn.microsoft.com/entra/identity-platform/reference-error-codes"),
make("network-deny","Firewall denied-connection spike","Network / NDR","medium","T1046","A spike of blocked connections is a reconnaissance or configuration indicator; it is not proof of scanning.","At least 100 denied/blocked connections from one source in five minutes.","Baseline known scanners, health checks, proxies and retry loops. Validate whether destinations and ports vary.","Replay 100 deny events and 100 allow events; only the deny group should match.","Network firewall / NDR",{
2:variant('CommonSecurityLog\n| where TimeGenerated > ago(5m)\n| where DeviceAction in~ ("deny","drop","block","blocked")\n| where isnotempty(SourceIP)\n| summarize Denies=count(), Destinations=dcount(DestinationIP), Ports=dcount(DestinationPort) by SourceIP\n| where Denies >= 100','CommonSecurityLog: DeviceAction, SourceIP, DestinationIP, DestinationPort',"CEF connector; check vendor action values; Do not treat reset actions as deny unless confirmed by your parser.","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/commonsecuritylog"),
1:variant('| tstats count AS denies dc(All_Traffic.dest) AS destinations dc(All_Traffic.dest_port) AS ports FROM datamodel=Network_Traffic.All_Traffic WHERE All_Traffic.action=blocked BY All_Traffic.src\n| where denies>=100','CIM Network_Traffic.All_Traffic: action, src, dest, dest_port',"Confirm accelerated data model and normalized action=blocked; schedule a five-minute window."),
9:variant('Rule block: Threshold Observed\nInclude: firewall log sources; mapped deny/drop action\nGroup by: Origin IP\nThreshold: 100 qualifying logs in 5 minutes\nEnrich: destination IP, port and firewall policy.','MPE action/common event, Origin IP, Impacted IP, destination port',"Validate MPE mapping for Palo Alto/Fortinet/other logs.","Native rule specification"),
10:variant('Analytics > Structured Search\nFilter: firewall deny/drop event types\nGroup By: source IP\nAggregate: COUNT(Matched Events) >= 100\nWindow: 300 seconds\nCreate Rule and review source IP and device type.','Firewall event type, source IP, destination IP/port',"Map actual vendor action values and attributes.","Native rule specification")
},"https://attack.mitre.org/techniques/T1046/"),
make("port-fanout","TCP destination-port fan-out","Network / NDR","medium","T1046","One source connects to many distinct ports on a destination; useful for identifying potential vertical scanning.","At least 20 distinct destination ports for source/destination pair in 5 minutes.","Authorized vulnerability scanners and service discovery. Restrict to TCP connection telemetry and exclude approved maintenance windows.","Replay 20 different ports on one target; repeated connections to one port must not satisfy distinct-port count.","Network firewall / NDR",{
2:variant('CommonSecurityLog\n| where TimeGenerated > ago(5m)\n| where Protocol =~ "TCP" and isnotempty(SourceIP) and isnotempty(DestinationIP)\n| where DestinationPort between (1 .. 65535)\n| summarize Ports=dcount(DestinationPort) by SourceIP, DestinationIP\n| where Ports >= 20','CommonSecurityLog: Protocol, SourceIP, DestinationIP, DestinationPort',"Some CEF sources emit protocol as 6 rather than TCP; confirm representation. ","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/commonsecuritylog"),
1:variant('| tstats dc(All_Traffic.dest_port) AS ports FROM datamodel=Network_Traffic.All_Traffic WHERE All_Traffic.transport=tcp BY All_Traffic.src All_Traffic.dest\n| where ports>=20','CIM Network_Traffic: transport, src, dest, dest_port',"Five-minute time range and verify CIM normalization."),
10:variant('Filter: TCP firewall/NDR connections\nGroup By: source IP, destination IP\nAggregate: COUNT DISTINCT(destination port) >= 20\nWindow: 300 seconds\nCreate Rule; exclude approved scanners.','TCP protocol, source/destination IP, destination port',"Verify parser attributes and flow sampling.","Native rule specification")
},"https://attack.mitre.org/techniques/T1046/"),
make("ps-encoded","PowerShell with encoded command argument","Endpoint / EDR","high","T1059.001","Flag PowerShell process creation with a recognizable encoded-command switch. This is a behavioral signal, not evidence of maliciousness.","One process match with encoded-command argument; inspect parent and decoded content in approved tooling.","Endpoint management, scripts and installers. Restrict trusted signer/path and validate case-insensitive command parsing.","Replay a sanitized process record containing -EncodedCommand and a normal PowerShell launch; confirm the first matches.","Endpoint EDR",{
2:variant('DeviceProcessEvents\n| where Timestamp > ago(15m)\n| where FileName in~ ("powershell.exe","pwsh.exe")\n| where ProcessCommandLine matches regex @"(?i)(^| )-(enc|encodedcommand)( |$)"\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName','Defender XDR DeviceProcessEvents: Timestamp, FileName, ProcessCommandLine, AccountName, DeviceName',"Requires Defender XDR advanced hunting data in Sentinel or run in Defender advanced hunting. Common switch forms only.","KQL hunt template","https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table"),
3:variant('process where process.name : ("powershell.exe","pwsh.exe") and process.command_line : ("* -enc *","* -encodedcommand *")','ECS process.name, process.command_line, host.name, @timestamp',"Case-insensitive wildcard match; common forms only; ensure process start events and ECS mappings."),
1:variant('| tstats count FROM datamodel=Endpoint.Processes WHERE (Processes.process_name=powershell.exe OR Processes.process_name=pwsh.exe) BY Processes.dest Processes.user Processes.process_name Processes.process\n| rename Processes.* AS *\n| regex process="(?i)(^| )-(enc|encodedcommand)( |$)"','CIM Endpoint.Processes: process_name, process, dest, user',"Confirm data model acceleration and command-line population; set 15-minute window."),
8:variant('dataset = xdr_data\n| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START\n| filter action_process_image_name in ("powershell.exe", "pwsh.exe")\n| filter action_process_image_command_line contains " -enc " or action_process_image_command_line contains " -encodedcommand "\n| fields _time, agent_hostname, action_process_image_name, action_process_image_command_line','xdr_data PROCESS_START, action_process_image_name, action_process_image_command_line, agent_hostname',"Check schema and string case behavior in your tenant. This catches common switch forms only, not every PowerShell obfuscation technique.","XQL hunt template","https://docs-cortex.paloaltonetworks.com/"),
0:variant('title: PowerShell Encoded Command Argument\nstatus: experimental\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    image:\n        Image|endswith:\n            - \'\\powershell.exe\'\n            - \'\\pwsh.exe\'\n    args:\n        CommandLine|contains:\n            - " -enc "\n            - " -encodedcommand "\n    condition: image and args\nfalsepositives:\n    - Approved administration scripts\nlevel: high\ntags:\n    - attack.execution\n    - attack.t1059.001','Image, CommandLine',"Common encoded-command arguments only; field and modifier support depend on backend.","Sigma rule template")
},"https://attack.mitre.org/techniques/T1059/001/"),
make("mail-forward","Exchange mailbox forwarding-rule change","Email / SaaS","medium","T1114.003","Identify mailbox/inbox-rule operations and inspect parameters for new forwarding or redirect behavior.","One relevant rule change; prioritize unapproved external destinations.","Approved forwarding, shared mailboxes and delegation. Not all rule changes are forwarding.","Replay New-InboxRule with a forwarding parameter and a benign unrelated audit operation; review the returned parameter details.","Email and collaboration",{
2:variant('OfficeActivity\n| where TimeGenerated > ago(15m)\n| where OfficeWorkload =~ "Exchange"\n| where Operation in~ ("New-InboxRule","Set-InboxRule","Set-Mailbox")\n| where Parameters has_any ("ForwardTo","RedirectTo","ForwardAsAttachmentTo","ForwardingSmtpAddress","ForwardingAddress")\n| project TimeGenerated, UserId, Operation, Parameters, ClientIP','OfficeActivity: OfficeWorkload, Operation, Parameters, UserId, ClientIP',"Exchange audit connector required; inspect parameters and operation result manually. Matching a forwarding parameter may include removals or approved changes.","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/officeactivity"),
1:variant('index=<m365_index> OfficeWorkload=Exchange (Operation=New-InboxRule OR Operation=Set-InboxRule OR Operation=Set-Mailbox)\n| regex _raw="(?i)(ForwardTo|RedirectTo|ForwardAsAttachmentTo|ForwardingSmtpAddress|ForwardingAddress)"\n| table _time UserId Operation Parameters ClientIP','M365 audit fields OfficeWorkload, Operation, UserId, Parameters, ClientIP',"Replace index and map JSON field names. If your parser uses Workload instead, replace OfficeWorkload.")
},"https://attack.mitre.org/techniques/T1114/003/"),
make("cloud-ingress","AWS security-group ingress changed","Cloud / Infrastructure","high","T1562.007","Identify successful AWS security group ingress changes and inspect for unauthorized exposure; modifications alone do not establish malicious intent.","One successful authorize/modify ingress call; prioritize internet-accessible sensitive services after rule enrichment.","Terraform, CI/CD and authorized network change tickets. Compare pre/post rules and source CIDR.","Replay a successful ingress-change audit record and a failed call; validate actor, group and request details.","Cloud audit (OCI / AWS / Azure / GCP)",{
1:variant('index=<cloudtrail_index> eventSource=ec2.amazonaws.com (eventName=AuthorizeSecurityGroupIngress OR eventName=ModifySecurityGroupRules) NOT errorCode=*\n| table _time eventName userIdentity.arn sourceIPAddress awsRegion requestParameters','AWS CloudTrail eventSource, eventName, errorCode, userIdentity.arn, sourceIPAddress, awsRegion, requestParameters',"Replace index; confirm CloudTrail JSON fields and successful event mapping. ModifySecurityGroupRules may affect both ingress and egress; inspect details."),
2:variant('AWSCloudTrail\n| where TimeGenerated > ago(15m)\n| where EventSource == "ec2.amazonaws.com"\n| where EventName in ("AuthorizeSecurityGroupIngress","ModifySecurityGroupRules")\n| where isempty(ErrorCode)\n| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, AWSRegion, RequestParameters','AWSCloudTrail: EventSource, EventName, ErrorCode, UserIdentityArn, SourceIpAddress, AWSRegion, RequestParameters',"AWS CloudTrail connector; inspect request for ingress versus egress and exposure before alert escalation.","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/awscloudtrail"),
11:variant('rule aws_security_group_change {\n  meta:\n    author = "Cyber AI Threat Daily News"\n    description = "AWS security group configuration change"\n  events:\n    $e.metadata.product_event_type = "AuthorizeSecurityGroupIngress" or\n    $e.metadata.product_event_type = "ModifySecurityGroupRules"\n  condition:\n    $e\n}','UDM metadata.product_event_type; AWS parser outcome fields',"Add an AWS CloudTrail product/vendor filter from your UDM schema; this is a base change-event match, not success-only. Verify product_event_type mapping and enrich success/ingress details.","YARA-L rule template")
},"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html")
];
extras.push(make("oci-policy","OCI IAM policy changed","Cloud / Infrastructure","high","T1098","Monitor create, update and delete operations on OCI IAM policies; review whether policy statements expand access.","One policy operation; prioritize unapproved changes on tenancy or sensitive compartments.","Approved IaC deployments and IAM change tickets. Verify response status, old/new policy and principal.","Replay an UpdatePolicy audit event plus an unrelated operation; only the policy change should match.","Cloud audit (OCI / AWS / Azure / GCP)",{
1:variant('index=<oci_audit_index>\n| spath path=data.eventName output=operation\n| spath path=data.identity.principalName output=principal\n| spath path=data.resourceName output=resource\n| spath path=data.response.status output=status\n| search operation IN (CreatePolicy,UpdatePolicy,DeletePolicy)\n| table _time operation principal resource status','OCI Audit JSON v2: data.eventName, data.identity.principalName, data.resourceName, data.response.status',"Replace index and adjust to your ingestion envelope. Validate response status before escalation; query includes failed attempts."),
9:variant('AI Engine > Log Observed\nInclude: OCI Audit log source\nFilter: parsed operation IN CreatePolicy, UpdatePolicy, DeletePolicy\nGroup context: actor, resource, response status, compartment\nTrigger: one qualifying operation.','OCI Audit operation, principal, resource and response status',"Use a verified MPE policy and map JSON data fields; investigate unsuccessful attempts separately.","Native rule specification"),
10:variant('Analytics > Structured Search\nFilter: OCI Audit operations CreatePolicy, UpdatePolicy, DeletePolicy\nGroup By: principal, resource\nAggregate: COUNT(Matched Events) >= 1\nWindow: 60 seconds\nCreate Rule; enrich the incident with response status and compartment.','OCI parser event operation, principal, resource, status, compartment',"Verify event types/attributes in your installed parser.","Native rule specification")
},"https://docs.oracle.com/en-us/iaas/Content/Audit/Reference/logeventreference.htm"));
extras.push(make("win-fail-success","Successful login after repeated failures","Identity / AD","high","T1110.001","A successful Windows logon after a burst of failures may indicate password guessing followed by valid-account use.","At least five failures for the same target account and host in the five minutes before a successful login.","Normal typing errors, SSO retries, stale credentials and shared hosts. Inspect source IP and logon type; do not assume account compromise.","Replay five failures followed by a success within five minutes, then reverse order and test a different user; only the first should alert.","Windows Security / Sysmon",{
2:variant('let F = SecurityEvent\n| where TimeGenerated > ago(15m) and EventID == 4625\n| where isnotempty(TargetUserName)\n| project Computer, TargetUserName, FailureTime=TimeGenerated;\nlet S = SecurityEvent\n| where TimeGenerated > ago(10m) and EventID == 4624\n| where isnotempty(TargetUserName)\n| project Computer, TargetUserName, SuccessTime=TimeGenerated, SuccessIP=IpAddress;\nS | join kind=inner F on Computer, TargetUserName\n| where FailureTime < SuccessTime and FailureTime >= SuccessTime - 5m\n| summarize Failures=count() by Computer, TargetUserName, SuccessTime, SuccessIP\n| where Failures >= 5','SecurityEvent: EventID, Computer, TargetUserName, IpAddress, TimeGenerated',"Schedule every five minutes with an ingestion-delay buffer and deduplicate by account, host and success time. Correlation uses username/host; include domain where available."),
1:variant('index=<windows_index> sourcetype="XmlWinEventLog:Security" (EventCode=4625 OR EventCode=4624)\n| eval target=coalesce(TargetUserName,user), host=coalesce(Computer,host)\n| where isnotnull(target)\n| sort 0 _time\n| streamstats time_window=5m count(eval(EventCode=4625)) as failures by host target\n| where EventCode=4624 AND failures>=5\n| table _time host target failures','EventCode, _time, TargetUserName/user, Computer/host',"Replace index and sourcetype. Use bounded 15-minute search, ensure chronological order and tune deduplication."),
3:variant('sequence by host.name, user.name with maxspan=5m\n  [any where event.code == "4625"]\n  [any where event.code == "4625"]\n  [any where event.code == "4625"]\n  [any where event.code == "4625"]\n  [any where event.code == "4625"]\n  [any where event.code == "4624"]','ECS host.name, user.name, event.code, @timestamp',"Select the Windows Security dataset; map user.name to target account and configure EQL sequence rule with bounded lookback."),
8:variant('dataset = xdr_data\n| filter event_type = ENUM.EVENT_LOG and action_evtlog_event_id in (4624,4625)\n| alter target_user = json_extract_scalar(action_evtlog_data_fields, "$.TargetUserName")\n| filter target_user != null and target_user != ""\n| fields _time, agent_hostname, target_user, action_evtlog_event_id, action_evtlog_message\n| sort asc _time','xdr_data Windows event collector, target user JSON, agent_hostname, event ID and timestamp',"Hunt lists ordered events only. In a native correlation rule, require five 4625 events before one 4624 for the same account/host within five minutes. Do not treat raw result as correlated.","XQL hunt + correlation requirements"),
9:variant('AI Engine rule design\nBlock A: Threshold Observed — Windows 4625, ≥5 logs in 5 min, group target user and destination host.\nBlock B: Log Observed — Windows 4624, same target user and host, after block A.\nConfigure correlation so all failures precede the success within 5 minutes; verify timing in replay.','Windows MPE event IDs/common events, target account, host, timestamp',"Use compound block relationship; confirm timing and primary entity segregation in your LogRhythm version.","Native rule specification"),
10:variant('FortiSIEM rule design\nSubpattern A: Windows 4625, count ≥5 grouped by target user and host.\nSubpattern B: Windows 4624, count ≥1 grouped by same user and host.\nRelationship: A precedes B, common user + host, total window 300 seconds.\nVerify matching timestamps and replay before activation.','Parsed Windows Event Types, target user, reporting host and timestamp',"Use the native temporal relationship and verify group joins in the installed version.","Native rule specification")
},winDoc));
const ngfwRef="https://live.paloaltonetworks.com/t5/cortex-xsiam-discussions/xql-question/td-p/1241457";
extras.find(c=>c.id==="network-deny").variants[8]=variant('dataset = panw_ngfw_traffic_raw\n| filter action in ("deny","drop","block") and source_ip != null\n| comp count(source_ip) as denies, count_distinct(dest_ip) as destinations by source_ip\n| filter denies >= 100','panw_ngfw_traffic_raw: action, source_ip, dest_ip',"Select five-minute range. Verify NGFW raw dataset, action values and logging behavior; repeated session logs may inflate count.","XQL query template",ngfwRef);
extras.find(c=>c.id==="port-fanout").variants[8]=variant('dataset = panw_ngfw_traffic_raw\n| filter protocol = "tcp" and source_ip != null and dest_ip != null\n| comp count_distinct(dest_port) as ports by source_ip, dest_ip\n| filter ports >= 20','panw_ngfw_traffic_raw: protocol, source_ip, dest_ip, dest_port',"Set five-minute range; verify protocol representation and PAN-OS traffic session logging. Exclude approved scanners.","XQL query template",ngfwRef);
const auditRef="https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs";
const activityRef="https://learn.microsoft.com/azure/azure-monitor/reference/tables/azureactivity";
const syslogRef="https://learn.microsoft.com/azure/azure-monitor/reference/tables/syslog";
const emailRef="https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table";
const procRef="https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table";
const cfRef="https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/third-party/taegis/";
const ociRef="https://docs.oracle.com/en-us/iaas/Content/Audit/Reference/logeventreference.htm";
const cslRef="https://learn.microsoft.com/azure/azure-monitor/reference/tables/commonsecuritylog";
function configs(filter,group,window,aggregate,fields){
 return {
 9:variant("AI Engine > "+(aggregate?"Threshold Observed":"Log Observed")+"\nFilter: "+filter+"\n"+(group?"Group fields: "+group+"\n":"")+(aggregate?"Threshold: "+aggregate+"\nWindow: "+window:"Trigger: one matching event")+"\nInclude relevant source, actor and target in alarm context.",fields,"Map actual MPE common events and metadata. Verify aggregation, log source and threshold with replay.","Native rule specification"),
 10:variant("Analytics > Structured Search\nFilter: "+filter+"\nGroup By: "+(group||"reporting source and target")+"\nAggregate: "+(aggregate||"COUNT(Matched Events) >= 1")+"\nWindow: "+window+"\nCreate Rule and test before activation.",fields,"Map actual parsed Event Types and attributes. Verify aggregation and rule timing in the installed release.","Native rule specification")
 };
}
extras.push(
make("entra-role-assignment","Entra directory role membership added","Identity / AD","high","T1098.003","Monitor directory role additions and prioritize privileged assignments after reviewing the role and target.","One successful role membership operation; verify approval and administrator role.","PIM activation, approved role assignment and automation. Check operation subtypes and privileged roles against the tenant.","Replay a successful role-add audit event; verify actor, target and role details.","Active Directory / Entra ID",{
 2:variant('AuditLogs\n| where TimeGenerated > ago(15m)\n| where OperationName =~ "Add member to role"\n| where Result =~ "success"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, CorrelationId','AuditLogs: OperationName, Result, InitiatedBy, TargetResources, CorrelationId',"Scope includes successful matching operation names only; verify your PIM operation names independently.","KQL query template",auditRef),
 1:variant('index=<entra_audit_index>\n| spath path=operationName output=operation\n| spath path=result output=result\n| search operation="Add member to role" result=success\n| table _time operation result _raw','Entra audit JSON operationName, result, initiatedBy, targetResources',"Replace index and inspect the ingestion envelope. For pre-normalized logs replace spath with mapped fields."),
 ...configs("Entra successful Add member to role operation","actor, target resource", "15 minutes",null,"Entra operation, result, actor and target role")
},auditRef),
make("azure-rbac-role","Azure RBAC role assignment changed","Cloud / Infrastructure","high","T1098.003","Monitor role assignment writes and deletes at Azure resource scopes.","One successful role-assignment modification; compare assigned role, principal and scope.","Approved IaC deployments, PIM and administrator changes.","Replay successful role assignment write and failed operation; verify scope and caller.","Cloud audit (OCI / AWS / Azure / GCP)",{
 2:variant('AzureActivity\n| where TimeGenerated > ago(15m)\n| where OperationNameValue in~ ("Microsoft.Authorization/roleAssignments/write","Microsoft.Authorization/roleAssignments/delete")\n| where ActivityStatusValue in~ ("Success","Succeeded")\n| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, ResourceId, ActivityStatusValue','AzureActivity: OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId',"Azure Activity connector; inspect role, principal and resource scope from operation details.","KQL query template",activityRef),
 1:variant('index=<azure_activity_index> (operationName.value="Microsoft.Authorization/roleAssignments/write" OR operationName.value="Microsoft.Authorization/roleAssignments/delete") (status.value=Succeeded OR status.value=Success)\n| table _time caller callerIpAddress resourceId operationName.value status.value','Azure activity JSON operationName.value, status.value, caller, callerIpAddress, resourceId',"Use actual Azure activity event envelope and normalized fields, not all parser mappings are identical."),
 ...configs("Azure Activity role assignment write/delete with success status","caller, resource scope","15 minutes",null,"Azure operation, status, actor and scope")
},activityRef),
make("aws-audit-change","AWS CloudTrail logging changed","Cloud / Infrastructure","high","T1562.008","Review CloudTrail stopping, deletion or configuration changes that may reduce audit coverage.","One successful StopLogging, DeleteTrail or UpdateTrail API event; check actual configuration change.","Authorized logging redesign, migration and maintenance. UpdateTrail is not necessarily disabling logs.","Replay successful StopLogging and failed operation; verify actor and trail resource.","Cloud audit (OCI / AWS / Azure / GCP)",{
 2:variant('AWSCloudTrail\n| where TimeGenerated > ago(15m)\n| where EventSource == "cloudtrail.amazonaws.com"\n| where EventName in ("StopLogging","DeleteTrail","UpdateTrail") and isempty(ErrorCode)\n| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, AWSRegion, RequestParameters','AWSCloudTrail: EventSource, EventName, ErrorCode, UserIdentityArn, SourceIpAddress, AWSRegion, RequestParameters',"Confirm connector fields; inspect UpdateTrail and whether logging coverage was reduced.","KQL query template","https://learn.microsoft.com/azure/azure-monitor/reference/tables/awscloudtrail"),
 1:variant('index=<cloudtrail_index> eventSource=cloudtrail.amazonaws.com (eventName=StopLogging OR eventName=DeleteTrail OR eventName=UpdateTrail) NOT errorCode=*\n| table _time eventName userIdentity.arn sourceIPAddress awsRegion requestParameters','CloudTrail eventSource, eventName, errorCode, userIdentity.arn, sourceIPAddress, requestParameters',"Replace index; verify parser and successful event outcome."),
 ...configs("CloudTrail successful StopLogging, DeleteTrail or UpdateTrail API event","actor, trail","15 minutes",null,"AWS CloudTrail operation, response status, actor, target trail")
},"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html"),
make("oci-network-change","OCI network security rule changed","Cloud / Infrastructure","high","T1562.007","Identify network security group or security-list changes that may expand connectivity.","One relevant OCI audit event; inspect ingress/egress rule details and status.","Terraform, approved firewall changes and CI/CD. Not every modification expands access.","Replay UpdateSecurityList and unrelated read call, verify actor and affected resource.","Cloud audit (OCI / AWS / Azure / GCP)",{
 1:variant('index=<oci_audit_index>\n| spath path=data.eventName output=operation\n| spath path=data.identity.principalName output=principal\n| spath path=data.resourceName output=resource\n| spath path=data.response.status output=status\n| search operation IN (UpdateSecurityList,AddNetworkSecurityGroupSecurityRules,UpdateNetworkSecurityGroupSecurityRules,RemoveNetworkSecurityGroupSecurityRules)\n| table _time operation principal resource status','OCI Audit: data.eventName, data.identity.principalName, data.resourceName, data.response.status',"Replace index and inspect actual payload structure. Includes failed API attempts."),
 ...configs("OCI Audit operation in UpdateSecurityList, AddNetworkSecurityGroupSecurityRules, UpdateNetworkSecurityGroupSecurityRules, RemoveNetworkSecurityGroupSecurityRules","principal, resource","15 minutes",null,"OCI Audit operation, principal, resource, response status")
},ociRef),
make("ssh-fail","Repeated SSH password failures","Linux / Unix","high","T1110.001","Identify repeated failed SSH password attempts on a host from a common source.","At least 10 failures from the same source IP on the same host within five minutes.","Expired service credentials, approved scanners or administrative errors. Exclude documented test systems.","Replay ten failed password messages from one IP and nine from another; only the first should meet the threshold.","Linux audit / syslog",{
 2:variant('Syslog\n| where TimeGenerated > ago(5m)\n| where ProcessName == "sshd" and SyslogMessage contains "Failed password"\n| extend SourceIP = extract(@"from ([0-9a-fA-F:.]+) port", 1, SyslogMessage)\n| where isnotempty(SourceIP)\n| summarize Failures=count() by Computer, SourceIP\n| where Failures >= 10','Syslog: TimeGenerated, ProcessName, SyslogMessage, Computer',"Confirm OpenSSH log format and parsing. Includes IPv4 and IPv6 text representation.","KQL query template",syslogRef),
 1:variant('index=<linux_auth_index> "sshd" "Failed password"\n| rex "from (?<source_ip>[0-9a-fA-F:.]+) port"\n| where isnotnull(source_ip)\n| stats count as failures by host source_ip\n| where failures>=10','Linux auth raw message, host',"Set a five-minute search time range; verify SSH field parsing and index."),
 ...configs("Linux sshd failed password message","source IP, host","5 minutes","COUNT(Matched Events) >= 10","SSH authentication message, source IP and reporting host")
},syslogRef),
make("sudo-failure","Repeated sudo authentication failure","Linux / Unix","medium","T1548.003","Monitor repeated sudo authentication failures as a potential privilege escalation or operational issue.","Five authentication failures on a host during ten minutes; correlate to user and terminal.","Forgotten passwords and authorized administrative work; inspect identity and later privilege activity.","Replay five matching messages and a successful sudo command; only failures count.","Linux audit / syslog",{
 2:variant('Syslog\n| where TimeGenerated > ago(10m)\n| where ProcessName == "sudo" and SyslogMessage contains "authentication failure"\n| summarize Failures=count(), Examples=make_set(SyslogMessage, 5) by Computer\n| where Failures >= 5','Syslog: ProcessName, SyslogMessage, Computer, TimeGenerated',"Some PAM messages may have different process names or wording; verify sample auth logs.","KQL query template",syslogRef),
 1:variant('index=<linux_auth_index> "sudo" "authentication failure"\n| stats count as failures by host\n| where failures>=5','Linux sudo auth message, host',"Search a ten-minute range; use verified username extraction for per-user correlation."),
 ...configs("Linux sudo authentication failure","host","10 minutes","COUNT(Matched Events) >= 5","sudo/PAM message, reporting host")
},syslogRef),
make("waf-blocks","Cloudflare WAF block spike","Web / WAF","medium","T1190","Identify repeated WAF block events from one client IP against a protected host; a block is an attempt or policy hit, not successful exploitation.","At least 50 firewall block events per client IP and host in five minutes.","Authorized scanning, bots and noisy applications; baseline separately by host and rule ID.","Replay blocked events against one host and verify that allowed events do not count.","Web proxy / WAF",{
 1:variant('index=<cloudflare_firewall_index> Action=block ClientIP=* ClientRequestHost=*\n| stats count as blocks dc(ClientRequestPath) as unique_paths by ClientIP ClientRequestHost\n| where blocks>=50','Cloudflare firewall events: Action, ClientIP, ClientRequestHost, ClientRequestPath',"Use Logpush firewall events, not HTTP requests with a different schema; set five-minute search range and account for multiple events per request.","SPL query template",cfRef),
 2:variant('CommonSecurityLog\n| where TimeGenerated > ago(5m)\n| where DeviceVendor =~ "Cloudflare" and DeviceAction =~ "block"\n| where isnotempty(SourceIP)\n| summarize Blocks=count(), Destinations=dcount(DestinationHostName) by SourceIP, DestinationHostName\n| where Blocks >= 50','CommonSecurityLog: DeviceVendor, DeviceAction, SourceIP, DestinationHostName',"Only applies when Cloudflare data is normalized to CEF; otherwise map native Logpush fields to a custom table.","KQL query template",cslRef),
 ...configs("Cloudflare Logpush firewall block events","client IP, request host","5 minutes","COUNT(Matched Events) >= 50","Cloudflare Action, ClientIP, ClientRequestHost, rule ID")
},cfRef),
make("network-outbound-volume","Large outbound transfer candidate","Network / NDR","medium","T1041","Identify unusually large bytes sent from one source to a destination; candidate for exfiltration review, not proof.","At least 1 GB in ten minutes for a source/destination pair; confirm outbound direction and external destination using zone and inventory.","Backups, replication, software updates, internal copies and duplicate sessions; tune per asset role.","Replay approved synthetic traffic above and below threshold; check byte units, direction and deduplication.","Network firewall / NDR",{
 8:variant('dataset = panw_ngfw_traffic_raw\n| filter action = "allow"\n| comp sum(bytes_sent) as sent_bytes by source_ip, dest_ip\n| filter sent_bytes >= 1000000000','panw_ngfw_traffic_raw: action, bytes_sent, source_ip, dest_ip',"Set 10-minute range, verify session counters, direction and destination zone; query itself is not restricted to public IPs.","XQL query template",ngfwRef),
 2:variant('CommonSecurityLog\n| where TimeGenerated > ago(10m)\n| where DeviceAction =~ "allow" and SentBytes > 0\n| summarize SentBytesTotal=sum(SentBytes) by SourceIP, DestinationIP\n| where SentBytesTotal >= 1000000000','CommonSecurityLog: DeviceAction, SentBytes, SourceIP, DestinationIP',"Confirm SentBytes semantics and restrict to outbound/permitted traffic and internet destinations in local environment.","KQL query template",cslRef),
 1:variant('| tstats sum(All_Traffic.bytes_out) AS sent_bytes FROM datamodel=Network_Traffic.All_Traffic WHERE All_Traffic.action=allowed BY All_Traffic.src All_Traffic.dest\n| where sent_bytes>=1000000000','CIM Network_Traffic: bytes_out, action, src, dest',"Set ten-minute search and validate direction, byte accounting and external IP enrichment."),
 ...configs("permitted outbound traffic with valid byte counters","source IP, destination IP","10 minutes","SUM(bytes sent) >= 1000000000","Traffic action, source, destination and sent bytes")
},"https://attack.mitre.org/techniques/T1041/"),
make("host-fanout","TCP destination-host fan-out","Network / NDR","medium","T1046","Identify one source connecting to many destinations on the same port; potential horizontal scan.","20 distinct destination IPs on one destination port from one source in five minutes.","Authorized scanners, service discovery, jump hosts and management agents. Verify connection outcomes.","Replay connections to 20 distinct hosts on one port; repeats to a single host should not match.","Network firewall / NDR",{
 8:variant('dataset = panw_ngfw_traffic_raw\n| filter protocol = "tcp" and source_ip != null and dest_ip != null\n| comp count_distinct(dest_ip) as targets by source_ip, dest_port\n| filter targets >= 20','panw_ngfw_traffic_raw: protocol, source_ip, dest_ip, dest_port',"Select five-minute range, verify protocol encoding and exclude approved scanner IPs.","XQL query template",ngfwRef),
 2:variant('CommonSecurityLog\n| where TimeGenerated > ago(5m)\n| where Protocol =~ "TCP" and isnotempty(SourceIP) and isnotempty(DestinationIP)\n| summarize Targets=dcount(DestinationIP) by SourceIP, DestinationPort\n| where Targets >= 20','CommonSecurityLog: Protocol, SourceIP, DestinationIP, DestinationPort',"Verify protocol mapping and complete destination fields.","KQL query template",cslRef),
 1:variant('| tstats dc(All_Traffic.dest) AS targets FROM datamodel=Network_Traffic.All_Traffic WHERE All_Traffic.transport=tcp BY All_Traffic.src All_Traffic.dest_port\n| where targets>=20','CIM Network_Traffic: transport, src, dest, dest_port',"Set five-minute window and exclude approved scanners."),
 ...configs("TCP traffic, mapped source IP and destination port","source IP, destination port","5 minutes","COUNT DISTINCT(destination IP) >= 20","TCP protocol, source IP, destination IP and destination port")
},"https://attack.mitre.org/techniques/T1046/"),
make("remote-admin-tool","Remote access software launched","Endpoint / EDR","medium","T1219","Identify selected remote access tools for review against an approved applications list.","One matching process launch; verify user authorization, process path and network activity.","Authorized help desk and remote support software. File-name detection can be renamed or impersonated.","Replay matching process launch and unrelated application; confirm parent and user.","Endpoint EDR",{
 2:variant('DeviceProcessEvents\n| where Timestamp > ago(15m)\n| where FileName in~ ("anydesk.exe","teamviewer.exe","rustdesk.exe")\n| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName','DeviceProcessEvents: Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine',"Requires Defender for Endpoint data; adjust company allowlist.","KQL hunt template",procRef),
 8:variant('dataset = xdr_data\n| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START\n| filter action_process_image_name in ("anydesk.exe","teamviewer.exe","rustdesk.exe")\n| fields _time, agent_hostname, action_process_image_name, action_process_image_command_line','xdr_data: event_type, event_sub_type, action_process_image_name, action_process_image_command_line, agent_hostname',"Verify case handling and process fields for your tenant.","XQL hunt template"),
 3:variant('process where process.name : ("anydesk.exe","teamviewer.exe","rustdesk.exe")','ECS process.name, process.command_line, host.name, user.name',"Restrict to process start events or an appropriate process creation index."),
 1:variant('| tstats count FROM datamodel=Endpoint.Processes WHERE Processes.process_name IN (anydesk.exe,teamviewer.exe,rustdesk.exe) BY Processes.dest Processes.user Processes.process_name Processes.process','CIM Endpoint.Processes: dest, user, process_name, process',"Verify mapped process creation fields, case and data model."),
 0:variant("title: Remote Access Software Process Launch\nstatus: experimental\nlogsource:\n    category: process_creation\n    product: windows\ndetection:\n    selection:\n        Image|endswith:\n            - '\\anydesk.exe'\n            - '\\teamviewer.exe'\n            - '\\rustdesk.exe'\n    condition: selection\nfalsepositives:\n    - Approved remote support tools\nlevel: medium\ntags:\n    - attack.t1219","Image, process command line, user","File name signal only; check allowlist and signer.","Sigma rule template")
},procRef),
make("phish-delivered","Phishing verdict on delivered email","Email / SaaS","high","T1566","Find email messages classified as phishing that were delivered; check latest remediation status before escalation.","One delivered inbound message with phishing verdict; prioritize high-risk recipients and repeated campaign hits.","Verdict changes, approved simulations and post-delivery remediation; verify recipient exposure.","Replay delivered phishing and blocked phishing examples; only delivered example should match.","Email and collaboration",{
 2:variant('EmailEvents\n| where Timestamp > ago(1h)\n| where EmailDirection =~ "Inbound" and DeliveryAction =~ "Delivered"\n| where ThreatTypes contains "Phish"\n| project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction, DeliveryLocation','Defender EmailEvents: Timestamp, NetworkMessageId, EmailDirection, DeliveryAction, ThreatTypes, sender, recipient, Subject',"Requires Defender for Office 365 advanced hunting; check post-delivery events and latest disposition.","KQL hunt template",emailRef),
 1:variant('index=<email_security_index> direction=inbound verdict=phishing delivery_action=delivered\n| table _time sender recipient subject message_id verdict delivery_action','Example normalized email gateway fields: direction, verdict, delivery_action, sender, recipient, subject, message_id',"Replace index and field/value mappings with Proofpoint, Defender or other approved email gateway schema. This is an explicitly mapped template."),
 ...configs("inbound email phishing verdict and delivered action","message ID, recipient","60 minutes",null,"Email gateway direction, verdict, delivery action, recipient, message identifier")
},emailRef)
);

cases.push(...extras);
if(Array.isArray(window.frameworkDetections))cases.push(...window.frameworkDetections);
const DOMAINS={
 all:{label:"All detections",desc:"",url:""},
 enterprise:{label:"Enterprise / IT",desc:"MITRE ATT&CK Enterprise · identity, endpoints, network, email and applications.",url:"https://attack.mitre.org/matrices/enterprise/"},
 cloud:{label:"Cloud & Containers",desc:"MITRE ATT&CK Enterprise · cloud infrastructure, IAM, Kubernetes and containers.",url:"https://attack.mitre.org/matrices/enterprise/cloud/"},
 ot:{label:"OT / ICS",desc:"MITRE ATT&CK for ICS · passive network monitoring, PLCs, HMI and industrial operations.",url:"https://attack.mitre.org/matrices/ics/"},
 telecom:{label:"5G / FiGHT",desc:"MITRE FiGHT · 5G core, SBA, NFV, signaling, slices and telecom user plane.",url:"https://fight.mitre.org/"},
 ai:{label:"AI / ATLAS",desc:"MITRE ATLAS · AI/ML systems, LLMs, agents, training data and inference. Related upstream AI rules may have a different or unspecified framework mapping.",url:"https://atlas.mitre.org/"},
 mobile:{label:"Mobile",desc:"MITRE ATT&CK Mobile · Android and iOS managed-device and mobile threat defense telemetry.",url:"https://attack.mitre.org/matrices/mobile/"}
};
let activeDomain="all";
try{const v=new URLSearchParams(location.search).get("framework");if(Object.prototype.hasOwnProperty.call(DOMAINS,v))activeDomain=v}catch{}
const domainOf=c=>{
 if(c.domain&&c.domain!=="all"&&Object.prototype.hasOwnProperty.call(DOMAINS,c.domain))return c.domain;
 if(c.category==="AI / GenAI")return "ai";
 if(c.category==="Cloud / Infrastructure"||c.category==="Kubernetes / Containers")return "cloud";
 if(c.category==="OT / ICS")return "ot";
 if(c.category==="5G / Telecom")return "telecom";
 if(c.category==="Mobile Security")return "mobile";
 // Only route confidently identified upstream source signals to dedicated domains.
 const title=(c.title||"").toLowerCase(),log=(c.log||"").toLowerCase(),scope=title+" "+log;
 if(/\b(plc|scada|industrial control systems?|operational technology)\b/.test(scope))return "ot";
 if(/\b(5g core|5g network|network slice|telecom signaling|nfv-mano|gtp-u)\b/.test(scope))return "telecom";
 if(/\b(android|mobile threat defense|mobile device management|ios device)\b/.test(scope))return "mobile";
 return "enterprise";
};
function selectDomain(key,updateURL=true){
 if(!Object.prototype.hasOwnProperty.call(DOMAINS,key))return;
 activeDomain=key;
 if(updateURL){try{const u=new URL(location.href);if(key==="all")u.searchParams.delete("framework");else u.searchParams.set("framework",key);history.replaceState(null,"",u)}catch{}}
 refreshDomainTabs();render();
}
function refreshDomainTabs(){
 const counts={};for(const c of cases){const k=domainOf(c);counts[k]=(counts[k]||0)+1}
 for(const key of Object.keys(DOMAINS)){
  $("domain-"+key).setAttribute("aria-pressed",String(activeDomain===key));
  $("domain-count-"+key).textContent=(key==="all"?cases.length:counts[key]||0).toLocaleString();
 }
 const config=DOMAINS[activeDomain];
 $("framework-context").hidden=activeDomain==="all";
 $("framework-description").textContent=config.desc;
 $("framework-matrix").href=config.url||"#";
}

let initialized=false, filtered=[], page=1, searchTimer, imported=0, upstreamState="loading";
const FILTER_IDS=["query-platform","query-category","query-severity","query-source","query-age"];
const PAGE_SIZE=25, curatedCount=cases.length, sourceNotices=new Map();
const available=c=>Object.keys(c.variants).map(Number);
const total=()=>cases.reduce((n,c)=>n+available(c).length,0);
const safeLink=x=>/^https:\/\/[a-z0-9.-]+(?:[/:?#]|$)/i.test(x||"")?E(x):"#";
const techniqueURL=t=>"https://attack.mitre.org/techniques/"+t.replace(".","/")+"/";
const techniques=c=>(c.mitre||"").split(/[,\s]+/).filter(x=>/^T\d{4}(?:\.\d{3})?$/.test(x)&&!(domainOf(c)==="ai"&&/^T0/.test(x)));
const frameworkRefs=c=>{
 if(c.frameworkId&&c.frameworkUrl&&c.framework)return [{id:c.frameworkId,label:c.framework,href:c.frameworkUrl,title:c.frameworkTitle||""}];
 return techniques(c).map(t=>({id:t,label:"MITRE ATT&CK",href:techniqueURL(t),title:""}));
};
const lookup=(id,p)=>{const c=cases.find(x=>x.id===id);const v=c?.variants[p];return v?{c,p:Number(p),v}:null};
const download=(name,content)=>{const a=document.createElement("a"),u=URL.createObjectURL(new Blob([content],{type:"text/plain;charset=utf-8"}));a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)};
const platformName=p=>platforms[Number(p)];
function variantHTML(c,p){
 const v=c.variants[p],mode=v.mode||"Query template",spec=/specification/.test(mode.toLowerCase());
 return '<details class="query-variant" data-variant="'+E(c.id)+'-'+p+'"><summary><span class="variant-title"><strong>'+E(platformName(p))+'</strong><span>'+E(c.collection?v.mode:docs[p][0])+'</span></span><span class="variant-mode">'+E(spec?"Rule specification":c.collection?(/made from/.test(mode)?"Adapted by us":"Original query"):mode)+'</span></summary>'+
 '<div class="variant-content"><div class="query-code-wrap"><div class="query-code-head"><span>'+E(mode)+'</span><div class="query-actions"><button class="btn" type="button" data-copy="'+E(c.id)+'" data-p="'+p+'">Copy</button><button class="btn" type="button" data-download="'+E(c.id)+'" data-p="'+p+'">Download</button></div></div><pre tabindex="0"><code>'+E(v.code)+'</code></pre></div>'+
 '<div class="variant-meta"><div><h4>Required fields</h4><p>'+E(v.fields)+'</p></div><div><h4>Mapping / validation</h4><p>'+E(v.notes)+'</p></div></div><a class="query-source-link" href="'+safeLink(v.ref||docs[p][1])+'" target="_blank" rel="noopener noreferrer">Platform documentation ↗</a></div></details>';
}
function caseHTML(c,ps,open){
 const refs=frameworkRefs(c);
 return '<details class="query-case" data-case="'+E(c.id)+'"'+(open?' open':'')+'><summary><span class="case-title"><span class="case-category">'+E(c.category)+(c.collection?' · '+E(c.collection):' · Curated')+(isNew(c,30)?' <span class="case-new">New</span>':'')+'</span><strong>'+E(c.title)+'</strong></span><span class="case-right"><span class="query-sev '+E(c.severity)+'">'+E(c.severity)+'</span><span class="case-mitre">'+E(refs.slice(0,2).map(r=>r.id).join(' · ')||'Unmapped')+'</span><span class="case-count">'+ps.length+' '+(ps.length===1?'example':'examples')+'</span></span></summary><article class="case-content">'+
 '<p class="case-description">'+E(c.description)+'</p><p class="query-note"><strong>Site validation:</strong> Not independently lab or production validated. Verify syntax, telemetry and results before use.</p>'+(c.authoredStatus?'<div class="query-provenance">'+(c.frameworkId?'<strong>'+E(c.framework)+'</strong> · '+E(c.frameworkId)+' — '+E(c.frameworkTitle)+' · ':'')+E(c.authoredStatus)+'</div>':'')+(c.collection?'<div class="query-provenance"><strong>'+E(c.collection)+'</strong> · Author: '+E(c.author)+' · Status: '+E(c.status)+(c.created?' · Added '+E(dayText(c.created)):'')+(c.updated?' · Updated '+E(dayText(c.updated)):'')+' · <a href="'+safeLink(c.licenseUrl)+'" target="_blank" rel="noopener noreferrer">'+E(c.license)+'</a></div>':'')+'<div class="case-metadata"><div><h3>Detection logic</h3><p>'+E(c.logic)+'</p></div><div><h3>Tuning</h3><p>'+E(c.tune)+'</p></div><div><h3>Validation scenario</h3><p>'+E(c.test)+'</p></div></div><div class="case-links">'+refs.map(r=>'<a href="'+safeLink(r.href)+'" target="_blank" rel="noopener noreferrer">'+E(r.label)+' '+E(r.id)+' ↗</a>').join('')+(refs.some(r=>r.href===c.source)?'':'<a href="'+safeLink(c.source)+'" target="_blank" rel="noopener noreferrer">Original source ↗</a>')+'</div>'+
 '<div class="variant-list">'+ps.map(p=>variantHTML(c,p)).join("")+'</div></article></details>';
}
function getFiltered(){
 const p=$("query-platform").value,cat=$("query-category").value,sev=$("query-severity").value,src=$("query-source").value,age=Number($("query-age").value)||0,terms=$("query-search").value.toLowerCase().trim().split(/\s+/).filter(Boolean);
 const out=cases.flatMap(c=>{
   if((activeDomain!=="all"&&domainOf(c)!==activeDomain)||(cat&&cat!==c.category)||(sev&&sev!==c.severity)||(src&&src!==(c.collection||"Curated"))||(age&&!isNew(c,age)))return [];
   const ps=available(c).filter(i=>(p===""||p===String(i))&&terms.every(term=>[c.title,c.description,c.category,c.mitre,c.framework,c.frameworkId,c.frameworkTitle,DOMAINS[domainOf(c)].label,c.logic,c.log,c.tune,c.collection,c.author,c.status,platformName(i),c.variants[i].code,c.variants[i].fields].join(" ").toLowerCase().includes(term)));
   return ps.length?[{c,ps}]:[];
 });
 return $("query-sort").value==="new"||age?out.sort((a,b)=>(b.c.created||"").localeCompare(a.c.created||"")):out;
}
function updateEmpty(resultCount){
 const active=FILTER_IDS.filter(id=>$(id).value!=="").length;
 $("query-active-filters").hidden=!active;
 $("query-active-filters").textContent=active?active+" active":"";
 const empty=$("query-empty"),request=$("query-request"),note=$("query-request-note"),retry=$("query-retry"),clear=$("query-clear-filters");
 empty.hidden=resultCount>0;request.hidden=true;note.hidden=true;retry.hidden=true;clear.hidden=true;
 if(resultCount)return;
 const query=$("query-search").value.trim();
 clear.hidden=!active&&activeDomain==="all";clear.textContent=activeDomain!=="all"?"Search all domains":"Search without filters";
 if(upstreamState==="loading"){
  $("query-empty-title").textContent="Searching the full catalog…";
  $("query-empty-description").textContent="More detection rules are loading. Please wait for the complete search.";
  return;
 }
 if(upstreamState!=="ready"){
  $("query-empty-title").textContent="Catalog not fully loaded";
  $("query-empty-description").textContent="No matching detections among the loaded rules. Reload the catalog to check all sources before raising a request.";
  retry.hidden=false;return;
 }
 $("query-empty-title").textContent=query?"No detections found for “"+query+"”":"No detections match your filters";
 $("query-empty-description").textContent=query?((active||activeDomain!=="all")?"Try searching all domains without filters, or request a detection for this search.":"Can't find the detection you need? Request a new SIEM rule."):"Remove the filters or enter a keyword to search for a detection.";
 if(!query)return;
 const platform=$("query-platform").value!==""?platformName($("query-platform").value):"Any / not specified";
 const title="[Detection Request] "+query.replace(/\s+/g," ").slice(0,120);
 const body=["### Requested detection",query,"","### SIEM platform",platform,"","### Domain / framework",DOMAINS[activeDomain].label,"","### Category",$("query-category").value||"Any / not specified","","### Additional context (optional)","Describe the behavior or log source using public/non-confidential information only.","","---","Submitted from the Cyber AI Threat Daily News detection library."].join("\n");
 request.href="https://github.com/Tejesh-Coder/cyber-brief/issues/new?"+new URLSearchParams({title,body}).toString();
 request.hidden=false;note.hidden=false;
}
function updateToggle(){
 const d=[...$("query-list").querySelectorAll("details")];
 $("query-expand").textContent=d.length&&d.every(x=>x.open)?"Collapse page queries":"Expand page queries";
}
function render(reset=true){
 syncQuick();
 if(reset)page=1;
 filtered=getFiltered();
 const n=filtered.reduce((a,x)=>a+x.ps.length,0);
 $("query-count").textContent=filtered.length+" of "+cases.length+" detections · "+n+" of "+total()+" examples";
 const pages=Math.max(1,Math.ceil(filtered.length/PAGE_SIZE));page=Math.min(page,pages);
 const start=(page-1)*PAGE_SIZE,end=Math.min(start+PAGE_SIZE,filtered.length);
 $("query-page-status").textContent=filtered.length?("Showing "+(start+1)+"–"+end+" · Page "+page+" of "+pages):"No results";
 $("query-prev").disabled=page<=1;$("query-next").disabled=page>=pages;
 $("query-page-controls").hidden=!filtered.length;
 $("query-list").innerHTML=filtered.slice(start,end).map(({c,ps},i)=>caseHTML(c,ps,i===0||$("query-platform").value!==""||!!$("query-search").value.trim())).join("");
 updateEmpty(n);$("query-export").disabled=!n;$("query-expand").disabled=!n;
 // A single platform filter shows its query inline for every matching detection.
 if($("query-platform").value!=="")for(const d of $("query-list").querySelectorAll(".query-variant"))d.open=true;
 else {const d=$("query-list").querySelector(".query-case[open] .query-variant");if(d)d.open=true}
 $("query-feedback").textContent="";updateToggle();
}
function exportFiltered(){
 if(!filtered.length)return;
 const body=filtered.flatMap(({c,ps})=>ps.map(p=>{const v=c.variants[p];return ["=".repeat(72),c.title+" | "+platformName(p),c.category+" | "+c.severity+" | "+frameworkRefs(c).map(r=>r.label+" "+r.id).join(", "),v.mode,"Site validation: Not independently lab or production validated.",c.collection?("Source: "+c.collection+" | Author: "+c.author+" | License: "+c.license+" "+c.licenseUrl):(c.authoredStatus||"Curated template"),"Detection logic: "+c.logic,"Required fields: "+v.fields,"Mapping: "+v.notes,"Tuning: "+c.tune,"Validation: "+c.test,"Reference: "+(v.ref||docs[p][1]),"",v.code,""].join("\n")})).join("\n");
 const used=new Set(filtered.map(x=>x.c.collection).filter(Boolean));
 const notices=[...used].map(x=>sourceNotices.get(x)||"").join("\n\n");
 download("detection-queries.txt","DEFENSIVE DETECTION QUERY LIBRARY\nValidate against your actual SIEM and telemetry before use.\n\n"+body+"\n\nSOURCE LICENSES AND NOTICES\n"+notices+"\n");$("query-feedback").textContent="Downloaded "+filtered.reduce((a,x)=>a+x.ps.length,0)+" matching examples.";
}
function refreshOptions(){
 const oldCategory=$("query-category").value,oldSource=$("query-source").value;
 $("query-category").innerHTML='<option value="">All categories</option>'+[...new Set(cases.map(c=>c.category))].sort().map(x=>'<option value="'+E(x)+'">'+E(x)+'</option>').join("");
 $("query-source").innerHTML='<option value="">All sources</option>'+[...new Set(cases.map(c=>c.collection||"Curated"))].map(x=>'<option value="'+E(x)+'">'+E(x)+'</option>').join("");
 $("query-category").value=oldCategory;$("query-source").value=oldSource;
 $("query-total").textContent=cases.length.toLocaleString()+" detection entries · "+total().toLocaleString()+" query/rule examples · "+platforms.length+" platform options";refreshDomainTabs();
}
const normalizedTitle=t=>String(t).toLowerCase().replace(/[^a-z0-9]+/g,"");
const LIVE_LIBRARY="https://raw.githubusercontent.com/Tejesh-Coder/cyber-brief/detection-data/",LOCAL_LIBRARY="assets/detection-library/";
async function readManifest(root,ms){
 const m=await fetch(root+"manifest.json",{cache:"no-cache",signal:AbortSignal.timeout(ms)}).then(r=>{if(!r.ok)throw Error("manifest unavailable");return r.json()});
 if(m.schema!==2||!Array.isArray(m.files)||!m.files.length||m.files.length>100)throw Error("Invalid manifest");
 return m;
}
async function readFile(root,f){
 if(!/^[a-z]+-\d+-[a-f0-9]{10}\.txt$/.test(f.path))throw Error("Invalid path");
 const res=await fetch(root+f.path,{signal:AbortSignal.timeout(30000)});if(!res.ok)throw Error(f.path);
 const bytes=Uint8Array.from(atob((await res.text()).trim()),v=>v.charCodeAt(0));
 const data=JSON.parse(await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text());
 if(!Array.isArray(data)||data.length!==f.count)throw Error("Invalid source count");
 return data;
}
async function loadUpstream(){
 const status=$("query-source-status");
 try{
  const [local,live]=await Promise.allSettled([readManifest(LOCAL_LIBRARY,30000),readManifest(LIVE_LIBRARY,6000)]);
  let root=LOCAL_LIBRARY,manifest=local.status==="fulfilled"?local.value:null;
  if(live.status==="fulfilled"&&(!manifest||String(live.value.updated)>String(manifest.updated))){root=LIVE_LIBRARY}
  let results=root===LIVE_LIBRARY?await Promise.allSettled(live.value.files.map(f=>readFile(LIVE_LIBRARY,f))):null;
  // Use the daily copy only when all of it arrived; otherwise use the copy stored with the site.
  if(results&&(results.every(r=>r.status==="fulfilled")||!manifest))manifest=live.value;
  else{if(!manifest)throw Error("no library");results=await Promise.allSettled(manifest.files.map(f=>readFile(LOCAL_LIBRARY,f)))}
  for(const src of manifest.sources||[])sourceNotices.set(src.name,[src.name,src.repo,"Revision: "+src.revision,src.license+" · "+src.licenseUrl,src.notice||""].join("\n"));
  const ids=new Set(cases.map(c=>c.id)),titles=new Set(cases.map(c=>normalizedTitle(c.title)));let failed=0;
  for(const result of results){
   if(result.status!=="fulfilled"){failed++;continue}
   for(const c of result.value){
    const t=normalizedTitle(c.title);
    if(typeof c.id!=="string"||!t||!c.collection||!c.variants||ids.has(c.id)||(titles.has(t)&&!c.id.startsWith("secops-")))continue;
    const ps=Object.keys(c.variants);if(!ps.length||ps.some(p=>!docs[p]||typeof c.variants[p].code!=="string"||!c.variants[p].code.trim()))continue;
    if(!/^\d{4}-\d{2}-\d{2}$/.test(c.created||""))c.created="";
    ids.add(c.id);titles.add(t);cases.push(c);imported++;
   }
  }
  upstreamState=failed?"partial":"ready";refreshOptions();updateQuick();render(false);
  const available=(manifest.sources||[]).reduce((n,x)=>n+(Number(x.available)||0),0),stale=(manifest.stale||[]).length;
  status.textContent=imported.toLocaleString()+" rules from "+(manifest.sources||[]).length+" open projects, chosen from "+available.toLocaleString()+", plus "+curatedCount+" of our own use cases. Rules last collected "+dayText(manifest.generated)+"."+(stale?" "+stale+" source could not be read last time, so its earlier rules are shown.":"")+(failed?" "+failed+" files did not load.":"");
  if(failed)status.classList.add("query-source-warning");
 }catch(e){upstreamState="partial";status.textContent="The rule library could not load. Our own use cases are still available. Reload the page to try again.";status.classList.add("query-source-warning");render(false)}
}
const dayText=d=>/^\d{4}-\d{2}-\d{2}$/.test(d||"")?new Date(d+"T00:00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"}):"on an unknown date";
const since=n=>new Date(Date.now()-n*864e5).toISOString().slice(0,10);
const isNew=(c,n)=>!!c.created&&c.created>=since(n);
function updateQuick(){
 const n=cases.filter(c=>isNew(c,30)).length,a=cases.filter(c=>c.category==="AI attack tools").length;
 $("query-quick").hidden=!(n||a);$("quick-new").textContent="New in the last 30 days: "+n.toLocaleString();$("quick-ai").textContent="AI attack tools: "+a.toLocaleString();
 syncQuick();
}
function syncQuick(){$("quick-new").setAttribute("aria-pressed",String($("query-age").value==="30"));$("quick-ai").setAttribute("aria-pressed",String($("query-category").value==="AI attack tools"))}
function show(){
 if(initialized)return;initialized=true;
 refreshOptions();
 $("query-platform").innerHTML='<option value="">All platforms</option>'+platforms.map((p,i)=>'<option value="'+i+'">'+E(p)+'</option>').join("");
 for(const id of FILTER_IDS)$(id).addEventListener("change",()=>render());
 $("query-search-form").addEventListener("submit",e=>{e.preventDefault();clearTimeout(searchTimer);render()});
 $("query-clear-filters").addEventListener("click",()=>{for(const id of FILTER_IDS)$(id).value="";selectDomain("all")});
 for(const key of Object.keys(DOMAINS))$("domain-"+key).addEventListener("click",()=>selectDomain(key));
 $("query-retry").addEventListener("click",()=>location.reload());
 $("query-search").addEventListener("input",()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>render(),100)});
 $("query-sort").addEventListener("change",()=>render());
 $("quick-new").addEventListener("click",()=>{$("query-age").value=$("query-age").value==="30"?"":"30";render()});
 $("quick-ai").addEventListener("click",()=>{const on=$("query-category").value==="AI attack tools";if(!on)selectDomain("all");$("query-category").value=on?"":"AI attack tools";render()});
 $("query-prev").addEventListener("click",()=>{page--;render(false)});
 $("query-next").addEventListener("click",()=>{page++;render(false)});
 $("query-reset").addEventListener("click",()=>{for(const id of [...FILTER_IDS,"query-search"])$(id).value="";clearTimeout(searchTimer);render()});
 $("query-expand").addEventListener("click",()=>{const d=[...$("query-list").querySelectorAll("details")],open=!d.every(x=>x.open);for(const item of d)item.open=open;updateToggle()});
 $("query-list").addEventListener("toggle",updateToggle,true);
 $("query-export").addEventListener("click",exportFiltered);
 $("query-list").addEventListener("click",async e=>{
   const b=e.target.closest("button[data-copy],button[data-download]");if(!b)return;
   const x=lookup(b.dataset.copy||b.dataset.download,b.dataset.p);if(!x)return;
   if(b.dataset.download){
    const credit=x.c.collection?["Title: "+x.c.title,"Author: "+x.c.author,"Source: "+x.c.source,"License: "+x.c.license+" "+x.c.licenseUrl,"",x.v.code,"",sourceNotices.get(x.c.collection)||""].join("\n"):x.v.code+"\n";
    download(x.c.id+"-"+x.p+"."+(x.c.collection?"txt":docs[x.p][2]),credit);$("query-feedback").textContent="Query downloaded.";return}
   try{await navigator.clipboard.writeText(x.v.code);b.textContent="Copied";$("query-feedback").textContent="Query copied.";setTimeout(()=>{b.textContent="Copy"},1700)}catch{$("query-feedback").textContent="Copy blocked. Select the query text or download it."}
 });
 render();loadUpstream();
}
window.detectionQueryLibrary={show,cases,platforms};
})();
