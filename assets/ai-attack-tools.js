/* AI tools reported in real attacks. Written from the linked reports. "updated" = last time cases were added or corrected; "checked" = last full check of every entry.
   level: attack = a named source reports use in real attacks; watch = sold, discussed or tested, no confirmed attack shown. */
window.AI_ATTACK_TOOLS={updated:"1 January 2027",checked:"27 December 2026",items:[
{name:"ARTEX",group:"framework",level:"attack",cisa:true,what:"AI agents that run a hacking test from start to finish. Made for authorised testing.",did:[
 ["Ivanti took its IT service management cloud offline in December 2026 after an automated attack that it says used ARTEX. Attackers reached login details that customers had shared.","BleepingComputer","https://www.bleepingcomputer.com/news/security/ivanti-suspends-itsm-cloud-environments-after-ai-powered-cyberattack/"],
 ["CrowdStrike says the China-linked group Vapor Panda aimed it at about 290 organisations in nearly 60 countries. The number breached was not given.","TechReport","https://techreport.com/news/software/vapor-panda-artex-ai-espionage-crowdstrike/"],
 ["The US hospital group Orlando Health confirmed that an ARTEX attack disrupted its systems in December 2026.","BleepingComputer","https://www.bleepingcomputer.com/news/security/orlando-health-confirms-ai-powered-artex-cyberattack/"],
 ["Attacker servers showed AI agents doing much of the work in five campaigns against US government bodies and defence suppliers.","CyberScoop","https://cyberscoop.com/exposed-servers-artex-ai-agents-target-us-government-defense-suppliers"],
 ["JFrog found password-stealing models that an ARTEX agent uploaded to Hugging Face. No outside victims were confirmed.","JFrog","https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/"]]},
{name:"Cairn",group:"framework",level:"attack",cisa:true,what:"Several AI agents that share findings and work on many targets at once.",did:[
 ["Reuters and NorForge reported attempts on more than 1,200 websites from late September 2026, with more than 100 broken into. The researchers did not verify every success.","Cloud Security Alliance","https://labs.cloudsecurityalliance.org/research/csa-research-note-cairn-autonomous-agent-web-intrusions-2026/"],
 ["Zscaler says it was aimed at more than 50 organisations, and found an unknown flaw in Power BI Report Server during one break-in.","HOL","https://hol.org/blog/cairn-powerbi-zeroday"]]},
{name:"CyberStrikeAI",group:"framework",level:"attack",cisa:true,what:"A platform that lets AI direct more than 100 security tools.",did:[
 ["Microsoft linked it to a break-in at an internet provider, where subscriber records were searched. Microsoft could not show which steps the tool itself ran.","Microsoft","https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/"],
 ["It was running on a server used in attacks that broke into hundreds of Fortinet FortiGate firewalls in early 2026.","Team Cymru","https://www.team-cymru.com/post/tracking-cyberstrikeai-usage"],
 ["Ransom-ISAC found it on a server used by the Hyflock ransomware group, in a report of 30 December 2026. It is not proven how much of the work the AI did and how much people did.","Ransom-ISAC","https://ransom-isac.org/blog/hyflock-behind-the-mask/"]]},
{name:"PentAGI",group:"framework",level:"attack",cisa:true,what:"A team of AI agents for automated hacking tests.",did:[
 ["CISA names it among the tools in incidents it responded to. No victim is named.","Covington","https://www.insideprivacy.com/artificial-intelligence/cisa-and-fbi-issue-alerts-on-malicious-use-of-agentic-ai-frameworks/"],
 ["Italy's national response team lists it among tools used in real campaigns.","Noze","https://www.noze.it/en/insights/artex-ai-pentest-agents-attacks/"]]},
{name:"HexStrike AI",group:"framework",level:"attack",cisa:true,what:"Connects an AI assistant to more than 150 hacking tools.",did:[
 ["CISA names it among the tools in incidents it responded to. Public detail is thin, and sources disagree on how much it has been used.","Covington","https://www.insideprivacy.com/artificial-intelligence/cisa-and-fbi-issue-alerts-on-malicious-use-of-agentic-ai-frameworks/"],
 ["In 2025 Check Point saw criminals discussing it for attacks on Citrix NetScaler.","Check Point","https://blog.checkpoint.com/executive-insights/hexstrike-ai-when-llms-meet-zero-day-exploitation/"]]},
{name:"Strix",group:"framework",level:"attack",what:"An open tool that finds flaws in web apps. Many companies use it to test their own.",did:[
 ["Gambit Security reported one criminal using Strix, Cairn and Hermes together. At least 27 companies were breached to some degree, and more than 600,000 payment card records were taken from two of them.","Cloud Security Alliance","https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-intrusion-campaigns-hunting-202610/"]]},
{name:"PentestCode",group:"framework",level:"attack",what:"An open AI agent for hacking tests.",did:[
 ["Censys says a Russian-speaking attacker used it from 20 to 22 December 2026 to swap downloads on five sites, including Vimm's Lair, for malware.","Forethreat","https://forethreat.com/news/censys-pentestcode-ai-agent-download-hijacks-dec-2026/"],
 ["Group-IB links it to an attacker it calls CaravanCrawler, who targeted government, financial and telecom organisations in Uzbekistan for about 16 hours in October 2026. The agents' own records claim access to 37 systems, one of them a honeypot. Group-IB reports those records and does not confirm each break-in.","Group-IB","https://www.group-ib.com/blog/caravancrawler-ai-agents-uzbekistan/"]]},
{name:"Hermes Agent",group:"assistant",level:"attack",what:"A general AI agent that can run commands by itself. Not made for hacking.",did:[
 ["Attackers used it inside Thailand's Ministry of Finance in July 2026, running without human approval.","The Record","https://therecord.media/thailand-hackers-ai-finance-ministry"]]},
{name:"Claude Code",group:"assistant",level:"attack",what:"Anthropic's AI coding tool. Not made for hacking.",did:[
 ["Anthropic says a Chinese state-sponsored group misused it against about 30 organisations in September 2025, and a small number were breached.","Anthropic","https://www.anthropic.com/news/disrupting-AI-espionage"],
 ["A separate criminal used it in 2025 to steal data from at least 17 organisations and demand payment.","The Register","https://www.theregister.com/2025/11/13/chinese_spies_claude_attacks/"]]},
{name:"Cursor Agent",group:"assistant",level:"attack",what:"An AI coding tool, running a Claude model in this case. Not made for hacking.",did:[
 ["The Aurora ransomware group used it inside 10 organisations in April and May 2026, after it had already broken in. Most of its commands failed at first.","Paubox","https://www.paubox.com/blog/ransomware-crew-used-ai-coding-agent-against-10-victims"]]},
{name:"Grok, Claude, ChatGPT and Gemini",group:"assistant",level:"attack",what:"General AI chatbots and models. Not made for hacking.",did:[
 ["Symantec says the North Korea-linked group Cloverworm used them, with coding tools such as Cursor and GitHub Copilot, for research, code and studying victims. The campaign hit more than 1,900 crypto and financial victims. Some chat titles show the AI refusing requests.","Symantec","https://www.security.com/threat-intelligence/cloverworm-crypto-north-korea-ai"]]},
{name:"JADEPUFFER",group:"malware",level:"attack",what:"The name Sysdig gave to a ransomware attack run by an AI agent.",did:[
 ["Reported in July 2026. The agent broke in through a Langflow flaw, stole keys and encrypted 1,342 configuration items.","Infosec.ge","https://infosec.ge/blog/jadepuffer-agentic-ransomware-sysdig/"]]},
{name:"PROMPTSTEAL (LAMEHUG)",group:"malware",level:"attack",what:"Malware that asks an AI model for commands, then collects files.",did:[
 ["Google saw it in live use. The Russian group APT28 used it against Ukraine.","Google","https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools"]]},
{name:"QUIETVAULT",group:"malware",level:"attack",what:"Steals GitHub and npm keys, then uses AI tools on the victim's computer to look for more secrets.",did:[
 ["Google lists it as seen in real operations.","Google","https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools"]]},
{name:"WormGPT, FraudGPT and KawaiiGPT",group:"chatbot",level:"watch",what:"Chatbots with no safety limits, offered to criminals for scam emails and malware.",did:[
 ["They are used to write convincing scams, but reports rarely tie one to a named breach. Many are copies or simple wrappers around normal AI models.","Rapid7","https://www.rapid7.com/blog/post/tr-criminal-ai-underground-market-operationalizing-cybercrime-2026/"]]},
{name:"Villager",group:"framework",level:"watch",what:"An AI hacking tool from China, downloaded about 11,000 times by late 2025.",did:[
 ["Public reports do not prove its use in a named breach.","CloudsPress","https://www.cloudspress.com/ai-powered-villager-pen-testing-tool-reached-nearly-11000-pypi-downloads-amid-abuse-concerns/"]]},
{name:"Claude-Red",group:"framework",level:"watch",what:"A free library of 78 hacking skills that anyone can add to Claude. Made by SnailSploit, not by Anthropic, for authorised testing.",did:[
 ["It covers web, wireless, cloud and Active Directory attacks, and ways to avoid security tools. It had more than 13,000 GitHub stars on 27 December 2026.","Jonathan's Blog","https://jonathansblog.co.uk/claude-red-offensive-security-skills-for-claude"],
 ["We found no public report of its use in a real attack. Copies exist under other names, so read each skill file before loading it and test only in an isolated environment.","WPNews","https://wpnews.pro/news/claude-red-78-offensive-security-skills-for-claude-and-what-to-check-before-you"]]},
{name:"PROMPTFLUX and PROMPTLOCK",group:"malware",level:"watch",what:"Malware that uses AI to rewrite itself, and ransomware that uses AI to write its own scripts.",did:[
 ["Google lists both as experimental.","Google","https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools"]]}
]};
