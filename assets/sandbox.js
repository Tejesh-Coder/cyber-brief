/* File sandbox: static analysis in the browser. The file never leaves the device.
   Hashes, true file type, entropy, PE headers/sections/imports, Office macro and PDF script markers,
   script red flags, embedded IOCs, and links to public dynamic sandboxes by hash. */
(()=>{"use strict";
const $=id=>document.getElementById(id);
const E=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const MAX=200e6,STR_MAX=25e6;
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
const fmt=n=>n>=1e6?(n/1e6).toFixed(2)+" MB":n>=1e3?(n/1e3).toFixed(1)+" KB":n+" bytes";

/* ---------- MD5 (RFC 1321), compact ---------- */
function md5(u8){
 const K=new Uint32Array(64),S=[7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21];
 for(let i=0;i<64;i++)K[i]=Math.floor(Math.abs(Math.sin(i+1))*2**32)>>>0;
 const n=u8.length,len=((n+8>>>6)+1)<<6,m=new Uint8Array(len);m.set(u8);m[n]=0x80;
 const dv=new DataView(m.buffer);dv.setUint32(len-8,(n*8)>>>0,true);dv.setUint32(len-4,Math.floor(n/0x20000000),true);
 let a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;const M=new Uint32Array(16);
 for(let o=0;o<len;o+=64){for(let i=0;i<16;i++)M[i]=dv.getUint32(o+i*4,true);
  let A=a0,B=b0,C=c0,D=d0;
  for(let i=0;i<64;i++){let F,g;const r=i>>4;
   if(r===0){F=(B&C)|(~B&D);g=i}else if(r===1){F=(D&B)|(~D&C);g=(5*i+1)&15}else if(r===2){F=B^C^D;g=(3*i+5)&15}else{F=C^(B|~D);g=(7*i)&15}
   F=(F+A+K[i]+M[g])>>>0;A=D;D=C;C=B;const s=S[(r<<2)|(i&3)];B=(B+((F<<s)|(F>>>(32-s))))>>>0}
  a0=(a0+A)>>>0;b0=(b0+B)>>>0;c0=(c0+C)>>>0;d0=(d0+D)>>>0}
 const out=new DataView(new ArrayBuffer(16));[a0,b0,c0,d0].forEach((v,i)=>out.setUint32(i*4,v,true));return hex(out.buffer);
}
function entropy(u8,s=0,e=u8.length){if(e<=s)return 0;const c=new Uint32Array(256);for(let i=s;i<e;i++)c[u8[i]]++;let h=0;const n=e-s;for(const x of c)if(x){const p=x/n;h-=p*Math.log2(p)}return h}

/* ---------- file type by magic ---------- */
function magic(u,name){
 const b=(i,...v)=>v.every((x,k)=>u[i+k]===x),s=(i,t)=>[...t].every((ch,k)=>u[i+k]===ch.charCodeAt(0));
 const ext=(name.toLowerCase().match(/\.([a-z0-9]+)$/)||[])[1]||"";
 if(b(0,0x4d,0x5a))return ["pe","Windows executable (PE)"];
 if(b(0,0x7f,0x45,0x4c,0x46))return ["elf","Linux executable (ELF)"];
 if(b(0,0xcf,0xfa,0xed,0xfe)||b(0,0xfe,0xed,0xfa,0xcf)||b(0,0xca,0xfe,0xba,0xbe))return ["macho","macOS executable (Mach-O)"];
 if(s(0,"%PDF"))return ["pdf","PDF document"];
 if(b(0,0xd0,0xcf,0x11,0xe0,0xa1,0xb1,0x1a,0xe1))return ["ole","Office 97-2003 / OLE compound file"+(ext==="msi"?" (MSI installer)":"")];
 if(b(0,0x50,0x4b,0x03,0x04))return ["zip",{docx:"Word document (OOXML)",docm:"Word macro-enabled document",xlsx:"Excel workbook (OOXML)",xlsm:"Excel macro-enabled workbook",pptx:"PowerPoint (OOXML)",pptm:"PowerPoint macro-enabled",jar:"Java archive (JAR)",apk:"Android app (APK)"}[ext]||"ZIP archive"];
 if(b(0,0x4c,0,0,0,0x01,0x14,0x02,0))return ["lnk","Windows shortcut (LNK)"];
 if(s(0,"Rar!"))return ["rar","RAR archive"];
 if(b(0,0x37,0x7a,0xbc,0xaf,0x27,0x1c))return ["7z","7-Zip archive"];
 if(b(0,0x1f,0x8b))return ["gz","GZIP archive"];
 if(u.length>0x8006&&s(0x8001,"CD001"))return ["iso","ISO disk image"];
 if(s(0,"{\\rtf"))return ["rtf","RTF document"];
 if(b(0,0x89,0x50,0x4e,0x47)||b(0,0xff,0xd8,0xff)||s(0,"GIF8"))return ["img","Image"];
 const sample=u.subarray(0,4096);if(!sample.some(x=>x===0)){
  const SC={ps1:"PowerShell script",psm1:"PowerShell module",bat:"Batch script",cmd:"Batch script",vbs:"VBScript",vbe:"Encoded VBScript",js:"JavaScript",jse:"Encoded JScript",hta:"HTML application (HTA)",wsf:"Windows Script File",sh:"Shell script",py:"Python script",html:"HTML page",htm:"HTML page",svg:"SVG image (can carry script)",eml:"Email message",xml:"XML file"};
  return ["text",SC[ext]||"Text file"];
 }
 return ["bin","Unknown binary"];
}

/* ---------- PE parser ---------- */
const API={
 "Process injection":/^(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(Ex)?|NtUnmapViewOfSection|ZwUnmapViewOfSection|QueueUserAPC|SetThreadContext|NtCreateThreadEx|RtlCreateUserThread)$/,
 "Keylogging / screen capture":/^(SetWindowsHookEx[AW]?|GetAsyncKeyState|GetKeyState|GetForegroundWindow|BitBlt|GetClipboardData)$/,
 "Anti-debug / evasion":/^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString[AW]?|GetTickCount|NtSetInformationThread|Sleep(Ex)?)$/,
 "Download / network":/^(URLDownloadToFile[AW]?|InternetOpen(Url)?[AW]?|InternetReadFile|HttpSendRequest[AW]?|WinHttp\w+|WSAStartup|connect|socket|send|recv|gethostbyname)$/,
 "Encryption (ransomware-like)":/^(CryptEncrypt|CryptGenKey|CryptAcquireContext[AW]?|BCryptEncrypt|BCryptGenerateSymmetricKey|CryptImportKey)$/,
 "Persistence / services":/^(RegSetValueEx[AW]?|RegCreateKeyEx[AW]?|CreateService[AW]?|StartService[AW]?|ChangeServiceConfig[AW]?)$/,
 "Privilege / credential":/^(AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValue[AW]?|LsaRetrievePrivateData|CredEnumerate[AW]?|MiniDumpWriteDump|ImpersonateLoggedOnUser)$/,
 "Execution":/^(WinExec|ShellExecute(Ex)?[AW]?|CreateProcess[AW]?|CreateProcessAsUser[AW]?)$/,
 "Dynamic API loading":/^(LoadLibrary(Ex)?[AW]?|GetProcAddress|LdrLoadDll)$/
};
function pe(u){
 const dv=new DataView(u.buffer,u.byteOffset,u.byteLength),r={};
 const lfa=dv.getUint32(0x3c,true);if(lfa+24>u.length||dv.getUint32(lfa,true)!==0x4550)return null;
 const fh=lfa+4,mach=dv.getUint16(fh,true),nsec=dv.getUint16(fh+2,true),ts=dv.getUint32(fh+4,true),osz=dv.getUint16(fh+16,true),ch=dv.getUint16(fh+18,true);
 const oh=fh+20,magic=dv.getUint16(oh,true),is64=magic===0x20b;
 r.arch={0x14c:"x86 (32-bit)",0x8664:"x64",0xaa64:"ARM64",0x1c0:"ARM"}[mach]||"0x"+mach.toString(16);
 r.dll=!!(ch&0x2000);r.time=ts?new Date(ts*1000).toISOString().replace("T"," ").slice(0,19)+" UTC":"—";r.timeOdd=ts&&(ts*1000>Date.now()+864e5||ts<631152000);
 r.subsystem={1:"Native / driver",2:"Windows GUI",3:"Console",9:"Windows CE",10:"EFI"}[dv.getUint16(oh+(is64?68:68),true)]||"Other";
 const dd=oh+(is64?112:96),nrva=dv.getUint32(oh+(is64?108:92),true);
 const dir=i=>i<nrva?[dv.getUint32(dd+i*8,true),dv.getUint32(dd+i*8+4,true)]:[0,0];
 r.dotnet=dir(14)[0]>0;r.signed=dir(4)[1]>0;r.tls=dir(9)[0]>0;
 const st=oh+osz;r.sections=[];let end=0;
 for(let i=0;i<nsec&&st+i*40+40<=u.length;i++){const o=st+i*40;
  const name=String.fromCharCode(...u.subarray(o,o+8)).replace(/\0.*$/,"");
  const vs=dv.getUint32(o+8,true),va=dv.getUint32(o+12,true),rs=dv.getUint32(o+16,true),rp=dv.getUint32(o+20,true),fl=dv.getUint32(o+36,true);
  end=Math.max(end,rp+rs);
  r.sections.push({name,va,vs,rs,rp,ent:entropy(u,rp,Math.min(u.length,rp+rs)),x:!!(fl&0x20000000),w:!!(fl&0x80000000)});
 }
 r.overlay=end&&u.length>end+512?u.length-end:0;
 const off=rva=>{for(const s of r.sections)if(rva>=s.va&&rva<s.va+Math.max(s.vs,s.rs))return rva-s.va+s.rp;return -1};
 const cstr=o=>{let s="";for(let i=o;i<u.length&&u[i]&&s.length<256;i++)s+=String.fromCharCode(u[i]);return s};
 r.imports={};const[irva]=dir(1);let io=irva?off(irva):-1,guard=0;
 while(io>0&&io+20<=u.length&&guard++<512){
  const oft=dv.getUint32(io,true),nm=dv.getUint32(io+12,true),ft=dv.getUint32(io+16,true);if(!nm&&!ft)break;
  const dll=cstr(off(nm)).toLowerCase(),fns=[];let t=off(oft||ft),g2=0;
  while(t>0&&t+(is64?8:4)<=u.length&&g2++<4000){
   const lo=dv.getUint32(t,true),hi=is64?dv.getUint32(t+4,true):0;if(!lo&&!hi)break;
   const ord=is64?(hi&0x80000000):(lo&0x80000000);
   if(ord)fns.push("#"+(lo&0xffff));else{const p=off(lo);if(p>0)fns.push(cstr(p+2))}
   t+=is64?8:4}
  if(dll)r.imports[dll]=fns;io+=20}
 return r;
}

/* ---------- content checks ---------- */
const TEXT_FLAGS=[
 [/-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}/i,"PowerShell encoded command",3],
 [/FromBase64String|\[Convert\]::/i,"Base64 decoding in script",2],
 [/\b(IEX|Invoke-Expression)\b/i,"Invoke-Expression (runs code from a string)",3],
 [/DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer/i,"Downloads from the internet",3],
 [/-w(indowstyle)?\s+hid(den)?|-nop\b|-ExecutionPolicy\s+Bypass/i,"Hidden / policy-bypass PowerShell",2],
 [/certutil(\.exe)?\s+.*-(decode|urlcache)/i,"certutil used to decode or download (LOLBin)",3],
 [/\b(mshta|regsvr32|rundll32|wmic|bitsadmin|msbuild|installutil)(\.exe)?\b/i,"Living-off-the-land binary (LOLBin)",2],
 [/WScript\.Shell|Shell\.Application|ActiveXObject/i,"Windows script host object",2],
 [/\beval\s*\(|String\.fromCharCode|unescape\s*\(/i,"Obfuscated JavaScript",2],
 [/vssadmin\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled/i,"Deletes backups / shadow copies (ransomware)",4],
 [/schtasks\s+\/create|CurrentVersion\\Run/i,"Persistence (scheduled task / Run key)",2],
 [/AmsiScanBuffer|amsiInitFailed|Set-MpPreference\s+-Disable/i,"Disables AMSI or Defender",4],
 [/mimikatz|sekurlsa|lsass(\.exe)?/i,"Credential-dumping reference",4],
 [/\/bin\/(ba)?sh\s+-i|nc\s+-e|bash\s+-c\s+['"]?curl|\|\s*(ba)?sh\b/i,"Reverse shell or pipe-to-shell",3]
];
async function zipNames(buf){const u=new Uint8Array(buf),dv=new DataView(buf);let e=-1;
 for(let i=u.length-22;i>=Math.max(0,u.length-66000);i--)if(dv.getUint32(i,true)===0x06054b50){e=i;break}
 if(e<0)return[];const n=dv.getUint16(e+10,true);let p=dv.getUint32(e+16,true);const out=[],d=new TextDecoder();
 for(let k=0;k<n&&p+46<u.length&&dv.getUint32(p,true)===0x02014b50;k++){const nl=dv.getUint16(p+28,true);out.push(d.decode(u.subarray(p+46,p+46+nl)));p+=46+nl+dv.getUint16(p+30,true)+dv.getUint16(p+32,true)}return out}

function strs(u,min=5){const out=[];let s="";const lim=Math.min(u.length,STR_MAX);
 for(let i=0;i<lim;i++){const c=u[i];if(c>=32&&c<127){s+=String.fromCharCode(c)}else{if(s.length>=min)out.push(s);s=""}}
 if(s.length>=min)out.push(s);s="";
 for(let i=0;i+1<lim;i+=2){if(u[i+1]===0&&u[i]>=32&&u[i]<127)s+=String.fromCharCode(u[i]);else{if(s.length>=min)out.push(s);s=""}}
 if(s.length>=min)out.push(s);return out}

async function analyse(file){
 const buf=await file.arrayBuffer(),u=new Uint8Array(buf),R={name:file.name,size:u.length,flags:[],score:0,info:[]};
 const flag=(t,w,why)=>{R.flags.push([t,w,why||""]);R.score+=w};
 R.md5=md5(u);R.sha1=hex(await crypto.subtle.digest("SHA-1",buf));R.sha256=hex(await crypto.subtle.digest("SHA-256",buf));
 const [kind,label]=magic(u,file.name);R.kind=kind;R.type=label;R.entropy=entropy(u);
 const ext=(file.name.toLowerCase().match(/\.([a-z0-9]+)$/)||[])[1]||"";
 if(/\.(pdf|docx?|xlsx?|txt|jpg|png)\.(exe|scr|js|vbs|bat|cmd|hta|lnk|ps1)$/i.test(file.name))flag("Double file extension",3,"A classic trick to make a program look like a document.");
 if(kind==="pe"&&!["exe","dll","sys","scr","cpl","ocx","com","msi","efi",""].includes(ext))flag(`Executable disguised as .${ext}`,4,"The content is a Windows program but the name says otherwise.");
 if(["scr","pif","com","hta","jse","vbe","wsf","lnk","iso","img"].includes(ext))flag(`Risky file type (.${ext})`,2,"Often used to deliver malware by email.");
 if(kind==="pe"){const p=pe(u);R.pe=p;
  if(!p)flag("Malformed PE header",2);
  else{
   R.info.push(["Architecture",p.arch],["Kind",p.dll?"DLL (library)":"Program"],["Subsystem",p.subsystem],["Compiled",p.time],[".NET",p.dotnet?"Yes":"No"],["Authenticode signature",p.signed?"Present (not verified here)":"None"]);
   if(p.timeOdd)flag("Fake or impossible compile time",1,"The timestamp is in the future or before 1990, which is often forged.");
   if(!p.signed)flag("Not digitally signed",1);
   if(p.tls)flag("TLS callbacks",1,"Code can run before the program's main entry point, a common anti-analysis trick.");
   const packed=p.sections.filter(s=>s.ent>7.2&&s.rs>2048);if(packed.length)flag("Packed or encrypted sections",3,`High entropy in ${packed.map(s=>s.name||"?").join(", ")}.`);
   const pk=p.sections.map(s=>s.name).filter(n=>/^(UPX\d|\.aspack|\.adata|\.petite|\.themida|\.vmp\d|\.MPRESS\d|\.enigma\d)/i.test(n));if(pk.length)flag("Known packer section names",2,pk.join(", "));
   if(p.sections.some(s=>s.w&&s.x))flag("Writable and executable section",2,"Code that can rewrite itself.");
   if(p.overlay)flag("Data appended after the program (overlay)",1,`${fmt(p.overlay)} of extra data, sometimes a hidden payload.`);
   const fn=new Set(Object.values(p.imports).flat());R.apis={};
   for(const[c,rx]of Object.entries(API)){const hit=[...fn].filter(f=>rx.test(f));if(hit.length)R.apis[c]=hit}
   const w={"Process injection":4,"Keylogging / screen capture":3,"Encryption (ransomware-like)":2,"Privilege / credential":3,"Anti-debug / evasion":1,"Download / network":2,"Persistence / services":2,"Execution":1,"Dynamic API loading":0};
   for(const c in R.apis)if(w[c])flag(`Imports: ${c}`,w[c],R.apis[c].slice(0,6).join(", "));
   if(!p.dotnet&&Object.keys(p.imports).length<=2&&fn.size<12)flag("Very few imports",2,"Typical of packed malware that loads its real functions at runtime.");
  }}
 if(kind==="zip"){const n=await zipNames(buf);R.zip=n;
  if(n.some(x=>/vbaProject\.bin$/i.test(x)))flag("Contains VBA macros",5,"Macros can run code when the document is opened.");
  if(n.some(x=>/\.(exe|dll|scr|js|vbs|bat|cmd|ps1|hta|lnk|jar)$/i.test(x)))flag("Archive contains executable or script files",3,n.filter(x=>/\.(exe|dll|scr|js|vbs|bat|cmd|ps1|hta|lnk|jar)$/i.test(x)).slice(0,5).join(", "));
  if(n.some(x=>/oleObject|activeX/i.test(x)))flag("Embedded OLE or ActiveX objects",2);
  if(new TextDecoder().decode(u.subarray(0,Math.min(u.length,STR_MAX))).match(/TargetMode="External"/))flag("External template or link (remote load)",2,"The document fetches content from the internet when opened.")}
 const txt=new TextDecoder("latin1").decode(u.subarray(0,Math.min(u.length,STR_MAX)));
 if(kind==="ole"){if(/_VBA_PROJECT|VBA\x00|Attribute VB_Name/.test(txt))flag("Contains VBA macros",5);if(/AutoOpen|Document_Open|Workbook_Open|Auto_Open/i.test(txt))flag("Auto-run macro",3,"Runs as soon as the document opens.");if(/Shell|CreateObject|WScript/i.test(txt)&&/VBA/.test(txt))flag("Macro calls the shell or creates objects",2)}
 if(kind==="pdf"){const c=k=>(txt.match(new RegExp("/"+k+"\\b","g"))||[]).length;
  R.pdf={JavaScript:c("JavaScript")+c("JS"),OpenAction:c("OpenAction"),AA:c("AA"),Launch:c("Launch"),EmbeddedFile:c("EmbeddedFile"),URI:c("URI"),AcroForm:c("AcroForm"),ObjStm:c("ObjStm")};
  if(R.pdf.JavaScript)flag("PDF contains JavaScript",3);if(R.pdf.OpenAction||R.pdf.AA)flag("PDF runs an action when opened",2);if(R.pdf.Launch)flag("PDF can launch programs",4);if(R.pdf.EmbeddedFile)flag("PDF has embedded files",2);if(R.pdf.URI>20)flag("Many links in PDF",1,`${R.pdf.URI} links.`)}
 if(kind==="rtf"&&/\\objdata|\\objupdate|Equation\.3/i.test(txt))flag("RTF with embedded object (exploit pattern)",4);
 if(kind==="lnk")flag("Shortcut file",2,"LNK files are often used to run hidden PowerShell.");
 if(kind==="iso")flag("Disk image",2,"Used to bypass the 'downloaded from the internet' warning.");
 const seen=new Set();for(const[rx,t,w]of TEXT_FLAGS)if(rx.test(txt)&&!seen.has(t)){seen.add(t);flag(t,w)}
 const S=strs(u);R.strings=S.length;R.stringSample=S.filter(s=>s.length>=8).slice(0,4000);
 R.iocs=window.iocExtract?window.iocExtract(S.join("\n")).filter(x=>!(x.type==="domain"&&/\.(dll|exe|sys|pdb|txt|xml|json|ini|dat|bin|png|jpg|js)$/i.test(x.v))&&![R.md5,R.sha1,R.sha256].includes(x.v)):[];
 const pub=R.iocs.filter(x=>x.type==="url"||x.type==="ipv4").length;if(pub)flag("Embedded network indicators",Math.min(3,pub),`${pub} URL or IP address${pub>1?"es":""} inside the file.`);
 if(R.entropy>7.5&&!["zip","gz","7z","rar","img","pdf","iso"].includes(kind))flag("Whole file looks encrypted or compressed",2,`Entropy ${R.entropy.toFixed(2)} of 8.`);
 const KNOWN={"44d88612fea8a8f36de82e1278abb02f":"EICAR antivirus test file"};if(KNOWN[R.md5]){R.flags=[[KNOWN[R.md5]+" (harmless)",0,"A standard file every antivirus should detect. It does nothing."]];R.score=0;R.level=["Test file","info"];return R}
 R.level=R.score>=10?["High","bad"]:R.score>=5?["Medium","warn"]:R.score>=1?["Low","info"]:["No red flags","ok"];
 return R;
}

/* ---------- render ---------- */
const PIV=h=>[["VirusTotal",`https://www.virustotal.com/gui/file/${h}`],["Hybrid Analysis",`https://www.hybrid-analysis.com/search?query=${h}`],["ANY.RUN",`https://app.any.run/submissions/#filehash:${h}`],["Joe Sandbox",`https://www.joesandbox.com/search?q=${h}`],["Triage",`https://tria.ge/s?q=sha256:${h}`],["MalwareBazaar",`https://bazaar.abuse.ch/sample/${h}/`],["Filescan.io",`https://www.filescan.io/search-result?query=${h}`],["OTX",`https://otx.alienvault.com/indicator/file/${h}`]];
const SUBMIT=[["ANY.RUN","https://app.any.run/"],["Hybrid Analysis","https://www.hybrid-analysis.com/"],["Triage","https://tria.ge/submit/file"],["Joe Sandbox","https://www.joesandbox.com/"],["Filescan.io","https://www.filescan.io/"],["VirusTotal","https://www.virustotal.com/gui/home/upload"]];
let last=null;
function render(R){last=R;
 const a=(t,h)=>`<a href="${h}" target="_blank" rel="noopener noreferrer">${t} ↗</a>`;
 const p=R.pe;
 $("sb-out").innerHTML=`
 <div class="sb-verdict sb-${R.level[1]}"><div><span>Static risk</span><strong>${R.level[0]}</strong><small>score ${R.score}</small></div>
  <p><b>${E(R.name)}</b><br>${E(R.type)} · ${fmt(R.size)} · entropy ${R.entropy.toFixed(2)}/8 · ${R.strings.toLocaleString()} strings</p></div>
 <div class="sb-grid">
  <section><h3>Hashes</h3><dl class="sb-hash">${[["MD5",R.md5],["SHA-1",R.sha1],["SHA-256",R.sha256]].map(([k,v])=>`<dt>${k}</dt><dd><code>${v}</code><button class="btn sb-mini" data-cp="${v}" type="button">Copy</button></dd>`).join("")}</dl>
   <h3>Check this hash in public sandboxes</h3><p class="sb-links">${PIV(R.sha256).map(([t,h])=>a(t,h)).join(" ")}</p>
   <p class="sb-small">Only the hash is sent, and only when you click. If no sandbox knows it, you can upload the file yourself: ${SUBMIT.map(([t,h])=>a(t,h)).join(" ")}. Never upload confidential files to public sandboxes.</p></section>
  <section><h3>Red flags (${R.flags.length})</h3>${R.flags.length?`<ul class="sb-flags">${R.flags.sort((x,y)=>y[1]-x[1]).map(([t,w,why])=>`<li class="w${Math.min(w,4)}"><b>${E(t)}</b>${why?`<span>${E(why)}</span>`:""}</li>`).join("")}</ul>`:`<p class="sb-small">No static red flags found. That does not prove the file is safe.</p>`}</section>
 </div>
 ${p?`<details open><summary>PE details</summary><div class="sb-kv">${R.info.map(([k,v])=>`<div><span>${E(k)}</span><b>${E(v)}</b></div>`).join("")}</div>
  <table class="sb-tbl"><thead><tr><th>Section</th><th>Virtual size</th><th>Raw size</th><th>Entropy</th><th>Flags</th></tr></thead><tbody>${p.sections.map(s=>`<tr><td><code>${E(s.name||"?")}</code></td><td>${fmt(s.vs)}</td><td>${fmt(s.rs)}</td><td class="${s.ent>7.2?"sb-hot":""}">${s.ent.toFixed(2)}</td><td>${s.x?"exec ":""}${s.w?"write":""}</td></tr>`).join("")}</tbody></table>
  ${R.apis&&Object.keys(R.apis).length?`<h3>Suspicious imported functions</h3><ul class="sb-api">${Object.entries(R.apis).map(([c,f])=>`<li><b>${E(c)}</b> ${f.map(x=>`<code>${E(x)}</code>`).join(" ")}</li>`).join("")}</ul>`:""}
  <details><summary>All imports (${Object.keys(p.imports).length} DLLs)</summary><ul class="sb-api">${Object.entries(p.imports).map(([d,f])=>`<li><b>${E(d)}</b> ${f.slice(0,60).map(x=>`<code>${E(x)}</code>`).join(" ")}${f.length>60?` +${f.length-60}`:""}</li>`).join("")}</ul></details></details>`:""}
 ${R.pdf?`<details open><summary>PDF structure</summary><div class="sb-kv">${Object.entries(R.pdf).map(([k,v])=>`<div><span>/${k}</span><b class="${v&&["JavaScript","Launch","OpenAction","EmbeddedFile","AA"].includes(k)?"sb-hot":""}">${v}</b></div>`).join("")}</div></details>`:""}
 ${R.zip?`<details><summary>Files inside (${R.zip.length})</summary><ul class="sb-files">${R.zip.slice(0,300).map(n=>`<li><code>${E(n)}</code></li>`).join("")}</ul></details>`:""}
 <details ${R.iocs.length?"open":""}><summary>Indicators found inside the file (${R.iocs.length})</summary>${R.iocs.length?`<ul class="sb-files">${R.iocs.slice(0,300).map(x=>`<li><code>${E(x.v)}</code> <small>${E(x.type)}</small></li>`).join("")}</ul>`:`<p class="sb-small">No IPs, domains, URLs or emails found in the file's text.</p>`}</details>
 <details><summary>Strings (first ${Math.min(R.stringSample.length,4000)})</summary><input type="search" id="sb-sq" placeholder="Filter strings…" aria-label="Filter strings"><pre class="sb-strings" id="sb-str"></pre></details>
 <div class="sb-actions"><button class="btn primary" id="sb-send" type="button">Send ${R.iocs.length?"indicators + ":""}hashes to the IOC lookup &amp; hunt queries</button> <button class="btn" id="sb-json" type="button">Download report (JSON)</button></div>
 <p class="sb-small">Static analysis only: the file is not run. A clean result is not proof of safety, and some red flags also appear in legitimate software. For behaviour, use a dynamic sandbox above.</p>`;
 $("sb-out").hidden=false;
 const showStr=()=>{const q=($("sb-sq").value||"").toLowerCase();$("sb-str").textContent=R.stringSample.filter(s=>!q||s.toLowerCase().includes(q)).slice(0,4000).join("\n")};showStr();$("sb-sq").oninput=showStr;
 $("sb-out").querySelectorAll("[data-cp]").forEach(b=>b.onclick=()=>{navigator.clipboard?.writeText(b.dataset.cp).then(()=>{b.textContent="✓";setTimeout(()=>b.textContent="Copy",1200)})});
 $("sb-send").onclick=()=>{const t=[`# from sandbox: ${R.name}`,`MD5 ${R.md5}`,`SHA1 ${R.sha1}`,`SHA256 ${R.sha256}`,...R.iocs.map(x=>x.v)].join("\n");const ta=$("ioc-input");ta.value=(ta.value?ta.value+"\n":"")+t;ta.dispatchEvent(new Event("input"));ta.scrollIntoView({behavior:"smooth",block:"center"});$("ioc-run").click()};
 $("sb-json").onclick=()=>{const o={...R,stringSample:undefined,generated:new Date().toISOString(),tool:"cyberaithreatdailynews.news file sandbox (static)"};const a=document.createElement("a"),u=URL.createObjectURL(new Blob([JSON.stringify(o,null,2)],{type:"application/json"}));a.href=u;a.download=`sandbox-${R.sha256.slice(0,12)}.json`;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1500)};
}
async function go(file){
 if(!file)return;const st=$("sb-status");
 if(file.size>MAX){st.textContent=`${file.name} is over 200 MB.`;return}
 st.textContent=`Analysing ${file.name}…`;$("sb-out").hidden=true;
 try{const R=await analyse(file);render(R);st.textContent=`Done: ${R.flags.length} red flag${R.flags.length===1?"":"s"}.`}
 catch(e){st.textContent=`Could not analyse ${file.name}: ${e?.message||e}`}
}
function init(){const dz=$("sb-drop");if(!dz)return;
 $("sb-file").onchange=e=>{go(e.target.files[0]);e.target.value=""};
 ["dragenter","dragover"].forEach(t=>dz.addEventListener(t,e=>{e.preventDefault();dz.classList.add("on")}));
 ["dragleave","drop"].forEach(t=>dz.addEventListener(t,e=>{e.preventDefault();dz.classList.remove("on")}));
 dz.addEventListener("drop",e=>go(e.dataTransfer.files[0]));
 $("sb-eicar").onclick=()=>go(new File([["X5O!P%@AP[4\\PZX54(P^)7CC)7}$","EICAR-STAND","ARD-ANTIVIRUS-TEST-FILE!$H+H*"].join("")],"eicar.com.txt"));
}
window.Sandbox={analyse,md5};
init();
})();
