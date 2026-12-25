/* Reads text out of files loaded into the IOC lookup, entirely in the browser.
   Plain text, PDF (Mozilla pdf.js, bundled), Excel .xlsx/.xlsm, OpenDocument .ods, Word .docx,
   old Excel .xls and other binary files (printable-string extraction). Nothing is uploaded. */
(()=>{"use strict";
const ext=n=>(n.toLowerCase().match(/\.([a-z0-9]+)$/)||[])[1]||"";
const XML_ENT={amp:"&",lt:"<",gt:">",quot:'"',apos:"'"};
const unxml=s=>s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi,(m,e)=>e[0]==="#"?String.fromCodePoint(e[1]==="x"||e[1]==="X"?parseInt(e.slice(2),16):+e.slice(1)):(XML_ENT[e]??m));

/* --- minimal ZIP reader (central directory + browser DecompressionStream) --- */
async function unzip(buf,want){
 const u=new Uint8Array(buf),dv=new DataView(buf);let eocd=-1;
 for(let i=u.length-22;i>=Math.max(0,u.length-66000);i--)if(dv.getUint32(i,true)===0x06054b50){eocd=i;break}
 if(eocd<0)throw new Error("Not a valid Office file");
 const n=dv.getUint16(eocd+10,true);let p=dv.getUint32(eocd+16,true);const out={},dec=new TextDecoder();
 for(let k=0;k<n&&dv.getUint32(p,true)===0x02014b50;k++){
  const meth=dv.getUint16(p+10,true),csz=dv.getUint32(p+20,true),nl=dv.getUint16(p+28,true),el=dv.getUint16(p+30,true),cl=dv.getUint16(p+32,true),lo=dv.getUint32(p+42,true);
  const name=dec.decode(u.subarray(p+46,p+46+nl));p+=46+nl+el+cl;
  if(!want(name))continue;
  const start=lo+30+dv.getUint16(lo+26,true)+dv.getUint16(lo+28,true),data=u.subarray(start,start+csz);
  if(meth===0)out[name]=dec.decode(data);
  else if(meth===8){
   if(typeof DecompressionStream==="undefined")throw new Error("This browser can't open Office files; update it or paste the text");
   const s=new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
   out[name]=await new Response(s).text();
  }
 }
 return out;
}
const sortNum=(a,b)=>(+(a.match(/(\d+)\.xml$/)||[0,0])[1])-(+(b.match(/(\d+)\.xml$/)||[0,0])[1]);

async function xlsx(buf){
 const z=await unzip(buf,n=>n==="xl/sharedStrings.xml"||/^xl\/worksheets\/sheet\d+\.xml$/.test(n));
 const ss=[];(z["xl/sharedStrings.xml"]||"").replace(/<si>([\s\S]*?)<\/si>/g,(m,si)=>{ss.push(unxml((si.match(/<t[^>]*>([\s\S]*?)<\/t>/g)||[]).map(t=>t.replace(/<[^>]+>/g,"")).join("")))});
 const lines=[];
 for(const name of Object.keys(z).filter(n=>n.startsWith("xl/worksheets/")).sort(sortNum)){
  z[name].replace(/<row[^>]*>([\s\S]*?)<\/row>/g,(m,row)=>{const cells=[];
   row.replace(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g,(m2,attr,body="")=>{
    const t=(attr.match(/\bt="(\w+)"/)||[])[1],v=(body.match(/<v>([\s\S]*?)<\/v>/)||[])[1];
    if(t==="s"&&v!=null)cells.push(ss[+v]??"");
    else if(t==="inlineStr")cells.push(unxml((body.match(/<t[^>]*>([\s\S]*?)<\/t>/g)||[]).map(x=>x.replace(/<[^>]+>/g,"")).join("")));
    else if(v!=null)cells.push(unxml(v));
   });
   if(cells.length)lines.push(cells.join("\t"));
  });
 }
 return lines.join("\n");
}
async function ods(buf){const z=await unzip(buf,n=>n==="content.xml");return xmlText(z["content.xml"]||"",/<\/table:table-row>/g)}
async function docx(buf){const z=await unzip(buf,n=>/^word\/(document|header\d*|footer\d*)\.xml$/.test(n));return Object.values(z).map(x=>xmlText(x,/<\/w:p>/g)).join("\n")}
const xmlText=(x,rowEnd)=>unxml(x.replace(rowEnd,"\n").replace(/<\/(table:table-cell|w:tc)>/g,"\t").replace(/<[^>]+>/g,""));

/* --- printable strings from binary (.xls, .doc, .evtx, .pcap…): ASCII and UTF-16LE runs --- */
function strings(buf,min=4){
 const u=new Uint8Array(buf),out=[];let s="";
 const ok=c=>c>=32&&c<127||c===9;
 for(let i=0;i<u.length;i++){if(ok(u[i]))s+=String.fromCharCode(u[i]);else{if(s.length>=min)out.push(s);s=""}}
 if(s.length>=min)out.push(s);s="";
 for(let i=0;i+1<u.length;i+=2){if(u[i+1]===0&&ok(u[i]))s+=String.fromCharCode(u[i]);else{if(s.length>=min)out.push(s);s=""}}
 if(s.length>=min)out.push(s);s="";
 for(let i=1;i+1<u.length;i+=2){if(u[i+1]===0&&ok(u[i]))s+=String.fromCharCode(u[i]);else{if(s.length>=min)out.push(s);s=""}}
 if(s.length>=min)out.push(s);
 return out.join("\n");
}

/* --- PDF via bundled pdf.js, loaded on first use --- */
let pdfjs=null;
async function pdf(buf,progress){
 if(!pdfjs){pdfjs=await import(new URL("vendor/pdfjs/pdf.min.mjs",document.querySelector('script[src*="file-text.js"]').src).href);
  pdfjs.GlobalWorkerOptions.workerSrc=new URL("vendor/pdfjs/pdf.worker.min.mjs",document.querySelector('script[src*="file-text.js"]').src).href}
 const doc=await pdfjs.getDocument({data:new Uint8Array(buf),isEvalSupported:false,disableFontFace:true,useSystemFonts:false}).promise;
 const pages=[];
 for(let i=1;i<=doc.numPages;i++){
  const c=await (await doc.getPage(i)).getTextContent();let line="",out=[];
  for(const it of c.items){line+=it.str;if(it.hasEOL){out.push(line);line=""}else if(it.str&&!/\s$/.test(it.str))line+=" "}
  if(line)out.push(line);pages.push(out.join("\n"));progress?.(i,doc.numPages);
 }
 await doc.destroy();
 const text=pages.join("\n");
 if(text.replace(/\s/g,"").length<10&&doc.numPages)throw new Error("this PDF has no text layer (it may be a scanned image)");
 return text;
}

async function read(file,progress){
 const e=ext(file.name),head=new Uint8Array(await file.slice(0,8).arrayBuffer());
 const isZip=head[0]===0x50&&head[1]===0x4b,isPdf=head[0]===0x25&&head[1]===0x50&&head[2]===0x44&&head[3]===0x46,isOle=head[0]===0xd0&&head[1]===0xcf&&head[2]===0x11&&head[3]===0xe0;
 if(isPdf||e==="pdf")return {text:await pdf(await file.arrayBuffer(),progress),kind:"PDF"};
 if(isZip&&["xlsx","xlsm","xltx"].includes(e))return {text:await xlsx(await file.arrayBuffer()),kind:"Excel"};
 if(isZip&&e==="ods")return {text:await ods(await file.arrayBuffer()),kind:"OpenDocument sheet"};
 if(isZip&&e==="docx")return {text:await docx(await file.arrayBuffer()),kind:"Word"};
 if(isOle||e==="xls"||e==="doc")return {text:strings(await file.arrayBuffer()),kind:e==="doc"?"Word 97-2003":"Excel 97-2003"};
 const sample=new Uint8Array(await file.slice(0,4096).arrayBuffer());
 const bin=sample.some(b=>b===0)||isZip;
 if(bin)return {text:strings(await file.arrayBuffer()),kind:"binary (text strings only)"};
 return {text:await file.text(),kind:"text"};
}
window.FileText={read,ACCEPT:".txt,.log,.csv,.tsv,.json,.xml,.eml,.md,.html,.htm,.pdf,.xlsx,.xlsm,.xls,.ods,.docx,.doc,text/*,application/pdf"};
})();
