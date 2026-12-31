#!/usr/bin/env python3
"""Build the pages search engines, feed readers and link previews need, from briefs.json:
briefs/YYYY-MM-DD.html (one readable page per brief), briefs/index.html, sitemap.xml, feed.xml,
and assets/share/YYYY-MM-DD.png (link preview picture, when Pillow is installed).
Pages of older briefs are kept when they leave briefs.json. Run from the repo root after changing briefs.json."""
import datetime as dt, glob, html, json, os, re, sys
from email.utils import format_datetime
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); SITE="https://cyberaithreatdailynews.news"; NAME="Cyber AI Threat Daily News"
E=lambda x:html.escape(str(x or ""),quote=True); safe=lambda u:u if re.match(r"https://[^\s\"'<>]+$",u or "") else ""
CAT={"exploited":"Exploited now","breach":"Breaches and incidents","ai":"AI security","research":"Threat research","policy":"Policy and regulation"}
ST={"zero-day":"Exploited, zero-day","exploited":"Exploited","suspected":"Exploitation suspected","poc":"Public exploit","not-exploited":"No known exploitation"}
CONF={"confirmed":["Confirmed","The vendor, an official agency or the affected organisation published this, and we opened that page."],"reported":["Reported","A reputable outlet or researcher says this. We have not confirmed it on the primary source."],"unconfirmed":["Unconfirmed","A claim or early signal. Do not act on it alone."]}
def conf(x):
    c=CONF.get(x.get("conf")); return f'<a class="cf {x["conf"]}" href="/about.html#confidence" title="{E(c[1])}">{c[0]}</a>' if c else ""
long=lambda d:(lambda x:f"{x.day} {x:%B %Y}")(dt.date.fromisoformat(d))
def cut(s,n):
    s=re.sub(r"\s+"," ",str(s or "")).strip(); return s if len(s)<=n else s[:n-1].rsplit(" ",1)[0]+"…"
def write(p,s):
    p=os.path.join(ROOT,p); os.makedirs(os.path.dirname(p),exist_ok=True)
    if os.path.exists(p) and open(p,encoding="utf-8").read()==s: return 0
    open(p,"w",encoding="utf-8").write(s); return 1
CSP=("default-src 'self'; script-src 'self' https://pagead2.googlesyndication.com https://*.googlesyndication.com https://*.doubleclick.net https://*.google.com https://*.googleadservices.com https://*.adtrafficquality.google https://fundingchoicesmessages.google.com https://gc.zgo.at; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self' https://pagead2.googlesyndication.com https://*.googlesyndication.com https://*.doubleclick.net https://*.google.com https://*.googleadservices.com https://*.adtrafficquality.google https://fundingchoicesmessages.google.com https://tej890.goatcounter.com; frame-src https://*.googlesyndication.com https://*.doubleclick.net https://*.google.com https://*.adtrafficquality.google; object-src 'none'; base-uri 'self'; form-action 'self' https://app.kit.com")
def shell(title,desc,path,body,img,ld=None,kind="website"):
    ld=f'<script type="application/ld+json">{json.dumps(ld,ensure_ascii=False).replace("<",chr(92)+"u003c")}</script>\n' if ld else ""
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="strict-origin-when-cross-origin"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(title)}</title>
<meta name="description" content="{E(desc)}">
<link rel="canonical" href="{SITE}/{path}">
<meta property="og:site_name" content="{NAME}"><meta property="og:type" content="{kind}"><meta property="og:title" content="{E(title)}"><meta property="og:description" content="{E(desc)}"><meta property="og:url" content="{SITE}/{path}"><meta property="og:image" content="{SITE}/{img}"><meta name="twitter:card" content="summary_large_image">
<link rel="alternate" type="application/rss+xml" title="{NAME}" href="/feed.xml">
<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png"><link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Hanken+Grotesk:wght@400;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/assets/brief-page.css?v=6">
<link rel="stylesheet" href="/assets/sky.css?v=1"><script src="/assets/sky.js?v=1" defer></script><script src="/assets/newsletter.js?v=1" defer></script>
<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-3314489662761635" crossorigin="anonymous"></script>
<script data-goatcounter="https://tej890.goatcounter.com/count" async src="https://gc.zgo.at/count.js"></script>
{ld}</head><body>
<header><div class="w"><a class="brand" href="/"><img src="/icon-64.png" width="40" height="40" alt=""><b>{NAME}</b></a><nav aria-label="Site"><a href="/">Today</a><a href="/dashboard.html">Dashboard</a><a href="/briefs/">All briefs</a><a href="/vendor-attacks.html">Vendor attacks</a><a href="/collected-iocs.html">IOCs</a><a href="/feed.xml">RSS</a></nav></div></header>
<main class="w">{body}</main>
<footer><div class="w"><p>Summaries are written with the help of AI from the linked public sources and published automatically. Read the original source before you act.</p><nav aria-label="About"><a href="/about.html">About</a><a href="/privacy.html">Privacy</a><a href="/contact.html">Contact and corrections</a><a href="https://www.linkedin.com/company/145659145/" rel="noopener">LinkedIn</a></nav></div></footer>
</body></html>
'''
def src(x): return f'<p class="s"><a href="{E(safe(x.get("url")))}" rel="noopener">Source: {E(x.get("source") or "read more")}</a></p>' if safe(x.get("url")) else ""
def brief(b,prev,nxt,img):
    d=b["date"]; L=b.get("lead") or {}; items=b.get("items") or []; o=[f'<p class="k"><time datetime="{d}">{long(d)}</time>{" · "+E(L["kicker"]) if L.get("kicker") else ""}</p><h1>{E(L.get("title"))}</h1>{f"<p>{conf(L)}</p>" if conf(L) else ""}<p class="lead">{E(L.get("summary"))}</p>']
    if L.get("why"): o.append(f'<p><b>Why it matters:</b> {E(L["why"])}</p>')
    if L.get("action"): o.append(f'<p class="act"><b>What to do:</b> {E(L["action"])}</p>')
    o.append(src(L))
    if b.get("patch"): o.append('<section><h2>Patch first</h2><div class="t"><table><thead><tr><th>Product</th><th>CVE</th><th>Status</th><th>Fix</th></tr></thead><tbody>'+"".join(f'<tr><td>{E(p.get("product"))}</td><td>{E(p.get("cve"))}</td><td>{E(p.get("status"))}</td><td>{E(p.get("fix"))}</td></tr>' for p in b["patch"])+'</tbody></table></div></section>')
    for c in [*CAT,*sorted({i.get("cat") or "" for i in items}-set(CAT))]:
        g=[i for i in items if (i.get("cat") or "")==c]
        if g: o.append(f'<section><h2>{E(CAT.get(c,"More stories"))}</h2>'+"".join(f'<article>{conf(i)}<h3>{E(i.get("title"))}</h3><p>{E(i.get("summary"))}</p>'+(f'<p class="act"><b>What to do:</b> {E(i["action"])}</p>' if i.get("action") else "")+src(i)+'</article>' for i in g)+'</section>')
    V=b.get("vulns") or []
    if V: o.append(f'<section><h2>Vulnerabilities tracked ({len(V)})</h2><div class="t"><table><thead><tr><th>CVE</th><th>Product</th><th>Flaw</th><th>Status</th><th>Fix</th></tr></thead><tbody>'+"".join('<tr><td>'+(f'<a href="{E(safe(v.get("url")))}" rel="noopener">{E(v.get("cve"))}</a>' if safe(v.get("url")) else E(v.get("cve")))+f'</td><td>{E(v.get("product"))}</td><td>{E(v.get("flaw"))}</td><td>{E(ST.get(v.get("status"),v.get("status")))}{"<br>"+E(v["kev"]) if v.get("kev") else ""}{"<br>"+conf(v) if conf(v) else ""}</td><td>{E(v.get("fix"))}</td></tr>' for v in V)+'</tbody></table></div></section>')
    if b.get("note"): o.append(f'<section><h2>Editor\'s note</h2><p>{E(b["note"])}</p></section>')
    o.append('<section class="nl"><h2>Get the next brief</h2><p><a href="https://www.linkedin.com/company/145659145/" rel="noopener">Follow on LinkedIn</a> or <a href="/feed.xml">subscribe by RSS</a>.</p></section><section class="nl" data-newsletter hidden aria-label="Email newsletter"></section>')
    o.append('<nav class="pn" aria-label="Other briefs">'+(f'<a href="/briefs/{prev}.html">← {long(prev)}</a>' if prev else "<span></span>")+(f'<a href="/briefs/{nxt}.html">{long(nxt)} →</a>' if nxt else '<a href="/briefs/">All briefs</a>')+'</nav>')
    t=cut(L.get("title"),95); desc=cut(L.get("summary"),155); path=f"briefs/{d}.html"
    ld={"@context":"https://schema.org","@type":"NewsArticle","headline":cut(L.get("title"),108),"description":desc,"datePublished":d,"image":[f"{SITE}/{img}"],"mainEntityOfPage":f"{SITE}/{path}","author":{"@type":"Organization","name":NAME,"url":SITE+"/about.html"},"publisher":{"@type":"Organization","name":NAME,"logo":{"@type":"ImageObject","url":SITE+"/icon-512.png"}}}
    return shell(f"{t} | {long(d)}",desc,path,"".join(o),img,ld,"article")
def picture(b):
    p=f"assets/share/{b['date']}.png"; full=os.path.join(ROOT,p); stamp=full[:-4]+".txt"; title=cut((b.get("lead") or {}).get("title"),120)
    try: from PIL import Image,ImageDraw,ImageFont,PngImagePlugin
    except Exception: return p if os.path.exists(full) else "assets/share/site.png"
    if os.path.exists(full):
        with Image.open(full) as im:
            if im.info.get("title")==title: return p
    card(full,title,long(b["date"])); return p
def card(full,title,small):
    from PIL import Image,ImageDraw,ImageFont,PngImagePlugin
    def font(size,bold):
        for f in glob.glob("/usr/share/fonts/**/"+("Inter-Bold.otf" if bold else "Inter-Regular.otf"),recursive=True)+glob.glob("/usr/share/fonts/**/"+("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"),recursive=True): return ImageFont.truetype(f,size)
        return ImageFont.load_default(size)
    im=Image.new("RGB",(1200,630),"#0E1320"); g=ImageDraw.Draw(im); g.rectangle((0,0,1200,10),fill="#3EE0C8")
    logo=Image.open(os.path.join(ROOT,"icon-512.png")).convert("RGBA").resize((84,84)); im.paste(logo,(72,64),logo)
    g.text((176,72),NAME,font=font(34,True),fill="#EEF3F7"); g.text((176,114),small,font=font(28,False),fill="#9FB0C6")
    for size in(68,60,52,46):
        f=font(size,True); lines=[];cur=""
        for w in title.split():
            if g.textlength((cur+" "+w).strip(),font=f)>1050: lines.append(cur);cur=w
            else: cur=(cur+" "+w).strip()
        lines.append(cur)
        if len(lines)*size*1.18<=330: break
    y=215
    for l in lines: g.text((72,y),l,font=f,fill="#EEF3F7"); y+=int(size*1.18)
    g.text((72,560),"cyberaithreatdailynews.news",font=font(28,True),fill="#3EE0C8")
    os.makedirs(os.path.dirname(full),exist_ok=True); meta=PngImagePlugin.PngInfo(); meta.add_itxt("title",title)
    im.quantize(64).save(full,pnginfo=meta,optimize=True)
def main():
    B=[b for b in json.load(open(os.path.join(ROOT,"briefs.json"),encoding="utf-8")) if re.fullmatch(r"\d{4}-\d{2}-\d{2}",b.get("date","")) and (b.get("lead") or {}).get("title")]
    os.makedirs(os.path.join(ROOT,"briefs"),exist_ok=True); site=os.path.join(ROOT,"assets/share/site.png")
    if not os.path.exists(site):
        try: card(site,"Daily cyber threat intelligence for defenders","Exploited flaws, breaches, AI security and IOCs")
        except Exception as e: print("no site picture:",e)
    known={os.path.basename(f)[:-5] for f in glob.glob(os.path.join(ROOT,"briefs/20*.html"))}|{b["date"] for b in B}; days=sorted(known); n=0
    for b in B:
        i=days.index(b["date"]); n+=write(f"briefs/{b['date']}.html",brief(b,days[i-1] if i else "",days[i+1] if i+1<len(days) else "",picture(b)))
    titles={b["date"]:b["lead"]["title"] for b in B}
    for d in days:
        if d not in titles:
            m=re.search(r"<h1>(.*?)</h1>",open(os.path.join(ROOT,f"briefs/{d}.html"),encoding="utf-8").read(),re.S); titles[d]=html.unescape(m.group(1)) if m else "Daily brief"
    li="".join(f'<li><time datetime="{d}">{long(d)}</time><a href="/briefs/{d}.html">{E(titles[d])}</a></li>' for d in reversed(days))
    write("briefs/index.html",shell(f"All daily cyber threat briefs | {NAME}","Every daily cybersecurity brief: exploited vulnerabilities, breaches, AI security and what to patch first.","briefs/",f'<h1>All daily briefs</h1><p class="lead">One brief a day: the main threat, what to patch first and the stories behind it. <a href="/feed.xml">Follow by RSS</a>.</p><ul class="all">{li}</ul>',"assets/share/site.png"))
    P=[("",days[-1]),("briefs/",days[-1])]+[(f,days[-1]) for f in("dashboard.html","vendor-attacks.html","collected-iocs.html","ioc-lookup.html","openvas.html","trending-malware.html","threat-actors.html","regional-threats.html","globe.html","osint-intelligence.html","detection-engineering.html","ai-models.html","ai-discovered.html","artex.html","ai-incidents.html","threat-hunting.html","intelligence-center.html")]+[(f,"") for f in("sources.html","about.html","contact.html","privacy.html")]+[(f"briefs/{d}.html",d) for d in reversed(days)]
    write("sitemap.xml",'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+"".join(f"<url><loc>{SITE}/{p}</loc>{f'<lastmod>{d}</lastmod>' if d else ''}</url>\n" for p,d in P if not p.endswith(".html") or os.path.exists(os.path.join(ROOT,p)))+"</urlset>\n")
    rfc=lambda d:format_datetime(dt.datetime.fromisoformat(d+"T00:30:00+03:00"))
    it="".join(f"<item><title>{E(b['lead']['title'])}</title><link>{SITE}/briefs/{b['date']}.html</link><guid>{SITE}/briefs/{b['date']}.html</guid><pubDate>{rfc(b['date'])}</pubDate><description>{E(cut(b['lead'].get('summary'),500))}</description></item>\n" for b in sorted(B,key=lambda b:b["date"],reverse=True)[:30])
    write("feed.xml",f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{NAME}</title><link>{SITE}/</link><atom:link href="{SITE}/feed.xml" rel="self" type="application/rss+xml"/><description>One cybersecurity brief a day: exploited vulnerabilities, breaches, AI security and what to patch first.</description><language>en</language><lastBuildDate>{rfc(days[-1])}</lastBuildDate>\n{it}</channel></rss>\n')
    print(len(days),"brief pages,",n,"written or changed; sitemap and feed updated")
if __name__=="__main__": main()
