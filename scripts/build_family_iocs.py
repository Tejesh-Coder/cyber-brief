#!/usr/bin/env python3
"""Collect indicators of compromise from the site's own threat reporting and keep them
in assets/family-iocs.json, grouped by malware family. Accumulates over time: existing
IOCs are kept, new ones are added with a first-seen date. No external calls, no fabrication —
it only extracts indicators already written in the site's briefs, watch feed and history.
Run from the repo root (the daily task runs it after updating the brief)."""
import json, re, os, sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def load(p, d):
    try:
        with open(os.path.join(ROOT, p), encoding="utf-8") as f: return json.load(f)
    except Exception: return d

FAM = load("assets/malware-families.json", {}).get("families", [])
BRIEFS = load("briefs.json", [])
WATCH = load("daily-source-watch.json", {})
HIST = load("intelligence-history.json", {})

# ---- IOC extraction (defanged forms handled) ----
def refang(t):
    return (t.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
             .replace("hxxp", "http").replace("hXXp", "http")
             .replace("[:]", ":").replace("[at]", "@").replace("[@]", "@"))
RE = {
 "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
 "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
 "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
 "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
 "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
 "url": re.compile(r"\bhttps?://[^\s\"'<>)\]]{4,}", re.I),
 "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I),
}
# domains that are sources/vendors, not indicators
SKIP_DOM = re.compile(r"(abuse\.ch|virustotal|bleepingcomputer|thehackernews|therecord|securityweek|"
 r"darkreading|cisa\.gov|ncsc\.|cert-|neowin|reuters|bloomberg|group-ib|checkpoint|bitdefender|"
 r"recordedfuture|flashpoint|sophos|zscaler|unit42|paloaltonetworks|microsoft|google|github|"
 r"\.gov$|\.gov\.|example\.|cyberaithreatdailynews)", re.I)
PRIV = re.compile(r"^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|25[0-5]\.)")

DEFANG = re.compile(r"\b[a-z0-9-]+(?:(?:\[\.\]|\(\.\)|\[dot\]|\.)[a-z0-9-]+)+\b", re.I)
HOSTILE = re.compile(r"\b(?:C2|C&C|command[- ]and[- ]control|(?:malicious|phishing|attacker|fake|lookalike|rogue|payload|exfiltration)[^.]{0,25}(?:domains?|sites?|hosts?|servers?)|domains? (?:named|called|is|are|was|were|such as|including))\b[^.]{0,30}$", re.I)

def extract(text):
    t = refang(text or "")
    defanged = {refang(m).lower() for m in DEFANG.findall(text or "") if re.search(r"\[\.\]|\(\.\)|\[dot\]", m)}
    out = {}
    for m in RE["cve"].findall(t): out[m.upper()] = "cve"
    rest = t
    for m in RE["sha256"].findall(rest): out[m.lower()] = "sha256"
    rest = RE["sha256"].sub(" ", rest)
    for m in RE["sha1"].findall(rest): out[m.lower()] = "sha1"
    rest = RE["sha1"].sub(" ", rest)
    for m in RE["md5"].findall(rest): out[m.lower()] = "md5"
    for m in RE["ipv4"].findall(t):
        if not PRIV.match(m): out[m] = "ipv4"
    for m in RE["url"].findall(t):
        out[m.rstrip(".,);]")] = "url"
    for m in RE["domain"].findall(t):
        d = m.lower().rstrip(".")
        if "." in d and not SKIP_DOM.search(d) and not re.match(r"^\d+\.\d+", d) \
           and not d.endswith((".exe",".dll",".sys",".js",".bin",".dat",".txt",".py",".php",".html",".json",".xml",".zip",".docx",".pdf",".lua")):
            # a name in ordinary text (asp.net, hunt.io, a script file) is not an indicator: keep it only when the
            # source wrote it defanged or calls it a hostile address right before naming it
            if d in defanged or any(HOSTILE.search(t[max(0, i.start()-60):i.start()]) for i in re.finditer(re.escape(m), t)):
                out.setdefault(d, "domain")
    return out

def records():
    for day in BRIEFS:
        d = day.get("date", "")
        items = ([{**day["lead"]}] if day.get("lead") else []) + (day.get("items") or [])
        for it in items:
            yield d, it.get("title",""), it.get("summary",""), it.get("source","Daily brief"), it.get("url",""), False
    names = {s.get("id"): s.get("name") for s in (WATCH.get("sources") or [])}
    kinds = {s.get("id"): s.get("kind") for s in (WATCH.get("sources") or [])}
    for r in (WATCH.get("records") or []):
        sid = r.get("source")
        is_x = r.get("kind") == "social" or kinds.get(sid) == "social"
        yield r.get("date",""), r.get("title",""), r.get("summary",""), names.get(sid, sid or ""), r.get("url",""), is_x
    for r in (HIST.get("records") or []):
        yield r.get("date",""), r.get("title",""), r.get("summary",""), r.get("source",""), r.get("url",""), bool(r.get("social"))

def fam_regex(f):
    terms = [f["name"]] + (f.get("aliases") or [])
    pat = "|".join(re.escape(x.lower()) for x in terms)
    return re.compile(r"(?:^|[^a-z0-9])(?:" + pat + r")(?:[^a-z0-9]|$)", re.I)

REGEX = {f["id"]: fam_regex(f) for f in FAM}

# accumulate onto the existing store
store = load("assets/family-iocs.json", {})
fams = store.get("families", {})
allb = {x["v"]: x for x in store.get("all", [])}

def add(bucket, v, typ, date, source, title, is_x=False):
    e = bucket.get(v)
    if e:
        if date and (not e.get("date") or date > e["date"]): e["last"] = date
        if is_x: e["x"] = True
        return
    e = {"v": v, "type": typ, "date": date, "source": source, "title": title[:140]}
    if is_x: e["x"] = True
    bucket[v] = e

fam_buckets = {fid: {x["v"]: x for x in fams.get(fid, {}).get("iocs", [])} for fid in REGEX}

for date, title, summary, source, url, is_x in records():
    text = f"{title} {summary}"
    iocs = extract(text)
    if not iocs: continue
    for fid, rx in REGEX.items():
        if rx.search(text):
            for v, typ in iocs.items():
                add(fam_buckets[fid], v, typ, date, source, title, is_x)
    for v, typ in iocs.items():
        add(allb, v, typ, date, source, title, is_x)

# ---- optional: enrich per-family IOCs from ThreatFox (abuse.ch), server-side only ----
# Set THREATFOX_AUTH_KEY (free from auth.abuse.ch) in the environment to enable.
TF_KEY = os.environ.get("THREATFOX_AUTH_KEY") or os.environ.get("ABUSE_CH_AUTH_KEY")
TF_TYPE = {"ip:port": "ipv4", "ip": "ipv4", "domain": "domain", "url": "url",
           "md5_hash": "md5", "sha1_hash": "sha1", "sha256_hash": "sha256"}
if TF_KEY:
    try:
        import urllib.request
        def tf(malware):
            body = json.dumps({"query": "malwareinfo", "malware": malware, "limit": 200}).encode()
            req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=body,
                headers={"Auth-Key": TF_KEY, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        for f in FAM:
            got = False
            for name in [f["name"].split(" (")[0]] + (f.get("aliases") or []):
                try:
                    res = tf(name)
                except Exception:
                    continue
                if res.get("query_status") != "ok":
                    continue
                for d in res.get("data", []):
                    v = d.get("ioc"); typ = TF_TYPE.get(d.get("ioc_type"))
                    if not v or not typ: continue
                    if typ == "ipv4" and ":" in v: v = v.split(":")[0]
                    add(fam_buckets[f["id"]], v, typ, (d.get("first_seen") or "")[:10],
                        "ThreatFox (abuse.ch)", d.get("malware_printable") or f["name"])
                    add(allb, v, typ, (d.get("first_seen") or "")[:10], "ThreatFox (abuse.ch)", f["name"])
                    got = True
                if got: break
        print("ThreatFox enrichment: done")
    except Exception as e:
        print("ThreatFox enrichment skipped:", e)

out = {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
       "note": "Indicators collected from this site's own briefs, X/Twitter watch feed and history. Extracted text only; verify before use.",
       "families": {}, "all": sorted(allb.values(), key=lambda x: x.get("date",""), reverse=True)}
by_name = {f["id"]: f["name"] for f in FAM}
for fid, b in fam_buckets.items():
    if b:
        out["families"][fid] = {"name": by_name.get(fid, fid),
                                "iocs": sorted(b.values(), key=lambda x: x.get("date",""), reverse=True)}

with open(os.path.join(ROOT, "assets/family-iocs.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
print(f"family-iocs.json: {len(out['all'])} total indicators, {len(out['families'])} families with IOCs")
