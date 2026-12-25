#!/usr/bin/env python3
"""Build assets/threat-domains.json: a sampled set of currently-listed malicious domains
(phishing + malware) from the free, GitHub-hosted blocklistproject feeds, for the IOC Lookup
and Collected IOCs pages. No API keys, no fabrication. Reservoir-sampled so the whole feed
isn't held in memory. Run from the repo root; the daily task runs it and commits the output."""
import json, os, re, random, urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEEDS = [
    ("phishing", "https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/phishing-nl.txt", 250),
    ("malware",  "https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/malware-nl.txt", 200),
]
DOM = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
BENIGN = re.compile(r"(^|\.)(localhost|example\.(com|org|net)|invalid|local)$", re.I)

def reservoir(url, cat, n):
    """Stream the feed and keep a uniform random sample of n valid domains."""
    req = urllib.request.Request(url, headers={"User-Agent": "cyberaithreatdailynews/1.0"})
    out, seen, i = [], 0, 0
    rnd = random.Random(1234 + len(cat))
    with urllib.request.urlopen(req, timeout=90) as r:
        for raw in r:
            ln = raw.decode("utf-8", "ignore").strip().lower()
            if not ln or ln.startswith("#"):
                continue
            # alt-version files are plain domains; guard against hosts-format just in case
            ln = ln.split()[-1] if " " in ln else ln
            if not DOM.match(ln) or BENIGN.search(ln):
                continue
            i += 1
            if len(out) < n:
                out.append(ln)
            else:
                j = rnd.randint(0, i - 1)
                if j < n:
                    out[j] = ln
    return out

def main():
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    items, seen = [], set()
    for cat, url, n in FEEDS:
        try:
            doms = reservoir(url, cat, n)
        except Exception as e:
            print("skip %s: %s" % (cat, e)); continue
        src = "blocklistproject %s" % cat
        ref = "https://github.com/blocklistproject/Lists"
        for d in doms:
            if d in seen:
                continue
            seen.add(d)
            items.append({"v": d, "type": "domain", "cat": cat, "source": src, "url": ref, "date": today})
    if not items:
        print("no domains collected; leaving file unchanged"); return
    out = {"updated": today,
           "note": "A sample of currently-listed malicious domains from the blocklistproject phishing and malware blocklists. Inclusion means the domain is on an active blocklist; always verify before action.",
           "sources": ["blocklistproject (github.com/blocklistproject/Lists)"],
           "count": len(items), "items": items}
    with open(os.path.join(ROOT, "assets/threat-domains.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    print("threat-domains.json: %d domains (%s)" % (len(items), ", ".join(sorted({i['cat'] for i in items}))))

if __name__ == "__main__":
    main()
