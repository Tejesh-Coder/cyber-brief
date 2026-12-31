#!/usr/bin/env python3
"""Low-volume GET checks against the owner's public site. No crawling or intrusion."""
import os, time, urllib.request, urllib.error
BASE="https://cyberaithreatdailynews.news"
checks={"/":"Cyber AI Threat Daily News","/intelligence-center.html":"Intelligence Center","/dashboard.html":"Threat dashboard","/detection-engineering.html":"SIEM detection query library","/robots.txt":"Sitemap:","/sitemap.xml":"intelligence-center.html"}
lines=["## Public website smoke test","These checks measure response status, received HTML markers and request duration, not Core Web Vitals or security assurance. A deployment may still be propagating."]
for path,marker in checks.items():
    start=time.monotonic()
    try:
        req=urllib.request.Request(BASE+path,headers={"User-Agent":"Cyber AI Threat Daily News owner quality monitor/1.0"})
        with urllib.request.urlopen(req,timeout=12) as res:
            body=res.read(2_000_000).decode("utf-8","replace")
            elapsed=time.monotonic()-start
            lines.append(f"- {path}: HTTP {res.status}, {elapsed:.2f}s, expected marker {'present' if marker in body else 'missing (verify deployment)'}.")
            if path=="/":
                for name in ["Content-Security-Policy","Strict-Transport-Security","X-Content-Type-Options","Referrer-Policy"]:
                    lines.append(f"  - {name} response header: {'present' if res.headers.get(name) else 'not observed'}")
    except (OSError,urllib.error.URLError) as exc:
        lines.append(f"- {path}: unavailable from runner ({type(exc).__name__}: {exc}); not proof of site outage.")
report="\n".join(lines)+"\n"
print(report)
if os.getenv("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as f:f.write(report)
