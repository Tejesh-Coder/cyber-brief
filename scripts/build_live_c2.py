#!/usr/bin/env python3
"""Build assets/globe-live.json: the most-reported malicious IPs, geolocated to country,
for the 3D globe's live threat-IP layer. Sources are GitHub-hosted and free:
  - IPsum (stamparm/ipsum): aggregated malicious IPs with a confidence score.
  - dbip IP-to-country (sapics/ip-location-db): maps each IP to a country.
No API keys, no fabrication. Run from the repo root; the daily task runs it and commits the output."""
import json, os, urllib.request, ipaddress, bisect, random
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IPSUM = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
DBIP  = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv"
MIN_SCORE = 5      # how many blocklists must agree
CAP = 1000          # points to plot

# ISO2 -> [lon, lat] approximate country centroid / capital
CC = {
"US":[-98,39],"RU":[100,61],"CN":[104,35],"DE":[10,51],"NL":[5.3,52],"FR":[2.3,46],"GB":[-1.5,53],"BR":[-52,-10],
"IN":[79,22],"JP":[138,36],"KR":[128,36],"SG":[104,1.3],"HK":[114,22],"TW":[121,24],"VN":[106,16],"ID":[113,-2],
"CA":[-106,56],"MX":[-102,23],"AR":[-64,-34],"CL":[-71,-30],"CO":[-74,4],"UA":[32,49],"PL":[19,52],"RO":[25,46],
"BG":[25,43],"CZ":[15,50],"IT":[12,42],"ES":[-4,40],"PT":[-8,39.5],"CH":[8,47],"AT":[14,47],"BE":[4.5,50.5],
"SE":[15,62],"NO":[9,61],"FI":[26,64],"DK":[10,56],"IE":[-8,53],"TR":[35,39],"IR":[53,32],"IQ":[44,33],
"SA":[45,24],"AE":[54,24],"QA":[51,25],"KW":[47.5,29.5],"BH":[50.5,26],"OM":[57,21],"IL":[35,31],"JO":[36,31],
"LB":[36,34],"EG":[30,27],"ZA":[24,-29],"NG":[8,10],"KE":[38,0],"MA":[-6,32],"DZ":[3,28],"TN":[9,34],
"ET":[40,9],"UG":[32,1],"GH":[-1,8],"TZ":[35,-6],"AU":[134,-25],"NZ":[172,-41],"TH":[101,15],"MY":[112,2.5],
"PH":[122,12],"PK":[70,30],"BD":[90,24],"LK":[81,7],"KZ":[67,48],"UZ":[64,41],"AZ":[47.5,40],"GE":[43,42],
"AM":[45,40],"BY":[28,53],"LT":[24,55],"LV":[25,57],"EE":[26,59],"SK":[19.5,48.7],"HU":[20,47],"HR":[15.5,45],
"RS":[21,44],"SI":[15,46],"GR":[22,39],"MD":[28.5,47],"MK":[21.7,41.6],"AL":[20,41],"BA":[18,44],"CY":[33,35],
"MT":[14.4,35.9],"LU":[6.1,49.8],"IS":[-19,65],"CR":[-84,10],"PA":[-80,9],"PE":[-75,-10],"VE":[-66,7],"EC":[-78,-1.5],
"UY":[-56,-33],"PY":[-58,-23],"BO":[-64,-17],"DO":[-70.7,19],"GT":[-90.5,15.5],"HN":[-86.5,15],"SV":[-89,13.8],
"NI":[-85,13],"CU":[-79,22],"JM":[-77.3,18.1],"TT":[-61.3,10.7],"SD":[30,15],"LY":[17,27],"AO":[18,-12],
"MZ":[35,-18],"ZM":[28,-13],"ZW":[29,-19],"CM":[12,6],"CI":[-5.5,7.5],"SN":[-14.5,14.5],"MM":[96,21],"KH":[105,12.5],
"LA":[103,18],"NP":[84,28],"AF":[66,33],"SY":[38,35],"YE":[48,15.5],"MN":[103,46],"MO":[113.5,22.2],"BN":[114.7,4.5],
"MV":[73,3.2],"FJ":[178,-18],"PG":[144,-6],"GA":[11.6,-0.8],"CD":[23,-2.9],"CG":[15,-1],"RW":[30,-2],"MW":[34,-13.3],
"BW":[24,-22],"NA":[17,-22],"MG":[47,-19],"MU":[57.5,-20.3]
}

def getbytes(url):
    req = urllib.request.Request(url, headers={"User-Agent":"cyberaithreatdailynews/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()

def main():
    # malicious IPs with score
    ipsum = getbytes(IPSUM).decode("utf-8","ignore")
    ips = []
    for ln in ipsum.splitlines():
        if ln.startswith("#") or not ln.strip():
            continue
        parts = ln.split()
        if len(parts) < 2:
            continue
        try:
            score = int(parts[1])
        except ValueError:
            continue
        if score >= MIN_SCORE:
            ips.append((parts[0], score))
    ips.sort(key=lambda x: -x[1])
    ips = ips[:CAP*2]  # keep extra; some won't geolocate

    # IP -> country ranges (integer bounds via dotted parse)
    starts, ends, ccs = [], [], []
    for ln in getbytes(DBIP).decode("utf-8","ignore").splitlines():
        p = ln.split(",")
        if len(p) != 3 or ":" in p[0]:
            continue
        try:
            s = int(ipaddress.IPv4Address(p[0])); e = int(ipaddress.IPv4Address(p[1]))
        except Exception:
            continue
        starts.append(s); ends.append(e); ccs.append(p[2].strip().upper())
    order = sorted(range(len(starts)), key=lambda i: starts[i])
    starts = [starts[i] for i in order]; ends = [ends[i] for i in order]; ccs = [ccs[i] for i in order]

    def country(ip):
        try: n = int(ipaddress.IPv4Address(ip))
        except Exception: return None
        i = bisect.bisect_right(starts, n) - 1
        if 0 <= i < len(starts) and starts[i] <= n <= ends[i]:
            return ccs[i]
        return None

    pts, seen_cc = [], {}
    rnd = random.Random(42)
    for ip, score in ips:
        cc = country(ip)
        if not cc or cc not in CC:
            continue
        base = CC[cc]
        # spread multiple IPs in one country so they don't stack
        k = seen_cc.get(cc, 0); seen_cc[cc] = k + 1
        jx = rnd.uniform(-2.2, 2.2); jy = rnd.uniform(-1.8, 1.8)
        pts.append({"ip": ip, "score": score, "cc": cc,
                    "lon": round(base[0] + jx, 2), "lat": round(base[1] + jy, 2)})
        if len(pts) >= CAP:
            break

    out = {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
           "note": "Most-reported malicious IPs (IPsum aggregated blocklists, score >= %d), geolocated to country (dbip). Positions are country-level approximations, not exact host locations." % MIN_SCORE,
           "sources": ["IPsum (github.com/stamparm/ipsum)", "dbip IP-to-country (github.com/sapics/ip-location-db)"],
           "count": len(pts), "points": pts}
    with open(os.path.join(ROOT, "assets/globe-live.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    print("globe-live.json: %d malicious IPs across %d countries" % (len(pts), len(seen_cc)))

if __name__ == "__main__":
    main()
