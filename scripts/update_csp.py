"""Re-hash inline <script> blocks into each page's Content-Security-Policy,
keeping every other allowed source. Run after editing an inline script:
python3 scripts/update_csp.py"""
import re,hashlib,base64,glob
for f in glob.glob('*.html'):
    s=open(f).read()
    hs=["'sha256-"+base64.b64encode(hashlib.sha256(m.encode()).digest()).decode()+"'" for m in re.findall(r'<script>(.*?)</script>',s,re.S)]
    def fix(m):
        parts=[p for p in m.group(1).split() if not p.startswith("'sha256-")]
        return " ".join(parts[:2]+hs+parts[2:])
    s=re.sub(r"(script-src 'self'[^;\"]*)",fix,s,count=1)
    open(f,'w').write(s)
