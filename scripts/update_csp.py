"""Re-hash inline <script> blocks into each page's Content-Security-Policy.
Run after editing any inline script: python3 scripts/update_csp.py"""
import re,hashlib,base64,glob
for f in glob.glob('*.html'):
    s=open(f).read()
    hs=" ".join("'sha256-"+base64.b64encode(hashlib.sha256(m.encode()).digest()).decode()+"'" for m in re.findall(r'<script>(.*?)</script>',s,re.S))
    s=re.sub(r"(script-src 'self')[^;]*;",lambda m:m.group(1)+(" "+hs if hs else "")+";",s,1)
    open(f,'w').write(s)
