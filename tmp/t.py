import json
d=json.load(open('live-out/vendor-direct.json'))
for n,s in d['nvd'].items():
    r=[x for x in d['items'] if x.get('src')=='nvd:'+n]
    print('N',n,s.get('ok'),len(r),s.get('error',''))
    for x in r[:2]: print('   ',x['date'],x['severity'],x['exploited'],x['title'][:150],x['url'][:110])
for k in('tenable','elastic','hashicorp'): print(k,d['status'][k],[ (x['date'],x['title'][:80]) for x in d['items'] if x.get('src')==k][:2])
