import os, json, ssl, sys, time, urllib.parse, urllib.request
CTX=ssl._create_unverified_context()
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({'http':os.environ.get('HTTP_PROXY'),'https':os.environ.get('HTTPS_PROXY')}), urllib.request.HTTPSHandler(context=CTX))
def get(title):
    url='https://api.openalex.org/works?'+urllib.parse.urlencode({'search':title,'per-page':1,'mailto':'test@example.com'})
    with OPENER.open(url,timeout=40) as f: d=json.load(f)
    if not d['results']: return None
    w=d['results'][0]
    return {'title':w.get('title'),'year':w.get('publication_year'),'doi':w.get('doi'),
            'venue':((w.get('primary_location') or {}).get('source') or {}).get('display_name'),
            'type':w.get('type'),'authors':[a['author']['display_name'] for a in w.get('authorships',[])],
            'biblio':w.get('biblio'),'ids':w.get('ids')}
titles=[l.strip() for l in open(sys.argv[1],encoding='utf-8') if l.strip()]
out={}
for t in titles:
    try: out[t]=get(t)
    except Exception as e: out[t]={'error':str(e)}
    time.sleep(0.2)
json.dump(out,open(sys.argv[2],'w',encoding='utf-8'),ensure_ascii=False,indent=1)
print('ok',len(out))
