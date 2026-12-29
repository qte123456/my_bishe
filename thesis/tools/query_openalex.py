import os, json, ssl, sys, time, urllib.parse, urllib.request
CTX = ssl._create_unverified_context()
PROXY = {'http': os.environ.get('HTTP_PROXY'), 'https': os.environ.get('HTTPS_PROXY')}
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler(PROXY), urllib.request.HTTPSHandler(context=CTX))
def q(title):
    url = 'https://api.openalex.org/works?' + urllib.parse.urlencode({'search': title, 'per-page': 3, 'mailto':'test@example.com'})
    with OPENER.open(url, timeout=40) as f:
        d = json.load(f)
    out=[]
    for w in d.get('results',[]):
        auths=[a['author']['display_name'] for a in w.get('authorships',[])]
        loc=(w.get('primary_location') or {}).get('source') or {}
        out.append({
            'title': w.get('title'),
            'year': w.get('publication_year'),
            'venue': loc.get('display_name'),
            'type': w.get('type'),
            'doi': w.get('doi'),
            'authors': auths[:12],
            'n_auth': len(auths),
            'cited': w.get('cited_by_count'),
            'ids': {'arxiv': (w.get('ids') or {}).get('arxiv')},
        })
    return out
if __name__=='__main__':
    titles=[l.strip() for l in open(sys.argv[1],encoding='utf-8') if l.strip()]
    res={}
    for t in titles:
        try:
            res[t]=q(t)
        except Exception as e:
            res[t]=[{'error':str(e)}]
        time.sleep(0.25)
    json.dump(res, open(sys.argv[2],'w',encoding='utf-8'), ensure_ascii=False, indent=1)
    print('queried', len(titles))
