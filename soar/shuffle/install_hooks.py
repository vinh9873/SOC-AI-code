import http.cookiejar,json,os,pathlib,urllib.error,urllib.request,uuid

env={}
for line in pathlib.Path('/opt/soc-ai/.env').read_text().splitlines():
    if '=' in line and not line.lstrip().startswith('#'):
        k,v=line.split('=',1);env[k]=v.strip().strip('"').strip("'")
root='http://127.0.0.1:5001/api/v1'
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def api(method,path,body=None):
    req=urllib.request.Request(root+path,data=json.dumps(body).encode() if body is not None else None,headers={'Content-Type':'application/json'},method=method)
    with opener.open(req,timeout=20) as r:return r.status,json.load(r)
assert api('POST','/login',{'username':env['SHUFFLE_DEFAULT_USERNAME'],'password':env['SHUFFLE_DEFAULT_PASSWORD']})[1]['success']
_,workflows=api('GET','/workflows')
if isinstance(workflows,dict):workflows=workflows.get('data',[])
mapping={x.get('name'):x for x in workflows}
state=pathlib.Path('/opt/soc-ai/state/workflow-hooks.json')
saved=json.loads(state.read_text()) if state.exists() else {}
for label,name in (('triage','SOC WF-01 - Triage and TheHive case'),('critical','SOC WF-05 - Critical Gmail and case')):
    if label in saved:
        print(label+'_existing_id='+saved[label])
        continue
    workflow=mapping[name]
    _,detail=api('GET','/workflows/'+workflow['id'])
    start=detail.get('start') or workflow.get('start')
    if not start:raise RuntimeError('workflow start missing')
    hook_id=str(uuid.uuid4())
    body={'name':'SOC '+label,'type':'webhook','id':hook_id,'workflow':workflow['id'],
          'start':start,'environment':'Shuffle','auth':'X-SOC-Webhook-Key: '+env['SOC_WORKFLOW_KEY']}
    try:
        status,result=api('POST','/hooks',body)
        print(label+'_create_http='+str(status))
        print(label+'_create_success='+str(result.get('success')))
        if not result.get('success'):print(label+'_reason='+str(result.get('reason'))[:140])
        assert result.get('success')
    except urllib.error.HTTPError as error:
        print(label+'_create_http='+str(error.code))
        print(label+'_create_error='+error.read().decode(errors='replace')[:150])
        raise
    saved[label]=hook_id
    state.write_text(json.dumps(saved))
    os.chmod(state,0o600)
    print(label+'_hook_id='+hook_id)
    path='/hooks/webhook_'+hook_id
    request=urllib.request.Request(root+path,data=b'{}',headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.urlopen(request,timeout=8) as response:code=response.status
    except urllib.error.HTTPError as error:code=error.code
    print(label+'_unauth_http='+str(code))
    if code not in (401,403):
        raise RuntimeError('webhook failed authentication check')
