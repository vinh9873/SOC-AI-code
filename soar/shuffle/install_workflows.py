"""Install four native, idempotently named Shuffle workflows for the lab."""

import copy
import http.cookiejar
import json
import pathlib
import urllib.error
import urllib.request
import uuid


ROOT = 'http://127.0.0.1:5001/api/v1'
env = {}
for line in pathlib.Path('/opt/soc-ai/.env').read_text(encoding='utf-8').splitlines():
    if '=' in line and not line.lstrip().startswith('#'):
        key, value = line.split('=', 1)
        env[key] = value.strip().strip('"').strip("'")
workflow_key = env['SOC_WORKFLOW_KEY']
assert len(workflow_key) >= 32
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def api(method, path, body=None):
    request = urllib.request.Request(
        ROOT + path, data=json.dumps(body).encode() if body is not None else None,
        headers={'Content-Type': 'application/json'}, method=method,
    )
    with opener.open(request, timeout=25) as response:
        return response.status, json.load(response)


_, login = api('POST', '/login', {
    'username': env['SHUFFLE_DEFAULT_USERNAME'], 'password': env['SHUFFLE_DEFAULT_PASSWORD'],
})
assert login.get('success') is True
_, apps = api('GET', '/apps')
if isinstance(apps, dict):
    apps = apps.get('data', [])
http_app = next(app for app in apps if app.get('name') == 'http')
template = next(action for action in http_app['actions'] if action.get('name') == 'POST')
_, existing = api('GET', '/workflows')
if isinstance(existing, dict):
    existing = existing.get('data', [])
by_name = {item.get('name'): item for item in existing}

specs = [
    ('SOC WF-01 - Triage and TheHive case', '/v1/triage-case'),
    ('SOC WF-02 - LDAP reviewed approval', '/v1/approval'),
    ('SOC WF-03 - Policy checked execution', '/v1/execute'),
    ('SOC WF-05 - Critical Gmail and case', '/v1/critical'),
]

for name, endpoint in specs:
    if name in by_name:
        print('existing_workflow=' + name + ' id=' + str(by_name[name]['id']))
        continue
    status, workflow = api('POST', '/workflows', {
        'name': name, 'description': 'SOC lab native workflow; authenticated bridge keeps service secrets outside Shuffle actions.',
    })
    assert status == 200 and workflow.get('id')
    action = copy.deepcopy(template)
    action_id = str(uuid.uuid4())
    action.update({
        'app_name': http_app['name'], 'app_version': http_app['app_version'], 'app_id': http_app['id'],
        'id': action_id, 'isStartNode': True,
        'label': endpoint.rsplit('/', 1)[-1].replace('-', '_'),
        'environment': 'Shuffle', 'position': {'x': 0, 'y': 0},
    })
    values = {
        'url': 'http://172.17.0.1:8090' + endpoint,
        'body': '$exec',
        'headers': 'Content-Type: application/json\nX-SOC-Workflow-Key: ' + workflow_key,
        'timeout': '130',
    }
    for parameter in action['parameters']:
        if parameter.get('name') in values:
            parameter['value'] = values[parameter['name']]
            parameter['variant'] = 'STATIC_VALUE'
    workflow.update({'actions': [action], 'branches': [], 'triggers': [], 'start': action_id, 'is_valid': True})
    status, saved = api('PUT', '/workflows/' + workflow['id'], workflow)
    if status != 200 or not saved.get('success'):
        print('save_failed=' + name + ' reason=' + str(saved.get('reason', 'unknown'))[:160])
        raise SystemExit(1)
    print('created_workflow=' + name + ' id=' + workflow['id'] + ' action=' + action_id)

_, after = api('GET', '/workflows')
if isinstance(after, dict):
    after = after.get('data', [])
print('workflow_count=' + str(len(after)))
