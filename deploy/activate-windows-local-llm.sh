#!/usr/bin/env bash
# Run as root on SOC-VM-0 after the Windows host endpoint is reachable.
set -euo pipefail

endpoint="${1:-http://192.168.100.1:11435}"
model="${2:-qwen3:4b-instruct}"
case "$endpoint" in
  http://192.168.100.1:11435) ;;
  *) echo 'Refusing an unexpected model endpoint' >&2; exit 2 ;;
esac
case "$model" in
  qwen3:4b-instruct|qwen3:8b) ;;
  *) echo 'Refusing an unexpected model name' >&2; exit 2 ;;
esac

cd /opt/soc-ai
test -f .env
test -f deploy/docker-compose.lab.yml
test -f deploy/docker-compose.offline.yml
compose_args=(--env-file .env -f deploy/docker-compose.lab.yml -f deploy/docker-compose.offline.yml --profile full)
umask 077
tags="$(mktemp)"
backup=''
cleanup() { rm -f -- "$tags"; }
rollback() {
  if [[ -n "$backup" && -f "$backup" ]]; then
    cp -p -- "$backup" .env
    docker compose "${compose_args[@]}" up -d --no-deps --force-recreate soc-api >/dev/null || true
    echo 'Activation failed; restored the prior SOC configuration' >&2
  fi
  cleanup
}
trap rollback ERR
trap cleanup EXIT

echo 'Checking model endpoint from SOC...'
curl --noproxy '*' --fail --silent --show-error --connect-timeout 5 --max-time 12 "$endpoint/api/tags" -o "$tags"
python3 - "$tags" "$model" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as source:
    names = {item.get('name') for item in json.load(source).get('models', [])}
if sys.argv[2] not in names:
    raise SystemExit('Requested model is missing from the Windows Ollama server')
print('Model found:', sys.argv[2])
PY

backup="$(mktemp /opt/soc-ai/.env.llm-backup.XXXXXX)"
cp -p -- .env "$backup"
python3 - "$endpoint" "$model" <<'PY'
import os, pathlib, sys
path = pathlib.Path('.env')
updates = {
    'SOC_LLM_PROVIDER': 'openai_compat',
    'SOC_LLM_BASE_URL': sys.argv[1] + '/v1',
    'SOC_LLM_API_KEY': 'ollama-local-lab',
    'SOC_LLM_MODEL': sys.argv[2],
    'SOC_LLM_TIMEOUT': '90',
}
lines = path.read_text(encoding='utf-8').splitlines()
seen = set()
result = []
for line in lines:
    key = line.split('=', 1)[0] if '=' in line else ''
    if key in updates:
        result.append(f'{key}={updates[key]}')
        seen.add(key)
    else:
        result.append(line)
result.extend(f'{key}={value}' for key, value in updates.items() if key not in seen)
temporary = path.with_name('.env.llm-new')
temporary.write_text('\n'.join(result) + '\n', encoding='utf-8')
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PY

docker compose "${compose_args[@]}" up -d --no-deps --force-recreate soc-api >/dev/null
for attempt in $(seq 1 20); do
  if curl --noproxy '*' --fail --silent --max-time 3 http://127.0.0.1:8080/healthz >/dev/null; then
    break
  fi
  sleep 2
done
curl --noproxy '*' --fail --silent --show-error --max-time 3 http://127.0.0.1:8080/healthz >/dev/null
provider="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' soc-ai-soc-api-1 | sed -n 's/^SOC_LLM_PROVIDER=//p')"
test "$provider" = openai_compat
echo "SOC API now uses $model at $endpoint/v1; previous settings saved at $backup"
backup=''
