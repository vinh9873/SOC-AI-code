#!/usr/bin/env bash
set -u
exec > /tmp/full_pipeline_check.log 2>&1

echo "=== [1] SYSTEM & DOCKER BRIDGE STATUS ==="
printf "time_utc=%s\n" "$(date -u +%FT%TZ)"
uptime
free -h
df -h / /var/lib/docker
ip -4 -br addr
systemctl is-active soc-ai-bridge-ensure.timer || true

echo ""
echo "=== [2] DOCKER CONTAINERS STATUS ==="
docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.RunningFor}}"

echo ""
echo "=== [3] STAGE 1: WAZUH MANAGER & AGENTS (INGESTION) ==="
docker exec soc-ai-wazuh.manager-1 /var/ossec/bin/agent_control -l || true
echo "--- Wazuh log files in manager ---"
docker exec soc-ai-wazuh.manager-1 stat -c "%n | inode=%i | size=%s | mtime=%y" /var/ossec/logs/alerts/alerts.json /var/ossec/logs/archives/archives.json || true
echo "--- Latest 2 alerts in alerts.json ---"
docker exec soc-ai-wazuh.manager-1 tail -n 2 /var/ossec/logs/alerts/alerts.json | python3 -c '
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        d = json.loads(line)
        print(json.dumps({"timestamp": d.get("timestamp"), "id": d.get("id"), "agent": d.get("agent",{}).get("name"), "rule_id": d.get("rule",{}).get("id"), "level": d.get("rule",{}).get("level"), "desc": d.get("rule",{}).get("description")}))
    except Exception as e:
        print("parse_err:", e)
' || true
echo "--- Latest 2 records in archives.json ---"
docker exec soc-ai-wazuh.manager-1 tail -n 2 /var/ossec/logs/archives/archives.json | python3 -c '
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        d = json.loads(line)
        print(json.dumps({"timestamp": d.get("timestamp"), "id": d.get("id"), "agent": d.get("agent",{}).get("name"), "decoder": d.get("decoder",{}).get("name")}))
    except Exception as e:
        print("parse_err:", e)
' || true

echo ""
echo "=== [4] STAGE 2: VECTOR NORMALIZATION & BUFFER ==="
docker inspect -f "status={{.State.Status}} started={{.State.StartedAt}} restarts={{.RestartCount}}" soc-ai-vector-1
echo "--- Wazuh log files seen inside vector container ---"
docker exec soc-ai-vector-1 stat -c "%n | inode=%i | size=%s | mtime=%y" /var/ossec/logs/alerts/alerts.json /var/ossec/logs/archives/archives.json /var/log/soc-samples/*.jsonl || true
echo "--- Vector disk buffer usage ---"
docker exec soc-ai-vector-1 sh -c 'du -sh /var/lib/vector /var/lib/vector/* 2>/dev/null' || true
echo "--- Vector recent logs (last 25 lines) ---"
docker logs --tail 25 soc-ai-vector-1 2>&1 || true

echo ""
echo "=== [5] STAGE 3: KAFKA TOPICS & OFFSETS ==="
for topic in raw.sample raw.wazuh ecs.auth alerts.normalized alert.groups soc.records dlq.vector; do
  printf "topic=%-20s offsets=" "$topic"
  docker exec soc-ai-kafka-1 /opt/kafka/bin/kafka-get-offsets.sh --bootstrap-server localhost:9092 --topic "$topic" --time -1 2>/dev/null | tr '\n' ' '
  echo ""
done

echo ""
echo "=== [6] STAGE 4: OPENSEARCH / ELASTICSEARCH INDICES & FRESHNESS ==="
echo "--- SOC OpenSearch health & indices ---"
docker exec soc-ai-soc-opensearch-1 curl -fsS "http://localhost:9200/_cluster/health" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("status=",d.get("status"),"active_shards=",d.get("active_shards"),"unassigned=",d.get("unassigned_shards"))' || true
docker exec soc-ai-soc-opensearch-1 curl -fsS "http://localhost:9200/_cat/indices/soc-*?v&s=index" || true
echo "--- Latest doc in soc-events-* ---"
docker exec soc-ai-soc-opensearch-1 curl -fsS -H 'Content-Type: application/json' -d '{"size":2,"sort":[{"@timestamp":{"order":"desc"}}],"_source":["@timestamp","event.id","host.name","rule.id","soc.severity","event.action"]}' "http://localhost:9200/soc-events-*/_search" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("total_hits=", d.get("hits",{}).get("total",{})); print(json.dumps([h.get("_source") for h in d.get("hits",{}).get("hits",[])]))' || true
echo "--- Latest doc in soc-raw-* ---"
docker exec soc-ai-soc-opensearch-1 curl -fsS -H 'Content-Type: application/json' -d '{"size":2,"sort":[{"@timestamp":{"order":"desc"}}],"_source":["@timestamp","event.id","event.provider_id","host.name","event.dataset"]}' "http://localhost:9200/soc-raw-*/_search" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("total_hits=", d.get("hits",{}).get("total",{})); print(json.dumps([h.get("_source") for h in d.get("hits",{}).get("hits",[])]))' || true

echo ""
echo "=== [7] STAGE 5: AI TRIAGE, OPA, LEDGER & ACTION EXECUTOR ==="
printf "soc_api_health="
curl -fsS http://127.0.0.1:8080/healthz; echo ""
echo "--- SOC API Prometheus metrics ---"
curl -fsS http://127.0.0.1:8080/metrics | grep -E '^(triage_requests_total|actions_executed_total|llm_errors_total|kill_switch_state|triage_latency_seconds_count|triage_latency_seconds_sum)' || true
echo "--- Ledger verification & recent entries ---"
docker exec soc-ai-soc-api-1 python -c '
import os, urllib.request, json, sqlite3
key = os.environ.get("SOC_API_KEY", "")
req = urllib.request.Request("http://127.0.0.1:8080/v1/ledger/verify", headers={"X-API-Key": key})
with urllib.request.urlopen(req, timeout=8) as r:
    print("ledger_verify=", r.read().decode())
conn = sqlite3.connect("/state/ledger.db")
cur = conn.cursor()
cur.execute("SELECT id, created_at, kind, group_id, route, risk_score, action_id FROM ledger ORDER BY id DESC LIMIT 5")
for row in cur.fetchall():
    print("ledger_row=", row)
' || true

echo ""
echo "=== [8] STAGE 6: SOAR (SHUFFLE, THEHIVE, CORTEX) ==="
printf "thehive_status_code="; curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:9000/api/v1/status
printf "cortex_status_code="; curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:9001/api/status
printf "shuffle_backend_code="; curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:5001/api/v1/workflows
printf "shuffle_frontend_code="; curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:3001
