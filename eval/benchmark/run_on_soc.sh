#!/usr/bin/env bash
# Chạy run_eval.py trên SOC-VM-0 bằng chính image của soc-api (đủ thư viện), trong mạng compose
# để gọi OPA (http://opa:8181) và LLM như hệ thống thật.
#
# - Không sửa, không khởi động lại container soc-api đang chạy; chỉ chạy một container tạm (--rm).
# - Ledger của lần chạy ghi vào DB tạm trong container tạm, không ghi vào /state của hệ thống.
# - Cấu hình LLM (base URL, model, key) lấy từ môi trường của soc-api; key không bao giờ được in ra.
#
# Ví dụ (từ thư mục gốc repo trên SOC-VM-0, mặc định /opt/soc-ai):
#   bash eval/benchmark/run_on_soc.sh run --cases eval/benchmark/cases-bench-v1.jsonl \
#        --out-dir eval/benchmark/runs/v1-qwen3 --prompt prompts/triage-v1.md --per-family 3 --resume
#   bash eval/benchmark/run_on_soc.sh report eval/benchmark/runs/v1-qwen3
set -euo pipefail

REPO="${REPO:-/opt/soc-ai}"
API_CTR="${API_CTR:-soc-ai-soc-api-1}"
OPA_URL="${OPA_URL:-http://opa:8181}"

if ! docker inspect "$API_CTR" >/dev/null 2>&1; then
  echo "Không thấy container $API_CTR (đặt API_CTR=<tên container soc-api>)." >&2
  exit 2
fi
IMAGE="$(docker inspect -f '{{.Config.Image}}' "$API_CTR")"
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$API_CTR" | awk '{print $1}')"

ENVF="$(mktemp)"
chmod 600 "$ENVF"
trap 'rm -f "$ENVF"' EXIT
docker exec "$API_CTR" printenv \
  | grep -E '^SOC_LLM_(BASE_URL|MODEL|API_KEY|REASONING_EFFORT)=' \
  | sed 's/^SOC_LLM_/SOC_EVAL_LLM_/' > "$ENVF" || true

EXTRA=()
if [[ "${1:-}" == "run" ]]; then
  EXTRA=(--repo-root /work --opa-url "$OPA_URL")
fi

echo "[run_on_soc] image=$IMAGE network=$NET repo=$REPO opa=$OPA_URL" >&2
exec docker run --rm -i \
  --network "$NET" \
  --env-file "$ENVF" \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e PYTHONPATH=/work/libs:/work/services/platform \
  -v "$REPO":/work -w /work \
  "$IMAGE" python eval/benchmark/run_eval.py "$@" "${EXTRA[@]}"
