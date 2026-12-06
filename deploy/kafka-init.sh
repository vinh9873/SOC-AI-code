#!/usr/bin/env bash
set -euo pipefail

bootstrap="${KAFKA_BOOTSTRAP_SERVERS:-kafka:9092}"
topics_bin="/opt/kafka/bin/kafka-topics.sh"

# Single-broker lab defaults. Production topic creation and ACLs are managed
# separately against the organization's multi-broker Kafka cluster.
topic_specs=(
  "raw.sample:259200000"
  "raw.wazuh:259200000"
  "ecs.auth:604800000"
  "alerts.normalized:1209600000"
  "alert.groups:1209600000"
  "soc.records:2592000000"
  "dlq.vector:2592000000"
  "dlq.soc:2592000000"
)

for attempt in $(seq 1 60); do
  if "${topics_bin}" --bootstrap-server "${bootstrap}" --list >/dev/null 2>&1; then
    break
  fi
  if [[ "${attempt}" -eq 60 ]]; then
    echo "Kafka did not become available for topic initialization" >&2
    exit 1
  fi
  sleep 2
done

for topic_spec in "${topic_specs[@]}"; do
  topic="${topic_spec%%:*}"
  retention_ms="${topic_spec##*:}"
  "${topics_bin}" \
    --bootstrap-server "${bootstrap}" \
    --create --if-not-exists \
    --topic "${topic}" \
    --partitions 3 \
    --replication-factor 1 \
    --config "retention.ms=${retention_ms}"
done

echo "Created or verified ${#topic_specs[@]} Kafka lab topics"
