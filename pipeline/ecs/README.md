# ECS contract

Every normalized event must preserve `event.original`, use a UTC `@timestamp`,
and carry a stable `event.id`, `event.dataset`, `event.category`, `event.type`,
`event.action`, `event.outcome`, and `soc.pipeline.parse_ok`. Alert events also
carry `soc.severity` (0–15) and `soc.src_verified`. The sample Vector route sends
valid records to Kafka `ecs.auth` and `alerts.normalized`; malformed or
contract-invalid records go to `dlq.vector` with their original message.

`soc_event.schema.json` records the minimum SOC overlay contract. The current
Vector remap checks the required field types and parses the timestamp, but does
not implement complete JSON Schema or official ECS validation. Add a schema
validator and per-dataset mappings before onboarding production sources.

The lab parser accepts JSON-formatted Wazuh alerts. It is not a Wazuh manager
API integration or a general syslog parser. It assigns `src_verified=false`
unless an upstream trusted process explicitly marked that field. The fixture
uses synthetic records only; no production parsing accuracy is claimed.
