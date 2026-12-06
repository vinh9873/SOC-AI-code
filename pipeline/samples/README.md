# Parser fixtures

`wazuh-lab.jsonl` contains three synthetic Wazuh alert objects and one malformed
JSON line. Vector reads it in the `pipeline` and `full` Compose profiles; in the
full profile it also tails the Wazuh manager `alerts.json` file. The
valid records exercise normalization and the level-12 alert route; the bad
line exercises `dlq.vector`. Addresses use documentation-only IP ranges.

Add fixtures for each real dataset before onboarding it: valid and malformed
records, missing fields, timezone variants, long lines, and prompt-injection
content. Fixtures must not contain production secrets or personal data. The
synthetic examples do not establish accuracy for any production log source.
