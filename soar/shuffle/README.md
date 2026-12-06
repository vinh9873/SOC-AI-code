# Shuffle 2.2.1 lab workflows

The `exports/` directory contains native JSON captured from the running lab. The workflow key was replaced with `${SOC_WORKFLOW_KEY}` before export. Do not import these files without replacing that placeholder through a controlled secret process. For a new SOC host, use the idempotent installers after `.env`, TheHive service key, and the workflow bridge are ready:

```bash
sudo python3 soar/shuffle/install_workflows.py
sudo python3 soar/shuffle/install_hooks.py
```

The installers read the existing private `.env`; they do not print credentials. `install_hooks.py` saves hook IDs in `state/workflow-hooks.json`. The two incoming URLs are `http://shuffle-backend:5001/api/v1/hooks/webhook_<id>`, authenticated with `X-SOC-Webhook-Key`. Verify a missing key returns HTTP 401 before setting `SOC_GROUPER_SHUFFLE_WEBHOOK`, `SOC_GROUPER_WEBHOOK_KEY`, `SOC_CRITICAL_SHUFFLE_WEBHOOK`, and `SOC_CRITICAL_SHUFFLE_KEY` in `.env`. Set `SOC_GROUPER_DIRECT_LAB=false` and recreate Grouper/oncall-notifier. `SOC_NOTIFY_EXTERNAL=false` may remain in place because the WF-05 path sends its own selected Gmail notice.

| Workflow | Trigger in this lab | Action |
| --- | --- | --- |
| WF-01 | Authenticated webhook from Grouper | Triage via local AI; execute an allowed action; or create a TheHive case and approval task when human review is required |
| WF-02 | Run after the analyst obtains a one-time token through LDAPS | Record the decision, reject token replay, and resume an approved action through the bridge |
| WF-03 | Optional direct run with a signed proposal | Apply OPA policy and execute through SOC API; rollback is in SOC API |
| WF-05 | Authenticated webhook from Wazuh oncall queue | Create a critical case and send Gmail SMTP notice |

The approver obtains a 10-minute one-use token from the bridge's `/v1/approval-token` endpoint after LDAPS authentication. The password goes directly to the bridge, never into Shuffle. WF-02 consumes the token and the bridge executes the matching signed proposal; a separate WF-03 run is not needed for that path. The bridge verifies the case-linked action, decision, identity, token lifetime and proposal signature. Use a short TTL and verify the action in the backend, then use `/v1/admin/actions/{action_id}/revert` to roll it back.

The bridge publishes durable outcome records. Grouper commits a Kafka offset only after WF-01 completes. The Wazuh queue polls WF-05's outcome, retries a timed-out execution with backoff, and only marks it delivered after completion. TheHive task creation and review notification are deduplicated locally. An approved request is automatically resumed; the human decision remains mandatory whenever OPA returns `approval_required`.

Current limits: this is source configuration until deployed and retested on SOC-VM-0. The file blocklist is the only action backend, so no endpoint isolation or pfSense blocking is implied. Direct analyst access to the LDAPS approval endpoint needs a TLS front end and user interface. SMTP may resend if delivery succeeds but the process stops before recording completion. For production, use least-privilege service identity and secret storage, HA state, a controlled device backend, end-to-end failure drills, and a verified inbox/escalation process.
