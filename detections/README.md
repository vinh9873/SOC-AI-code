# Detection-as-code starter

Custom Wazuh IDs are reserved in 100000–120000. The included rule is **draft** and must not be treated as production-ready: verify its parent SID/decoded fields with the exact Wazuh release, run `wazuh-logtest` on both fixtures, and obtain a detection-engineer review. Production rules need an owner, MITRE mapping, precision target, positive and negative samples, and measured precision.
