#!/usr/bin/env python3
"""CLI & Live Wazuh-Logtest Verifier for AI Parser Engine (Control Plane + Data Plane).

Runs on SOC-VM-0 to synthesize Wazuh PCRE2 XML Decoders & Python Named Regexes from
unparsed sample logs and optionally verifies them directly against `soc-ai-wazuh.manager-1`
`/var/ossec/bin/wazuh-logtest` in an isolated temporary decoder file!
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def make_wazuh_logtest_verifier(wazuh_container: str = "soc-ai-wazuh.manager-1"):
    """Verify generated decoder XML inside Wazuh Manager using a temporary decoder file (cleaned up immediately)."""

    def _verify(decoder_xml: str, sample_logs: list[str]) -> tuple[bool, str]:
        tmp_remote = "/var/ossec/etc/decoders/zz_ai_parser_selftest_tmp.xml"
        with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-8", delete=False) as tf:
            tf.write(decoder_xml)
            local_xml = tf.name
        try:
            subprocess.run(["docker", "cp", local_xml, f"{wazuh_container}:{tmp_remote}"], check=True)
            subprocess.run(["docker", "exec", wazuh_container, "chown", "wazuh:wazuh", tmp_remote], check=True)
            payload = "\n".join(sample_logs) + "\n"
            res = subprocess.run(
                ["docker", "exec", "-i", wazuh_container, "/var/ossec/bin/wazuh-logtest"],
                input=payload,
                text=True,
                capture_output=True,
                timeout=30,
            )
            combined = res.stdout + "\n" + res.stderr
            if "ERROR:" in combined and "decoder" in combined.lower():
                return False, combined[-400:]
            # Count how many Phase 2 decoder matches succeeded (not 'No decoder matched')
            phase2_blocks = combined.split("**Phase 2: Completed decoding.")[1:]
            if len(phase2_blocks) < len(sample_logs):
                return False, f"wazuh-logtest chỉ xử lý {len(phase2_blocks)}/{len(sample_logs)} dòng: {combined[-300:]}"
            for i, blk in enumerate(phase2_blocks):
                head = blk.split("**Phase 3:")[0]
                if "No decoder matched." in head:
                    return False, f"Dòng #{i+1} báo 'No decoder matched.' trong wazuh-logtest"
            return True, "wazuh-logtest matched all samples"
        finally:
            subprocess.run(["docker", "exec", wazuh_container, "rm", "-f", tmp_remote], check=False)
            try:
                os.unlink(local_xml)
            except OSError:
                pass

    return _verify


DEMO_SUITES = [
    {
        "source_name": "corp-vpn-gw",
        "sample_logs": [
            "2026-11-26T03:10:11Z corp-vpn[4120]: action=login_failed user=jdoe src=203.0.113.45 dst=10.10.40.1 proto=TLS status=DENIED",
            "2026-11-26T03:10:15Z corp-vpn[4120]: action=login_ok user=nv.a src=10.10.10.10 dst=10.10.40.1 proto=TLS status=OK",
            "2026-11-26T03:10:19Z corp-vpn[4121]: action=mfa_failed user=admin src=198.51.100.77 dst=10.10.40.1 proto=TLS status=LOCKED",
        ],
    },
    {
        "source_name": "erp-billing-app",
        "sample_logs": [
            "[ERP-SEC] tx=99102 client=192.168.100.132 account=fin_clerk method=POST uri=/api/v2/invoice/export code=403",
            "[ERP-SEC] tx=99103 client=10.10.30.50 account=itadmin method=GET uri=/api/v2/health code=200",
        ],
    },
]


async def _run_selftest(repo_root: Path, use_wazuh_logtest: bool) -> int:
    for sub in ("libs", "services/platform"):
        sys.path.insert(0, str(repo_root / sub))
    from soc_platform.llm import OpenAICompatibleProvider
    from soc_platform.parser_engine import AIParserService, SynthesizeRequest, extract_semantic_fields
    from soc_platform.store import Store

    base_url = os.getenv("SOC_EVAL_LLM_BASE_URL") or os.getenv("SOC_LLM_BASE_URL") or "http://192.168.100.1:11435/v1"
    model = os.getenv("SOC_EVAL_LLM_MODEL") or os.getenv("SOC_LLM_MODEL") or "qwen3:8b"
    api_key = os.getenv("SOC_EVAL_LLM_API_KEY") or os.getenv("SOC_LLM_API_KEY") or "local"

    # 1. Test Inline Semantic & Deobfuscation Extractor
    obf_line = '192.168.100.132 - - [26/Nov/2026:03:00:01 +0000] "GET /login?user=admin&q=%27+UNION+SELECT+username,password+FROM+users--&cmd=d2hvYW1p HTTP/1.1" 200 512'
    sem = extract_semantic_fields(obf_line)
    print("=== 1. Inline Semantic Extraction & Deobfuscation (<1ms) ===")
    print(json.dumps(sem, ensure_ascii=False, indent=2))

    # 2. Test Control-Plane Self-Verifying Synthesis
    tmp_db = Path(tempfile.mkdtemp(prefix="ai-parser-")) / "parser.db"
    provider = OpenAICompatibleProvider(base_url, api_key, model, timeout=120.0, reasoning_effort="low")
    svc = AIParserService(provider, Store(tmp_db))
    ext_v = make_wazuh_logtest_verifier() if use_wazuh_logtest else None

    print(f"\n=== 2. Self-Verifying Wazuh Decoder Synthesis (wazuh_logtest={use_wazuh_logtest}) ===")
    all_ok = True
    for item in DEMO_SUITES:
        res = await svc.synthesize(SynthesizeRequest(**item), external_verifier=ext_v)
        print(f"\n--- Source: {item['source_name']} -> status={res['status']} rounds={res['rounds_used']} latency={res['latency_s']}s ---")
        print(res["decoder_xml"].strip())
        print("Extracted samples:", json.dumps(res["parsed_samples"], ensure_ascii=False))
        if res["status"] != "verified":
            print("Errors:", res["errors"])
            all_ok = False
    return 0 if all_ok else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="AI Parser Engine CLI & Self-Test")
    ap.add_argument("--repo-root", default="/opt/soc-ai")
    ap.add_argument("--wazuh-logtest", action="store_true", help="Verify generated XML live inside soc-ai-wazuh.manager-1")
    args = ap.parse_args()
    raise SystemExit(asyncio.run(_run_selftest(Path(args.repo_root), args.wazuh_logtest)))


if __name__ == "__main__":
    main()
