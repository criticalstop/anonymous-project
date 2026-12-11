from __future__ import annotations

import argparse
import asyncio
import json
import sys

from app.config import settings
from app.exceptions import InfrastructureUnavailable, PocUnsupported
from app.logging_utils import get_logger, log_stage, get_token_summary, reset_token_usage
from app.orchestrator.planner import run_workflow
from app.rag.chroma_suricata import ingest_cve_rule_pairs
from app.runtime_context import get_runtime_context
from app.tools.suricata_compiler import get_environment_fingerprint
from app.workflow_status import workflow_failure_reason, workflow_succeeded


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CVE to Suricata demo")
    parser.add_argument("--cve", help="CVE identifier, e.g. CVE-2025-24813")
    parser.add_argument("--ingest-cve-kb", action="store_true", help="Ingest CVE rule-pair examples into ChromaDB")
    parser.add_argument("--poc-path", action="append", help="Optional local PoC file path. Repeat to provide multiple PoCs.")
    parser.add_argument("--vuln-doc-path", help="Optional vulnerability document path for jobs without a CVE ID.")
    parser.add_argument("--enable-llm-judge", action="store_true", help="Enable the rule_judge LLM-as-judge validation stage")
    parser.add_argument("--collect-vuln-evidence", action="store_true", help="Collect patch/PoC/source-analysis evidence with OpenWebSearch and exit")
    parser.add_argument("--log-name", type=str, help="Explicitly set logger namell")

    return parser.parse_args()


async def main() -> None:
    args = parse_args()
    logger = get_logger(args.log_name)

    if not args.cve and not args.vuln_doc_path and not args.ingest_cve_kb:
        raise SystemExit("--cve or --vuln-doc-path is required unless only running ingestion flags")

    if args.collect_vuln_evidence:
        from app.agents.vuln_evidence_collector import collect_vulnerability_evidence

        evidence = await collect_vulnerability_evidence(args.cve)
        print(json.dumps(evidence.model_dump(mode="json"), ensure_ascii=False, indent=2))
        log_stage("collect_vuln_evidence_complete", "ok", output_data=evidence.model_dump(mode="json"))
        return

    runtime = get_runtime_context()
    runtime.rules_path.parent.mkdir(parents=True, exist_ok=True)
    runtime.rules_path.write_text("", encoding="utf-8")
    runtime.poc_dir.mkdir(parents=True, exist_ok=True)
    for path in runtime.poc_dir.iterdir():
        if path.is_file():
            path.unlink()


    if args.ingest_cve_kb:
        await ingest_cve_rule_pairs()
    if args.ingest_cve_kb:
        print("done")
        return

    reset_token_usage()  # each CVE runs in its own process (batch invokes per-CVE); start accounting fresh
    try:
        state = await run_workflow(
            args.cve or "",
            poc_paths=args.poc_path,
            vuln_doc_path=args.vuln_doc_path or "",
            enable_llm_judge=args.enable_llm_judge,
        )
    except PocUnsupported as exc:
        # 加密流量攻击:按用户要求抛自定义异常(不转 SystemExit)。
        # batch_run_cves 通过 stderr 关键字 "PocUnsupported" 识别。
        log_stage("main_encrypted_traffic", "error", input_data={"cve_id": args.cve}, error=str(exc))
        print(f"[encrypted] {exc}", file=sys.stderr)
        raise
    except InfrastructureUnavailable as exc:
        log_stage(
            "main_infrastructure_error",
            "error",
            input_data={"cve_id": args.cve, "stage": exc.stage},
            error=str(exc),
        )
        print(f"[infrastructure] {exc}", file=sys.stderr)
        raise SystemExit(2)
    summary = {
        "cve_id": state.cve_id,
        "experiment": {
            "arm": settings.experiment_arm,
            "use_ttp_few_shot": settings.use_ttp_few_shot,
            "use_negative_pocs": settings.use_negative_pocs,
            "use_missed_positive_generalization": settings.use_missed_positive_generalization,
            "use_semantic_poc_variants": settings.use_semantic_poc_variants,
            "max_variant_pocs": settings.max_variant_pocs,
        },
        "workflow_success": workflow_succeeded(
            state,
            require_negative=settings.use_negative_pocs,
        ),
        "workflow_failure_reason": workflow_failure_reason(
            state,
            require_negative=settings.use_negative_pocs,
        ),
        "iterations": state.iteration_count,
        "poc_candidates": [candidate.model_dump() for candidate in state.poc_candidates],
        "vulnerability_intel": state.vulnerability_intel.model_dump() if state.vulnerability_intel else None,
        "generated_poc_results": [result.model_dump() for result in state.generated_poc_results],
        "prepared_pocs": [poc.model_dump() for poc in state.prepared_pocs],
        "rules": state.suricata_rule.rules if state.suricata_rule else [],
        "rule_compile_result": state.rule_compile_result.model_dump() if state.rule_compile_result else None,
        "rule_validation_cases": [case.model_dump() for case in state.rule_validation_cases],
        "rule_validation_snapshots": [
            snapshot.model_dump() for snapshot in state.rule_validation_snapshots
        ],
        "semantic_variant_sessions": [
            session.model_dump() for session in state.semantic_variant_sessions
        ],
        "validated_rule_sha256": state.validated_rule_sha256,
        "environment_fingerprint": get_environment_fingerprint(),
        "history": state.history,
        "token_consumption": get_token_summary(),
    }
    logger.info("workflow_summary=%s", json.dumps(summary, ensure_ascii=False))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    log_stage(
        "main_complete",
        "ok" if summary["workflow_success"] else "error",
        output_data=summary,
        error=summary["workflow_failure_reason"] or None,
    )


if __name__ == "__main__":
    asyncio.run(main())
