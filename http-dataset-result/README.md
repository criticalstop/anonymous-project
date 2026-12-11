# Enterprise HTTP Traffic Evaluation Results

This directory contains the sanitized, aggregated evaluation results for the nine-day enterprise HTTP traffic replay experiment (132,071 valid flows across 282,942 HTTP requests). All raw packet captures, HTTP payloads, headers, URIs, and network identifiers are omitted to protect operational privacy.

## Files

- `aggregate_metrics.csv`: System-level replay metrics (`agent_poc`, `agent_poc_sr_bh20`, and `poc2rule`), including valid flows, rule counts, alert events/flows, true-positive flows, benign false-positive flows, wrong-CVE flows, strict precision, background FPR, and recall metrics.
- `cve_metrics_safe.csv`: Per-CVE breakdown across all 181 CVEs for each system, reporting `union_tp_pairs`, `system_tp_pairs`, `same_cve_fn_pairs`, and verified `tp`, `benign_fp`, `wrong_cve`, and `unresolved` counts.
- `error_distribution_safe.csv`: Generalized error-category distribution (`benign_fp` and `wrong_cve`) by system, CVE, flow-edge count, and within-error-type share.
- `rule_distribution_safe.csv`: Anonymized rule-level hit counts (`rule_token` hashes) for `benign_fp` and `wrong_cve` alerts across systems and CVEs.
