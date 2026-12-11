from __future__ import annotations

import asyncio
from typing import Any

from app.agents.dep.suricata_rule_upgrader import SuricataRuleUpgraderInput, upgrade_suricata_rules
from app.logging_utils import log_stage
from app.rag.chroma_suricata import CVE_RULE_COLLECTION, _client


def _extract_rule_block(document: str) -> tuple[str, list[str]]:
    marker = "Suricata Rules:\n"
    if marker not in document:
        return document, []
    prefix, rule_block = document.split(marker, 1)
    rules = [line.strip() for line in rule_block.splitlines() if line.strip()]
    return prefix + marker, rules


def _rebuild_document(prefix: str, rules: list[str]) -> str:
    return prefix + "\n".join(rules)


async def migrate_cve_rules_to_suricata8() -> None:
    client = _client()
    collection = client.get_or_create_collection(CVE_RULE_COLLECTION, metadata={"hnsw:space": "cosine"})
    result = collection.get(include=["documents", "metadatas", "embeddings"])

    ids = result.get("ids", [])
    documents = result.get("documents", [])
    metadatas = result.get("metadatas", [])
    embeddings = result.get("embeddings", [])

    for index, cve_id in enumerate(ids):
        document = documents[index]
        metadata = metadatas[index]# if index < len(metadatas) else {}
        embedding = embeddings[index]# if index < len(embeddings) else None

        prefix, legacy_rules = _extract_rule_block(document)

        if not legacy_rules:
            log_stage("suricata8_rule_migration_skip", "ok", {"cve_id": cve_id}, {"reason": "no_rules_found"})
            continue
        
        upgraded = await upgrade_suricata_rules(
            SuricataRuleUpgraderInput(
                cve_id=cve_id,
                document=document,
                legacy_rules=legacy_rules,
                metadata={str(k): str(v) for k, v in (metadata or {}).items()},
            )
        )
        if not upgraded.changed:
            log_stage("suricata8_rule_migration_skip", "ok", {"cve_id": cve_id}, {"reason": "already_compatible", "notes": upgraded.notes})
            continue

        new_document = _rebuild_document(prefix, upgraded.upgraded_rules)
        new_metadata: dict[str, Any] = dict(metadata or {})
        new_metadata["rule_version"] = "suricata8"
        if upgraded.notes:
            new_metadata["migration_notes"] = upgraded.notes

        upsert_kwargs: dict[str, Any] = {
            "ids": [cve_id],
            "documents": [new_document],
            "metadatas": [new_metadata],
        }
        if embedding is not None:
            upsert_kwargs["embeddings"] = [embedding]
        collection.upsert(**upsert_kwargs)
        log_stage("suricata8_rule_migration_update", "ok", {"cve_id": cve_id}, {"notes": upgraded.notes})
        

if __name__ == "__main__":
    asyncio.run(migrate_cve_rules_to_suricata8())
