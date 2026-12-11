from __future__ import annotations

from app.logging_utils import log_stage
from app.rag.chroma_suricata import CVE_RULE_COLLECTION, _client, _embed_texts


def _parse_legacy_document(document: str) -> tuple[str, str, str]:
    if "Description: " not in document or "Normalized Python PoC:" not in document or "Suricata Rules:" not in document:
        print(document)
        raise ValueError("unexpected legacy document format")

    _, remainder = document.split("Description: ", 1)
    description, remainder = remainder.split("Normalized Python PoC:", 1)
    normalized_python_poc, suricata_rules = remainder.split("Suricata Rules:", 1)
    return description.strip(), normalized_python_poc.strip(), suricata_rules.strip()


def fix_cve_rule_collection_schema() -> None:
    client = _client()
    collection = client.get_collection(CVE_RULE_COLLECTION)
    result = collection.get(include=["documents", "metadatas"])

    ids = result.get("ids", [])
    documents = result.get("documents", [])
    metadatas = result.get("metadatas", [])

    for index, cve_id in enumerate(ids):
        document = documents[index]
        metadata = dict((metadatas[index] or {}) if index < len(metadatas) else {})

        try:
            description, normalized_python_poc, suricata_rules = _parse_legacy_document(document)
        except Exception as exc:
            log_stage("fix_cve_rule_collection_schema", "error", {"cve_id": cve_id}, error=str(exc))
            continue

        metadata["normalized_python_poc"] = normalized_python_poc
        metadata["suricata_rules"] = suricata_rules
        embedding = _embed_texts([description])[0]
        collection.upsert(
            ids=[cve_id],
            documents=[description],
            metadatas=[metadata],
            embeddings=[embedding],
        )
        log_stage("fix_cve_rule_collection_schema", "ok", {"cve_id": cve_id}, {"description": description[:200]})


if __name__ == "__main__":
    fix_cve_rule_collection_schema()
