from __future__ import annotations

import json
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

from app.agents.dep.cve_example_normalizer import CveExampleNormalizerInput, normalize_cve_example
from app.config import ROOT_DIR, settings
from app.logging_utils import log_stage

DEFAULT_MODEL_PATH = "./securebert-cve-ttp-finetuned"
CVE_RULE_COLLECTION = "cve_rule_pairs"
_model: SentenceTransformer | None = None


def _client() -> chromadb.PersistentClient:
    settings.chroma_dir.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(settings.chroma_dir))


def _encoder() -> SentenceTransformer:
    global _model
    if _model is None:
        _model = SentenceTransformer(DEFAULT_MODEL_PATH)
    return _model


def _embed_texts(texts: list[str]) -> list[list[float]]:
    vectors = _encoder().encode(texts, normalize_embeddings=True)
    return [vector.tolist() for vector in vectors]


def _cve_title(cve_id: str) -> str | None:
    """Resolve the NVD title for a CVE from the local cvelistV5 tree.

    The path is deterministic (``cvelistV5/cves/{year}/{n//1000}xxx/{cve_id}.json``)
    so we avoid globbing ~700k files. The title lives at ``containers.cna.title``
    (``cveMetadata.title`` is null for these records). Returns None when the file
    is missing or no title is present.
    """
    try:
        _, year, num = cve_id.split("-")
        n = int(num)
    except (ValueError, AttributeError):
        return None
    path = (
        ROOT_DIR
        / "cvelistV5"
        / "cves"
        / year
        / f"{n // 1000}xxx"
        / f"{cve_id}.json"
    )
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return None
    title = (data.get("containers") or {}).get("cna", {}).get("title")
    return title or None


def _build_document(cve_id: str, description: str) -> str:
    """The document is the *description only* (optionally prefixed by the NVD
    title), with no CVE/Description label prefix. This is what gets embedded and
    what the query embeds against."""
    title = _cve_title(cve_id)
    return f"{title}:{description}" if title else description


async def ingest_cve_rule_pairs(cves_dir: Path | None = None) -> None:
    base_dir = cves_dir or (ROOT_DIR / "cve_pairs")
    client = _client()
    collection = client.get_or_create_collection(CVE_RULE_COLLECTION, metadata={"hnsw:space": "cosine"})

    file_paths = sorted(path for path in base_dir.iterdir() if path.is_file())
    for path in file_paths:
        record = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        cve_id = record.get("cve_id", path.name)
        existing = collection.get(ids=[cve_id], include=[])
        if existing.get("ids"):
            log_stage("cve_rule_pair_ingest_skip", "ok", {"cve_id": cve_id}, {"reason": "already_exists"})
            continue

        description = record.get("description", "")
        detection_methods = record.get("detection_methods") or []
        if isinstance(detection_methods, str):
            detection_methods = [detection_methods]
        suricata_rules = record.get("suricata_rules") or []
        if isinstance(suricata_rules, str):
            suricata_rules = [suricata_rules]

        normalized = await normalize_cve_example(
            CveExampleNormalizerInput(
                cve_id=cve_id,
                description=description,
                detection_methods=detection_methods,
                suricata_rules=suricata_rules,
            )
        )

        document = _build_document(cve_id, description)
        # ChromaDB metadata values must be scalars, so the rule list is stored
        # newline-joined and split back apart on query. The PoC is the normalized
        # Python snippet. The description lives in `document` (it is the embedding
        # source), not in metadata.
        metadata = {
            "poc": normalized.normalized_python_poc,
            "suricata8_rules": "\n".join(suricata_rules),
        }
        embedding = _embed_texts([document])[0]
        collection.upsert(
            ids=[cve_id],
            documents=[document],
            metadatas=[metadata],
            embeddings=[embedding],
        )
        log_stage("cve_rule_pair_ingest", "ok", {"cve_id": cve_id}, metadata)


def query_similar_cve_rule_pairs(
    cve_description: str,
    top_k: int = 3,
    exclude_cve_ids: set[str] | None = None,
) -> str:
    try:
        client = _client()
        collection = client.get_or_create_collection(CVE_RULE_COLLECTION)
        count = collection.count()
        if count == 0:
            log_stage("cve_rule_pair_query", "error", {"top_k": top_k}, {"docs": []})
            return ""
        excluded = {value.upper() for value in (exclude_cve_ids or set())}
        embedding = _embed_texts([cve_description])[0]
        query_count = (
            min(count, top_k + len(excluded))
            if excluded else min(top_k, count)
        )
        result = collection.query(
            query_embeddings=[embedding],
            n_results=query_count,
        )
        ids = result.get("ids", [[]])[0]
        docs = result.get("documents", [[]])[0]
        metadatas = result.get("metadatas") or [[]]
        metas = metadatas[0] if metadatas else []

        # Rebuild the few-shot text from document (description) + metadata (PoC and
        # rules) so downstream consumers keep receiving the same shape they did
        # before the schema change.
        blocks = []
        selected_ids = []
        for i, cve_id in enumerate(ids):
            if cve_id.upper() in excluded:
                continue
            if len(selected_ids) >= top_k:
                break
            selected_ids.append(cve_id)
            doc = docs[i] if i < len(docs) else ""
            meta = metas[i] if i < len(metas) else {}
            poc = meta.get("poc", "") or ""
            rules = [line for line in (meta.get("suricata8_rules", "") or "").splitlines() if line.strip()]
            parts = [f"CVE: {cve_id}", f"Description: {doc}"]
            if poc:
                parts.append(f"Normalized Python PoC:\n{poc}")
            if rules:
                parts.append("Suricata Rules:\n" + "\n".join(rules))
            blocks.append("\n\n".join(parts))

        joined = "\n\n---\n\n".join(blocks)
        log_stage(
            "cve_rule_pair_query",
            "ok",
            {
                "top_k": "; ".join(selected_ids),
                "excluded": sorted(excluded),
            },
        )
        return joined
    except Exception as exc:
        log_stage("cve_rule_pair_query", "error", {"description": cve_description[:200]}, error=str(exc))
        return ""


if __name__ == "__main__":
    query_similar_cve_rule_pairs("i like trains", 3)
