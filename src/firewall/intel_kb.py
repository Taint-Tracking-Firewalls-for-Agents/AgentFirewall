"""WS4 Extension: Persistent advisory RAG knowledge base, CWE/ATT&CK/ATLAS/OWASP feeds,
version-aware dependency matching, deduplication, conflict detection, and poisoning resistance.

Strictly advisory: never grants permissions or overrides deterministic ALLOW/ASK/BLOCK.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

from firewall.copilot import sanitize_untrusted_evidence_text
from firewall.intel import AdvisoryDocument, AdvisoryKnowledgeIndex
from firewall.intel_vectors import (
    LocalSubwordVectorBackend,
    VectorEmbeddingBackend,
    build_default_vector_backend,
    cosine_similarity,
    pack_vector,
    reciprocal_rank_fusion,
    unpack_vector,
)
from firewall.labels import Label, TaintedContext

_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?")


def _parse_ver_tuple(ver: str) -> tuple[int, int, int] | None:
    m = _SEMVER_RE.match((ver or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def version_satisfies_constraint(installed: str, constraint: str) -> bool:
    """Evaluate simple version constraints (e.g. '<1.2.3', '<=2.0.0', '==1.0.0', '>=1.0,<2.0')."""
    inst = _parse_ver_tuple(installed)
    if inst is None:
        return False
    parts = [p.strip() for p in constraint.split(",") if p.strip()]
    if not parts:
        return False
    for part in parts:
        for op in ("<=", ">=", "==", "<", ">"):
            if part.startswith(op):
                target = _parse_ver_tuple(part[len(op):])
                if target is None:
                    return False
                if op == "<=" and not (inst <= target):
                    return False
                if op == ">=" and not (inst >= target):
                    return False
                if op == "==" and not (inst == target):
                    return False
                if op == "<" and not (inst < target):
                    return False
                if op == ">" and not (inst > target):
                    return False
                break
        else:
            target = _parse_ver_tuple(part)
            if target is None or inst != target:
                return False
    return True


@dataclass(frozen=True)
class IngestOutcome:
    doc_id: str
    status: str  # "ingested" | "deduplicated" | "conflict_detected"
    poisoning_neutralized: bool
    conflict_with: str | None = None


class PersistentKnowledgeBase:
    """Bounded, offline-capable SQLite-backed advisory RAG store reusing AdvisoryKnowledgeIndex."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        default_ttl_seconds: int = 86400,
        max_docs: int = 1000,
        vector_backend: VectorEmbeddingBackend | None = None,
        embedding_mode: str = "auto",
        auto_reindex: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self.max_docs = max(10, int(max_docs))
        self.index = AdvisoryKnowledgeIndex(default_ttl_seconds=default_ttl_seconds)
        self._vector_fallback_reason: str | None = None
        if vector_backend is not None:
            self.vector_backend = vector_backend
        else:
            # Explicit env override lets tests/operators force "local" or "neural" or "auto".
            import os as _os

            eff_mode = _os.environ.get("AGENTFIREWALL_EMBEDDING_MODE", embedding_mode)
            self.vector_backend, self._vector_fallback_reason = build_default_vector_backend(
                eff_mode,
                local_files_only=_os.environ.get("AGENTFIREWALL_EMBED_OFFLINE_ONLY", "").lower() in ("1", "true"),
            )
        self._vectors: dict[str, list[float]] = {}
        self._corrupted_vectors_dropped = 0
        self._migration_required = False
        self._indexing_state = "ready"
        self._content_hashes: dict[str, str] = {}  # body_sha256 -> doc_id
        self._cve_sources: dict[str, tuple[str, str]] = {}  # cve_id -> (doc_id, body_sha256)
        self._pkg_ranges: list[dict[str, str]] = []  # {"package", "affected", "doc_id", "cve_id", "severity"}
        db_str = str(db_path)
        if db_str != ":memory:":
            Path(db_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_str, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_docs (
                doc_id TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            )
            """
        )
        self._fts_enabled = False
        try:
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
                    doc_id UNINDEXED,
                    title,
                    body,
                    tags,
                    cve_ids,
                    tokenize = 'porter unicode61'
                )
                """
            )
            self._fts_enabled = True
        except sqlite3.OperationalError:
            self._fts_enabled = False
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_vectors (
                doc_id TEXT PRIMARY KEY,
                backend TEXT NOT NULL,
                model_name TEXT NOT NULL DEFAULT '',
                dim INTEGER NOT NULL DEFAULT 0,
                config_sha256 TEXT NOT NULL DEFAULT '',
                vec BLOB NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        # Ensure backward-compatible schema migration for older kb_vectors tables.
        existing_cols = {
            row[1] for row in self._conn.execute("PRAGMA table_info(kb_vectors)").fetchall()
        }
        for col_sql in (
            ("model_name", "ALTER TABLE kb_vectors ADD COLUMN model_name TEXT NOT NULL DEFAULT ''"),
            ("dim", "ALTER TABLE kb_vectors ADD COLUMN dim INTEGER NOT NULL DEFAULT 0"),
            ("config_sha256", "ALTER TABLE kb_vectors ADD COLUMN config_sha256 TEXT NOT NULL DEFAULT ''"),
        ):
            if col_sql[0] not in existing_cols:
                self._conn.execute(col_sql[1])
        self._conn.commit()
        self._load_existing()
        if auto_reindex and self._migration_required and self.index._docs:
            self.reindex_vectors()

    def _get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM kb_meta WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row is not None else None

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO kb_meta (key, value) VALUES (?, ?)",
            (key, str(value)),
        )

    def _upsert_vector(self, doc_id: str, title: str, body: str, tags: Any, cve_ids: Any) -> None:
        doc_text = " ".join([
            str(title or ""),
            str(body or ""),
            " ".join(str(t) for t in (tags or ())),
            " ".join(str(c) for c in (cve_ids or ())),
        ])
        try:
            vec = self.vector_backend.embed(doc_text)
        except Exception:
            return
        if not vec:
            return
        meta = self.vector_backend.embedding_metadata()
        self._vectors[doc_id] = vec
        self._conn.execute(
            """
            INSERT OR REPLACE INTO kb_vectors
                (doc_id, backend, model_name, dim, config_sha256, vec)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                meta["backend"],
                meta["model_name"],
                len(vec),
                meta["config_sha256"],
                pack_vector(vec),
            ),
        )
        self._set_meta("embedding_config_sha256", meta["config_sha256"])
        self._set_meta("embedding_model_name", meta["model_name"])
        self._set_meta("embedding_model_version", meta["model_version"])
        self._set_meta("embedding_dim", str(len(vec)))
        self._set_meta("embedding_backend", meta["backend"])

    def reindex_vectors(self) -> dict[str, Any]:
        """Safely and atomically rebuild all document vectors for the active embedding space."""
        with self._lock:
            self._indexing_state = "reindexing"
            self._set_meta("indexing_state", "reindexing")
            self._conn.commit()
            rebuilt = 0
            failed = 0
            try:
                self._vectors.clear()
                self._conn.execute("DELETE FROM kb_vectors")
                for doc_id, doc in self.index._docs.items():
                    try:
                        self._upsert_vector(doc_id, doc.title, doc.body, doc.tags, doc.cve_ids)
                        if doc_id in self._vectors:
                            rebuilt += 1
                        else:
                            failed += 1
                    except Exception:
                        failed += 1
                self._migration_required = False
                self._corrupted_vectors_dropped = 0
                self._indexing_state = "ready"
                meta = self.vector_backend.embedding_metadata()
                self._set_meta("embedding_config_sha256", meta["config_sha256"])
                self._set_meta("embedding_model_name", meta["model_name"])
                self._set_meta("embedding_model_version", meta["model_version"])
                self._set_meta("embedding_dim", str(meta["dim"]))
                self._set_meta("embedding_backend", meta["backend"])
                self._set_meta("indexing_state", "ready")
                self._conn.commit()
                return {
                    "ok": True,
                    "reindexed": rebuilt,
                    "failed": failed,
                    "embedding": meta,
                }
            except Exception as exc:
                self._indexing_state = "corrupted"
                self._set_meta("indexing_state", "corrupted")
                self._conn.commit()
                return {"ok": False, "error": type(exc).__name__, "reindexed": rebuilt, "failed": failed}

    def vector_health(self) -> dict[str, Any]:
        meta = self.vector_backend.embedding_metadata()
        return {
            **meta,
            "indexed_vectors": len(self._vectors),
            "total_docs": len(self.index._docs),
            "fts5_enabled": self._fts_enabled,
            "indexing_state": self._indexing_state,
            "migration_required": self._migration_required,
            "corrupted_vectors_dropped": self._corrupted_vectors_dropped,
            "fallback_reason": self._vector_fallback_reason,
            "advisory_only": True,
            "can_authorize": False,
        }

    def _vector_ranked_doc_ids(self, query: str, *, limit: int) -> list[tuple[str, float]]:
        if not self._vectors or not (query or "").strip() or self._migration_required:
            return []
        try:
            q_vec = self.vector_backend.embed(query)
        except Exception:
            return []
        if not q_vec:
            return []
        scored: list[tuple[str, float]] = []
        # BGE/transformer cosine similarities have higher baseline anisotropy (~0.45-0.60) than hashed projections.
        min_sim = 0.62 if self.vector_backend.is_neural else 0.12
        for doc_id, d_vec in self._vectors.items():
            if len(d_vec) != len(q_vec):
                continue
            sim = cosine_similarity(q_vec, d_vec)
            if sim >= min_sim:
                scored.append((doc_id, sim))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[: max(1, min(100, int(limit)))]

    def _upsert_fts(self, doc_id: str, title: str, body: str, tags: Any, cve_ids: Any) -> None:
        if not self._fts_enabled:
            return
        self._conn.execute("DELETE FROM kb_fts WHERE doc_id = ?", (doc_id,))
        self._conn.execute(
            "INSERT INTO kb_fts (doc_id, title, body, tags, cve_ids) VALUES (?, ?, ?, ?, ?)",
            (
                doc_id,
                str(title or ""),
                str(body or ""),
                " ".join(str(t) for t in (tags or ())),
                " ".join(str(c) for c in (cve_ids or ())),
            ),
        )

    _FTS_STOPWORDS = frozenset({
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
        "during", "for", "from", "how", "in", "into", "is", "it", "of", "on", "or",
        "our", "that", "the", "their", "this", "to", "was", "we", "what",
        "when", "where", "which", "who", "will", "with", "you", "your",
    })

    def _fts_ranked_doc_ids(self, query: str, *, limit: int) -> list[tuple[str, float]]:
        if not self._fts_enabled:
            return []
        raw_tokens = re.findall(r"[A-Za-z0-9_.\-]{2,40}", str(query or ""))
        tokens = [t for t in raw_tokens if t.lower() not in self._FTS_STOPWORDS]
        if not tokens:
            return []
        # Quote every token so untrusted query input cannot inject FTS5 operators.
        safe_expr = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in tokens[:16])
        try:
            rows = self._conn.execute(
                "SELECT doc_id, bm25(kb_fts) AS rank FROM kb_fts WHERE kb_fts MATCH ? ORDER BY rank ASC LIMIT ?",
                (safe_expr, max(1, min(100, int(limit)))),
            ).fetchall()
            return [(str(r[0]), float(r[1])) for r in rows]
        except sqlite3.OperationalError:
            return []

    def _load_existing(self) -> None:
        active_meta = self.vector_backend.embedding_metadata()
        stored_cfg = self._get_meta("embedding_config_sha256")
        stored_state = self._get_meta("indexing_state")
        if stored_state in ("reindexing", "corrupted"):
            self._migration_required = True
            self._indexing_state = stored_state
        if stored_cfg and stored_cfg != active_meta["config_sha256"]:
            # Refuse to mix incompatible embedding spaces!
            self._migration_required = True

        for (raw,) in self._conn.execute("SELECT payload FROM kb_docs ORDER BY ingested_at ASC"):
            try:
                d = json.loads(raw)
                doc = self.index.ingest(
                    doc_id=d["doc_id"],
                    title=d["title"],
                    body=d["body"],
                    source_uri=d["source_uri"],
                    authoritative_source=bool(d.get("authoritative_source", False)),
                    tags=d.get("tags", ()),
                    cve_ids=d.get("cve_ids", ()),
                    ttl_seconds=d.get("ttl_seconds", self.index.default_ttl_seconds),
                    ingested_at=datetime.fromisoformat(d["ingested_at"]),
                )
                self._content_hashes[doc.content_sha256] = doc.doc_id
                self._upsert_fts(doc.doc_id, doc.title, doc.body, doc.tags, doc.cve_ids)
                if not self._migration_required:
                    vrow = self._conn.execute(
                        "SELECT backend, config_sha256, dim, vec FROM kb_vectors WHERE doc_id = ?",
                        (doc.doc_id,),
                    ).fetchone()
                    if (
                        vrow is not None
                        and vrow[0] == active_meta["backend"]
                        and (not vrow[1] or vrow[1] == active_meta["config_sha256"])
                    ):
                        loaded_v = unpack_vector(vrow[3], expected_dim=active_meta["dim"])
                        if loaded_v:
                            self._vectors[doc.doc_id] = loaded_v
                        else:
                            self._corrupted_vectors_dropped += 1
                            self._migration_required = True
                    elif vrow is not None:
                        self._migration_required = True
                    else:
                        self._upsert_vector(doc.doc_id, doc.title, doc.body, doc.tags, doc.cve_ids)
                for cve in doc.cve_ids:
                    self._cve_sources[cve] = (doc.doc_id, doc.content_sha256)
                for pr in d.get("pkg_ranges", ()):
                    self._pkg_ranges.append(pr)
            except Exception:
                continue

    def ingest_safe(
        self,
        *,
        doc_id: str,
        title: str,
        body: str,
        source_uri: str,
        authoritative_source: bool = True,
        tags: list[str] | tuple[str, ...] = (),
        cve_ids: list[str] | tuple[str, ...] = (),
        affected_packages: list[dict[str, str]] | tuple[dict[str, str], ...] = (),
        ttl_seconds: int | None = None,
        ingested_at: datetime | None = None,
    ) -> IngestOutcome:
        """Sanitize prompt-injection payloads, deduplicate, detect conflicts, and persist."""
        raw_body = str(body or "")
        clean_title = sanitize_untrusted_evidence_text(title, max_len=200)
        clean_body = sanitize_untrusted_evidence_text(raw_body, max_len=2000)
        neutralized = "[INJECTION_DIRECTIVE_NEUTRALIZED]" in clean_body or "[INJECTION_DIRECTIVE_NEUTRALIZED]" in clean_title
        body_sha = hashlib.sha256(clean_body.encode("utf-8")).hexdigest()

        with self._lock:
            existing_id = self._content_hashes.get(body_sha)
            if existing_id is not None and existing_id != doc_id:
                return IngestOutcome(
                    doc_id=existing_id,
                    status="deduplicated",
                    poisoning_neutralized=neutralized,
                )

            conflict_with: str | None = None
            for cve in cve_ids:
                prev = self._cve_sources.get(cve)
                if prev is not None and prev[1] != body_sha and prev[0] != doc_id:
                    conflict_with = prev[0]
                    break

            if len(self.index._docs) >= self.max_docs and doc_id not in self.index._docs:
                oldest = next(iter(self.index._docs))
                self.index._docs.pop(oldest, None)
                self._pkg_ranges = [r for r in self._pkg_ranges if r.get("doc_id") != oldest]
                self._vectors.pop(oldest, None)
                self._conn.execute("DELETE FROM kb_docs WHERE doc_id = ?", (oldest,))
                self._conn.execute("DELETE FROM kb_vectors WHERE doc_id = ?", (oldest,))
                if self._fts_enabled:
                    self._conn.execute("DELETE FROM kb_fts WHERE doc_id = ?", (oldest,))

            # Replace any prior package ranges tied to this doc_id so updates cannot leave stale matches.
            self._pkg_ranges = [r for r in self._pkg_ranges if r.get("doc_id") != doc_id]

            doc = self.index.ingest(
                doc_id=doc_id,
                title=clean_title,
                body=clean_body,
                source_uri=source_uri,
                authoritative_source=authoritative_source,
                tags=tags,
                cve_ids=cve_ids,
                ttl_seconds=ttl_seconds,
                ingested_at=ingested_at,
            )
            self._content_hashes[doc.content_sha256] = doc.doc_id
            for cve in doc.cve_ids:
                self._cve_sources[cve] = (doc.doc_id, doc.content_sha256)

            pkg_entries: list[dict[str, str]] = []
            for ap in affected_packages:
                if isinstance(ap, dict) and ap.get("package") and ap.get("affected"):
                    rec = {
                        "package": str(ap["package"]).strip().lower(),
                        "affected": str(ap["affected"]).strip(),
                        "doc_id": doc.doc_id,
                        "cve_id": str(ap.get("cve_id") or (doc.cve_ids[0] if doc.cve_ids else doc.doc_id)),
                        "severity": str(ap.get("severity") or "MEDIUM").upper(),
                    }
                    pkg_entries.append(rec)
                    self._pkg_ranges.append(rec)

            persist_obj = {
                "doc_id": doc.doc_id,
                "title": doc.title,
                "body": doc.body,
                "source_uri": doc.source_uri,
                "authoritative_source": doc.authoritative_source,
                "tags": list(doc.tags),
                "cve_ids": list(doc.cve_ids),
                "ttl_seconds": self.index.default_ttl_seconds if ttl_seconds is None else int(ttl_seconds),
                "ingested_at": doc.ingested_at,
                "pkg_ranges": pkg_entries,
            }
            self._conn.execute(
                "INSERT OR REPLACE INTO kb_docs (doc_id, payload, ingested_at) VALUES (?, ?, ?)",
                (doc.doc_id, json.dumps(persist_obj, ensure_ascii=True), doc.ingested_at),
            )
            self._upsert_fts(doc.doc_id, doc.title, doc.body, doc.tags, doc.cve_ids)
            self._upsert_vector(doc.doc_id, doc.title, doc.body, doc.tags, doc.cve_ids)
            self._conn.commit()

            return IngestOutcome(
                doc_id=doc.doc_id,
                status="conflict_detected" if conflict_with else "ingested",
                poisoning_neutralized=neutralized,
                conflict_with=conflict_with,
            )

    def retrieve_advisory_rag(
        self,
        query: str,
        *,
        limit: int = 5,
        require_authoritative: bool = False,
        context: TaintedContext | None = None,
    ) -> dict[str, Any]:
        """Hybrid advisory retrieval: SQLite FTS5/BM25 + dense vector similarity via RRF.

        Never authorizes actions and marks caller context UNTRUSTED.
        Distinguishes local subword/n-gram dense vectors from neural transformer embeddings.
        """
        cap = max(1, min(25, int(limit)))
        bm25_scores: dict[str, float] = {}
        vector_scores: dict[str, float] = {}
        rrf_scores: dict[str, float] = {}
        fts_hits = self._fts_ranked_doc_ids(query, limit=cap * 3) if (query and query.strip() and self._fts_enabled) else []
        vec_hits = self._vector_ranked_doc_ids(query, limit=cap * 3) if (query and query.strip()) else []

        for did, score in fts_hits:
            bm25_scores[did] = score
        for did, score in vec_hits:
            vector_scores[did] = score

        ranked_lists: list[list[str]] = []
        if fts_hits:
            ranked_lists.append([d for d, _ in fts_hits])
        if vec_hits:
            ranked_lists.append([d for d, _ in vec_hits])

        if fts_hits and vec_hits:
            retrieval_mode = "hybrid_rrf_dense_fts5"
        elif fts_hits:
            retrieval_mode = "sqlite_fts5_bm25"
        elif vec_hits:
            retrieval_mode = "dense_vector_cosine"
        else:
            retrieval_mode = "lexical_substring"

        docs = []
        if ranked_lists:
            fused = reciprocal_rank_fusion(ranked_lists, k=60)
            now_check = datetime.now(timezone.utc)
            for doc_id, fused_score in fused:
                cand = self.index._docs.get(doc_id)
                if cand is None or cand.revoked:
                    continue
                try:
                    exp_c = datetime.fromisoformat(str(cand.expires_at).replace("Z", "+00:00"))
                    if exp_c.tzinfo is None:
                        exp_c = exp_c.replace(tzinfo=timezone.utc)
                    if exp_c <= now_check:
                        continue
                except Exception:
                    continue
                if require_authoritative and not cand.authoritative_source:
                    continue
                if self.index._compute_sha256(cand.body) != cand.content_sha256:
                    continue
                rrf_scores[doc_id] = round(fused_score, 6)
                docs.append(cand)
                if context is not None:
                    context.add(context.make_segment(cand.body, Label.UNTRUSTED, f"rag:{cand.source_uri}"))
                if len(docs) >= cap:
                    break
        if not docs and not (self._fts_enabled and query and query.strip()):
            docs = self.index.retrieve(
                query,
                require_authoritative=require_authoritative,
                context=context,
            )[:cap]
        elif not docs:
            retrieval_mode = "hybrid_no_match"
        now_dt = datetime.now(timezone.utc)
        results: list[dict[str, Any]] = []
        for d in docs:
            is_stale = False
            try:
                exp_dt = datetime.fromisoformat(str(d.expires_at).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                is_stale = exp_dt <= now_dt
            except Exception:
                is_stale = True
            entry = {
                "doc_id": d.doc_id,
                "title": d.title,
                "source_uri": d.source_uri,
                "authoritative_source": d.authoritative_source,
                "content_sha256": d.content_sha256,
                "tags": list(d.tags),
                "cve_ids": list(d.cve_ids),
                "ingested_at": d.ingested_at,
                "expires_at": d.expires_at,
                "is_stale": is_stale,
                "freshness": "stale" if is_stale else "fresh",
                "excerpt": d.body[:240],
            }
            if d.doc_id in bm25_scores:
                entry["bm25_rank"] = round(bm25_scores[d.doc_id], 4)
            if d.doc_id in vector_scores:
                entry["vector_cosine"] = round(vector_scores[d.doc_id], 4)
            if d.doc_id in rrf_scores:
                entry["rrf_score"] = rrf_scores[d.doc_id]
            results.append(entry)
        vmeta = self.vector_backend.embedding_metadata()
        return {
            "query": query,
            "count": len(results),
            "retrieval_mode": retrieval_mode,
            "vector_backend": vmeta["backend"],
            "embedding_model": vmeta["model_name"],
            "embedding_model_version": vmeta["model_version"],
            "embedding_dim": vmeta["dim"],
            "local_only": vmeta["local_only"],
            "vector_similarity_active": bool(vec_hits),
            "neural_embeddings_active": bool(vmeta["is_neural"] and vec_hits),
            "semantic_vector_rag": bool(vmeta["is_neural"]),
            "migration_required": self._migration_required,
            "fallback_reason": self._vector_fallback_reason,
            "results": results,
            "advisory_only": True,
            "can_authorize": False,
            "provenance_label": Label.UNTRUSTED.value,
        }

    def match_package_vulnerabilities(self, package_name: str, installed_version: str) -> dict[str, Any]:
        """Version-aware dependency vulnerability check. Zero matches != proven safe."""
        norm = package_name.strip().lower()
        matches: list[dict[str, str]] = []
        with self._lock:
            for rec in self._pkg_ranges:
                if rec["package"] == norm and version_satisfies_constraint(installed_version, rec["affected"]):
                    matches.append(dict(rec))
        return {
            "package": norm,
            "installed_version": installed_version,
            "vulnerable": bool(matches),
            "matches": matches,
            "advisory_only": True,
            "safety_note": (
                "Known advisory match found."
                if matches
                else "no_known_matching_advisory_does_not_prove_safety"
            ),
        }

    def close(self) -> None:
        self._conn.close()


def ingest_taxonomy_records(
    kb: PersistentKnowledgeBase,
    *,
    source_name: str,
    records: list[dict[str, Any]],
) -> list[IngestOutcome]:
    """Ingest CWE, MITRE ATT&CK, MITRE ATLAS, or OWASP GenAI advisory records safely."""
    norm_src = source_name.strip().lower()
    allowed_sources = {"cwe", "capec", "mitre_attack", "mitre_atlas", "owasp_genai", "owasp_top10"}
    if norm_src not in allowed_sources:
        raise ValueError(f"Unsupported taxonomy source: {source_name!r}")
    outcomes: list[IngestOutcome] = []
    for rec in records:
        if not isinstance(rec, dict) or not rec.get("id") or not rec.get("title"):
            continue
        rid = str(rec["id"]).strip()
        outcomes.append(
            kb.ingest_safe(
                doc_id=f"{norm_src}:{rid}",
                title=str(rec["title"]),
                body=str(rec.get("description") or rec["title"]),
                source_uri=str(rec.get("source_uri") or f"{norm_src}://{rid}"),
                authoritative_source=True,
                tags=(norm_src, rid.lower(), *(str(t).lower() for t in rec.get("tags", ()))),
                cve_ids=tuple(str(c) for c in rec.get("cve_ids", ())),
                affected_packages=tuple(rec.get("affected_packages", ())),
            )
        )
    return outcomes


def correlate_incident_with_rag(
    incident: dict[str, Any],
    kb: PersistentKnowledgeBase,
) -> dict[str, Any]:
    """Enrich a P10 incident with advisory RAG citations for P11 Security Analyst Copilot."""
    query_terms = [
        *(str(i).replace("_", " ") for i in incident.get("indicators", ())),
        str(incident.get("summary") or ""),
    ]
    rag = kb.retrieve_advisory_rag(" ".join(query_terms), limit=5)
    return {
        "incident_id": incident.get("incident_id"),
        "advisory_only": True,
        "can_authorize": False,
        "matched_advisories": rag["results"],
    }


SUPPORTED_INTEL_FEEDS = (
    "nvd",
    "osv",
    "cisa_kev",
    "cwe",
    "capec",
    "mitre_attack",
    "mitre_atlas",
    "owasp_genai",
    "owasp_top10",
)


class FeedRefreshController:
    """Tracks manual/optional-scheduled intel feed refresh status without requiring network at startup."""

    def __init__(self, kb: PersistentKnowledgeBase, *, stale_after_seconds: int = 86400) -> None:
        self.kb = kb
        self.stale_after_seconds = max(1, int(stale_after_seconds))
        self._lock = threading.Lock()
        self._feeds: dict[str, dict[str, Any]] = {
            name: {
                "feed": name,
                "last_success_at": None,
                "last_error": None,
                "last_ingested": 0,
            }
            for name in SUPPORTED_INTEL_FEEDS
        }
        self._stop_event = threading.Event()
        self._scheduler_thread: threading.Thread | None = None

    def refresh_from_records(
        self,
        *,
        source_name: str,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Refresh a feed offline from validated local payloads (never touches the network)."""
        norm = source_name.strip().lower()
        if norm not in self._feeds:
            with self._lock:
                # Track error without creating unbounded unknown keys
                pass
            raise ValueError(f"Unsupported feed source: {source_name!r}")
        now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        try:
            if norm in ("cwe", "capec", "mitre_attack", "mitre_atlas", "owasp_genai", "owasp_top10"):
                outcomes = ingest_taxonomy_records(self.kb, source_name=norm, records=records)
            else:
                outcomes = []
                for rec in records:
                    if not isinstance(rec, dict) or not rec.get("id") or not rec.get("title"):
                        continue
                    outcomes.append(
                        self.kb.ingest_safe(
                            doc_id=f"{norm}:{rec['id']}",
                            title=str(rec["title"]),
                            body=str(rec.get("description") or rec["title"]),
                            source_uri=str(rec.get("source_uri") or f"{norm}://{rec['id']}"),
                            authoritative_source=True,
                            tags=(norm, *(str(t).lower() for t in rec.get("tags", ()))),
                            cve_ids=tuple(str(c) for c in rec.get("cve_ids", ())),
                            affected_packages=tuple(rec.get("affected_packages", ())),
                        )
                    )
        except Exception as exc:
            with self._lock:
                self._feeds[norm]["last_error"] = f"{type(exc).__name__}: {exc}"
            raise

        with self._lock:
            self._feeds[norm]["last_success_at"] = now_iso
            self._feeds[norm]["last_error"] = None
            self._feeds[norm]["last_ingested"] = len(outcomes)
        return {
            "feed": norm,
            "ingested": sum(1 for o in outcomes if o.status == "ingested"),
            "deduplicated": sum(1 for o in outcomes if o.status == "deduplicated"),
            "conflicts": sum(1 for o in outcomes if o.status == "conflict_detected"),
            "poisoning_neutralized": sum(1 for o in outcomes if o.poisoning_neutralized),
        }

    def record_error(self, source_name: str, error_msg: str) -> None:
        norm = source_name.strip().lower()
        with self._lock:
            if norm in self._feeds:
                self._feeds[norm]["last_error"] = str(error_msg)[:200]

    def status(self, *, now: datetime | None = None) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        feeds_out: list[dict[str, Any]] = []
        with self._lock:
            for name in SUPPORTED_INTEL_FEEDS:
                rec = self._feeds[name]
                last_ok = rec["last_success_at"]
                if rec["last_error"]:
                    freshness = "error"
                elif not last_ok:
                    freshness = "never_refreshed"
                else:
                    age = (ts - datetime.fromisoformat(last_ok)).total_seconds()
                    freshness = "stale" if age > self.stale_after_seconds else "fresh"
                feeds_out.append({
                    **rec,
                    "freshness": freshness,
                })
        return {
            "offline_mode": True,
            "kb_stats": {
                "total_docs": len(self.kb.index._docs),
                "tracked_cves": len(self.kb._cve_sources),
                "tracked_pkg_ranges": len(self.kb._pkg_ranges),
                **self.kb.vector_health(),
            },
            "feeds": feeds_out,
        }

    def start_scheduled(self, callback, *, interval_seconds: float = 3600.0) -> None:
        """Optional explicit scheduled refresh loop (never auto-started)."""
        self.stop()
        self._stop_event.clear()
        interval = max(1.0, float(interval_seconds))

        def _loop() -> None:
            while not self._stop_event.wait(interval):
                try:
                    callback()
                except Exception:
                    pass

        self._scheduler_thread = threading.Thread(target=_loop, daemon=True)
        self._scheduler_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._scheduler_thread is not None:
            self._scheduler_thread.join(timeout=1.0)
            self._scheduler_thread = None

