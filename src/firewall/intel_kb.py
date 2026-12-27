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
    ) -> None:
        self._lock = threading.Lock()
        self.max_docs = max(10, int(max_docs))
        self.index = AdvisoryKnowledgeIndex(default_ttl_seconds=default_ttl_seconds)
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
        self._conn.commit()
        self._load_existing()

    def _load_existing(self) -> None:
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
                self._conn.execute("DELETE FROM kb_docs WHERE doc_id = ?", (oldest,))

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
        """Advisory RAG retrieval. Never authorizes actions and marks context UNTRUSTED."""
        docs = self.index.retrieve(
            query,
            require_authoritative=require_authoritative,
            context=context,
        )[: max(1, min(25, int(limit)))]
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
            results.append({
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
            })
        return {
            "query": query,
            "count": len(results),
            "advisory_only": True,
            "can_authorize": False,
            "provenance_label": Label.UNTRUSTED.value,
            "results": results,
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
    allowed_sources = {"cwe", "mitre_attack", "mitre_atlas", "owasp_genai"}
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
    "mitre_attack",
    "mitre_atlas",
    "owasp_genai",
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
            if norm in ("cwe", "mitre_attack", "mitre_atlas", "owasp_genai"):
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

