"""Event-driven threat intelligence pipeline reusing PersistentKnowledgeBase and opt-in feed adapters.

Strictly advisory: never grants permissions or overrides deterministic ALLOW/ASK/BLOCK.
External lookups are DISABLED by default to preserve offline local-first operation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import threading
import time
from typing import Any, Callable
import urllib.parse

from firewall.intel_feeds import (
    DEFAULT_FEED_URLS,
    fetch_feed_json,
    fetch_feed_text,
    fetch_mitre_atlas_yaml,
    normalize_feed_records,
    query_osv_package,
)
from firewall.intel_kb import PersistentKnowledgeBase

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass(frozen=True)
class ExtractedIndicators:
    event_type: str
    server_id: str | None
    tool_name: str | None
    definition_sha256: str | None
    package_name: str | None
    package_version: str | None
    ecosystem: str | None
    cve_ids: tuple[str, ...]
    domains: tuple[str, ...]
    behavior_tags: tuple[str, ...]

    def cache_key(self) -> str:
        raw = json.dumps({
            "event_type": self.event_type,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "definition_sha256": self.definition_sha256,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "ecosystem": self.ecosystem,
            "cve_ids": list(self.cve_ids),
            "domains": list(self.domains),
            "behavior_tags": list(self.behavior_tags),
        }, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def extract_indicators(event_type: str, payload: dict[str, Any]) -> ExtractedIndicators:
    """Extract normalized security indicators from runtime events."""
    text_blob = json.dumps(payload, default=str, ensure_ascii=True)
    cves = sorted({m.upper() for m in _CVE_RE.findall(text_blob)})

    domains: list[str] = []
    for key in ("url", "destination", "endpoint_url"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            parsed = urllib.parse.urlparse(val.strip())
            if parsed.hostname:
                domains.append(parsed.hostname.lower())
    if isinstance(payload.get("domain"), str) and payload["domain"].strip():
        domains.append(payload["domain"].strip().lower())

    tags: list[str] = []
    for t in payload.get("indicators", payload.get("tags", ())):
        if isinstance(t, str) and t.strip():
            tags.append(t.strip().lower())
    if event_type in ("mcp_drift", "mcp_register"):
        tags.append(event_type)
    if payload.get("risk_tier") == "external":
        tags.append("exfiltration")

    return ExtractedIndicators(
        event_type=event_type.strip().lower(),
        server_id=str(payload["server_id"]) if payload.get("server_id") else None,
        tool_name=str(payload["tool_name"]) if payload.get("tool_name") else None,
        definition_sha256=str(payload["definition_sha256"]) if payload.get("definition_sha256") else None,
        package_name=str(payload["package_name"]).lower() if payload.get("package_name") else None,
        package_version=str(payload["package_version"]) if payload.get("package_version") else None,
        ecosystem=str(payload["ecosystem"]).lower() if payload.get("ecosystem") else None,
        cve_ids=tuple(cves),
        domains=tuple(sorted(set(domains))),
        behavior_tags=tuple(sorted(set(tags))),
    )


def select_relevant_sources(ind: ExtractedIndicators) -> list[str]:
    """Select only the authoritative intelligence sources relevant to the indicators."""
    sources: list[str] = []
    if ind.package_name or ind.package_version:
        sources.extend(["osv", "nvd", "cisa_kev"])
    if ind.cve_ids:
        sources.extend(["nvd", "cisa_kev"])
    if ind.domains:
        sources.extend(["cwe", "mitre_attack"])
    if ind.tool_name or ind.behavior_tags:
        sources.extend(["owasp_genai", "mitre_atlas", "mitre_attack"])
    # Preserve order, deduplicate
    seen: set[str] = set()
    return [s for s in sources if not (s in seen or seen.add(s))]


@dataclass(frozen=True)
class IntelAssessment:
    status: str  # "ASSESSED" | "STALE" | "UNKNOWN"
    event_type: str
    cache_hit: bool
    sources_selected: tuple[str, ...]
    matched_advisories: tuple[dict[str, Any], ...]
    package_vulnerabilities: dict[str, Any] | None
    external_lookup_attempted: bool
    lookup_error: str | None
    source_citations: tuple[dict[str, str], ...] = ()
    advisory_only: bool = True
    can_authorize: bool = False
    safety_note: str = "no_finding_does_not_prove_safety"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "event_type": self.event_type,
            "cache_hit": self.cache_hit,
            "sources_selected": list(self.sources_selected),
            "matched_advisories": list(self.matched_advisories),
            "source_citations": list(self.source_citations),
            "package_vulnerabilities": self.package_vulnerabilities,
            "external_lookup_attempted": self.external_lookup_attempted,
            "lookup_error": self.lookup_error,
            "advisory_only": True,
            "can_authorize": False,
            "safety_note": self.safety_note,
        }


def _extract_citations(advisories: list[dict[str, Any]]) -> tuple[dict[str, str], ...]:
    citations: list[dict[str, str]] = []
    seen: set[str] = set()
    for adv in advisories:
        doc_id = str(adv.get("doc_id") or adv.get("id") or "")
        source_uri = str(adv.get("source_uri") or adv.get("url") or "")
        title = str(adv.get("title") or doc_id)
        key = f"{doc_id}|{source_uri}"
        if key and key not in seen:
            seen.add(key)
            citations.append({
                "doc_id": doc_id,
                "source_uri": source_uri,
                "title": title,
            })
    return tuple(citations)


class EventDrivenIntelPipeline:
    """Local-first, cached, rate-limited, opt-in external threat intelligence pipeline."""

    def __init__(
        self,
        kb: PersistentKnowledgeBase,
        *,
        enable_external_lookup: bool = False,
        cache_ttl_seconds: int = 300,
        max_cache_entries: int = 256,
        max_lookups_per_minute: int = 30,
        external_fetcher: Callable[[str, str], dict[str, Any]] | None = None,
    ) -> None:
        self.kb = kb
        self.enable_external_lookup = bool(enable_external_lookup)
        self.cache_ttl_seconds = max(1, int(cache_ttl_seconds))
        self.max_cache_entries = max(10, int(max_cache_entries))
        self.max_lookups_per_minute = max(1, int(max_lookups_per_minute))
        self._external_fetcher = external_fetcher or (lambda feed, url: fetch_feed_json(feed, url))
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, IntelAssessment]] = {}
        self._rate_window: list[float] = []

    def _allow_external_rate(self, now: float) -> bool:
        with self._lock:
            self._rate_window = [t for t in self._rate_window if now - t < 60.0]
            if len(self._rate_window) >= self.max_lookups_per_minute:
                return False
            self._rate_window.append(now)
            return True

    def assess_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        now_ts: float | None = None,
    ) -> IntelAssessment:
        now = time.time() if now_ts is None else now_ts
        ind = extract_indicators(event_type, payload)
        ckey = ind.cache_key()

        with self._lock:
            cached = self._cache.get(ckey)
            if cached is not None and (now - cached[0]) < self.cache_ttl_seconds:
                prev = cached[1]
                return IntelAssessment(
                    status=prev.status,
                    event_type=prev.event_type,
                    cache_hit=True,
                    sources_selected=prev.sources_selected,
                    matched_advisories=prev.matched_advisories,
                    package_vulnerabilities=prev.package_vulnerabilities,
                    external_lookup_attempted=False,
                    lookup_error=prev.lookup_error,
                    source_citations=prev.source_citations,
                    safety_note=prev.safety_note,
                )

        sources = tuple(select_relevant_sources(ind))
        query_terms = [
            *(ind.cve_ids),
            *(ind.behavior_tags),
            *([ind.tool_name] if ind.tool_name else []),
            *([ind.package_name] if ind.package_name else []),
        ]
        query = " ".join(t.replace("_", " ") for t in query_terms if t)
        rag = self.kb.retrieve_advisory_rag(query, limit=5) if query else {"results": []}
        matched = list(rag.get("results", ()))

        pkg_vuln: dict[str, Any] | None = None
        if ind.package_name and ind.package_version:
            pkg_vuln = self.kb.match_package_vulnerabilities(ind.package_name, ind.package_version)

        external_attempted = False
        lookup_error: str | None = None
        has_local = bool(matched) or bool(pkg_vuln and pkg_vuln.get("vulnerable"))

        if not has_local and self.enable_external_lookup and self._allow_external_rate(now):
            for src in sources:
                url = DEFAULT_FEED_URLS.get(src)
                if not url:
                    continue
                external_attempted = True
                try:
                    if src == "osv":
                        if not (ind.package_name and ind.ecosystem):
                            continue
                        raw = query_osv_package(
                            ecosystem=ind.ecosystem,
                            package_name=ind.package_name,
                            version=ind.package_version,
                            url=url,
                        )
                    elif src == "mitre_atlas":
                        raw, _resolved = fetch_mitre_atlas_yaml(url)
                    elif src == "owasp_genai":
                        raw = fetch_feed_text(src, url)
                    else:
                        raw = self._external_fetcher(src, url)
                    for rec in normalize_feed_records(src, raw):
                        self.kb.ingest_safe(
                            doc_id=f"{src}:{rec['id']}",
                            title=str(rec["title"]),
                            body=str(rec.get("description") or rec["title"]),
                            source_uri=str(rec.get("source_uri") or f"{src}://{rec['id']}"),
                            authoritative_source=True,
                            tags=tuple(rec.get("tags", (src,))),
                            cve_ids=tuple(rec.get("cve_ids", ())),
                        )
                    matched = list(self.kb.retrieve_advisory_rag(query, limit=5).get("results", ()))
                    if ind.package_name and ind.package_version:
                        pkg_vuln = self.kb.match_package_vulnerabilities(ind.package_name, ind.package_version)
                except Exception as exc:
                    lookup_error = f"{src}:{type(exc).__name__}"

        citations = _extract_citations(matched)
        has_stale = any(
            str(m.get("freshness") or "").lower() == "stale" or bool(m.get("is_stale"))
            for m in matched
        )
        if matched or (pkg_vuln and pkg_vuln.get("vulnerable")):
            if has_stale and not (pkg_vuln and pkg_vuln.get("vulnerable")):
                status = "STALE"
                note = "Matched local advisory evidence is stale; refresh recommended."
            else:
                status = "ASSESSED"
                note = "Advisory evidence matched local/refreshed KB."
        elif lookup_error:
            status = "UNKNOWN"
            note = f"External lookup failed safely ({lookup_error}); no_finding_does_not_prove_safety"
        else:
            status = "UNKNOWN"
            note = "no_finding_does_not_prove_safety"

        result = IntelAssessment(
            status=status,
            event_type=ind.event_type,
            cache_hit=False,
            sources_selected=sources,
            matched_advisories=tuple(matched),
            package_vulnerabilities=pkg_vuln,
            external_lookup_attempted=external_attempted,
            lookup_error=lookup_error,
            source_citations=citations,
            safety_note=note,
        )
        with self._lock:
            if len(self._cache) >= self.max_cache_entries:
                oldest = next(iter(self._cache))
                self._cache.pop(oldest, None)
            self._cache[ckey] = (now, result)
        return result
