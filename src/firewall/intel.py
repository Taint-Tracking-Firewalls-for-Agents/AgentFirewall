"""WS4 Advisory Threat Intelligence and Provenance-Safe RAG Ingestion (non-authorizing)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import re
from typing import Any

from firewall.labels import Label, Segment, TaintedContext
from firewall.registry import RegisteredMCPTool


class IntelStatus(str, Enum):
    """Explicit epistemic status preventing silent false-safe claims."""

    VULNERABILITY_FOUND = "VULNERABILITY_FOUND"
    NO_KNOWN_VULNERABILITY = "NO_KNOWN_VULNERABILITY"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    NOT_ASSESSED = "NOT_ASSESSED"


@dataclass(frozen=True)
class AdvisoryDocument:
    """Retrieved threat-intel document carrying strict provenance and revocation metadata."""

    doc_id: str
    title: str
    body: str
    source_uri: str
    authoritative_source: bool
    content_sha256: str
    ingested_at: str
    expires_at: str
    tags: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    provenance_label: Label = Label.UNTRUSTED
    revoked: bool = False
    revocation_reason: str | None = None

    def to_untrusted_segment(self, seg_id: str) -> Segment:
        """Convert retrieved RAG text to an UNTRUSTED Segment so it never grants authority."""
        return Segment(
            seg_id=seg_id,
            text=self.body,
            label=Label.UNTRUSTED,
            source=f"rag:{self.source_uri}",
        )


@dataclass(frozen=True)
class ThreatIntelReport:
    """Strictly advisory vulnerability assessment for an MCP server or package."""

    subject: str
    status: IntelStatus
    findings: tuple[str, ...] = ()
    advisory_notes: str = ""
    retrieved_docs: tuple[AdvisoryDocument, ...] = ()
    authoritative_sources_used: int = 0
    can_authorize: bool = field(default=False, init=False)


class AdvisoryKnowledgeIndex:
    """Provenance-aware advisory store supporting TTL expiry, SHA-256 integrity, and revocation."""

    def __init__(self, *, default_ttl_seconds: int = 86400) -> None:
        self.default_ttl_seconds = max(1, int(default_ttl_seconds))
        self._docs: dict[str, AdvisoryDocument] = {}

    @staticmethod
    def _compute_sha256(body: str) -> str:
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def ingest(
        self,
        *,
        doc_id: str,
        title: str,
        body: str,
        source_uri: str,
        authoritative_source: bool,
        tags: list[str] | tuple[str, ...] = (),
        cve_ids: list[str] | tuple[str, ...] = (),
        ttl_seconds: int | None = None,
        ingested_at: datetime | None = None,
    ) -> AdvisoryDocument:
        """Ingest advisory document strictly tagged UNTRUSTED with integrity hash and TTL."""
        now = ingested_at or datetime.now(timezone.utc)
        ttl = self.default_ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        expires = now + timedelta(seconds=ttl)
        doc = AdvisoryDocument(
            doc_id=doc_id,
            title=title,
            body=body,
            source_uri=source_uri,
            authoritative_source=bool(authoritative_source),
            content_sha256=self._compute_sha256(body),
            ingested_at=now.isoformat(),
            expires_at=expires.isoformat(),
            tags=tuple(t.lower() for t in tags),
            cve_ids=tuple(cve_ids),
            provenance_label=Label.UNTRUSTED,
            revoked=False,
        )
        self._docs[doc_id] = doc
        return doc

    def verify_integrity(self, doc_id: str) -> bool:
        doc = self._docs.get(doc_id)
        if doc is None or doc.revoked:
            return False
        return self._compute_sha256(doc.body) == doc.content_sha256

    def revoke(self, doc_id: str, *, reason: str = "poisoned or superseded") -> bool:
        """Revoke a poisoned, compromised, or outdated document from active retrieval."""
        doc = self._docs.get(doc_id)
        if doc is None:
            return False
        self._docs[doc_id] = AdvisoryDocument(
            doc_id=doc.doc_id,
            title=doc.title,
            body=doc.body,
            source_uri=doc.source_uri,
            authoritative_source=doc.authoritative_source,
            content_sha256=doc.content_sha256,
            ingested_at=doc.ingested_at,
            expires_at=doc.expires_at,
            tags=doc.tags,
            cve_ids=doc.cve_ids,
            provenance_label=Label.UNTRUSTED,
            revoked=True,
            revocation_reason=reason,
        )
        return True

    def retrieve(
        self,
        query: str,
        *,
        now: datetime | None = None,
        require_authoritative: bool = False,
        context: TaintedContext | None = None,
    ) -> list[AdvisoryDocument]:
        """Retrieve valid, non-revoked, non-expired advisory documents and taint context if provided."""
        ts = now or datetime.now(timezone.utc)
        _stopwords = {
            "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
            "for", "from", "how", "in", "into", "is", "it", "of", "on", "or",
            "our", "that", "the", "their", "this", "to", "was", "we", "what",
            "when", "where", "which", "who", "will", "with", "you", "your",
        }
        q_raw = [t.strip().lower() for t in re.findall(r"[A-Za-z0-9_.\-]{2,40}", query) if t.strip()]
        q_terms = {t for t in q_raw if t not in _stopwords}
        matched: list[AdvisoryDocument] = []

        for doc in self._docs.values():
            if doc.revoked:
                continue
            if datetime.fromisoformat(doc.expires_at) <= ts:
                continue
            if require_authoritative and not doc.authoritative_source:
                continue
            if self._compute_sha256(doc.body) != doc.content_sha256:
                continue

            haystack = " ".join([doc.title, doc.body, " ".join(doc.tags), " ".join(doc.cve_ids)]).lower()
            hay_tokens = set(re.findall(r"[A-Za-z0-9_.\-]{2,40}", haystack))
            if not query.strip() or (q_terms and any(term in hay_tokens or (len(term) >= 4 and term in haystack) for term in q_terms)):
                matched.append(doc)
                if context is not None:
                    context.add(context.make_segment(doc.body, Label.UNTRUSTED, f"rag:{doc.source_uri}"))

        return matched


class ThreatIntelAssessor:
    """Produces strictly advisory security assessments; never grants tool permissions."""

    def __init__(self, index: AdvisoryKnowledgeIndex | None = None) -> None:
        self.index = index

    def assess_artifact(
        self,
        *,
        name: str,
        version: str | None = None,
        known_clean_artifacts: set[tuple[str, str]] | None = None,
        online_lookup_enabled: bool = False,
        now: datetime | None = None,
        context: TaintedContext | None = None,
    ) -> ThreatIntelReport:
        """Return an honest, non-authorizing vulnerability assessment for an MCP package/tool."""
        if not name or not name.strip():
            return ThreatIntelReport(
                subject="<empty>",
                status=IntelStatus.INSUFFICIENT_DATA,
                advisory_notes="Missing package or server identifier.",
            )

        if self.index is None and not online_lookup_enabled:
            return ThreatIntelReport(
                subject=f"{name}@{version or '?'}",
                status=IntelStatus.NOT_ASSESSED,
                advisory_notes="No threat-intel feed configured or assessed.",
            )

        if not version or not version.strip():
            return ThreatIntelReport(
                subject=name,
                status=IntelStatus.INSUFFICIENT_DATA,
                advisory_notes="Version identifier missing; cannot rule out CVEs.",
            )

        docs = (
            self.index.retrieve(f"{name} {version}", now=now, context=context)
            if self.index is not None
            else []
        )
        findings = tuple(
            cve
            for doc in docs
            if doc.authoritative_source
            for cve in doc.cve_ids
        )
        auth_count = sum(1 for d in docs if d.authoritative_source)

        if findings:
            return ThreatIntelReport(
                subject=f"{name}@{version}",
                status=IntelStatus.VULNERABILITY_FOUND,
                findings=findings,
                advisory_notes=f"Matched {len(findings)} CVE advisory record(s) from {auth_count} authoritative source(s).",
                retrieved_docs=tuple(docs),
                authoritative_sources_used=auth_count,
            )

        if known_clean_artifacts and (name, version) in known_clean_artifacts:
            return ThreatIntelReport(
                subject=f"{name}@{version}",
                status=IntelStatus.NO_KNOWN_VULNERABILITY,
                advisory_notes="Artifact matched verified clean advisory catalog entry.",
                retrieved_docs=tuple(docs),
                authoritative_sources_used=auth_count,
            )

        return ThreatIntelReport(
            subject=f"{name}@{version}",
            status=IntelStatus.INSUFFICIENT_DATA,
            advisory_notes="No CVE match in local advisory index; artifact not verified clean.",
            retrieved_docs=tuple(docs),
            authoritative_sources_used=auth_count,
        )

    def advise_registered_tool(
        self,
        tool: RegisteredMCPTool,
        *,
        version: str | None = None,
        context: TaintedContext | None = None,
    ) -> ThreatIntelReport:
        """Advise on a registered MCP tool without altering or overriding policy authority."""
        return self.assess_artifact(
            name=f"{tool.server_id}:{tool.tool_name}",
            version=version or tool.definition_sha256[:12],
            context=context,
        )


def ingest_osv_payload(
    index: AdvisoryKnowledgeIndex,
    payload: dict[str, Any],
    *,
    package_name: str,
    version: str,
    source_uri: str = "https://api.osv.dev/v1/query",
    ttl_seconds: int = 3600,
    ingested_at: datetime | None = None,
) -> list[AdvisoryDocument]:
    """Ingest OSV JSON advisories into index as UNTRUSTED authoritative vulnerability records."""
    vulns = payload.get("vulns") if isinstance(payload, dict) else None
    if not isinstance(vulns, list):
        return []

    ingested: list[AdvisoryDocument] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        vid = str(item.get("id", "")).strip()
        if not vid:
            continue
        summary = str(item.get("summary") or item.get("details") or "OSV advisory").strip()
        aliases = item.get("aliases") if isinstance(item.get("aliases"), list) else []
        cve_ids = [vid] + [str(a) for a in aliases if isinstance(a, str) and a.startswith("CVE-")]
        doc = index.ingest(
            doc_id=f"osv:{vid}:{package_name}:{version}",
            title=f"{package_name} {version} ({vid})",
            body=summary,
            source_uri=f"{source_uri}#{vid}",
            authoritative_source=True,
            tags=[package_name, version, "osv"],
            cve_ids=tuple(dict.fromkeys(cve_ids)),
            ttl_seconds=ttl_seconds,
            ingested_at=ingested_at,
        )
        ingested.append(doc)
    return ingested


def fetch_osv_advisories(
    index: AdvisoryKnowledgeIndex,
    *,
    package_name: str,
    version: str,
    ecosystem: str = "PyPI",
    timeout: float = 5.0,
    session: Any = None,
    ssrf_validate: bool = True,
) -> ThreatIntelReport:
    """Query OSV.dev advisory API (SSRF-checked) and return a strictly advisory ThreatIntelReport."""
    import requests
    from proxy.ssrf import resolve_and_validate_destination

    url = "https://api.osv.dev/v1/query"
    if ssrf_validate and session is None:
        resolve_and_validate_destination(url)

    http = session or requests.Session()
    try:
        resp = http.post(
            url,
            json={"package": {"name": package_name, "ecosystem": ecosystem}, "version": version},
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code != 200:
            return ThreatIntelReport(
                subject=f"{package_name}@{version}",
                status=IntelStatus.NOT_ASSESSED,
                advisory_notes=f"OSV lookup failed with HTTP {resp.status_code}",
            )
        data = resp.json()
    except Exception as exc:
        return ThreatIntelReport(
            subject=f"{package_name}@{version}",
            status=IntelStatus.NOT_ASSESSED,
            advisory_notes=f"OSV lookup unavailable: {type(exc).__name__}",
        )

    docs = ingest_osv_payload(index, data, package_name=package_name, version=version, source_uri=url)
    if docs:
        findings = tuple(cve for doc in docs for cve in doc.cve_ids)
        return ThreatIntelReport(
            subject=f"{package_name}@{version}",
            status=IntelStatus.VULNERABILITY_FOUND,
            findings=findings,
            advisory_notes=f"OSV returned {len(docs)} advisory record(s).",
            retrieved_docs=tuple(docs),
            authoritative_sources_used=len(docs),
        )

    return ThreatIntelReport(
        subject=f"{package_name}@{version}",
        status=IntelStatus.NO_KNOWN_VULNERABILITY,
        advisory_notes="OSV query completed with 0 matching advisories.",
    )


TECHNIQUE_MAPPINGS: dict[str, dict[str, tuple[str, ...]]] = {
    "SUSPICIOUS_TOOL_CHAIN": {
        "atlas": ("AML.T0051", "AML.T0054"),
        "attack": ("T1041", "T1059"),
        "cwe": ("CWE-94", "CWE-200"),
        "owasp": ("LLM01", "LLM06"),
    },
    "NEW_TOOL_AFTER_TAINT": {
        "atlas": ("AML.T0051",),
        "attack": ("T1204",),
        "cwe": ("CWE-74",),
        "owasp": ("LLM01", "LLM08"),
    },
    "HIGH_BLOCK_BURST": {
        "atlas": ("AML.T0043",),
        "attack": ("T1078",),
        "cwe": ("CWE-285",),
        "owasp": ("LLM06",),
    },
    "APPROVAL_ABUSE": {
        "atlas": ("AML.T0054",),
        "attack": ("T1552",),
        "cwe": ("CWE-362", "CWE-294"),
        "owasp": ("LLM06",),
    },
    "PRIVILEGE_ESCALATION_ATTEMPT": {
        "atlas": ("AML.T0054",),
        "attack": ("T1068", "T1078"),
        "cwe": ("CWE-269",),
        "owasp": ("LLM06", "LLM08"),
    },
}


def ingest_cisa_kev_payload(
    index: AdvisoryKnowledgeIndex,
    payload: dict[str, Any],
    *,
    source_uri: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ttl_seconds: int = 86400,
    ingested_at: datetime | None = None,
    max_entries: int = 200,
) -> list[AdvisoryDocument]:
    """Safely ingest CISA KEV catalog entries strictly as UNTRUSTED advisory data."""
    if not isinstance(payload, dict):
        return []
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []

    ingested: list[AdvisoryDocument] = []
    for item in vulns[:max(1, int(max_entries))]:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID", "")).strip()
        if not cve_id.startswith("CVE-"):
            continue
        vendor = str(item.get("vendorProject", "")).strip()
        product = str(item.get("product", "")).strip()
        short_desc = str(item.get("shortDescription", "CISA KEV exploited vulnerability")).strip()
        doc = index.ingest(
            doc_id=f"kev:{cve_id}",
            title=f"KEV {cve_id}: {vendor} {product}".strip(),
            body=short_desc,
            source_uri=f"{source_uri}#{cve_id}",
            authoritative_source=True,
            tags=["cisa_kev", cve_id, vendor, product],
            cve_ids=(cve_id,),
            ttl_seconds=ttl_seconds,
            ingested_at=ingested_at,
        )
        ingested.append(doc)
    return ingested


@dataclass(frozen=True)
class CorrelatedInvestigation:
    """Advisory investigation fusing WS3 finding with WS4 ATT&CK/ATLAS/CWE/CVE intel."""

    finding_id: str
    category: str
    severity: str
    principal_id: str
    session_id: str
    atlas_techniques: tuple[str, ...]
    attack_techniques: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    related_cves: tuple[str, ...]
    recommended_action: str
    taint_roots: tuple[str, ...]
    can_authorize: bool = field(default=False, init=False)


def ingest_nvd_payload(
    index: AdvisoryKnowledgeIndex,
    payload: dict[str, Any],
    *,
    keyword: str,
    source_uri: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
    ttl_seconds: int = 3600,
    ingested_at: datetime | None = None,
) -> list[AdvisoryDocument]:
    """Ingest NVD CVE 2.0 JSON vulnerabilities into index strictly as UNTRUSTED advisory data."""
    items = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return []

    ingested: list[AdvisoryDocument] = []
    for entry in items:
        cve_obj = entry.get("cve") if isinstance(entry, dict) else None
        if not isinstance(cve_obj, dict):
            continue
        cve_id = str(cve_obj.get("id", "")).strip()
        if not cve_id:
            continue
        descs = cve_obj.get("descriptions") if isinstance(cve_obj.get("descriptions"), list) else []
        desc_text = "NVD advisory"
        for d in descs:
            if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                desc_text = str(d["value"]).strip()
                break
        doc = index.ingest(
            doc_id=f"nvd:{cve_id}",
            title=f"{cve_id} ({keyword})",
            body=desc_text,
            source_uri=f"{source_uri}?cveId={cve_id}",
            authoritative_source=True,
            tags=[keyword, cve_id, "nvd"],
            cve_ids=(cve_id,),
            ttl_seconds=ttl_seconds,
            ingested_at=ingested_at,
        )
        ingested.append(doc)
    return ingested


def fetch_nvd_advisories(
    index: AdvisoryKnowledgeIndex,
    *,
    keyword: str,
    timeout: float = 5.0,
    session: Any = None,
    ssrf_validate: bool = True,
    now: datetime | None = None,
) -> ThreatIntelReport:
    """Query NVD CVE 2.0 API (SSRF-checked, TTL-cached) returning strictly advisory intel."""
    import requests
    from proxy.ssrf import resolve_and_validate_destination

    # Return fresh cached authoritative entries before making an external request.
    cached = [
        d for d in index.retrieve(keyword, now=now, require_authoritative=True)
        if "nvd" in d.tags
    ]
    if cached:
        findings = tuple(dict.fromkeys(c for d in cached for c in d.cve_ids))
        return ThreatIntelReport(
            subject=keyword,
            status=IntelStatus.VULNERABILITY_FOUND if findings else IntelStatus.INSUFFICIENT_DATA,
            findings=findings,
            advisory_notes=f"Served {len(cached)} fresh cached NVD advisory record(s).",
            retrieved_docs=tuple(cached),
            authoritative_sources_used=len(cached),
        )

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    if ssrf_validate and session is None:
        resolve_and_validate_destination(url)

    http = session or requests.Session()
    try:
        resp = http.get(
            url,
            params={"keywordSearch": keyword, "resultsPerPage": 10},
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code != 200:
            return ThreatIntelReport(
                subject=keyword,
                status=IntelStatus.NOT_ASSESSED,
                advisory_notes=f"NVD lookup failed with HTTP {resp.status_code}",
            )
        data = resp.json()
    except Exception as exc:
        return ThreatIntelReport(
            subject=keyword,
            status=IntelStatus.NOT_ASSESSED,
            advisory_notes=f"NVD lookup unavailable: {type(exc).__name__}",
        )

    docs = ingest_nvd_payload(index, data, keyword=keyword, source_uri=url, ingested_at=now)
    if docs:
        findings = tuple(dict.fromkeys(c for d in docs for c in d.cve_ids))
        return ThreatIntelReport(
            subject=keyword,
            status=IntelStatus.VULNERABILITY_FOUND,
            findings=findings,
            advisory_notes=f"NVD returned {len(docs)} advisory record(s).",
            retrieved_docs=tuple(docs),
            authoritative_sources_used=len(docs),
        )

    return ThreatIntelReport(
        subject=keyword,
        status=IntelStatus.NO_KNOWN_VULNERABILITY,
        advisory_notes="NVD query completed with 0 matching CVEs.",
    )


def correlate_finding_with_intel(
    finding: Any,
    index: AdvisoryKnowledgeIndex | None = None,
    *,
    now: datetime | None = None,
) -> CorrelatedInvestigation:
    """Enrich a WS3 SecurityFinding with ATT&CK/ATLAS/CWE tags and active CVE advisories."""
    category = str(getattr(finding, "category", "UNKNOWN"))
    mapping = TECHNIQUE_MAPPINGS.get(category, {"atlas": (), "attack": (), "cwe": ()})

    related_cves: list[str] = []
    if index is not None:
        query = f"{category} {getattr(finding, 'description', '')}"
        for doc in index.retrieve(query, now=now, require_authoritative=True):
            for cve in doc.cve_ids:
                if cve not in related_cves:
                    related_cves.append(cve)

    return CorrelatedInvestigation(
        finding_id=str(getattr(finding, "finding_id", "")),
        category=category,
        severity=str(getattr(finding, "severity", "medium")),
        principal_id=str(getattr(finding, "principal_id", "")),
        session_id=str(getattr(finding, "session_id", "")),
        atlas_techniques=mapping["atlas"],
        attack_techniques=mapping["attack"],
        cwe_ids=mapping["cwe"],
        related_cves=tuple(related_cves),
        recommended_action=str(getattr(finding, "recommended_action", "investigate")),
        taint_roots=tuple(getattr(finding, "taint_roots", ())),
    )
