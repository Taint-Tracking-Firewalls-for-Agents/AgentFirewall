"""WS4: Opt-in, bounded, SSRF-safe HTTPS fetch adapters for authoritative intel feeds.

Never executes automatically at startup or during evaluation; offline mode remains default.
Supports:
- GET JSON: cisa_kev, nvd, cwe, mitre_attack
- POST JSON: osv (structured package/version or commit query via query_osv_package)
- GET text/YAML/Markdown: mitre_atlas, owasp_genai
"""
from __future__ import annotations

import json
import posixpath
import re
import time
from typing import Any
import urllib.parse

import requests
import yaml

from firewall.intel_kb import SUPPORTED_INTEL_FEEDS
from proxy.ssrf import SSRFBlockedError, resolve_and_validate_destination, validate_url_syntax

_MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MiB default hard cap
_MAX_ALLOWED_FEED_BYTES = 64 * 1024 * 1024  # 64 MiB ceiling for large STIX bundles

DEFAULT_FEED_URLS: dict[str, str] = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20",
    "osv": "https://api.osv.dev/v1/query",
    "cwe": "https://cwe-api.mitre.org/api/v1/cwe/weakness/74,79,89,94,502,918",
    "capec": "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json",
    "mitre_attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "mitre_atlas": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS-latest.yaml",
    "owasp_genai": "https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/2026/README.md",
    "owasp_top10": "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/index.md",
}

ALLOWED_FEED_HOSTS: dict[str, frozenset[str]] = {
    "cisa_kev": frozenset({"www.cisa.gov"}),
    "nvd": frozenset({"services.nvd.nist.gov"}),
    "osv": frozenset({"api.osv.dev"}),
    "cwe": frozenset({"cwe-api.mitre.org"}),
    "capec": frozenset({"raw.githubusercontent.com"}),
    "mitre_attack": frozenset({"raw.githubusercontent.com"}),
    "mitre_atlas": frozenset({"raw.githubusercontent.com"}),
    "owasp_genai": frozenset({"raw.githubusercontent.com"}),
    "owasp_top10": frozenset({"raw.githubusercontent.com"}),
}

ALLOWED_REFERENCE_HOSTS: dict[str, frozenset[str]] = {
    "cwe": frozenset({"cwe.mitre.org"}),
    "capec": frozenset({"capec.mitre.org"}),
    "mitre_attack": frozenset({"attack.mitre.org"}),
    "mitre_atlas": frozenset({"atlas.mitre.org"}),
    "owasp_genai": frozenset({"raw.githubusercontent.com"}),
    "owasp_top10": frozenset({"raw.githubusercontent.com", "owasp.org"}),
}

_ALL_ALLOWED_FEED_HOSTS: frozenset[str] = frozenset().union(*ALLOWED_FEED_HOSTS.values())
_CWE_ID_RE = re.compile(r"^(?:CWE-)?(\d+)$", re.IGNORECASE)
_ATLAS_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{2,40}$")
_OSV_VALID_ECOSYSTEM_RE = re.compile(r"^[A-Za-z0-9._+\-/ ]{2,40}$")
_OSV_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_OWASP_LLM_LINE_RE = re.compile(r"\b(LLM\d{2})(?::\d{4})?\s*[:\-–]\s*([^\n\r|]+)")
_OWASP_WEB_LINE_RE = re.compile(r"\[(A\d{2}:\d{4})\s*[-–:]\s*([^\]]+)\]")
_ATLAS_SYMLINK_RE = re.compile(r"^[A-Za-z0-9._/\-]+\.ya?ml$")
_HTTPS_ONLY = frozenset({"https"})
_PORT_443_ONLY = frozenset({443})


class FeedFetchError(RuntimeError):
    """Raised when an opt-in intelligence feed fetch fails validation or bounds."""


def _parse_and_validate_https_host(
    url: str,
    *,
    allowed_hosts: frozenset[str],
) -> tuple[str, str]:
    """Validate URL structure strictly with urlsplit and exact lowercase host allowlisting."""
    if not isinstance(url, str):
        raise FeedFetchError("Feed URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise FeedFetchError("Feed URL must not be empty")
    if "\\" in cleaned:
        raise FeedFetchError("Backslashes in URL are rejected")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise FeedFetchError("Control characters in URL are rejected")

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise FeedFetchError(f"Malformed URL rejected: {exc}") from exc

    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise FeedFetchError("Feed URL must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise FeedFetchError("Embedded URL credentials are prohibited")

    # Reject percent-encoded separators/userinfo markers inside authority (netloc).
    netloc_lower = parsed.netloc.lower()
    if any(tok in netloc_lower for tok in ("%40", "%2f", "%5c", "%23", "%3f")):
        raise FeedFetchError("Encoded delimiter in URL authority is rejected")

    try:
        _scheme, raw_host, _port = validate_url_syntax(
            cleaned,
            allowed_schemes=_HTTPS_ONLY,
            allowed_ports=_PORT_443_ONLY,
        )
    except SSRFBlockedError as exc:
        raise FeedFetchError(f"Feed URL rejected: {exc}") from exc

    hostname = raw_host.lower().rstrip(".")
    normalized_allow = frozenset(h.lower().rstrip(".") for h in allowed_hosts)
    if hostname not in normalized_allow:
        raise FeedFetchError(f"Feed host not in allowlist: {hostname!r}")
    return cleaned, hostname


def validate_reference_url(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    required_path_prefix: str | None = None,
) -> bool:
    """Return True iff url is a well-formed HTTPS (port 443) URL on an exact allowlisted host."""
    try:
        cleaned, _host = _parse_and_validate_https_host(url, allowed_hosts=allowed_hosts)
    except FeedFetchError:
        return False
    if required_path_prefix is not None:
        parsed = urllib.parse.urlsplit(cleaned)
        raw_path = parsed.path or "/"
        path_lower = raw_path.lower()
        # Reject dot segments (raw or percent-encoded) so traversal cannot bypass prefix check.
        if "%2e" in path_lower or "%2f" in path_lower or "%5c" in path_lower:
            return False
        segments = raw_path.split("/")
        if any(seg in (".", "..") for seg in segments):
            return False
        normalized_path = posixpath.normpath(raw_path)
        if raw_path.endswith("/") and not normalized_path.endswith("/"):
            normalized_path += "/"
        if not normalized_path.startswith(required_path_prefix):
            return False
    return True


def validate_feed_url(
    url: str,
    *,
    feed_name: str | None = None,
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    """Validate feed URL syntax, exact host allowlist, and SSRF destination safety."""
    if allowed_hosts is not None:
        effective_hosts = allowed_hosts
    elif feed_name is not None:
        norm = feed_name.strip().lower()
        if norm not in ALLOWED_FEED_HOSTS:
            raise FeedFetchError(f"Unsupported feed: {feed_name!r}")
        effective_hosts = ALLOWED_FEED_HOSTS[norm]
    else:
        effective_hosts = _ALL_ALLOWED_FEED_HOSTS

    cleaned, _host = _parse_and_validate_https_host(url, allowed_hosts=effective_hosts)
    try:
        resolve_and_validate_destination(cleaned)
    except SSRFBlockedError as exc:
        raise FeedFetchError(f"Feed destination blocked (SSRF): {exc}") from exc
    return cleaned


def _validate_https_and_ssrf(url: str, *, feed_name: str | None = None) -> str:
    return validate_feed_url(url, feed_name=feed_name)


def _read_bounded_bytes(resp: Any, cap: int) -> bytes:
    buf = bytearray()
    for chunk in resp.iter_content(chunk_size=16384):
        buf.extend(chunk)
        if len(buf) > cap:
            raise FeedFetchError(f"Feed response exceeded max size ({cap} bytes)")
    return bytes(buf)


def build_osv_query_payload(
    *,
    ecosystem: str | None = None,
    package_name: str | None = None,
    version: str | None = None,
    commit: str | None = None,
) -> dict[str, Any]:
    """Build and validate a structured POST payload for https://api.osv.dev/v1/query."""
    has_commit = bool(commit and str(commit).strip())
    has_pkg = bool(package_name and str(package_name).strip())

    if has_commit and has_pkg:
        raise FeedFetchError("OSV query must specify either commit OR package_name/ecosystem, not both.")
    if has_commit:
        c = str(commit).strip()
        if not _OSV_COMMIT_RE.fullmatch(c):
            raise FeedFetchError("OSV commit must be a 7-64 character hex digest.")
        return {"commit": c}

    if not has_pkg:
        raise FeedFetchError("OSV query requires package_name + ecosystem or commit.")
    eco = str(ecosystem or "").strip()
    if not eco or not _OSV_VALID_ECOSYSTEM_RE.fullmatch(eco):
        raise FeedFetchError("OSV query requires a valid ecosystem (e.g. 'PyPI', 'npm').")
    pkg = str(package_name).strip()
    if len(pkg) > 200:
        raise FeedFetchError("OSV package_name exceeds maximum length.")

    payload: dict[str, Any] = {"package": {"name": pkg, "ecosystem": eco}}
    if version is not None and str(version).strip():
        ver = str(version).strip()
        if len(ver) > 100:
            raise FeedFetchError("OSV version exceeds maximum length.")
        payload["version"] = ver
    return payload


def query_osv_package(
    *,
    ecosystem: str | None = None,
    package_name: str | None = None,
    version: str | None = None,
    commit: str | None = None,
    url: str | None = None,
    timeout: float = 5.0,
    max_bytes: int = _MAX_FEED_BYTES,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
    http_post: Any = None,
) -> dict[str, Any]:
    """Query OSV via HTTPS POST with payload validation, SSRF protection, byte cap, and retries."""
    payload = build_osv_query_payload(
        ecosystem=ecosystem,
        package_name=package_name,
        version=version,
        commit=commit,
    )
    cleaned = _validate_https_and_ssrf(url or DEFAULT_FEED_URLS["osv"], feed_name="osv")
    poster = http_post or requests.post
    cap = max(1024, min(_MAX_ALLOWED_FEED_BYTES, int(max_bytes)))
    attempts = max(1, min(4, int(max_retries) + 1))
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            resp = poster(
                cleaned,
                json=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=max(0.5, float(timeout)),
                allow_redirects=False,
                stream=True,
            )
            if resp.status_code != 200:
                raise FeedFetchError(f"OSV POST HTTP {resp.status_code}")
            raw = _read_bounded_bytes(resp, cap)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise FeedFetchError("OSV response must be a JSON object")
            if "vulns" in data and not isinstance(data["vulns"], list):
                raise FeedFetchError("OSV response 'vulns' field must be a list")
            return data
        except FeedFetchError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(min(2.0, backoff_seconds * (2 ** attempt)))

    raise FeedFetchError(f"OSV POST failed after {attempts} attempts: {type(last_exc).__name__}")


def fetch_feed_json(
    feed_name: str,
    url: str,
    *,
    timeout: float = 5.0,
    max_bytes: int = _MAX_FEED_BYTES,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
    http_get: Any = None,
) -> dict[str, Any]:
    """Fetch a GET JSON feed over HTTPS with SSRF validation, byte cap, and bounded backoff."""
    norm = feed_name.strip().lower()
    if norm not in SUPPORTED_INTEL_FEEDS:
        raise FeedFetchError(f"Unsupported feed: {feed_name!r}")
    if norm == "osv":
        raise FeedFetchError("OSV requires POST via query_osv_package(); GET is not supported by /v1/query.")

    cleaned = _validate_https_and_ssrf(url, feed_name=norm)
    getter = http_get or requests.get
    cap = max(1024, min(_MAX_ALLOWED_FEED_BYTES, int(max_bytes)))
    attempts = max(1, min(4, int(max_retries) + 1))
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            resp = getter(cleaned, timeout=max(0.5, float(timeout)), allow_redirects=False, stream=True)
            if resp.status_code != 200:
                raise FeedFetchError(f"Feed HTTP {resp.status_code}")
            raw = _read_bounded_bytes(resp, cap)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise FeedFetchError("Feed response must be a JSON object")
            return data
        except FeedFetchError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(min(2.0, backoff_seconds * (2 ** attempt)))

    raise FeedFetchError(f"Feed fetch failed after {attempts} attempts: {type(last_exc).__name__}")


def fetch_feed_text(
    feed_name: str,
    url: str,
    *,
    timeout: float = 5.0,
    max_bytes: int = _MAX_FEED_BYTES,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
    http_get: Any = None,
) -> str:
    """Fetch a GET text/YAML/Markdown feed over HTTPS with SSRF validation, byte cap, and retries."""
    norm = feed_name.strip().lower()
    if norm not in SUPPORTED_INTEL_FEEDS:
        raise FeedFetchError(f"Unsupported feed: {feed_name!r}")

    cleaned = _validate_https_and_ssrf(url, feed_name=norm)
    getter = http_get or requests.get
    cap = max(1024, min(_MAX_ALLOWED_FEED_BYTES, int(max_bytes)))
    attempts = max(1, min(4, int(max_retries) + 1))
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            resp = getter(cleaned, timeout=max(0.5, float(timeout)), allow_redirects=False, stream=True)
            if resp.status_code != 200:
                raise FeedFetchError(f"Feed HTTP {resp.status_code}")
            raw = _read_bounded_bytes(resp, cap)
            return raw.decode("utf-8", errors="replace")
        except FeedFetchError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(min(2.0, backoff_seconds * (2 ** attempt)))

    raise FeedFetchError(f"Feed text fetch failed after {attempts} attempts: {type(last_exc).__name__}")


def _is_atlas_symlink_pointer(text: str) -> bool:
    stripped = text.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        return False
    return bool(_ATLAS_SYMLINK_RE.fullmatch(stripped))


def _resolve_atlas_pointer(base_url: str, root_dir: str, root_host: str, pointer: str) -> str:
    cleaned = pointer.strip()
    if (
        not cleaned
        or ".." in cleaned.split("/")
        or cleaned.startswith("/")
        or "\\" in cleaned
        or ":" in cleaned
        or "?" in cleaned
        or "#" in cleaned
    ):
        raise FeedFetchError(f"Rejected unsafe MITRE ATLAS symlink pointer: {cleaned!r}")
    resolved = urllib.parse.urljoin(base_url, cleaned)
    res_parsed = urllib.parse.urlsplit(resolved)
    res_host = (res_parsed.hostname or "").lower().rstrip(".")
    if (
        res_parsed.scheme.lower() != "https"
        or res_parsed.username is not None
        or res_parsed.password is not None
        or res_host != root_host
        or (res_parsed.port is not None and res_parsed.port != 443)
    ):
        raise FeedFetchError("MITRE ATLAS symlink target must remain on the same HTTPS host.")
    if res_parsed.query or res_parsed.fragment:
        raise FeedFetchError("MITRE ATLAS symlink target must not include query or fragment.")
    if not res_parsed.path.startswith(root_dir):
        raise FeedFetchError("MITRE ATLAS symlink target escapes authoritative repository directory.")
    return resolved


def fetch_mitre_atlas_yaml(
    url: str | None = None,
    *,
    timeout: float = 10.0,
    max_bytes: int = 8 * 1024 * 1024,
    max_retries: int = 2,
    backoff_seconds: float = 0.25,
    max_hops: int = 3,
    http_get: Any = None,
) -> tuple[str, str]:
    """Fetch authoritative MITRE ATLAS YAML, safely resolving chained Git symlink pointers.

    Follows up to `max_hops` relative `.yaml` pointers (e.g. `v6/ATLAS-latest.yaml` ->
    `ATLAS-2026.12.yaml`) strictly within the initial HTTPS host and parent directory prefix.
    Returns (yaml_text, resolved_url).
    """
    current_url = _validate_https_and_ssrf(url or DEFAULT_FEED_URLS["mitre_atlas"], feed_name="mitre_atlas")
    root_parsed = urllib.parse.urlsplit(current_url)
    root_host = (root_parsed.hostname or "").lower().rstrip(".")
    root_dir = root_parsed.path.rsplit("/", 1)[0] + "/"
    visited: set[str] = set()
    hop_limit = max(0, min(5, int(max_hops)))

    for hop in range(hop_limit + 1):
        if current_url in visited:
            raise FeedFetchError(f"MITRE ATLAS symlink cycle detected at {current_url}")
        visited.add(current_url)

        text = fetch_feed_text(
            "mitre_atlas",
            current_url,
            timeout=timeout,
            max_bytes=max_bytes,
            max_retries=max_retries,
            backoff_seconds=backoff_seconds,
            http_get=http_get,
        )
        stripped = text.strip()
        if not stripped:
            raise FeedFetchError(f"MITRE ATLAS dataset at {current_url} is empty.")

        if _is_atlas_symlink_pointer(stripped):
            if hop >= hop_limit:
                raise FeedFetchError(f"MITRE ATLAS symlink chain exceeded max hops ({hop_limit}).")
            next_url = _resolve_atlas_pointer(current_url, root_dir, root_host, stripped)
            current_url = _validate_https_and_ssrf(next_url, feed_name="mitre_atlas")
            continue

        # Also reject unsafe single-line pointer-like strings (e.g. traversal / cross-host / query / fragment)
        if "\n" not in stripped and "\r" not in stripped and (
            ".yaml" in stripped or ".yml" in stripped or "://" in stripped or ".." in stripped
        ):
            raise FeedFetchError(f"Rejected unsafe MITRE ATLAS symlink pointer: {stripped!r}")

        return text, current_url

    raise FeedFetchError(f"MITRE ATLAS symlink chain exceeded max hops ({hop_limit}).")


def normalize_feed_records(feed_name: str, payload: dict[str, Any] | str) -> list[dict[str, Any]]:
    """Convert raw feed JSON/YAML/Markdown payloads into normalized records."""
    norm = feed_name.strip().lower()
    records: list[dict[str, Any]] = []

    if norm == "cisa_kev" and isinstance(payload, dict):
        for item in payload.get("vulnerabilities", [])[:100]:
            if not isinstance(item, dict) or not item.get("cveID"):
                continue
            cve = str(item["cveID"])
            records.append({
                "id": cve,
                "title": str(item.get("vulnerabilityName") or cve),
                "description": str(item.get("shortDescription") or ""),
                "cve_ids": [cve],
                "tags": ["cisa_kev", "exploited"],
                "source_uri": f"cisa_kev://{cve}",
            })
    elif norm == "nvd" and isinstance(payload, dict):
        for item in payload.get("vulnerabilities", [])[:100]:
            cve_obj = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve_obj, dict) or not cve_obj.get("id"):
                continue
            cid = str(cve_obj["id"])
            descs = cve_obj.get("descriptions") or []
            desc = str(descs[0].get("value", "")) if descs and isinstance(descs[0], dict) else ""
            records.append({
                "id": cid,
                "title": cid,
                "description": desc,
                "cve_ids": [cid],
                "tags": ["nvd", "cve"],
                "source_uri": f"nvd://{cid}",
            })
    elif norm == "osv" and isinstance(payload, dict):
        for item in payload.get("vulns", [])[:100]:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            vid = str(item["id"])
            records.append({
                "id": vid,
                "title": str(item.get("summary") or vid),
                "description": str(item.get("details") or item.get("summary") or ""),
                "cve_ids": [a for a in item.get("aliases", []) if str(a).startswith("CVE-")],
                "tags": ["osv"],
                "source_uri": f"osv://{vid}",
            })
    elif norm == "cwe" and isinstance(payload, dict):
        items = payload.get("Weaknesses") or payload.get("weaknesses") or []
        for item in items[:100]:
            if not isinstance(item, dict):
                continue
            wid = str(item.get("ID") or item.get("id") or "").strip()
            if not wid:
                continue
            cid = wid if wid.upper().startswith("CWE-") else f"CWE-{wid}"
            title = str(item.get("Name") or item.get("name") or cid)
            desc = str(item.get("Description") or item.get("description") or title)
            m_cwe = _CWE_ID_RE.fullmatch(wid)
            source_uri = (
                f"https://cwe.mitre.org/data/definitions/{m_cwe.group(1)}.html"
                if m_cwe
                else "cwe://invalid"
            )
            records.append({
                "id": cid,
                "title": title,
                "description": desc,
                "cve_ids": [],
                "tags": ["cwe", "weakness"],
                "source_uri": source_uri,
            })
    elif norm == "capec" and isinstance(payload, dict):
        for obj in payload.get("objects", []):
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                continue
            ext_id = ""
            ext_url = ""
            for ref in obj.get("external_references", ()):
                if isinstance(ref, dict) and ref.get("source_name") == "capec" and ref.get("external_id"):
                    ext_id = str(ref["external_id"]).strip()
                    ext_url = str(ref.get("url") or "").strip()
                    break
            if not ext_id:
                continue
            safe_ext_url = (
                ext_url
                if ext_url
                and validate_reference_url(
                    ext_url,
                    allowed_hosts=ALLOWED_REFERENCE_HOSTS["capec"],
                    required_path_prefix="/data/definitions/",
                )
                else f"capec://{urllib.parse.quote(ext_id, safe='.')}"
            )
            records.append({
                "id": ext_id,
                "title": str(obj.get("name") or ext_id),
                "description": str(obj.get("description") or "")[:1200],
                "cve_ids": [],
                "tags": ["capec", "attack_pattern"],
                "source_uri": safe_ext_url,
            })
            if len(records) >= 100:
                break
    elif norm == "owasp_top10":
        if isinstance(payload, str):
            seen_w: set[str] = set()
            for m in _OWASP_WEB_LINE_RE.finditer(payload):
                aid = m.group(1).upper()
                if aid in seen_w:
                    continue
                seen_w.add(aid)
                title = m.group(2).strip(" *`#")
                records.append({
                    "id": aid,
                    "title": f"{aid} - {title}",
                    "description": f"OWASP Top 10 web application security risk: {title}",
                    "cve_ids": [],
                    "tags": ["owasp_top10", "web_security"],
                    "source_uri": DEFAULT_FEED_URLS["owasp_top10"],
                })
        elif isinstance(payload, dict):
            for item in payload.get("records", payload.get("items", []))[:100]:
                if isinstance(item, dict) and item.get("id") and item.get("title"):
                    records.append(item)
    elif norm == "mitre_attack" and isinstance(payload, dict):
        for obj in payload.get("objects", []):
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                continue
            ext_id = ""
            ext_url = ""
            for ref in obj.get("external_references", ()):
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"])
                    ext_url = str(ref.get("url") or "")
                    break
            if not ext_id:
                continue
            safe_ext_url = (
                ext_url
                if ext_url
                and validate_reference_url(
                    ext_url,
                    allowed_hosts=ALLOWED_REFERENCE_HOSTS["mitre_attack"],
                    required_path_prefix="/techniques/",
                )
                else f"mitre_attack://{urllib.parse.quote(ext_id, safe='.')}"
            )
            records.append({
                "id": ext_id,
                "title": str(obj.get("name") or ext_id),
                "description": str(obj.get("description") or "")[:1200],
                "cve_ids": [],
                "tags": ["mitre_attack", "technique"],
                "source_uri": safe_ext_url,
            })
            if len(records) >= 100:
                break
    elif norm == "mitre_atlas":
        if isinstance(payload, str):
            raw_stripped = payload.strip()
            if not raw_stripped:
                raise FeedFetchError("MITRE ATLAS dataset is empty.")
            try:
                data = yaml.safe_load(payload)
            except Exception as exc:
                raise FeedFetchError(f"MITRE ATLAS YAML parse error: {type(exc).__name__}") from exc
        else:
            data = payload
        if not isinstance(data, dict):
            raise FeedFetchError("MITRE ATLAS payload must parse to a YAML mapping (unresolved symlink pointer or malformed data).")

        collection = data.get("collection") if isinstance(data.get("collection"), dict) else {}
        release_ver = str(collection.get("version") or data.get("version") or "").strip()

        raw_techs = data.get("techniques")
        tech_items: list[dict[str, Any]] = []
        if isinstance(raw_techs, dict):
            for tid, body in raw_techs.items():
                if isinstance(body, dict):
                    entry = dict(body)
                    entry.setdefault("id", str(tid))
                    tech_items.append(entry)
        elif isinstance(raw_techs, list):
            tech_items.extend(t for t in raw_techs if isinstance(t, dict))

        if not tech_items:
            for m in data.get("matrices", []) if isinstance(data.get("matrices"), list) else ():
                if isinstance(m, dict) and isinstance(m.get("techniques"), list):
                    tech_items.extend(t for t in m["techniques"] if isinstance(t, dict))

        for t in tech_items[:100]:
            tid = str(t.get("id") or t.get("external_id") or "").strip()
            if not tid:
                continue
            tags = ["mitre_atlas", "ai_threat"]
            if release_ver:
                tags.append(f"atlas:{release_ver}")
            atlas_uri = (
                f"https://atlas.mitre.org/techniques/{urllib.parse.quote(tid, safe='.')}"
                if _ATLAS_ID_RE.fullmatch(tid)
                else "mitre_atlas://invalid"
            )
            records.append({
                "id": tid,
                "title": str(t.get("name") or tid),
                "description": str(t.get("description") or "")[:1200],
                "cve_ids": [],
                "tags": tags,
                "source_uri": atlas_uri,
            })
        if not records:
            raise FeedFetchError("MITRE ATLAS dataset contained no valid technique records.")
    elif norm == "owasp_genai":
        if isinstance(payload, str):
            seen: set[str] = set()
            for m in _OWASP_LLM_LINE_RE.finditer(payload):
                lid = m.group(1).upper()
                if lid in seen:
                    continue
                seen.add(lid)
                title = m.group(2).strip(" *`#")
                records.append({
                    "id": lid,
                    "title": f"{lid}: {title}",
                    "description": title,
                    "cve_ids": [],
                    "tags": ["owasp_genai", "llm_top10"],
                    "source_uri": DEFAULT_FEED_URLS["owasp_genai"],
                })
            if not records and payload.strip():
                records.append({
                    "id": "OWASP-GENAI-README",
                    "title": "OWASP GenAI LLM Top 10",
                    "description": payload.strip()[:600],
                    "cve_ids": [],
                    "tags": ["owasp_genai"],
                    "source_uri": DEFAULT_FEED_URLS["owasp_genai"],
                })
        elif isinstance(payload, dict):
            for item in payload.get("records", payload.get("items", []))[:100]:
                if isinstance(item, dict) and item.get("id") and item.get("title"):
                    records.append(item)
    elif isinstance(payload, dict):
        for item in payload.get("records", payload.get("items", []))[:100]:
            if isinstance(item, dict) and item.get("id") and item.get("title"):
                records.append(item)
    return records
