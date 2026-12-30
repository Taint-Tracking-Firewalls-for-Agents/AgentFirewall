"""Generate accurate CycloneDX 1.5 SBOMs for AgentFirewall (Python, Dashboard, Website).

Reads actual installed package metadata (pyproject.toml + importlib.metadata) and
npm lockfiles (dashboard/package-lock.json, website/package-lock.json) — zero
fabricated versions or timestamps.

Usage:
    python scripts/generate_sboms.py
    python scripts/generate_sboms.py --check
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.metadata as importlib_md
import json
from pathlib import Path
import sys
import tomllib
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "docs" / "release"

OPTIONAL_EXTRA_PKGS: dict[str, str] = {
    "cryptography": "signing",
    "fastembed": "rag",
    "onnxruntime": "rag-transitive",
    "tokenizers": "rag-transitive",
}


def _read_project_version() -> str:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _read_direct_python_reqs() -> list[str]:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps: list[str] = []
    for raw in data["project"].get("dependencies", []):
        name = raw.split(">=")[0].split("==")[0].split("<")[0].split("[")[0].strip()
        if name:
            deps.append(name)
    return deps


def _pkg_license(dist: importlib_md.Distribution) -> str:
    meta = dist.metadata
    lic = (meta.get("License-Expression") or meta.get("License") or "").strip()
    if lic and "\n" not in lic and len(lic) <= 80:
        return lic
    classifiers = [c for c in meta.get_all("Classifier") or [] if c.startswith("License :: ")]
    if classifiers:
        return classifiers[0].split(" :: ")[-1].strip()
    return "UNKNOWN"


def build_python_sbom(version: str, timestamp: str) -> dict:
    components: list[dict] = []
    seen: set[str] = set()
    wanted: list[tuple[str, str]] = [(n, "required") for n in _read_direct_python_reqs()]
    wanted.extend((n, scope) for n, scope in OPTIONAL_EXTRA_PKGS.items())

    for pkg_name, scope in sorted(wanted, key=lambda pair: pair[0].lower()):
        norm = pkg_name.lower().replace("-", "_")
        if norm in seen:
            continue
        seen.add(norm)
        try:
            dist = importlib_md.distribution(pkg_name)
        except importlib_md.PackageNotFoundError:
            components.append(
                {
                    "type": "library",
                    "name": pkg_name,
                    "version": "not-installed-in-build-env",
                    "scope": "optional" if scope != "required" else "required",
                    "properties": [{"name": "agentfirewall:group", "value": scope}],
                }
            )
            continue
        real_name = dist.metadata.get("Name") or pkg_name
        real_ver = dist.version
        lic = _pkg_license(dist)
        entry: dict = {
            "type": "library",
            "name": real_name,
            "version": real_ver,
            "purl": f"pkg:pypi/{real_name.lower().replace('_', '-')}@{real_ver}",
            "scope": "optional" if scope != "required" else "required",
            "properties": [{"name": "agentfirewall:group", "value": scope}],
        }
        if lic != "UNKNOWN":
            entry["licenses"] = [{"expression": lic}]
        components.append(entry)

    seed = hashlib.sha256(f"agentfirewall:python:{version}".encode("utf-8")).hexdigest()[:32]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.UUID(seed)}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": "agentfirewall",
                "version": version,
                "licenses": [{"expression": "MIT"}],
            },
        },
        "components": components,
    }


def build_npm_sbom(app_name: str, lockfile: Path, version: str, timestamp: str) -> dict:
    lock = json.loads(lockfile.read_text(encoding="utf-8"))
    packages = lock.get("packages", {})
    components: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for pkg_path, info in sorted(packages.items()):
        if not pkg_path or not isinstance(info, dict):
            continue
        ver = str(info.get("version") or "").strip()
        if not ver:
            continue
        name = pkg_path.split("node_modules/")[-1]
        key = (name, ver)
        if key in seen:
            continue
        seen.add(key)
        entry: dict = {
            "type": "library",
            "name": name,
            "version": ver,
            "purl": f"pkg:npm/{name.replace('@', '%40')}@{ver}",
            "scope": "optional" if info.get("dev") else "required",
        }
        lic = info.get("license")
        if isinstance(lic, str) and lic.strip():
            entry["licenses"] = [{"expression": lic.strip()}]
        if isinstance(info.get("integrity"), str) and info["integrity"].startswith("sha512-"):
            entry["properties"] = [{"name": "npm:integrity", "value": info["integrity"]}]
        components.append(entry)

    seed = hashlib.sha256(f"agentfirewall:{app_name}:{version}".encode("utf-8")).hexdigest()[:32]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.UUID(seed)}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": "application",
                "name": app_name,
                "version": version,
                "licenses": [{"expression": "MIT"}],
            },
        },
        "components": components,
    }


def _canonical_without_ts(doc: dict) -> str:
    clone = json.loads(json.dumps(doc))
    clone.get("metadata", {}).pop("timestamp", None)
    return json.dumps(clone, sort_keys=True, separators=(",", ":"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOMs for AgentFirewall.")
    parser.add_argument("--check", action="store_true", help="Verify existing SBOMs match current version/components.")
    args = parser.parse_args(argv)

    version = _read_project_version()
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    targets = [
        ("SBOM_python_cyclonedx.json", build_python_sbom(version, timestamp)),
        (
            "SBOM_dashboard_cyclonedx.json",
            build_npm_sbom("agentfirewall-command-center", REPO_ROOT / "dashboard" / "package-lock.json", version, timestamp),
        ),
        (
            "SBOM_website_cyclonedx.json",
            build_npm_sbom("agentfirewall-website", REPO_ROOT / "website" / "package-lock.json", version, timestamp),
        ),
    ]

    if args.check:
        drifted: list[str] = []
        for fname, doc in targets:
            path = OUT_DIR / fname
            if not path.is_file():
                drifted.append(f"{fname}: missing")
                continue
            existing = json.loads(path.read_text(encoding="utf-8"))
            if existing.get("metadata", {}).get("component", {}).get("version") != version:
                drifted.append(f"{fname}: version mismatch")
            elif fname != "SBOM_python_cyclonedx.json" and _canonical_without_ts(existing) != _canonical_without_ts(doc):
                drifted.append(f"{fname}: lockfile drift")
        if drifted:
            print("SBOM CHECK FAILED:", "; ".join(drifted), file=sys.stderr)
            return 1
        print(f"SBOM CHECK OK (version={version}, files={len(targets)})")
        return 0

    for fname, doc in targets:
        out_path = OUT_DIR / fname
        out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {out_path} ({len(doc['components'])} components, version={version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
