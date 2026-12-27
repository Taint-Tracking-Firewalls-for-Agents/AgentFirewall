"""P13: Privacy-preserving sensitive-data classification, artifact-scoped lineage, and declassification."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
import threading
from typing import Any

_CLASSIFIERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE)),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn_like", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


@dataclass(frozen=True)
class DataClassification:
    categories: tuple[str, ...]
    sensitivity: str  # "PUBLIC" | "INTERNAL" | "SENSITIVE" | "RESTRICTED"
    content_sha256: str
    byte_length: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "categories": list(self.categories),
            "sensitivity": self.sensitivity,
            "content_sha256": self.content_sha256,
            "byte_length": self.byte_length,
        }


def classify_sensitive_data(text: str) -> DataClassification:
    """Classify sensitive categories and emit a SHA-256 fingerprint without retaining raw text."""
    raw = text if isinstance(text, str) else str(text)
    encoded = raw.encode("utf-8", errors="replace")
    hits = [label for label, pat in _CLASSIFIERS if pat.search(raw)]
    if any(h in ("api_key", "private_key", "bearer_token", "ssn_like") for h in hits):
        sensitivity = "RESTRICTED"
    elif "email_address" in hits:
        sensitivity = "SENSITIVE"
    else:
        sensitivity = "INTERNAL"
    return DataClassification(
        categories=tuple(hits),
        sensitivity=sensitivity,
        content_sha256=hashlib.sha256(encoded).hexdigest(),
        byte_length=len(encoded),
    )


def redact_for_storage(text: str) -> dict[str, Any]:
    """Return privacy-preserving classification metadata with zero raw sensitive content."""
    return classify_sensitive_data(text).to_dict()


def check_declassification_allowed(
    *,
    actor_role: str,
    classification: DataClassification,
    justification: str,
) -> tuple[bool, str]:
    """Enforce controlled declassification: never auto-declassify RESTRICTED secrets."""
    if actor_role != "admin":
        return False, "declassification_requires_admin"
    if not justification or len(justification.strip()) < 8:
        return False, "declassification_justification_required"
    if classification.sensitivity == "RESTRICTED":
        return False, "restricted_secret_cannot_be_declassified"
    return True, "allowed"


class ScopedArtifactLineage:
    """Artifact- and task-scoped taint tracker avoiding unnecessary session-wide over-tainting."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._artifacts: dict[str, dict[str, Any]] = {}
        self._declassifications: list[dict[str, str]] = []

    def register_artifact(
        self,
        *,
        artifact_id: str,
        task_id: str,
        content: str,
        trust_label: str = "untrusted",
        parent_ids: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        cls = classify_sensitive_data(content)
        with self._lock:
            inherited_taint = trust_label != "trusted"
            for pid in parent_ids:
                prev = self._artifacts.get(pid)
                if prev and prev["tainted"]:
                    inherited_taint = True
            rec = {
                "artifact_id": artifact_id,
                "task_id": task_id,
                "tainted": inherited_taint,
                "parent_ids": list(parent_ids),
                "classification": cls.to_dict(),
                "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            }
            self._artifacts[artifact_id] = rec
            return dict(rec)

    def is_task_tainted(self, task_id: str) -> bool:
        with self._lock:
            return any(a["tainted"] for a in self._artifacts.values() if a["task_id"] == task_id)

    def declassify_artifact(
        self,
        artifact_id: str,
        *,
        actor_role: str,
        actor_id: str,
        justification: str,
    ) -> tuple[bool, str]:
        with self._lock:
            rec = self._artifacts.get(artifact_id)
            if rec is None:
                return False, "artifact_not_found"
            cls_dict = rec["classification"]
            cls = DataClassification(
                categories=tuple(cls_dict["categories"]),
                sensitivity=cls_dict["sensitivity"],
                content_sha256=cls_dict["content_sha256"],
                byte_length=cls_dict["byte_length"],
            )
            ok, reason = check_declassification_allowed(
                actor_role=actor_role,
                classification=cls,
                justification=justification,
            )
            if not ok:
                return False, reason
            rec["tainted"] = False
            self._declassifications.append({
                "artifact_id": artifact_id,
                "actor_id": actor_id,
                "justification": justification.strip()[:200],
                "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            })
            return True, "declassified"

    def declassification_log(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self._declassifications)
