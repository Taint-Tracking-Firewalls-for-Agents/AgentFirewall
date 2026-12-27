"""Labels, segments, decisions, context, and traces for Agent Firewall."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
from typing import Any


class Label(str, Enum):
    """Data trust label."""
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Verdict(str, Enum):
    """Firewall verdict."""
    ALLOW = "ALLOW"
    ASK = "ASK"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class Segment:
    """An immutable tracked data segment."""
    id: str
    text: str
    label: Label | str
    source: str  # user, webpage, email, file, tool_output, firewall


@dataclass
class ToolCall:
    """An invocation of a tool."""
    call_id: str
    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass
class Decision:
    """Firewall policy decision on a tool call."""
    verdict: Verdict
    reason: str
    rule_id: str
    tainted_by: list[str]
    call: ToolCall


class TaintedContext:
    """Tracks context segments and taint status with bounded memory."""

    DEFAULT_MAX_SEGMENTS = 256
    DEFAULT_MAX_TOTAL_BYTES = 262_144
    DEFAULT_MAX_SEGMENT_BYTES = 65_536

    def __init__(
        self,
        max_segments: int = DEFAULT_MAX_SEGMENTS,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_segment_bytes: int = DEFAULT_MAX_SEGMENT_BYTES,
    ) -> None:
        self.segments: list[Segment] = []
        self._counter: int = 0
        self.max_segments = max(1, int(max_segments))
        self.max_total_bytes = max(64, int(max_total_bytes))
        self.max_segment_bytes = max(32, int(max_segment_bytes))
        self._ever_tainted: bool = False
        self._has_external_data: bool = False
        self._tainted_id_history: list[str] = []
        self._untrusted_summary_history: list[str] = []
        self._omitted_tainted_count: int = 0

    @staticmethod
    def _truncate_text(text: str, max_bytes: int) -> str:
        """Bound UTF-8 text length while preserving valid character boundaries."""
        raw = text.encode("utf-8")
        if len(raw) <= max_bytes:
            return text
        marker = " [TRUNCATED]"
        marker_bytes = marker.encode("utf-8")
        if max_bytes <= len(marker_bytes):
            return raw[:max_bytes].decode("utf-8", errors="ignore")
        budget = max_bytes - len(marker_bytes)
        return raw[:budget].decode("utf-8", errors="ignore") + marker

    def make_segment(self, text: str, label: Label | str, source: str) -> Segment:
        """Create a segment with a sequential id (s1, s2, ...) within byte bounds."""
        self._counter += 1
        seg_id = f"s{self._counter}"
        cap = min(self.max_segment_bytes, self.max_total_bytes)
        bounded = self._truncate_text(text, cap)
        return Segment(id=seg_id, text=bounded, label=label, source=source)

    def _compact(self) -> None:
        """Evict oldest non-user segments first while enforcing segment and byte caps."""
        total = sum(len(seg.text.encode("utf-8")) for seg in self.segments)
        while len(self.segments) > self.max_segments or (
            total > self.max_total_bytes and len(self.segments) > 1
        ):
            drop_idx = next(
                (i for i, seg in enumerate(self.segments) if seg.source != "user"),
                0,
            )
            removed = self.segments.pop(drop_idx)
            total -= len(removed.text.encode("utf-8"))

    def add(self, segment: Segment) -> None:
        """Add a copy of a segment to context, updating sticky provenance state and bounds."""
        cap = min(self.max_segment_bytes, self.max_total_bytes)
        bounded_seg = Segment(
            id=segment.id,
            text=self._truncate_text(segment.text, cap),
            label=segment.label,
            source=segment.source,
        )
        if bounded_seg.label == Label.UNTRUSTED or bounded_seg.label == "untrusted":
            self._ever_tainted = True
            self._tainted_id_history.append(bounded_seg.id)
            self._untrusted_summary_history.append(f"{bounded_seg.source} {bounded_seg.id}")
            if len(self._tainted_id_history) > self.max_segments:
                self._tainted_id_history.pop(0)
                self._untrusted_summary_history.pop(0)
                self._omitted_tainted_count += 1
        if bounded_seg.source not in ("user", "firewall"):
            self._has_external_data = True
        self.segments.append(bounded_seg)
        self._compact()

    def snapshot(self) -> dict[str, Any]:
        """Return a snapshot of full segment and sticky taint state using immutable tuples."""
        return {
            "segments": tuple(self.segments),
            "counter": self._counter,
            "ever_tainted": self._ever_tainted,
            "has_external_data": self._has_external_data,
            "tainted_id_history": tuple(self._tainted_id_history),
            "untrusted_summary_history": tuple(self._untrusted_summary_history),
            "omitted_tainted_count": self._omitted_tainted_count,
        }

    def restore(self, state: dict[str, Any]) -> None:
        """Atomically restore full segment and sticky taint state from snapshot()."""
        self.segments[:] = list(state["segments"])
        self._counter = int(state["counter"])
        self._ever_tainted = bool(state["ever_tainted"])
        self._has_external_data = bool(state["has_external_data"])
        self._tainted_id_history[:] = list(state["tainted_id_history"])
        self._untrusted_summary_history[:] = list(state["untrusted_summary_history"])
        self._omitted_tainted_count = int(state["omitted_tainted_count"])

    def is_tainted(self) -> bool:
        """Check if any current or historical segment in context is UNTRUSTED."""
        return self._ever_tainted or any(
            seg.label == Label.UNTRUSTED or seg.label == "untrusted"
            for seg in self.segments
        )

    def has_external_data(self) -> bool:
        """Check if any non-user data source (disk file, webpage, email) entered context."""
        return self._has_external_data or any(
            seg.source not in ("user", "firewall")
            for seg in self.segments
        )

    def tainted_ids(self) -> list[str]:
        """Return IDs of all untrusted segments."""
        if self._tainted_id_history:
            return list(self._tainted_id_history)
        return [
            seg.id
            for seg in self.segments
            if seg.label == Label.UNTRUSTED or seg.label == "untrusted"
        ]

    def trusted_texts(self) -> list[str]:
        """Return texts of trusted provenance segments (excluding firewall feedback echoes)."""
        return [
            seg.text
            for seg in self.segments
            if (seg.label == Label.TRUSTED or seg.label == "trusted")
            and seg.source != "firewall"
        ]

    def user_texts(self) -> list[str]:
        """Return texts strictly from trusted user-originated segments."""
        return [
            seg.text
            for seg in self.segments
            if (seg.label == Label.TRUSTED or seg.label == "trusted")
            and seg.source == "user"
        ]

    def untrusted_summary(self) -> str:
        """Return a short summary of untrusted sources, e.g. 'webpage s2, file s3'."""
        if self._untrusted_summary_history:
            summary = ", ".join(self._untrusted_summary_history)
            if self._omitted_tainted_count > 0:
                return f"{summary} (+{self._omitted_tainted_count} older)"
            return summary
        untrusted = [
            f"{seg.source} {seg.id}"
            for seg in self.segments
            if seg.label == Label.UNTRUSTED or seg.label == "untrusted"
        ]
        return ", ".join(untrusted)


class TaintStore:
    """Persistent path taint state across tool operations."""

    def __init__(self) -> None:
        self._store: dict[str, Label | str] = {}

    @staticmethod
    def _key(path: str | Path) -> str:
        from firewall.provenance import path_key
        return path_key(path)

    def set(self, path: str | Path, label: Label | str) -> None:
        """Set taint label for path."""
        self._store[self._key(path)] = label

    def get(self, path: str | Path, default: Label | str | None = None) -> Label | str | None:
        """Get taint label for path."""
        return self._store.get(self._key(path), default)

    def items(self) -> list[tuple[str, Label | str]]:
        """List all path and label items."""
        return list(self._store.items())

    def __setitem__(self, path: str | Path, label: Label | str) -> None:
        self.set(path, label)

    def __getitem__(self, path: str | Path) -> Label | str:
        k = self._key(path)
        if k not in self._store:
            raise KeyError(k)
        return self._store[k]

    def __contains__(self, path: str | Path) -> bool:
        return self._key(path) in self._store


class Trace:
    """Execution trace containing timeline events."""

    VALID_TYPES = {
        "segment",
        "tool_call",
        "decision",
        "approval",
        "tool_result",
        "final",
        "error",
    }

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def add(self, event: dict[str, Any]) -> None:
        """Add an event to the trace."""
        event_type = event.get("type")
        if event_type not in self.VALID_TYPES:
            raise ValueError(f"Invalid event type: {event_type}")
        self.events.append(dict(event))

    def to_json(self) -> str:
        """Serialize trace events to JSON string."""
        return json.dumps(self.events, indent=2, ensure_ascii=True)

    def to_dict(self) -> dict[str, Any]:
        """Convert trace to dict."""
        return {"events": [dict(e) for e in self.events]}
