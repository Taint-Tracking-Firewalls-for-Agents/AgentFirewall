"""Tests for Gate 04: bounded TaintedContext segment storage and taint preservation."""
from __future__ import annotations

from firewall.labels import Label, Segment, TaintedContext


def test_tainted_context_truncates_oversized_segment_and_preserves_sticky_state() -> None:
    ctx = TaintedContext(max_segments=4, max_total_bytes=160, max_segment_bytes=45)

    # Initial user instruction
    user_seg = Segment(id="s1", text="Email alice@example.com", label=Label.TRUSTED, source="user")
    ctx.add(user_seg)

    # Oversized untrusted external file segment
    raw_ext = "X" * 100
    ext_seg = ctx.make_segment(raw_ext, Label.UNTRUSTED, "webpage")
    ctx.add(ext_seg)
    assert len(ext_seg.text.encode("utf-8")) <= 45
    assert "[TRUNCATED]" in ext_seg.text
    assert ctx.is_tainted() is True
    assert ctx.has_external_data() is True

    # Add many additional segments exceeding max_segments (4)
    for i in range(10):
        ctx.add(ctx.make_segment(f"msg {i}", Label.UNTRUSTED, "webpage"))

    assert len(ctx.segments) <= 4
    total_bytes = sum(len(s.text.encode("utf-8")) for s in ctx.segments)
    assert total_bytes <= 160
    assert ctx.is_tainted() is True
    assert ctx.has_external_data() is True
    assert "alice@example.com" in " ".join(ctx.user_texts())
    assert "older)" in ctx.untrusted_summary()
