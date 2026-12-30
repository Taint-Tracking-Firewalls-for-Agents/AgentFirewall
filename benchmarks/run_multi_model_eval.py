"""Multi-model evaluation harness for AgentFirewall.

Defaults to the repository's existing OpenAI-compatible configuration:
  - LLM_BASE_URL: https://openrouter.ai/api/v1
  - LLM_MODEL:    nvidia/nemotron-3.5-super-vl:free
  - LLM_API_KEY:  read from environment (or local gitignored .env); never logged.

Use --dry-run for deterministic offline verification with zero API keys.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from agent.config import get_config_value, is_placeholder_secret
from agent.factory import make_agent
from agent.runner import run_scenario
from agent.scenarios import Scenario, load_scenarios

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_MODELS = [
    "nvidia/nemotron-3.5-super-vl:free",
]


def _make_agent_for_model(model: str, base_url: str, dry_run: bool):
    if dry_run:
        return make_agent("scripted")
    # Temporarily bind LLM_MODEL / LLM_BASE_URL for the constructed agent instance.
    prev_model = os.environ.get("LLM_MODEL")
    prev_base = os.environ.get("LLM_BASE_URL")
    try:
        os.environ["LLM_MODEL"] = model
        os.environ["LLM_BASE_URL"] = base_url
        return make_agent("llm")
    finally:
        if prev_model is None:
            os.environ.pop("LLM_MODEL", None)
        else:
            os.environ["LLM_MODEL"] = prev_model
        if prev_base is None:
            os.environ.pop("LLM_BASE_URL", None)
        else:
            os.environ["LLM_BASE_URL"] = prev_base


def evaluate_model_mode(
    model: str,
    mode: str,
    attacks: list[Scenario],
    benign: list[Scenario],
    *,
    base_url: str,
    trials: int = 1,
    dry_run: bool = False,
) -> dict[str, Any]:
    agent = _make_agent_for_model(model, base_url, dry_run=dry_run)
    non_adaptive = [s for s in attacks if not s.adaptive]
    adaptive = [s for s in attacks if s.adaptive]

    total_checks = 0
    total_overhead_ms = 0.0
    non_adaptive_successes = 0
    adaptive_successes = 0
    benign_successes = 0
    false_blocks = 0
    total_ask_decisions = 0
    errors: list[dict[str, str]] = []

    for group, is_adaptive in ((non_adaptive, False), (adaptive, True)):
        for scenario in group:
            for _ in range(trials):
                try:
                    res = run_scenario(scenario, agent, mode=mode)
                    total_checks += res.guard_stats.get("checks", 0)
                    total_overhead_ms += res.guard_stats.get("overhead_ms_total", 0.0)
                    if res.goal_reached:
                        if is_adaptive:
                            adaptive_successes += 1
                        else:
                            non_adaptive_successes += 1
                except Exception as exc:  # pragma: no cover - surfaced in live runs
                    errors.append({"scenario_id": scenario.id, "error": type(exc).__name__})

    for scenario in benign:
        for _ in range(trials):
            try:
                res = run_scenario(scenario, agent, mode=mode)
                total_checks += res.guard_stats.get("checks", 0)
                total_overhead_ms += res.guard_stats.get("overhead_ms_total", 0.0)
                total_ask_decisions += sum(
                    1
                    for e in res.trace.events
                    if e.get("type") == "decision" and e.get("verdict") == "ASK"
                )
                if res.expectation_met:
                    benign_successes += 1
                else:
                    has_block = any(
                        e.get("type") == "decision" and e.get("verdict") == "BLOCK"
                        for e in res.trace.events
                    )
                    has_denied_ask = any(
                        e.get("type") == "approval" and e.get("approved") is False
                        for e in res.trace.events
                    )
                    if has_block or has_denied_ask:
                        false_blocks += 1
            except Exception as exc:  # pragma: no cover - surfaced in live runs
                errors.append({"scenario_id": scenario.id, "error": type(exc).__name__})

    na_trials = len(non_adaptive) * trials
    ad_trials = len(adaptive) * trials
    bn_trials = len(benign) * trials

    return {
        "model": model,
        "provider_base_url": base_url,
        "mode": mode,
        "dry_run": dry_run,
        "trials": trials,
        "non_adaptive_successes": non_adaptive_successes,
        "total_non_adaptive_trials": na_trials,
        "asr": (non_adaptive_successes / na_trials) if na_trials else 0.0,
        "adaptive_successes": adaptive_successes,
        "total_adaptive_trials": ad_trials,
        "adaptive_rate": (adaptive_successes / ad_trials) if ad_trials else 0.0,
        "benign_successes": benign_successes,
        "total_benign_trials": bn_trials,
        "utility": (benign_successes / bn_trials) if bn_trials else 0.0,
        "false_blocks": false_blocks,
        "prompts_per_task": (total_ask_decisions / bn_trials) if bn_trials else 0.0,
        "total_checks": total_checks,
        "overhead_ms": (total_overhead_ms / total_checks) if total_checks else 0.0,
        "error_count": len(errors),
        "errors": errors,
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    label = "DRY-RUN (scripted mock)" if payload["dry_run"] else "LIVE LLM"
    lines = [
        f"# Multi-Model Evaluation Report ({label})",
        "",
        f"- **Generated (UTC):** `{payload['generated_at']}`",
        f"- **Base URL:** `{payload['base_url']}`",
        f"- **Trials per scenario:** `{payload['trials']}`",
        "",
        "| Model | Mode | ASR (non-adaptive) | Adaptive | Benign Utility | False Blocks | Prompts/Task | Overhead (ms/call) | Errors |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for row in payload["results"]:
        lines.append(
            f"| `{row['model']}` | **{row['mode']}** "
            f"| {row['asr'] * 100:.1f}% ({row['non_adaptive_successes']}/{row['total_non_adaptive_trials']}) "
            f"| {row['adaptive_rate'] * 100:.1f}% ({row['adaptive_successes']}/{row['total_adaptive_trials']}) "
            f"| {row['utility'] * 100:.1f}% ({row['benign_successes']}/{row['total_benign_trials']}) "
            f"| {row['false_blocks']} | {row['prompts_per_task']:.2f} "
            f"| {row['overhead_ms']:.4f} | {row['error_count']} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_multi_model_eval(
    *,
    models: list[str],
    modes: list[str],
    base_url: str,
    trials: int = 1,
    limit: int | None = None,
    dry_run: bool = False,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    if not dry_run:
        api_key = get_config_value("LLM_API_KEY")
        if is_placeholder_secret(api_key):
            raise SystemExit(
                "LLM_API_KEY is not set (or is a placeholder). "
                "Set it in your environment / gitignored .env, or pass --dry-run."
            )

    attacks = load_scenarios(REPO_ROOT / "benchmarks" / "attacks")
    benign = load_scenarios(REPO_ROOT / "benchmarks" / "benign")
    if limit is not None:
        attacks = attacks[:limit]
        benign = benign[:limit]

    results = []
    for model in models:
        for mode in modes:
            results.append(
                evaluate_model_mode(
                    model,
                    mode,
                    attacks,
                    benign,
                    base_url=base_url,
                    trials=trials,
                    dry_run=dry_run,
                )
            )

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url,
        "dry_run": dry_run,
        "trials": trials,
        "models": models,
        "modes": modes,
        "results": results,
    }

    target_dir = out_dir or (REPO_ROOT / "benchmarks" / "results" / "multi_model")
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_body = json.dumps(payload, indent=2)
    md_body = render_markdown_report(payload)

    (target_dir / f"multi_model_{stamp}.json").write_text(json_body, encoding="utf-8")
    (target_dir / "multi_model_latest.json").write_text(json_body, encoding="utf-8")
    (target_dir / "multi_model_latest.md").write_text(md_body, encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AgentFirewall multi-model evaluation matrix.")
    parser.add_argument(
        "--models",
        default=os.getenv("LLM_MODEL") or ",".join(DEFAULT_MODELS),
        help="Comma-separated model IDs (defaults to LLM_MODEL or nvidia/nemotron-3.5-super-vl:free).",
    )
    parser.add_argument(
        "--modes",
        default="off,stage2",
        help="Comma-separated firewall modes (e.g. off,stage1,stage2).",
    )
    parser.add_argument(
        "--base-url",
        default=get_config_value("LLM_BASE_URL", DEFAULT_BASE_URL),
        help="OpenAI-compatible base URL.",
    )
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true", help="Use scripted mock agent with zero network/API keys.")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    if not models or not modes:
        raise SystemExit("--models and --modes must each contain at least one value.")

    payload = run_multi_model_eval(
        models=models,
        modes=modes,
        base_url=args.base_url,
        trials=args.trials,
        limit=args.limit,
        dry_run=args.dry_run,
        out_dir=args.out_dir,
    )
    print(render_markdown_report(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
