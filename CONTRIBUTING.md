# Contributing to AgentFirewall

Thank you for contributing to AgentFirewall.

## Branch & Review Workflow

Use short-lived branches off `main`:
- `main`: stable, reviewed code.
- `feat/*`: new features.
- `fix/*`: bug fixes.
- `security/*`: security fixes and hardening.
- `docs/*`: documentation updates.
- `release/*`: release preparation.

**Pull requests:**
- Keep changes focused and well-scoped; never mix unrelated refactoring with security fixes.
- Include targeted tests and verify `benchmarks/verify_policy.py --k 2` for policy/evaluator changes.
- Ensure CI passes (`pytest`, policy verifier, pinned `semgrep==1.189.0`, and cross-platform matrix where applicable).
- Recommended repository setting (configured by owners only): require PR review and green CI before merging to `main`.

## Local Development Setup

```bash
python -m pip install -e ".[dev,signing]"
pytest -q
python benchmarks/verify_policy.py --k 2
```

For live WS4 threat-intelligence feed validation (requires outbound HTTPS):
```bash
AGENTFIREWALL_RUN_LIVE_INTEL=1 pytest tests/test_live_intel_validation.py -q
```

For the Next.js Command Center (`dashboard/`):
```bash
cd dashboard
npm run typecheck
npm test
npm run build
```

## Security & Privacy Rules
- Never commit secrets, tokens, `.env` files, or local SQLite databases.
- Never weaken deterministic `ALLOW` / `ASK` / `BLOCK` authority or allow advisory intelligence to authorize operations.
- Never store raw clipboard contents, keystrokes, passwords, or private media in audit logs.
- Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
