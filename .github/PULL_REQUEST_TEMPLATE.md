## Summary
Describe what changed and why.

## Security & Privacy Impact
- [ ] Does not weaken deterministic `ALLOW` / `ASK` / `BLOCK` enforcement.
- [ ] Does not allow ML/LLM/RAG/intel signals to authorize operations or override `BLOCK`.
- [ ] No secrets, tokens, clipboard data, keystrokes, or private media logged or committed.
- [ ] `pyproject.toml` version untouched unless this is an approved release PR.

## Verification
- [ ] Focused `pytest` tests executed (paste command & exact result).
- [ ] `python benchmarks/verify_policy.py --k 2` (if policy/evaluator changed).
- [ ] Dashboard `npm run typecheck && npm test` (if `dashboard/` changed).
