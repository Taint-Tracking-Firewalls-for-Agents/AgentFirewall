"""Phase 3 tests: privacy redaction, local retention/deletion, and legal/docs accuracy."""
from __future__ import annotations

from pathlib import Path
import re

from firewall.audit import scrub_secret_text
from firewall.device_privacy import sanitize_device_audit_args
from proxy.onboarding import initialize_agentfirewall, uninstall_installation

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_secret_scrubbing_and_device_audit_redaction() -> None:
    fake_sk = "sk-proj-1234567890abcdefghijklmnop"
    fake_ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    fake_bearer = "Bearer super_secret_token_value_123456"
    scrubbed = scrub_secret_text(f"k={fake_sk} g={fake_ghp} a={fake_bearer}")
    assert fake_sk not in scrubbed
    assert fake_ghp not in scrubbed
    assert "super_secret_token_value_123456" not in scrubbed

    redacted = sanitize_device_audit_args({
        "clipboard": "bank-password",
        "keystrokes": "typed-secret",
        "password": "pw",
        "image": "base64-png",
        "audio": "pcm-bytes",
        "video": "mp4-bytes",
        "buffer": "raw-buf",
        "content": "private-doc",
        "text": "private-note",
        "window": "Editor",
    })
    for key in ("clipboard", "keystrokes", "password", "image", "audio", "video", "buffer", "content", "text"):
        assert redacted[key] == "[REDACTED_DEVICE_DATA]"
    assert redacted["window"] == "Editor"


def test_local_retention_and_deletion_controls(tmp_path: Path) -> None:
    home = tmp_path / "afw-home"
    assert initialize_agentfirewall(home_dir=home)["ok"] is True

    # Default uninstall requires explicit confirmation
    refused = uninstall_installation(home_dir=home, confirm=False)
    assert refused["ok"] is False
    assert (home / "config.env").is_file()

    # Confirmed uninstall preserves user data, policy, and backups by default
    soft = uninstall_installation(home_dir=home, confirm=True, purge_data=False)
    assert soft["ok"] is True
    assert not (home / "config.env").exists()
    assert (home / "data").is_dir()
    assert (home / "policy.yaml").is_file()

    # Purge removes everything inside home
    purged = uninstall_installation(home_dir=home, confirm=True, purge_data=True)
    assert purged["ok"] is True
    assert not home.exists()


def test_phase3_legal_and_security_docs_honest_and_present() -> None:
    required = [
        REPO_ROOT / "docs" / "DATA_PRIVACY_INVENTORY.md",
        REPO_ROOT / "docs" / "legal" / "README.md",
        REPO_ROOT / "docs" / "legal" / "PRIVACY_POLICY.md",
        REPO_ROOT / "docs" / "legal" / "TERMS_OF_SERVICE.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
        REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md",
    ]
    for path in required:
        assert path.is_file(), f"Missing Phase 3 document: {path}"

    privacy_text = (REPO_ROOT / "docs" / "legal" / "PRIVACY_POLICY.md").read_text(encoding="utf-8")
    tos_text = (REPO_ROOT / "docs" / "legal" / "TERMS_OF_SERVICE.md").read_text(encoding="utf-8")
    sec_text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")

    # Legal drafts must explicitly carry owner placeholders and draft review notices
    assert "[OWNER INPUT REQUIRED]" in privacy_text
    assert "DRAFT" in privacy_text and "legal review" in privacy_text.lower()
    assert "[OWNER INPUT REQUIRED]" in tos_text
    assert "DRAFT" in tos_text and "legal review" in tos_text.lower()

    # Never invent corporate support/privacy emails
    for doc_text in (privacy_text, tos_text, sec_text):
        assert not re.search(r"(?:support|privacy|security|legal)@agentfirewall\.", doc_text, re.IGNORECASE)

    # SECURITY.md accurately lists Device Privacy Guard defaults
    assert "clipboard" in sec_text.lower() and "BLOCK" in sec_text
    assert "screenshot" in sec_text.lower() and "ASK" in sec_text
