"""Tests for safe Live Inbox IMAP diagnostic classification and secret scoping."""
from __future__ import annotations

import imaplib
import ssl
from unittest.mock import patch
import pytest

from app.views.live_inbox import IMAPFetchError, classify_imap_error, fetch_recent_emails


def test_classify_imap_error_messages_do_not_leak_secrets() -> None:
    auth_err = imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Invalid credentials for user@gmail.com")
    msg_auth = classify_imap_error(auth_err, phase="login")
    assert "Authentication failed" in msg_auth
    assert "user@gmail.com" not in msg_auth

    assert "timed out" in classify_imap_error(TimeoutError("timed out"), phase="connect").lower()
    assert "TLS/SSL" in classify_imap_error(ssl.SSLError("bad cert"), phase="connect")
    assert "Network/DNS" in classify_imap_error(OSError("dns error"), phase="connect")


def test_fetch_recent_emails_raises_sanitized_auth_error_on_bad_login(monkeypatch) -> None:
    monkeypatch.setenv("EMAIL_ACCOUNT", "demo@example.com")
    monkeypatch.setenv("EMAIL_APP_PASSWORD", "wrong-secret-pw")

    class FakeIMAP:
        def __init__(self, *args, **kwargs):
            pass

        def login(self, user, password):
            raise imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Invalid credentials")

        def close(self):
            pass

        def logout(self):
            pass

    with patch("app.views.live_inbox.imaplib.IMAP4_SSL", FakeIMAP):
        with pytest.raises(IMAPFetchError) as exc_info:
            fetch_recent_emails(limit=5, folder="INBOX")

    err_msg = str(exc_info.value)
    assert "Authentication failed" in err_msg
    assert "wrong-secret-pw" not in err_msg
    assert "demo@example.com" not in err_msg
