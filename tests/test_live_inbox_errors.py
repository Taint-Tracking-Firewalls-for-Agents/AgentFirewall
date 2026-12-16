"""Tests for safe Live Inbox IMAP diagnostic classification, HTML body fallback, and secret scoping."""
from __future__ import annotations

from email.message import EmailMessage
import imaplib
import ssl
from unittest.mock import patch
import pytest

from app.views.live_inbox import IMAPFetchError, classify_imap_error, fetch_recent_emails, get_body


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


def test_get_body_extracts_text_from_html_only_emails_and_prefers_plain() -> None:
    # Single-part HTML email (like Surfshark marketing emails)
    html_msg = EmailMessage()
    html_msg.set_content(
        "<html><head><style>body{color:red}</style><script>alert(1)</script></head>"
        "<body><h1>Complete your purchase</h1><p>Click <a href='https://shop.example'>here</a> now.</p></body></html>",
        subtype="html",
    )
    extracted = get_body(html_msg)
    assert "Complete your purchase" in extracted
    assert "Click here now." in extracted
    assert "color:red" not in extracted
    assert "alert(1)" not in extracted

    # Multipart alternative with HTML only
    multi_html = EmailMessage()
    multi_html.make_mixed()
    multi_html.attach(
        EmailMessage()
    )
    multi_html.get_payload()[0].set_content("<div>Hello from <b>HTML</b> multipart</div>", subtype="html")
    assert "Hello from HTML multipart" in get_body(multi_html)

    # Multipart alternative with both plain & HTML prefers plain text
    both = EmailMessage()
    both.set_content("Plain version wins")
    both.add_alternative("<p>HTML version ignored</p>", subtype="html")
    assert get_body(both).strip() == "Plain version wins"

    # Malformed HTML omitting </head> still renders <body> cleanly
    malformed = EmailMessage()
    malformed.set_content("<head><style>x{}</style><body><p>Body visible</p></body>", subtype="html")
    assert "Body visible" in get_body(malformed)
