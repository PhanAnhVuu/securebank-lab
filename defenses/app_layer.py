"""app_layer.py - application layer defences against XSS (T3, T4)."""
import html
from urllib.parse import urlparse

from defenses.common import BlockedInput

MAX_NOTE_LENGTH = 500

# Control 2: Content Security Policy - no scripts, no external sources.
CSP = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'"


def validate_note(text):
    """Control 3a: size and type check."""
    if not isinstance(text, str) or len(text) > MAX_NOTE_LENGTH:
        raise BlockedInput("note rejected: too long or not text")
    return text


def safe_render_note(text):
    """Control 1: encode all user text before placing it in the page."""
    validate_note(text)
    encoded = html.escape(text, quote=True)
    return ('<html><head><meta http-equiv="Content-Security-Policy" content="'
            + CSP + '"></head><body><h1>Notes</h1><p>' + encoded + '</p></body></html>')


def session_cookie_header(token):
    """Control 3b: cookie flags that keep scripts away from the session cookie."""
    return "Set-Cookie: session=" + token + "; HttpOnly; Secure; SameSite=Strict; Path=/"

def safe_render_link(url):
    """Closes a gap found in bypass testing: HTML-escaping alone does not stop
    'javascript:' links, so only http and https links are accepted."""
    validate_note(url)
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise BlockedInput("link rejected: only http and https links are allowed")
    return '<a href="' + html.escape(url, quote=True) + '">open</a>'