"""check_app_layer.py - compare the vulnerable and the defended note page."""
import html

from vulnerable_bank import render_note
from defenses.app_layer import safe_render_note, session_cookie_header, CSP
from defenses.common import BlockedInput

PAYLOADS = [
    "hello",
    "Tom & Jerry",
    "<b>bold</b>",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    '"><script>alert(1)</script>',
    "<scr<script>ipt>alert(1)</scr</script>ipt>",
    "A" * 600,
]


def raw_markup(page, payload):
    """The attack worked if the payload's markup appears in the page unescaped."""
    return "<" in payload and payload in page


print(f"{'payload':46} {'vulnerable':12} defended")
for p in PAYLOADS:
    label = repr(p if len(p) < 40 else p[:36] + "...")
    vulnerable = "RAW" if raw_markup(render_note(p), p) else "plain"
    try:
        page = safe_render_note(p)
        if raw_markup(page, p):
            defended = "RAW"
        elif html.escape(p) != p:
            defended = "encoded"
        else:
            defended = "allowed"
    except BlockedInput:
        defended = "blocked"
    print(f"{label:46} {vulnerable:12} {defended}")

print()
print("CSP        :", CSP)
print("Cookie flag:", session_cookie_header("abc123"))