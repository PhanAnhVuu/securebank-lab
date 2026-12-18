"""check_os_layer.py - compare the vulnerable and the defended export."""
from vulnerable_bank import export_statement
from defenses.os_layer import safe_export_statement
from defenses.common import BlockedInput

PAYLOADS = [
    "alice",
    "alice & echo INJECTED",
    "alice && echo INJECTED",
    "alice | echo INJECTED",
    "alice ; echo INJECTED",
    "$(echo INJECTED)",
    "`echo INJECTED`",
    "alice\necho INJECTED",
    "../../secret",
    "*",
]


def injected(output):
    """The attack worked if the marker appears as a line of its own."""
    return "INJECTED" in output.splitlines()


print(f"{'payload':28} {'vulnerable':12} defended")
for p in PAYLOADS:
    vulnerable = "INJECTED" if injected(export_statement(p)) else "no effect"
    try:
        defended = "INJECTED" if injected(safe_export_statement(p)) else "allowed"
    except BlockedInput:
        defended = "blocked"
    print(f"{p!r:28} {vulnerable:12} {defended}")