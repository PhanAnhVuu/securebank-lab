"""os_layer.py - OS layer defences against command injection (T7, T8, T9)."""
import os
import re
import subprocess
import sys

from defenses.common import BlockedInput

TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "statement_tool.py")

# Allow-list: letters, digits and underscore only, 1 to 32 characters.
NAME_PATTERN = re.compile(r"[A-Za-z0-9_]{1,32}")


def validate_name(name):
    """Control 1: reject anything that is not on the allow-list."""
    if not isinstance(name, str) or NAME_PATTERN.fullmatch(name) is None:
        raise BlockedInput("export name rejected by allow-list")
    return name


def safe_export_statement(name, timeout=5):
    """Control 2: no shell, arguments passed as a list. Control 3: timeout."""
    validate_name(name)
    result = subprocess.run([sys.executable, TOOL, name],
                            capture_output=True, text=True,
                            shell=False, timeout=timeout)
    return result.stdout