"""db_layer.py - database layer defences against SQL injection (T5, T6, T14)."""
import re
import sqlite3
from contextlib import contextmanager

from defenses.common import BlockedInput

# Allow-list: letters, digits and underscore only, 1 to 32 characters.
OWNER_PATTERN = re.compile(r"[A-Za-z0-9_]{1,32}")


def validate_owner(owner):
    """Control 1: reject anything that is not on the allow-list."""
    if not isinstance(owner, str) or OWNER_PATTERN.fullmatch(owner) is None:
        raise BlockedInput("owner name rejected by allow-list")
    return owner


@contextmanager
def read_only(conn):
    """Control 3: stand-in for a read-only database account (least privilege)."""
    conn.execute("PRAGMA query_only = ON")
    try:
        yield conn
    finally:
        conn.execute("PRAGMA query_only = OFF")


def safe_lookup_account(conn, owner):
    """Controls 1 to 3 together, with a generic error message (T6)."""
    validate_owner(owner)
    try:
        with read_only(conn):
            return conn.execute(
                "SELECT id, owner, balance FROM accounts WHERE owner = ?",
                (owner,)).fetchall()
    except sqlite3.Error:
        raise BlockedInput("request could not be processed") from None