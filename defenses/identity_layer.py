"""identity_layer.py - identity defences against credential stuffing (T1, T2, T13, T17)."""
import hashlib
import hmac
import os
import time
from collections import defaultdict, deque

from defenses.common import BlockedInput

# Control 1: scrypt parameters (memory-hard, slow on purpose).
SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)

# Control 4: a tiny demo stand-in for a breached-password list.
BREACHED = {"alice123", "bob456", "carol789", "password", "123456",
            "qwerty", "letmein", "admin"}


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return salt, digest


def verify_password(password, salt, expected):
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)   # constant-time comparison


def create_user_store(users):
    """users: dict of username -> plain password. Only salted hashes are kept."""
    return {name: hash_password(pw) for name, pw in users.items()}


class LoginGuard:
    """Controls 2 and 3: count failures per IP and per (IP, account) pair."""

    def __init__(self, ip_limit=10, pair_limit=3, window=60, clock=time.monotonic):
        self.ip_limit, self.pair_limit = ip_limit, pair_limit
        self.window, self.clock = window, clock
        self.ip_fails = defaultdict(deque)
        self.pair_fails = defaultdict(deque)

    def _recent(self, queue):
        now = self.clock()
        while queue and now - queue[0] > self.window:
            queue.popleft()
        return queue

    def check(self, ip, username):
        if len(self._recent(self.ip_fails[ip])) >= self.ip_limit:
            raise BlockedInput("throttled: too many failed attempts from this address")
        if len(self._recent(self.pair_fails[(ip, username)])) >= self.pair_limit:
            raise BlockedInput("throttled: too many failed attempts for this account")

    def record_failure(self, ip, username):
        now = self.clock()
        self.ip_fails[ip].append(now)
        self.pair_fails[(ip, username)].append(now)


def secure_login(store, guard, ip, username, password):
    """Returns True or False; raises BlockedInput when the request is refused."""
    guard.check(ip, username)
    if password in BREACHED:
        guard.record_failure(ip, username)
        raise BlockedInput("breached password: reset required")
    record = store.get(username)
    if record is None:
        hash_password(password)           # do the same work, so timing reveals nothing
        ok = False
    else:
        ok = verify_password(password, *record)
    if not ok:
        guard.record_failure(ip, username)
    return ok