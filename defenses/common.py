"""common.py - shared pieces for all defence layers."""


class BlockedInput(Exception):
    """Raised when a defence rejects an input."""