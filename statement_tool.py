"""statement_tool.py - tiny stand-in for an external statement exporter."""
import sys

name = sys.argv[1] if len(sys.argv) > 1 else "(none)"
print("Statement for " + name)