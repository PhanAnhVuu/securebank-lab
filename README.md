# SecureBank Lab

A small Python banking application used to test Defense in Depth against four attacks: credential stuffing, SQL injection, cross-site scripting (XSS) and command injection. Written for the RMIT Security in Computing course (Assignment 2).

All data is fabricated. The attack payloads only print a marker (for example `INJECTED`) and nothing leaves the local machine. This is a teaching prototype, not production software.

## Requirements

- Python 3 (tested on 3.14, Windows)
- The standard library only, except `analysis_timing.py`, which also needs SciPy and NumPy (`pip install scipy numpy`)

## Layout

- `vulnerable_bank.py` - the insecure baseline
- `defenses/` - one module per layer: identity, database, application, operating system and audit log
- `secure_bank.py` - joins the layers, and each layer can be switched on or off
- `check_*.py` - one comparison script per layer
- `chain_scenario.py` - four-step attack chain run against seven layer settings
- `bypass_tests.py` - naive filters compared with our defences, plus tests of our own weaknesses
- `benchmark.py` and `analysis_timing.py` - effectiveness and timing results with statistics (the CSV files are the raw output)

## How to run

Run each command from this folder:

1. `python chain_scenario.py` - the main demo
2. `python check_identity_layer.py`, `python check_db_layer.py`, `python check_app_layer.py`, `python check_os_layer.py`, `python check_audit_log.py` - one layer at a time
3. `python bypass_tests.py` - bypass testing
4. `python benchmark.py`, then `python analysis_timing.py` - measurements and statistics

Log files such as `audit_log.jsonl` are recreated each time the scripts run.

## Note on results

The command-injection separators used (`&`, `&&`, `|`) work on Windows. On Linux, `;`, `$()` and backticks also separate commands, so the baseline result differs.