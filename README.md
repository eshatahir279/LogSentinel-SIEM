# LogSentinel-SIEM

A modular, zero-dependency Python 3 log analysis and security monitoring CLI tool. LogSentinel-SIEM ingests Linux authentication (`sshd`, `sudo`) and web access logs, normalizes events into structured records, evaluates sliding-window and signature detections mapped to MITRE ATT&CK techniques, correlates and deduplicates alerts with risk scoring, and exports JSON and Markdown incident reports.

## Architecture

```text
  auth.log / access.log
           │
           ▼
     [ parser.py ]         ──► Streaming normalization, UTC alignment, parse-error counting
           │
           ▼
    [ detectors.py ]       ──► Sliding-window deques & compiled signatures (MITRE ATT&CK)
           │
           ▼
    [ correlator.py ]      ──► Cooldown deduplication, risk scoring, deterministic ordering
           │
           ▼
     [ reporter.py ]       ──► Structured JSON & Markdown incident reports
```

### Module Breakdown

- **`parser.py`**: Streaming `LogParser` supporting BSD syslog, ISO-8601 syslog (`sshd`, `sudo`), and Common/Combined HTTP access logs. Uses `heapq.merge` for multi-file chronological streaming and records `malformed_lines` without interrupting ingestion.
- **`detectors.py`**: `ThreatDetectorEngine` maintaining bounded `collections.deque` sliding windows per IP/user so expired events are evicted in amortized $O(1)$ time.
- **`correlator.py`**: `AlertCorrelator` computing entity risk scores (0–100), assigning `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` severity levels, suppressing duplicate rule triggers within a configurable cooldown window, and sorting alerts deterministically.
- **`reporter.py`**: Serializes `CorrelationResult` and `ParseStats` into structured JSON and readable Markdown reports with executive counts, top offending IPs, MITRE ATT&CK summaries, and sample evidence lines.
- **`cli.py`**: `argparse` CLI supporting single/multiple files, directories, `--demo` mode, threshold/window/cooldown tuning, and report output paths.

## Detection Rules & MITRE ATT&CK Mappings

| Rule ID | Description | MITRE Technique | Tactic |
| --- | --- | --- | --- |
| `AUTH_BRUTE_FORCE_IP` | Failed SSH login burst from a single IP within window | `T1110` Brute Force | Credential Access |
| `AUTH_BRUTE_FORCE_USER` | Distributed failed SSH logins targeting one account | `T1110` Brute Force | Credential Access |
| `AUTH_LOGIN_AFTER_FAILURE` | Successful SSH login shortly after repeated failures | `T1078` Valid Accounts | Credential Access |
| `WEB_ATTACK_SIGNATURE` | Path traversal, SQL injection, or XSS patterns in URL paths | `T1190` Exploit Public-Facing Application | Initial Access |
| `WEB_RECON_ERROR_SPIKE` | Spike in HTTP `401`/`403`/`404` responses from one IP | `T1190` Exploit Public-Facing Application | Initial Access |
| `PRIV_ESC_SUDO_FAILURE` | Repeated `sudo` authentication failures within window | `T1548` Abuse Elevation Control Mechanism | Privilege Escalation |
| `PRIV_ESC_SUDO_ANOMALY` | Sensitive `sudo` command or execution after prior auth failures | `T1548` Abuse Elevation Control Mechanism | Privilege Escalation |

## CLI Usage

Run immediately against the bundled sample fixtures:

```bash
python3 cli.py --demo
```

Analyze specific log files or directories with custom thresholds and export reports:

```bash
python3 cli.py /var/log/auth.log /var/log/nginx/access.log \
  --threshold 5 \
  --window 120 \
  --cooldown 300 \
  --json-out reports/incident.json \
  --md-out reports/incident.md
```

Run against the demo fixtures and write both report formats:

```bash
python3 cli.py --demo --json-out reports/demo.json --md-out reports/demo.md
```

## Design Tradeoffs

- **Standard Library Only**: Built exclusively on Python 3 standard library modules (`re`, `datetime`, `collections`, `heapq`, `json`, `argparse`, `pathlib`, `dataclasses`, `unittest`) for zero-install portability and predictable performance.
- **Streaming Sliding Windows**: Using `collections.deque` with chronological `heapq.merge` streaming keeps memory bounded by active window cardinality rather than total log volume, enabling sub-minute throughput on multi-gigabyte log files.
- **Cooldown Per `(entity, rule_id)`**: Suppressing repeated triggers of the same rule within `cooldown_seconds` eliminates alert fatigue during sustained bursts while allowing distinct escalation rules (e.g., `T1078` after `T1110`) to correlate immediately onto the entity alert and elevate its risk score.
- **Deterministic Outputs**: Sorting alerts by `(-risk_score, first_seen, entity_key, rule_ids)` prior to assigning `ALT-XXXX` identifiers guarantees identical outputs across repeated runs on the same logs.

## Running Unit Tests

```bash
python3 -m unittest discover -s . -p "test_*.py" -v
```
