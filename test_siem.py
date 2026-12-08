from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cli import main as cli_main
from correlator import AlertCorrelator, Severity
from detectors import DetectorConfig, Finding, ThreatDetectorEngine
from parser import LogParser
from reporter import build_report_payload, export_json, export_markdown


class TestLogParser(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = LogParser(default_year=2026)

    def test_parse_ssh_and_sudo_lines(self) -> None:
        lines = [
            "Dec  6 11:20:01 host sshd[101]: Failed password for invalid user guest from 203.0.113.10 port 51000 ssh2",
            "Dec  6 11:20:05 host sshd[102]: Accepted publickey for ops from 10.0.0.5 port 51001 ssh2",
            "2026-12-06T11:20:10Z host sshd[103]: Invalid user test from 198.51.100.20 port 51002",
            "Dec  6 11:20:15 host sudo: ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
            "Dec  6 11:20:20 host sudo: alice : 2 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
        ]
        events, stats = self.parser.parse_lines(lines)
        self.assertEqual(stats.parsed_events, 5)
        self.assertEqual(stats.malformed_lines, 0)
        self.assertEqual(events[0].event_type, "ssh_failed")
        self.assertEqual(events[0].username, "guest")
        self.assertEqual(events[0].source_ip, "203.0.113.10")
        self.assertEqual(events[1].event_type, "ssh_accepted")
        self.assertEqual(events[2].event_type, "ssh_failed")
        self.assertEqual(events[3].event_type, "sudo_command")
        self.assertEqual(events[3].target_user, "root")
        self.assertEqual(events[4].event_type, "sudo_auth_failure")

    def test_parse_web_access_log(self) -> None:
        line = (
            '198.51.100.44 - alice [06/Dec/2026:11:21:00 +0000] '
            '"GET /api/v1/items?page=2 HTTP/1.1" 200 1024 "-" "curl/8.4.0"'
        )
        event = self.parser.parse_line(line)
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.source_type, "web")
        self.assertEqual(event.source_ip, "198.51.100.44")
        self.assertEqual(event.username, "alice")
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/api/v1/items?page=2")
        self.assertEqual(event.status_code, 200)

    def test_malformed_and_empty_lines_do_not_crash(self) -> None:
        lines = [
            "",
            "   \t  ",
            "completely invalid gibberish line",
            "Feb 31 11:20:01 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2",
            "Dec  6 11:20:01 host sshd[1]: Failed password for root from 999.999.999.999 port 22 ssh2",
            '192.0.2.1 - - [32/Dec/2026:11:21:00 +0000] "GET / HTTP/1.1" 200 10',
            '192.0.2.1 - - [06/Dec/2026:11:21:00 +0000] "GET / HTTP/1.1" 999 10',
            "Dec  6 11:20:05 host sshd[102]: Accepted password for ops from 10.0.0.5 port 51001 ssh2",
        ]
        events, stats = self.parser.parse_lines(lines)
        self.assertEqual(stats.total_lines, 8)
        self.assertEqual(stats.empty_lines, 2)
        self.assertEqual(stats.malformed_lines, 5)
        self.assertEqual(stats.parsed_events, 1)
        self.assertEqual(events[0].username, "ops")


class TestThreatDetectors(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = LogParser(default_year=2026)

    def test_brute_force_sliding_window_expiration(self) -> None:
        spread_lines = [
            "Dec  6 10:00:00 host sshd[1]: Failed password for root from 203.0.113.50 port 1001 ssh2",
            "Dec  6 10:00:40 host sshd[1]: Failed password for root from 203.0.113.50 port 1002 ssh2",
            "Dec  6 10:01:20 host sshd[1]: Failed password for root from 203.0.113.50 port 1003 ssh2",
            "Dec  6 10:02:00 host sshd[1]: Failed password for root from 203.0.113.50 port 1004 ssh2",
            "Dec  6 10:02:40 host sshd[1]: Failed password for root from 203.0.113.50 port 1005 ssh2",
        ]
        spread_events, _ = self.parser.parse_lines(spread_lines)
        detector = ThreatDetectorEngine(
            DetectorConfig(brute_force_threshold=3, window_seconds=60)
        )
        self.assertEqual(detector.detect(spread_events), [])

        burst_lines = [
            "Dec  6 10:05:00 host sshd[1]: Failed password for root from 203.0.113.50 port 1010 ssh2",
            "Dec  6 10:05:10 host sshd[1]: Failed password for root from 203.0.113.50 port 1011 ssh2",
            "Dec  6 10:05:20 host sshd[1]: Failed password for root from 203.0.113.50 port 1012 ssh2",
        ]
        burst_events, _ = self.parser.parse_lines(burst_lines)
        findings = detector.detect(burst_events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].mitre_technique_id, "T1110")
        self.assertEqual(findings[0].rule_id, "AUTH_BRUTE_FORCE_IP")

    def test_login_after_failure_detection(self) -> None:
        lines = [
            "Dec  6 11:00:00 host sshd[1]: Failed password for deploy from 192.0.2.77 port 4001 ssh2",
            "Dec  6 11:00:05 host sshd[2]: Failed password for deploy from 192.0.2.77 port 4002 ssh2",
            "Dec  6 11:00:10 host sshd[3]: Failed password for deploy from 192.0.2.77 port 4003 ssh2",
            "Dec  6 11:00:25 host sshd[4]: Accepted password for deploy from 192.0.2.77 port 4004 ssh2",
        ]
        events, _ = self.parser.parse_lines(lines)
        detector = ThreatDetectorEngine(
            DetectorConfig(
                brute_force_threshold=5,
                login_after_failure_min_failures=3,
                login_after_failure_window_seconds=300,
            )
        )
        findings = detector.detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AUTH_LOGIN_AFTER_FAILURE")
        self.assertEqual(findings[0].mitre_technique_id, "T1078")

    def test_web_attack_signatures_and_error_spike(self) -> None:
        lines = [
            '198.51.100.10 - - [06/Dec/2026:12:00:01 +0000] "GET /assets/%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 403 100',
            '198.51.100.11 - - [06/Dec/2026:12:00:02 +0000] "GET /items?q=1+UNION+SELECT+id HTTP/1.1" 400 100',
            '198.51.100.12 - - [06/Dec/2026:12:00:03 +0000] "GET /bio?name=<script>void(0)</script> HTTP/1.1" 400 100',
            '198.51.100.99 - - [06/Dec/2026:12:00:10 +0000] "GET /a HTTP/1.1" 404 100',
            '198.51.100.99 - - [06/Dec/2026:12:00:11 +0000] "GET /b HTTP/1.1" 401 100',
            '198.51.100.99 - - [06/Dec/2026:12:00:12 +0000] "GET /c HTTP/1.1" 403 100',
            '198.51.100.99 - - [06/Dec/2026:12:00:13 +0000] "GET /d HTTP/1.1" 404 100',
        ]
        events, _ = self.parser.parse_lines(lines)
        detector = ThreatDetectorEngine(
            DetectorConfig(web_error_spike_threshold=4, window_seconds=60)
        )
        findings = detector.detect(events)
        sig_findings = [f for f in findings if f.rule_id == "WEB_ATTACK_SIGNATURE"]
        spike_findings = [f for f in findings if f.rule_id == "WEB_RECON_ERROR_SPIKE"]
        self.assertEqual(len(sig_findings), 3)
        self.assertEqual(len(spike_findings), 1)
        self.assertTrue(all(f.mitre_technique_id == "T1190" for f in findings))

    def test_sudo_benign_vs_anomalous(self) -> None:
        lines = [
            "Dec  6 12:10:00 host sudo: ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
            "Dec  6 12:11:00 host sudo: dev : TTY=pts/1 ; PWD=/home/dev ; USER=root ; COMMAND=/bin/bash",
        ]
        events, _ = self.parser.parse_lines(lines)
        detector = ThreatDetectorEngine()
        findings = detector.detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].username, "dev")
        self.assertEqual(findings[0].mitre_technique_id, "T1548")


class TestCorrelatorAndReporter(unittest.TestCase):
    def test_cooldown_deduplication_and_expiry(self) -> None:
        base_ts = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
        findings = [
            Finding(
                rule_id="AUTH_BRUTE_FORCE_IP",
                title="SSH Brute-Force Burst from Source IP",
                mitre_technique_id="T1110",
                mitre_technique_name="Brute Force",
                mitre_tactic="Credential Access",
                base_score=65,
                timestamp=base_ts,
                source_ip="203.0.113.10",
                username="root",
                description="burst 1",
                evidence=("line1",),
            ),
            Finding(
                rule_id="AUTH_BRUTE_FORCE_IP",
                title="SSH Brute-Force Burst from Source IP",
                mitre_technique_id="T1110",
                mitre_technique_name="Brute Force",
                mitre_tactic="Credential Access",
                base_score=65,
                timestamp=base_ts + timedelta(seconds=30),
                source_ip="203.0.113.10",
                username="root",
                description="burst 2 (suppressed)",
                evidence=("line2",),
            ),
            Finding(
                rule_id="AUTH_BRUTE_FORCE_IP",
                title="SSH Brute-Force Burst from Source IP",
                mitre_technique_id="T1110",
                mitre_technique_name="Brute Force",
                mitre_tactic="Credential Access",
                base_score=65,
                timestamp=base_ts + timedelta(seconds=360),
                source_ip="203.0.113.10",
                username="root",
                description="burst 3 (new cooldown epoch)",
                evidence=("line3",),
            ),
        ]
        correlator = AlertCorrelator(cooldown_seconds=300)
        result = correlator.correlate(findings)
        self.assertEqual(len(result.alerts), 2)
        self.assertEqual(result.suppressed_findings, 1)
        self.assertEqual(result.alerts[0].suppressed_count, 1)
        self.assertEqual(result.alerts[1].suppressed_count, 0)

    def test_multi_rule_correlation_and_reproducibility(self) -> None:
        base_ts = datetime(2026, 12, 6, 13, 0, 0, tzinfo=timezone.utc)
        findings = [
            Finding(
                rule_id="AUTH_BRUTE_FORCE_IP",
                title="SSH Brute-Force Burst from Source IP",
                mitre_technique_id="T1110",
                mitre_technique_name="Brute Force",
                mitre_tactic="Credential Access",
                base_score=65,
                timestamp=base_ts,
                source_ip="192.0.2.88",
                username="svc_backup",
                description="5 failed logins",
                evidence=("fail1",),
            ),
            Finding(
                rule_id="AUTH_LOGIN_AFTER_FAILURE",
                title="Successful Login Following Repeated Authentication Failures",
                mitre_technique_id="T1078",
                mitre_technique_name="Valid Accounts",
                mitre_tactic="Credential Access",
                base_score=80,
                timestamp=base_ts + timedelta(seconds=15),
                source_ip="192.0.2.88",
                username="svc_backup",
                description="accepted after failures",
                evidence=("accept1",),
            ),
        ]
        correlator = AlertCorrelator(cooldown_seconds=300)
        res_a = correlator.correlate(findings)
        res_b = correlator.correlate(list(reversed(findings)))
        self.assertEqual(res_a, res_b)
        self.assertEqual(len(res_a.alerts), 1)
        self.assertEqual(res_a.alerts[0].severity, Severity.CRITICAL.value)
        self.assertEqual(res_a.alerts[0].risk_score, 100)

    def test_json_markdown_export_and_cli_demo(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            json_path = tmp / "report.json"
            md_path = tmp / "report.md"

            exit_code = cli_main(
                [
                    "--demo",
                    "--year",
                    "2026",
                    "--json-out",
                    str(json_path),
                    "--md-out",
                    str(md_path),
                    "--quiet",
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())

            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["tool"], "LogSentinel-SIEM")
            self.assertGreaterEqual(data["summary"]["total_alerts"], 4)
            self.assertEqual(data["summary"]["malformed_lines"], 1)

            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("# LogSentinel-SIEM Incident Report", md_text)
            self.assertIn("T1110", md_text)
            self.assertIn("T1078", md_text)
            self.assertIn("T1190", md_text)
            self.assertIn("T1548", md_text)

    def test_reporter_payload_and_formats(self) -> None:
        parser = LogParser(default_year=2026)
        events, stats = parser.parse_lines(
            [
                '198.51.100.55 - - [06/Dec/2026:11:21:05 +0000] "GET /assets/../../etc/passwd HTTP/1.1" 403 162'
            ]
        )
        findings = ThreatDetectorEngine().detect(events)
        result = AlertCorrelator(cooldown_seconds=300).correlate(findings)
        payload = build_report_payload(result, stats, config_summary={"window_seconds": 120})
        json_output = export_json(payload)
        md_output = export_markdown(payload)
        self.assertIn('"tool": "LogSentinel-SIEM"', json_output)
        self.assertIn("198.51.100.55", md_output)
        self.assertIn("T1190", md_output)


if __name__ == "__main__":
    unittest.main()
