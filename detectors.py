from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote, unquote_plus

from parser import LogEvent

_HTTP_ERROR_STATUSES: frozenset[int] = frozenset({401, 403, 404})


_PATH_TRAVERSAL_RE = re.compile(
    r"(?:\.\.[/\\]|/etc/(?:passwd|shadow|group)|/proc/self/|\\windows\\win\.ini)",
    re.IGNORECASE,
)
_SQLI_PATTERN_RE = re.compile(
    r"(?:\bunion\s+(?:all\s+)?select\b|"
    r"(?:'|\")\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"\b(?:sleep|benchmark)\s*\(|"
    r"\bwaitfor\s+delay\b|"
    r"['\"];\s*(?:drop|select|insert|update|delete)\b)",
    re.IGNORECASE,
)
_XSS_PATTERN_RE = re.compile(
    r"(?:<\s*script\b|javascript\s*:|on(?:error|load|click|mouseover)\s*=|<\s*svg\b)",
    re.IGNORECASE,
)

_SENSITIVE_SUDO_COMMANDS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|\s|/)(?:bash|sh|zsh|dash|csh)\b"),
    re.compile(r"(?:^|\s|/)su(?:\s|$)"),
    re.compile(r"(?:^|\s|/)(?:visudo|useradd|usermod|groupadd|passwd)\b"),
    re.compile(r"(?:^|\s)/etc/(?:shadow|sudoers)\b"),
    re.compile(r"(?:^|\s|/)chmod\s+(?:\+s|[0-7]*[467]77)\b"),
)


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    brute_force_threshold: int = 5
    window_seconds: int = 120
    login_after_failure_min_failures: int = 3
    login_after_failure_window_seconds: int = 300
    web_error_spike_threshold: int = 10
    sudo_failure_threshold: int = 2
    max_evidence_per_finding: int = 5


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    mitre_technique_id: str
    mitre_technique_name: str
    mitre_tactic: str
    base_score: int
    timestamp: datetime
    source_ip: Optional[str]
    username: Optional[str]
    description: str
    evidence: tuple[str, ...]
    event_count: int = 1


def _evict_expired(window: deque[LogEvent], cutoff: datetime) -> None:
    while window and window[0].timestamp < cutoff:
        window.popleft()


def _decode_path_safely(raw_path: str) -> str:
    if "?" in raw_path:
        path_part, query_part = raw_path.split("?", 1)
        decoded_path = unquote(unquote(path_part))
        decoded_query = unquote_plus(unquote_plus(query_part))
        return f"{decoded_path}?{decoded_query}"
    return unquote(unquote(raw_path))


def _sample_evidence(events: Iterable[LogEvent], limit: int) -> tuple[str, ...]:
    seen: set[str] = set()
    lines: list[str] = []
    for ev in events:
        if ev.raw_line and ev.raw_line not in seen:
            seen.add(ev.raw_line)
            lines.append(ev.raw_line)
            if len(lines) >= limit:
                break
    return tuple(lines)


class ThreatDetectorEngine:
    def __init__(self, config: Optional[DetectorConfig] = None) -> None:
        self.config: DetectorConfig = config if config is not None else DetectorConfig()
        self._window_delta = timedelta(seconds=self.config.window_seconds)
        self._laf_delta = timedelta(seconds=self.config.login_after_failure_window_seconds)

        self._ip_ssh_failures: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._user_ssh_failures: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._laf_ip_failures: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._laf_user_failures: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._web_error_windows: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._sudo_fail_windows: dict[str, deque[LogEvent]] = defaultdict(deque)
        self._recent_compromised_users: dict[str, datetime] = {}

    def process_event(self, event: LogEvent) -> list[Finding]:
        if event.source_type == "auth":
            return self._process_auth_event(event)
        if event.source_type == "web":
            return self._process_web_event(event)
        return []

    def detect(self, events: Iterable[LogEvent]) -> list[Finding]:
        return list(self.iter_detect(events))

    def iter_detect(self, events: Iterable[LogEvent]) -> Iterator[Finding]:
        for event in events:
            for finding in self.process_event(event):
                yield finding

    def _process_auth_event(self, event: LogEvent) -> list[Finding]:
        findings: list[Finding] = []
        ts = event.timestamp

        if event.event_type == "ssh_failed":
            cutoff = ts - self._window_delta
            laf_cutoff = ts - self._laf_delta

            if event.source_ip:
                ip_win = self._ip_ssh_failures[event.source_ip]
                _evict_expired(ip_win, cutoff)
                ip_win.append(event)

                laf_ip_win = self._laf_ip_failures[event.source_ip]
                _evict_expired(laf_ip_win, laf_cutoff)
                laf_ip_win.append(event)

                if len(ip_win) >= self.config.brute_force_threshold:
                    findings.append(
                        Finding(
                            rule_id="AUTH_BRUTE_FORCE_IP",
                            title="SSH Brute-Force Burst from Source IP",
                            mitre_technique_id="T1110",
                            mitre_technique_name="Brute Force",
                            mitre_tactic="Credential Access",
                            base_score=65,
                            timestamp=ts,
                            source_ip=event.source_ip,
                            username=event.username,
                            description=(
                                f"{len(ip_win)} failed SSH logins from {event.source_ip} "
                                f"within {self.config.window_seconds}s"
                            ),
                            evidence=_sample_evidence(
                                ip_win, self.config.max_evidence_per_finding
                            ),
                            event_count=len(ip_win),
                        )
                    )

            if event.username:
                user_win = self._user_ssh_failures[event.username]
                _evict_expired(user_win, cutoff)
                user_win.append(event)

                laf_user_win = self._laf_user_failures[event.username]
                _evict_expired(laf_user_win, laf_cutoff)
                laf_user_win.append(event)

                
                distinct_ips = {e.source_ip for e in user_win if e.source_ip}
                if len(user_win) >= self.config.brute_force_threshold and len(distinct_ips) > 1:
                    findings.append(
                        Finding(
                            rule_id="AUTH_BRUTE_FORCE_USER",
                            title="Distributed SSH Brute-Force Targeting Account",
                            mitre_technique_id="T1110",
                            mitre_technique_name="Brute Force",
                            mitre_tactic="Credential Access",
                            base_score=68,
                            timestamp=ts,
                            source_ip=event.source_ip,
                            username=event.username,
                            description=(
                                f"{len(user_win)} failed SSH logins targeting user "
                                f"'{event.username}' across {len(distinct_ips)} IPs "
                                f"within {self.config.window_seconds}s"
                            ),
                            evidence=_sample_evidence(
                                user_win, self.config.max_evidence_per_finding
                            ),
                            event_count=len(user_win),
                        )
                    )

        elif event.event_type == "ssh_accepted":
            laf_cutoff = ts - self._laf_delta
            matched_failures: list[LogEvent] = []

            if event.source_ip and event.source_ip in self._laf_ip_failures:
                ip_win = self._laf_ip_failures[event.source_ip]
                _evict_expired(ip_win, laf_cutoff)
                if len(ip_win) >= self.config.login_after_failure_min_failures:
                    matched_failures.extend(ip_win)
                    ip_win.clear()

            if event.username and event.username in self._laf_user_failures:
                user_win = self._laf_user_failures[event.username]
                _evict_expired(user_win, laf_cutoff)
                if len(user_win) >= self.config.login_after_failure_min_failures:
                    for fail_ev in user_win:
                        if fail_ev not in matched_failures:
                            matched_failures.append(fail_ev)
                    user_win.clear()

            if len(matched_failures) >= self.config.login_after_failure_min_failures:
                if event.username:
                    self._recent_compromised_users[event.username] = ts
                evidence_events = [*matched_failures[-(self.config.max_evidence_per_finding - 1) :], event]
                findings.append(
                    Finding(
                        rule_id="AUTH_LOGIN_AFTER_FAILURE",
                        title="Successful Login Following Repeated Authentication Failures",
                        mitre_technique_id="T1078",
                        mitre_technique_name="Valid Accounts",
                        mitre_tactic="Credential Access",
                        base_score=80,
                        timestamp=ts,
                        source_ip=event.source_ip,
                        username=event.username,
                        description=(
                            f"SSH login accepted for '{event.username or 'unknown'}' from "
                            f"{event.source_ip or 'unknown'} after {len(matched_failures)} "
                            f"prior failures within {self.config.login_after_failure_window_seconds}s"
                        ),
                        evidence=_sample_evidence(
                            evidence_events, self.config.max_evidence_per_finding
                        ),
                        event_count=len(matched_failures) + 1,
                    )
                )

        elif event.event_type == "sudo_auth_failure" and event.username:
            cutoff = ts - self._window_delta
            sudo_win = self._sudo_fail_windows[event.username]
            _evict_expired(sudo_win, cutoff)
            sudo_win.append(event)

            if len(sudo_win) >= self.config.sudo_failure_threshold:
                findings.append(
                    Finding(
                        rule_id="PRIV_ESC_SUDO_FAILURE",
                        title="Repeated Sudo Authentication Failures",
                        mitre_technique_id="T1548",
                        mitre_technique_name="Abuse Elevation Control Mechanism",
                        mitre_tactic="Privilege Escalation",
                        base_score=60,
                        timestamp=ts,
                        source_ip=None,
                        username=event.username,
                        description=(
                            f"{len(sudo_win)} sudo authentication failures for user "
                            f"'{event.username}' within {self.config.window_seconds}s"
                        ),
                        evidence=_sample_evidence(
                            sudo_win, self.config.max_evidence_per_finding
                        ),
                        event_count=len(sudo_win),
                    )
                )

        elif event.event_type == "sudo_command" and event.username and event.command:
            cutoff = ts - self._window_delta
            is_sensitive_cmd = any(
                pattern.search(event.command) for pattern in _SENSITIVE_SUDO_COMMANDS
            )

            recent_sudo_fails = 0
            if event.username in self._sudo_fail_windows:
                sudo_win = self._sudo_fail_windows[event.username]
                _evict_expired(sudo_win, cutoff)
                recent_sudo_fails = len(sudo_win)

            compromised_ts = self._recent_compromised_users.get(event.username)
            recent_compromise = (
                compromised_ts is not None
                and (ts - compromised_ts) <= self._laf_delta
            )

            if is_sensitive_cmd or recent_sudo_fails > 0 or recent_compromise:
                reasons: list[str] = []
                if is_sensitive_cmd:
                    reasons.append("sensitive shell/account command")
                if recent_sudo_fails > 0:
                    reasons.append(f"{recent_sudo_fails} prior sudo failure(s)")
                if recent_compromise:
                    reasons.append("preceded by login-after-failure event")

                score = 72 if (recent_compromise or recent_sudo_fails > 0) else 55
                findings.append(
                    Finding(
                        rule_id="PRIV_ESC_SUDO_ANOMALY",
                        title="Suspicious Sudo Privilege Escalation Activity",
                        mitre_technique_id="T1548",
                        mitre_technique_name="Abuse Elevation Control Mechanism",
                        mitre_tactic="Privilege Escalation",
                        base_score=score,
                        timestamp=ts,
                        source_ip=None,
                        username=event.username,
                        description=(
                            f"Sudo execution by '{event.username}' as "
                            f"'{event.target_user or 'root'}' ({', '.join(reasons)})"
                        ),
                        evidence=(event.raw_line,) if event.raw_line else (),
                        event_count=1,
                    )
                )

        return findings

    def _process_web_event(self, event: LogEvent) -> list[Finding]:
        findings: list[Finding] = []
        ts = event.timestamp

        if event.path:
            decoded_path = _decode_path_safely(event.path)
            matched_types: list[str] = []
            if _PATH_TRAVERSAL_RE.search(decoded_path):
                matched_types.append("path traversal")
            if _SQLI_PATTERN_RE.search(decoded_path):
                matched_types.append("SQL injection pattern")
            if _XSS_PATTERN_RE.search(decoded_path):
                matched_types.append("XSS pattern")

            if matched_types:
                findings.append(
                    Finding(
                        rule_id="WEB_ATTACK_SIGNATURE",
                        title="Suspicious Web Request Attack Signature",
                        mitre_technique_id="T1190",
                        mitre_technique_name="Exploit Public-Facing Application",
                        mitre_tactic="Initial Access",
                        base_score=75,
                        timestamp=ts,
                        source_ip=event.source_ip,
                        username=event.username,
                        description=(
                            f"Detected {', '.join(matched_types)} in {event.method or 'HTTP'} "
                            f"request from {event.source_ip or 'unknown'}"
                        ),
                        evidence=(event.raw_line,) if event.raw_line else (),
                        event_count=1,
                    )
                )

        if event.source_ip and event.status_code in _HTTP_ERROR_STATUSES:
            cutoff = ts - self._window_delta
            err_win = self._web_error_windows[event.source_ip]
            _evict_expired(err_win, cutoff)
            err_win.append(event)

            if len(err_win) >= self.config.web_error_spike_threshold:
                findings.append(
                    Finding(
                        rule_id="WEB_RECON_ERROR_SPIKE",
                        title="HTTP Client Error Reconnaissance Spike",
                        mitre_technique_id="T1190",
                        mitre_technique_name="Exploit Public-Facing Application",
                        mitre_tactic="Initial Access",
                        base_score=55,
                        timestamp=ts,
                        source_ip=event.source_ip,
                        username=event.username,
                        description=(
                            f"{len(err_win)} HTTP 401/403/404 responses for {event.source_ip} "
                            f"within {self.config.window_seconds}s"
                        ),
                        evidence=_sample_evidence(
                            err_win, self.config.max_evidence_per_finding
                        ),
                        event_count=len(err_win),
                    )
                )

        return findings
