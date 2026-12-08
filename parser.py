from __future__ import annotations

import heapq
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator, Optional

_MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

_ISO_SYSLOG_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.+)$"
)

_SSH_FAILED_RE = re.compile(
    r"^Failed\s+(?:password|none|keyboard-interactive(?:/pam)?)\s+for\s+"
    r"(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)
_SSH_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)
_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)

_SUDO_CMD_RE = re.compile(
    r"^\s*(?P<user>[A-Za-z0-9_.-]+)\s*:\s*(?:TTY=\S+\s*;\s*)?"
    r"(?:PWD=\S+\s*;\s*)?USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"^\s*(?P<user>[A-Za-z0-9_.-]+)\s*:\s*(?P<attempts>\d+)\s+"
    r"incorrect\s+password\s+attempt(?:s)?\s*;\s*.*"
    r"USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SUDO_PAM_FAIL_RE = re.compile(
    r"^pam_unix\(sudo:auth\):\s+authentication\s+failure;.*?\buser=(?P<user>\S+)"
)

_WEB_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<day>\d{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<tz>[+-]\d{4})\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+?)(?:\s+HTTP/[0-9.]+)?"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\d+|-)"
    r'(?:\s+"[^"]*"\s+"[^"]*")?\s*$'
)


@dataclass(frozen=True, slots=True)
class LogEvent:
    timestamp: datetime
    source_type: str
    event_type: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    target_user: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status_code: Optional[int] = None
    command: Optional[str] = None
    service: Optional[str] = None
    raw_line: str = ""
    source_file: str = "<stream>"
    line_number: int = 0


@dataclass(slots=True)
class ParseStats:
    total_lines: int = 0
    parsed_events: int = 0
    malformed_lines: int = 0
    empty_lines: int = 0


def _is_valid_ip(candidate: str) -> bool:
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _parse_syslog_timestamp(
    month_str: str,
    day_str: str,
    hour_str: str,
    minute_str: str,
    second_str: str,
    default_year: int,
) -> Optional[datetime]:
    month = _MONTH_MAP.get(month_str)
    if month is None:
        return None
    try:
        return datetime(
            default_year,
            month,
            int(day_str),
            int(hour_str),
            int(minute_str),
            int(second_str),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None


def _parse_iso_timestamp(iso_ts: str) -> Optional[datetime]:
    normalized = iso_ts.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_web_timestamp(
    day_str: str,
    month_str: str,
    year_str: str,
    hour_str: str,
    minute_str: str,
    second_str: str,
    tz_str: str,
) -> Optional[datetime]:
    month = _MONTH_MAP.get(month_str)
    if month is None:
        return None
    try:
        sign = 1 if tz_str[0] == "+" else -1
        tz_hours = int(tz_str[1:3])
        tz_mins = int(tz_str[3:5])
        if tz_hours > 23 or tz_mins > 59:
            return None
        offset = timezone(sign * timedelta(hours=tz_hours, minutes=tz_mins))
        dt = datetime(
            int(year_str),
            month,
            int(day_str),
            int(hour_str),
            int(minute_str),
            int(second_str),
            tzinfo=offset,
        )
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


class LogParser:
    def __init__(self, default_year: Optional[int] = None) -> None:
        self.default_year: int = (
            default_year
            if default_year is not None
            else datetime.now(timezone.utc).year
        )

    def parse_line(
        self,
        line: str,
        source_file: str = "<stream>",
        line_number: int = 0,
    ) -> Optional[LogEvent]:
        stripped = line.rstrip("\r\n")
        if not stripped.strip():
            return None

        if "[" in stripped and '"' in stripped:
            web_event = self._parse_web_line(stripped, source_file, line_number)
            if web_event is not None:
                return web_event

        return self._parse_auth_line(stripped, source_file, line_number)

    def _parse_web_line(
        self,
        line: str,
        source_file: str,
        line_number: int,
    ) -> Optional[LogEvent]:
        match = _WEB_LOG_RE.match(line)
        if match is None:
            return None

        ip = match.group("ip")
        if not _is_valid_ip(ip):
            return None

        ts = _parse_web_timestamp(
            match.group("day"),
            match.group("month"),
            match.group("year"),
            match.group("hour"),
            match.group("minute"),
            match.group("second"),
            match.group("tz"),
        )
        if ts is None:
            return None

        status_code = int(match.group("status"))
        if status_code < 100 or status_code > 599:
            return None

        auth_user = match.group("user")
        username = None if auth_user == "-" else auth_user

        return LogEvent(
            timestamp=ts,
            source_type="web",
            event_type="http_request",
            source_ip=ip,
            username=username,
            method=match.group("method"),
            path=match.group("path"),
            status_code=status_code,
            service="http",
            raw_line=line,
            source_file=source_file,
            line_number=line_number,
        )

    def _parse_auth_line(
        self,
        line: str,
        source_file: str,
        line_number: int,
    ) -> Optional[LogEvent]:
        ts: Optional[datetime] = None
        process: str = ""
        message: str = ""

        syslog_match = _SYSLOG_RE.match(line)
        if syslog_match is not None:
            ts = _parse_syslog_timestamp(
                syslog_match.group("month"),
                syslog_match.group("day"),
                syslog_match.group("hour"),
                syslog_match.group("minute"),
                syslog_match.group("second"),
                self.default_year,
            )
            process = syslog_match.group("process")
            message = syslog_match.group("message")
        else:
            iso_match = _ISO_SYSLOG_RE.match(line)
            if iso_match is not None:
                ts = _parse_iso_timestamp(iso_match.group("iso_ts"))
                process = iso_match.group("process")
                message = iso_match.group("message")

        if ts is None:
            return None

        proc_name = process.rsplit("/", 1)[-1].lower()

        if proc_name == "sshd":
            return self._parse_sshd_message(
                ts, message, line, source_file, line_number
            )
        if proc_name == "sudo":
            return self._parse_sudo_message(
                ts, message, line, source_file, line_number
            )

        return None

    def _parse_sshd_message(
        self,
        ts: datetime,
        message: str,
        raw_line: str,
        source_file: str,
        line_number: int,
    ) -> Optional[LogEvent]:
        failed_match = _SSH_FAILED_RE.match(message)
        if failed_match is not None:
            ip = failed_match.group("ip")
            if not _is_valid_ip(ip):
                return None
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="ssh_failed",
                source_ip=ip,
                username=failed_match.group("user"),
                service="sshd",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        invalid_match = _SSH_INVALID_USER_RE.match(message)
        if invalid_match is not None:
            ip = invalid_match.group("ip")
            if not _is_valid_ip(ip):
                return None
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="ssh_failed",
                source_ip=ip,
                username=invalid_match.group("user"),
                service="sshd",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        accepted_match = _SSH_ACCEPTED_RE.match(message)
        if accepted_match is not None:
            ip = accepted_match.group("ip")
            if not _is_valid_ip(ip):
                return None
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="ssh_accepted",
                source_ip=ip,
                username=accepted_match.group("user"),
                service="sshd",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        return None

    def _parse_sudo_message(
        self,
        ts: datetime,
        message: str,
        raw_line: str,
        source_file: str,
        line_number: int,
    ) -> Optional[LogEvent]:
        fail_match = _SUDO_FAIL_RE.match(message)
        if fail_match is not None:
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="sudo_auth_failure",
                username=fail_match.group("user"),
                target_user=fail_match.group("target_user"),
                command=fail_match.group("command").strip(),
                service="sudo",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        pam_fail_match = _SUDO_PAM_FAIL_RE.match(message)
        if pam_fail_match is not None:
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="sudo_auth_failure",
                username=pam_fail_match.group("user"),
                service="sudo",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        cmd_match = _SUDO_CMD_RE.match(message)
        if cmd_match is not None:
            return LogEvent(
                timestamp=ts,
                source_type="auth",
                event_type="sudo_command",
                username=cmd_match.group("user"),
                target_user=cmd_match.group("target_user"),
                command=cmd_match.group("command").strip(),
                service="sudo",
                raw_line=raw_line,
                source_file=source_file,
                line_number=line_number,
            )

        return None

    def iter_lines(
        self,
        lines: Iterable[str],
        source_file: str = "<stream>",
        stats: Optional[ParseStats] = None,
    ) -> Iterator[LogEvent]:
        active_stats = stats if stats is not None else ParseStats()
        for line_number, line in enumerate(lines, start=1):
            active_stats.total_lines += 1
            if not line.strip():
                active_stats.empty_lines += 1
                continue
            event = self.parse_line(
                line, source_file=source_file, line_number=line_number
            )
            if event is None:
                active_stats.malformed_lines += 1
                continue
            active_stats.parsed_events += 1
            yield event

    def iter_file(
        self,
        file_path: Path,
        stats: Optional[ParseStats] = None,
    ) -> Iterator[LogEvent]:
        with file_path.open("r", encoding="utf-8", errors="replace", buffering=1024 * 1024) as fh:
            yield from self.iter_lines(
                fh, source_file=str(file_path), stats=stats
            )

    def iter_files_merged(
        self,
        file_paths: Iterable[Path],
        stats: Optional[ParseStats] = None,
    ) -> Iterator[LogEvent]:
        active_stats = stats if stats is not None else ParseStats()
        sorted_paths = sorted(file_paths, key=lambda p: str(p))
        iterators = [
            self.iter_file(path, stats=active_stats) for path in sorted_paths
        ]
        yield from heapq.merge(
            *iterators,
            key=lambda ev: (ev.timestamp, ev.source_file, ev.line_number),
        )

    def parse_lines(
        self,
        lines: Iterable[str],
        source_file: str = "<stream>",
    ) -> tuple[list[LogEvent], ParseStats]:
        stats = ParseStats()
        events = list(self.iter_lines(lines, source_file=source_file, stats=stats))
        events.sort(key=lambda ev: (ev.timestamp, ev.source_file, ev.line_number))
        return events, stats
