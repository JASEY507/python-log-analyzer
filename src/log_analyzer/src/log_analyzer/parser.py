from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Iterable

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Combined Apache/Nginx access log pattern
WEB_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<ts>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
)

# Standard Linux syslog auth.log pattern (without year)
AUTH_LOG_RE = re.compile(
    r'^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+'
    r'(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:]+):\s+(?P<msg>.+)$'
)

SSH_FAILED_RE = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})'
)
SSH_ACCEPTED_RE = re.compile(
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})'
)


@dataclass(frozen=True)
class NormalizedEvent:
    timestamp: datetime
    source_type: str  # "web" | "auth"
    ip: str | None
    event_type: str  # "http_request" | "ssh_failed_login" | "ssh_accepted_login" | "auth_info"
    status_code: int | None
    method: str | None
    path: str | None
    user: str | None
    raw: str


def _parse_web_timestamp(raw_ts: str) -> datetime:
    # Example: 29/Nov/2026:10:00:01 +0300
    dt_part, tz_part = raw_ts.split(" ")
    day_s, mon_s, rest = dt_part.split("/", 2)
    year_s, hour_s, min_s, sec_s = rest.split(":")

    sign = 1 if tz_part.startswith("+") else -1
    tz_hours = int(tz_part[1:3])
    tz_mins = int(tz_part[3:5])
    offset = timezone(sign * (datetime.max - datetime.max).resolution)
    from datetime import timedelta
    offset = timezone(sign * timedelta(hours=tz_hours, minutes=tz_mins))

    return datetime(
        year=int(year_s),
        month=MONTHS[mon_s],
        day=int(day_s),
        hour=int(hour_s),
        minute=int(min_s),
        second=int(sec_s),
        tzinfo=offset,
    )


def _parse_auth_timestamp(mon: str, day: str, time_str: str, default_year: int = 2026) -> datetime:
    hour_s, min_s, sec_s = time_str.split(":")
    return datetime(
        year=default_year,
        month=MONTHS[mon],
        day=int(day),
        hour=int(hour_s),
        minute=int(min_s),
        second=int(sec_s),
        tzinfo=timezone.utc,
    )


def parse_line(line: str, default_year: int = 2026) -> NormalizedEvent | None:
    cleaned = line.strip()
    if not cleaned:
        return None

    web_match = WEB_LOG_RE.match(cleaned)
    if web_match:
        try:
            ts = _parse_web_timestamp(web_match.group("ts"))
            status = int(web_match.group("status"))
        except (KeyError, ValueError):
            return None
        return NormalizedEvent(
            timestamp=ts,
            source_type="web",
            ip=web_match.group("ip"),
            event_type="http_request",
            status_code=status,
            method=web_match.group("method"),
            path=web_match.group("path"),
            user=None,
            raw=cleaned,
        )

    auth_match = AUTH_LOG_RE.match(cleaned)
    if auth_match:
        try:
            ts = _parse_auth_timestamp(
                auth_match.group("mon"),
                auth_match.group("day"),
                auth_match.group("time"),
                default_year=default_year,
            )
        except (KeyError, ValueError):
            return None

        msg = auth_match.group("msg")
        failed = SSH_FAILED_RE.search(msg)
        if failed:
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                ip=failed.group("ip"),
                event_type="ssh_failed_login",
                status_code=None,
                method=None,
                path=None,
                user=failed.group("user"),
                raw=cleaned,
            )

        accepted = SSH_ACCEPTED_RE.search(msg)
        if accepted:
            return NormalizedEvent(
                timestamp=ts,
                source_type="auth",
                ip=accepted.group("ip"),
                event_type="ssh_accepted_login",
                status_code=None,
                method=None,
                path=None,
                user=accepted.group("user"),
                raw=cleaned,
            )

        return NormalizedEvent(
            timestamp=ts,
            source_type="auth",
            ip=None,
            event_type="auth_info",
            status_code=None,
            method=None,
            path=None,
            user=None,
            raw=cleaned,
        )

    return None


def parse_lines(lines: Iterable[str], default_year: int = 2026) -> tuple[list[NormalizedEvent], int]:
    events: list[NormalizedEvent] = []
    skipped = 0
    for line in lines:
        if not line.strip():
            continue
        parsed = parse_line(line, default_year=default_year)
        if parsed is None:
            skipped += 1
        else:
            events.append(parsed)
    return events, skipped
