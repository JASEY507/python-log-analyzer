from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import timedelta
from typing import Iterable

from log_analyzer.parser import NormalizedEvent


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str  # "low" | "medium" | "high"
    ip: str | None
    count: int
    summary: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class DetectionConfig:
    ssh_fail_threshold: int = 3
    ssh_fail_window_seconds: int = 60
    web_4xx_threshold: int = 5
    web_4xx_window_seconds: int = 60
    request_spike_threshold: int = 6
    request_spike_window_seconds: int = 30


def analyze_events(
    events: Iterable[NormalizedEvent],
    config: DetectionConfig | None = None,
) -> dict:
    cfg = config or DetectionConfig()
    event_list = sorted(events, key=lambda e: e.timestamp)

    ip_total_counts: dict[str, int] = defaultdict(int)
    ip_4xx_counts: dict[str, int] = defaultdict(int)
    ip_ssh_fail_counts: dict[str, int] = defaultdict(int)
    status_counts: dict[str, int] = defaultdict(int)

    ssh_windows: dict[str, deque] = defaultdict(deque)
    err4xx_windows: dict[str, deque] = defaultdict(deque)
    spike_windows: dict[str, deque] = defaultdict(deque)

    ssh_alerted_ips: set[str] = set()
    err4xx_alerted_ips: set[str] = set()
    spike_alerted_ips: set[str] = set()

    alerts: list[Alert] = []

    for ev in event_list:
        if ev.status_code is not None:
            status_counts[str(ev.status_code)] += 1

        if ev.ip:
            ip_total_counts[ev.ip] += 1

            # Request rate spike per IP
            s_win = spike_windows[ev.ip]
            s_win.append(ev.timestamp)
            s_cutoff = ev.timestamp - timedelta(seconds=cfg.request_spike_window_seconds)
            while s_win and s_win[0] < s_cutoff:
                s_win.popleft()
            if len(s_win) >= cfg.request_spike_threshold and ev.ip not in spike_alerted_ips:
                spike_alerted_ips.add(ev.ip)
                alerts.append(
                    Alert(
                        rule_id="REQ_RATE_SPIKE",
                        severity="medium",
                        ip=ev.ip,
                        count=len(s_win),
                        summary=f"High request rate ({len(s_win)} events in {cfg.request_spike_window_seconds}s) from {ev.ip}",
                    )
                )

        if ev.event_type == "ssh_failed_login" and ev.ip:
            ip_ssh_fail_counts[ev.ip] += 1
            win = ssh_windows[ev.ip]
            win.append(ev.timestamp)
            cutoff = ev.timestamp - timedelta(seconds=cfg.ssh_fail_window_seconds)
            while win and win[0] < cutoff:
                win.popleft()

            if len(win) >= cfg.ssh_fail_threshold and ev.ip not in ssh_alerted_ips:
                ssh_alerted_ips.add(ev.ip)
                severity = "high" if len(win) >= cfg.ssh_fail_threshold + 2 else "medium"
                alerts.append(
                    Alert(
                        rule_id="SSH_BRUTE_FORCE",
                        severity=severity,
                        ip=ev.ip,
                        count=len(win),
                        summary=f"{len(win)} failed SSH logins within {cfg.ssh_fail_window_seconds}s from {ev.ip}",
                    )
                )

        if ev.event_type == "http_request" and ev.ip and ev.status_code is not None:
            if 400 <= ev.status_code < 500:
                ip_4xx_counts[ev.ip] += 1
                w4 = err4xx_windows[ev.ip]
                w4.append(ev.timestamp)
                c4 = ev.timestamp - timedelta(seconds=cfg.web_4xx_window_seconds)
                while w4 and w4[0] < c4:
                    w4.popleft()

                if len(w4) >= cfg.web_4xx_threshold and ev.ip not in err4xx_alerted_ips:
                    err4xx_alerted_ips.add(ev.ip)
                    alerts.append(
                        Alert(
                            rule_id="HTTP_4XX_BURST",
                            severity="medium",
                            ip=ev.ip,
                            count=len(w4),
                            summary=f"{len(w4)} HTTP 4xx responses within {cfg.web_4xx_window_seconds}s from {ev.ip}",
                        )
                    )

    ip_stats = []
    for ip, total in sorted(ip_total_counts.items(), key=lambda x: x[1], reverse=True):
        ip_stats.append(
            {
                "ip": ip,
                "total_events": total,
                "http_4xx": ip_4xx_counts.get(ip, 0),
                "ssh_failed_logins": ip_ssh_fail_counts.get(ip, 0),
            }
        )

    return {
        "total_events": len(event_list),
        "total_ssh_failed_logins": sum(ip_ssh_fail_counts.values()),
        "http_status_counts": dict(sorted(status_counts.items())),
        "ip_statistics": ip_stats,
        "alerts": [a.to_dict() for a in alerts],
    }
