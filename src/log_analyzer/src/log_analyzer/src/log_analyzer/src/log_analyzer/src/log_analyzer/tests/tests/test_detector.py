# tests/test_detector.py
from log_analyzer.detector import DetectionConfig, analyze_events
from log_analyzer.parser import parse_lines


def test_detects_ssh_brute_force_and_http_4xx():
    sample = [
        '198.51.100.23 - - [29/Nov/2026:10:01:02 +0300] "GET /a HTTP/1.1" 404 100 "-" "-"',
        '198.51.100.23 - - [29/Nov/2026:10:01:03 +0300] "GET /b HTTP/1.1" 404 100 "-" "-"',
        '198.51.100.23 - - [29/Nov/2026:10:01:04 +0300] "GET /c HTTP/1.1" 401 100 "-" "-"',
        "Nov 29 10:02:01 host sshd[1]: Failed password for root from 203.0.113.77 port 1001 ssh2",
        "Nov 29 10:02:02 host sshd[1]: Failed password for root from 203.0.113.77 port 1002 ssh2",
        "Nov 29 10:02:03 host sshd[1]: Failed password for root from 203.0.113.77 port 1003 ssh2",
    ]
    events, _ = parse_lines(sample, default_year=2026)
    cfg = DetectionConfig(ssh_fail_threshold=3, web_4xx_threshold=3, request_spike_threshold=10)
    report = analyze_events(events, config=cfg)

    rule_ids = {a["rule_id"] for a in report["alerts"]}
    assert "SSH_BRUTE_FORCE" in rule_ids
    assert "HTTP_4XX_BURST" in rule_ids
    assert report["total_ssh_failed_logins"] == 3
