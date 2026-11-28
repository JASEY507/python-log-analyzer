# tests/test_parser.py
from log_analyzer.parser import parse_line, parse_lines


def test_parse_web_log():
    line = '198.51.100.23 - - [29/Nov/2026:10:01:02 +0300] "POST /login HTTP/1.1" 401 312 "-" "curl/8.5.0"'
    ev = parse_line(line)
    assert ev is not None
    assert ev.source_type == "web"
    assert ev.ip == "198.51.100.23"
    assert ev.status_code == 401
    assert ev.method == "POST"
    assert ev.path == "/login"


def test_parse_ssh_failed_log():
    line = "Nov 29 10:02:01 web-prod sshd[1024]: Failed password for invalid user admin from 203.0.113.77 port 51234 ssh2"
    ev = parse_line(line, default_year=2026)
    assert ev is not None
    assert ev.source_type == "auth"
    assert ev.event_type == "ssh_failed_login"
    assert ev.ip == "203.0.113.77"
    assert ev.user == "admin"


def test_skip_malformed_lines():
    lines = ["corrupted line without format\n", "   \n"]
    events, skipped = parse_lines(lines)
    assert events == []
    assert skipped == 1
