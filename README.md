# python-log-analyzer

A modular **Python Log Analyzer & Mini SIEM** developed by **omer17ll** to parse, normalize, and analyze Apache/Nginx access logs and Linux `auth.log` records. It detects brute-force SSH attempts, HTTP 4xx bursts, and request rate spikes, exporting structured findings to JSON and CSV.

Web erişim ve Linux auth loglarını analiz eden, şüpheli olayları tespit eden ve JSON/CSV rapor üreten modüler Python log analiz ve mini SIEM aracı.




# python-log-analyzer

A modular **Python Log Analyzer & Mini SIEM** developed by **omer17ll** to parse, normalize, and analyze Apache/Nginx access logs and Linux `auth.log` records. It detects brute-force SSH login attempts, HTTP 4xx bursts, and request rate spikes, exporting structured findings to JSON and CSV.

## Project Structure

```text
python-log-analyzer/
├── examples/
│   └── sample_logs/
│       ├── access.log
│       └── auth.log
├── src/
│   └── log_analyzer/
│       ├── __init__.py
│       ├── parser.py
│       ├── detector.py
│       ├── reporter.py
│       └── cli.py
├── tests/
│   ├── __init__.py
│   ├── test_parser.py
│   └── test_detector.py
└── pyproject.toml






git clone https://github.com/JASEY507/python-log-analyzer.git && cd python-log-analyzer && python3 -m venv .venv && source .venv/bin/activate && pip install --upgrade pip setuptools wheel pytest && pip install --no-build-isolation --no-deps -e . && pytest && PYTHONPATH=src python3 -m log_analyzer.cli examples/sample_logs/access.log examples/sample_logs/auth.log
