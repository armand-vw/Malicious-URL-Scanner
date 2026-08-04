# Contributing to Malicious URL Scanner

Thanks for your interest in contributing. This document explains how to set up the development environment, run the project, and submit changes.

## Development Setup

### Prerequisites
- Python 3.11+
- Git

### Environment

```bash
git clone https://github.com/armand-vw/Malicious-URL-Scanner.git
cd Malicious-URL-Scanner

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt

cp .env.example .env
# Optionally add your VirusTotal / URLScan.io API keys
```

### Running Locally

```bash
python main.py
```

This starts the FastAPI server on a free port and opens your browser.

To run on a fixed port without opening a browser:

```bash
uvicorn web.app:app --host 127.0.0.1 --port 8000 --reload
```

## Code Standards

- **Python 3.11+** — use modern syntax (`str.removeprefix`, `asyncio.to_thread`, `|` unions for optionals)
- **Type hints** — all public functions and methods must have type annotations
- **Async-first** — network I/O uses `httpx.AsyncClient` with connection reuse
- **No JS execution** — the scanner never runs or renders JavaScript, HTML, or any executable code from scanned URLs
- **SSRF safety** — all outbound connections must pass the `_is_private_host` IP check before connecting

## Project Architecture

```
scanner/
├── heuristics.py    # Static rule engine — each check is a separate private method
├── network.py       # Async I/O — DNS, TLS, WHOIS, redirect tracing
├── apis.py          # Third-party integrations (graceful degradation)
├── scorer.py        # Weighted aggregation + risk classification
└── schemas.py       # Pydantic models (strict typing on risk_level)
```

New heuristic checks should be added as private methods on `HeuristicAnalyzer` following the `_check_` naming convention:

```python
def _check_my_feature(
    hostname: str, score: float, details: list[str]
) -> tuple[float, list[str]]:
    if _some_condition(hostname):
        score += 10.0
        details.append("Description of what was found")
    return score, details
```

Then call it from `analyze()`:

```python
score, details = self._check_my_feature(hostname, score, details)
```

## Submitting Changes

1. Fork the repository and create a feature branch
2. Make your changes, adhering to the code standards above
3. Test manually with a range of URLs (clean, suspicious, and malicious)
4. Submit a pull request with a clear description of what changed and why

## Bug Reports

Open an issue at [github.com/armand-vw/Malicious-URL-Scanner/issues](https://github.com/armand-vw/Malicious-URL-Scanner/issues) with:

- The exact URL(s) you scanned
- The version of the scanner
- Expected behavior vs actual behavior
- The full JSON scan response (if applicable)

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
