# SentinelLite

A small endpoint detection and response (EDR) system for learning: an agent, a server that
scores events, and a dashboard. **Run it only in an isolated lab VM you own.**

**Status:** Phase 1 of 8 (foundation). The event schema exists; nothing is monitored yet.

## Setup (Windows, Python 3.11 or newer)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
```

## Checks

```powershell
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m ruff check .
.\.venv\Scripts\python -m ruff format --check .
```

CI runs the same checks on Windows and Linux once the repository is on GitHub.

## Docs

- [Build plan](PLAN.md)
- [Architecture](docs/architecture.md)
- [Event schema](docs/event-schema.md)
- [Threat model](docs/threat-model.md)
