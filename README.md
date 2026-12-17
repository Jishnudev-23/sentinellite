# SentinelLite

A small endpoint detection and response (EDR) system for learning: an agent, a server that
scores events, and a dashboard. **Run attack
simulations and response actions only in an isolated lab VM you own.**

**Status:** Phase 3 of 8. The agent records new processes, network connections, file changes and
autostart entries to a local file.
There is no server, detection or dashboard yet.

## Setup (Windows, Python 3.11 or newer)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
```

## Run the agent

In an administrator PowerShell:

```powershell
.\.venv\Scripts\python -m agent.main
```

Events appear in `logs/events.jsonl`. See [collectors](docs/collectors.md) for settings,
limits and a manual check.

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
- [Collectors](docs/collectors.md)
- [Event schema](docs/event-schema.md)
- [Threat model](docs/threat-model.md)
