# SentinelLite

A small endpoint detection and response (EDR) system for learning: an agent, a server that
scores events, and a dashboard. **Run attack
simulations and response actions only in an isolated lab VM you own.**

**Status:** Phase 7 of 8. The agent records new processes, network connections, file changes and
autostart entries, and sends them signed to a server, which checks them against 20
detection rules mapped to MITRE ATT&CK and an anomaly model, and shows alerts live in a dashboard.
The agent can end processes, quarantine files and isolate its host, but only simulates this
(`dry_run`) unless enabled in its config.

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

Events appear in `logs/events.jsonl`. A monitored computer needs only
`requirements-agent.txt`. See [collectors](docs/collectors.md) for settings,
limits and a manual check.

## Run the server

Copy `.env.example` to `.env`, fill in two random keys, then:

```powershell
docker compose up --build -d
```

Open the dashboard at `http://127.0.0.1:8000` and log in with the admin key.

Set `server_url` in the agent's config to send events to it.
[Server and transport](docs/server.md) has the full steps, API and common problems.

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
- [Server and transport](docs/server.md)
- [Dashboard](docs/dashboard.md)
- [Detection rules](docs/rules.md)
- [Response actions and hardening](docs/response.md)
- [Anomaly detection](docs/anomaly.md)
- [Event schema](docs/event-schema.md)
- [Threat model](docs/threat-model.md)
