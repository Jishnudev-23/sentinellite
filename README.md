# SentinelLite

A small endpoint detection and response (EDR) system for learning: an agent that watches a Windows
computer, a server that scores what it sees, a live dashboard, and response actions. **Run attack
simulations and response actions only in an isolated lab VM you own.**

**Status:** Phase 8 of 8. Everything is built and tested; with the rules improved after a first lab run, a second one detects 14 of 16 tested techniques and 76 of 131 tests (see [how this was measured](docs/writeup.md#validation)). The demo video is still to be done. The agent records new processes, network connections, file changes
and autostart entries, and sends them signed to a server. The server checks them against 25
detection rules mapped to MITRE ATT&CK and a per-host anomaly model, and shows alerts live. The
agent can end processes, quarantine files and isolate its host, but only simulates this (`dry_run`)
unless enabled in its config. Lab results are in [detection coverage](docs/coverage.md).

![Alerts page with an open alert and its process tree](docs/images/alerts.png)

## How it fits together

```mermaid
flowchart LR
    subgraph VM["Lab VM"]
        C["Collectors<br>process, network,<br>file, autostart"] --> L[("Local log<br>= send queue")]
        L --> T["Transport<br>HMAC-signed batches"]
        T <--> R["Response<br>dry_run by default"]
    end
    subgraph S["Server"]
        I["/ingest"] --> D[("SQLite")]
        I --> E["Rules + anomaly model"]
        E --> A["Alerts, evidence log"]
        A --> W["/live WebSocket"]
        K["/commands<br>signed answers"]
    end
    T -- "events" --> I
    T <-->|"status and results, commands"| K
    W --> B["Dashboard<br>in the browser"]
    B -- "actions" --> K
```

Every request from the agent is signed with its own host key, and every answer with commands is
signed back, tied to that request. Details in [architecture](docs/architecture.md) and the
[threat model](docs/threat-model.md).

## Quick start (about 5 minutes)

You need Python 3.11 or newer on the computer that runs the server and on the Windows VM. Docker is
optional, see [below](#server-in-docker-optional).

**1. Server.** On the server computer, in this folder:

```powershell
python -m venv .venv
```
```powershell
.\.venv\Scripts\python -m pip install -r requirements-server.txt
```
```powershell
Copy-Item .env.example .env
```
```powershell
python -c "import secrets; print(secrets.token_hex(32)); print(secrets.token_hex(32))"
```

Put the two keys in `.env` as `SENTINEL_ENROLL_KEY` and `SENTINEL_ADMIN_KEY`, and set
`SENTINEL_BIND` to this computer's address on the lab network, for example `192.168.56.1`. Then:

```powershell
.\.venv\Scripts\python -m server.main
```

The server reads `.env` by itself and stores its data in `sentinel.db`. Stop it with `Ctrl+C`. If
Windows blocks a file of SQLAlchemy, see [common problems](docs/server.md#common-problems).

**2. Agent.** On the VM, in a copy of this folder, in an administrator PowerShell:

```powershell
python -m venv .venv
```
```powershell
.\.venv\Scripts\python -m pip install -r requirements-agent.txt
```
```powershell
Copy-Item config.example.toml config.local.toml
```

Set `server_url = "http://192.168.56.1:8000"` in `config.local.toml`, then:

```powershell
$env:SENTINEL_ENROLL_KEY = 'paste the enrollment key'
```
```powershell
.\.venv\Scripts\python -m agent.main --config config.local.toml
```

**3. Dashboard.** Open `http://192.168.56.1:8000` and log in with the admin key. To see an alert,
run this on the VM:

```powershell
Set-Content "$env:USERPROFILE\Downloads\report.pdf" 'MZ harmless test file'
```

"Program disguised as another file type" appears within seconds, with a dry-run quarantine.

## Server in Docker (optional)

The same server, packaged to run in the background with no extra rights and a read-only file system.
It uses the same `.env`, but keeps its data in its own Docker volume. Docker Desktop needs several
GB of memory; on a computer with 8 GB or less that also runs the VM, use plain Python instead.

```powershell
docker compose up --build -d
```

## Screenshots

These use made-up demo data.

| Hosts | Response and evidence |
|---|---|
| ![Hosts with response mode, isolation, code check and baseline](docs/images/hosts.png) | ![Response actions and the evidence log](docs/images/response.png) |

![ATT&CK coverage in the dark theme](docs/images/attack.png)

## Development

```powershell
python -m venv .venv
```
```powershell
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
```
```powershell
.\.venv\Scripts\python -m pytest
```
```powershell
.\.venv\Scripts\python -m ruff check .
```
```powershell
.\.venv\Scripts\python -m ruff format --check .
```

CI runs the same checks on Windows and Linux with Python 3.11 and 3.13, and an end-to-end test
against the Docker image.

## Docs

- [Build plan](PLAN.md)
- [Architecture](docs/architecture.md)
- [Collectors](docs/collectors.md)
- [Server and transport](docs/server.md)
- [Dashboard](docs/dashboard.md)
- [Detection rules](docs/rules.md)
- [Response actions and hardening](docs/response.md)
- [Anomaly detection](docs/anomaly.md)
- [Lab validation](docs/validation.md) and [detection coverage](docs/coverage.md)
- [Event schema](docs/event-schema.md)
- [Threat model](docs/threat-model.md)
- [Demo script](docs/demo-script.md)
- [Project write-up](docs/writeup.md)
