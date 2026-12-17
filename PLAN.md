# SentinelLite: Mini EDR Build Plan

A lightweight endpoint detection and response (EDR) system: an agent on the endpoint, a server that scores events, and a dashboard. Built for learning, portfolio, and demo use in an isolated lab.

---

## 0. Ground Rules (for the AI builder)

1. **Defensive only.** Build detection and response. Do not write malware, exploits, or evasion code. Attack simulation uses Atomic Red Team in a lab VM only.
2. **Build in phases.** Finish a phase, run its tests, and commit before starting the next. Never generate the whole project in one pass.
3. **Every feature needs a test** and a short entry in `docs/`.
4. **Safe by default.** Response actions (kill, quarantine, isolate) run in `dry_run` mode unless explicitly enabled in config.
5. **No secrets in code.** API keys come from environment variables or a config file excluded by `.gitignore`.
6. **Ask before big decisions** (changing the stack, adding paid services, dropping a feature).
7. **Keep dependencies small** and pin versions in `requirements.txt`.

---

## 1. Scope

**Primary target:** Windows 10/11 VM.
**Secondary target:** Linux (Ubuntu). Add after Windows works.

**In scope**
- Process creation monitoring with parent-child tree
- File create/modify/delete monitoring in watched folders
- Persistence monitoring (Run keys, startup folder, scheduled tasks; cron and systemd on Linux)
- New network connections per process
- Signed event transport to a central server
- YAML detection rules mapped to MITRE ATT&CK
- Anomaly scoring with Isolation Forest
- Response actions: alert, kill process, quarantine file, isolate host
- Evidence log with hashes for forensic use
- Dashboard with alerts, hosts, and process tree view

**Out of scope**
- Kernel drivers, anti-tamper at kernel level, cloud deployment, multi-tenant support

---

## 2. Tech Stack

| Layer | Choice |
|---|---|
| Agent | Python 3.11+, psutil, watchdog, pywin32/winreg (Windows), optional Sysmon event ingestion |
| Server | FastAPI, SQLAlchemy, SQLite (PostgreSQL optional), WebSocket for live alerts |
| Dashboard | React + Vite, or plain HTML + Chart.js if simpler |
| Detection | Sigma-style YAML rules, scikit-learn Isolation Forest |
| Packaging | Docker Compose (server + dashboard), install script for agent |
| Testing | pytest, Atomic Red Team on a VM |

---

## 3. Repository Structure

```
sentinellite/
├── agent/
│   ├── collectors/        # process, file, persistence, network
│   ├── transport.py       # batching, signing, retry
│   ├── response.py        # kill, quarantine, isolate
│   ├── config.py
│   └── main.py
├── server/
│   ├── api/               # ingest, hosts, alerts, rules
│   ├── engine/            # rule matcher, anomaly model
│   ├── models.py
│   └── main.py
├── dashboard/
├── rules/                 # YAML rules, one per technique
├── tests/
├── docs/                  # architecture, threat model, coverage table
├── docker-compose.yml
├── PLAN.md
└── README.md
```

---

## 4. Event Schema (define first, in `docs/event-schema.md`)

Every event is JSON with these common fields:

```json
{
  "event_id": "uuid",
  "host_id": "string",
  "timestamp": "ISO8601 UTC",
  "event_type": "process | file | persistence | network",
  "data": {},
  "agent_version": "string"
}
```

Type-specific `data` examples:
- **process:** pid, ppid, name, exe_path, cmdline, user, sha256, parent_name
- **file:** path, action (create/modify/delete), sha256, size, process_name
- **persistence:** mechanism, location, value, process_name
- **network:** pid, process_name, local_addr, remote_addr, remote_port, protocol

---

## 5. Phases and Acceptance Criteria

### Phase 1: Foundation
- Repo, virtualenv, linting, pytest set up
- `docs/threat-model.md` and `docs/event-schema.md` written
- **Done when:** schema validated by unit tests, CI runs green

### Phase 2: Process and Network Collectors
- Poll or hook process creation, capture parent-child relationships
- Capture new network connections with owning process
- Write events to a local JSONL log
- **Done when:** launching `notepad.exe` and `cmd.exe` produces correct events with parent links

### Phase 3: File and Persistence Monitoring
- watchdog monitors configurable folders (Downloads, Temp, Startup)
- Detect new Run keys, startup items, scheduled tasks
- SHA-256 hash new executables
- **Done when:** creating a test Run key and dropping an `.exe` in Temp both generate events

### Phase 4: Server and Transport
- FastAPI endpoints: `/enroll`, `/ingest`, `/hosts`, `/events`
- Agent enrolls with an API key, batches events, signs payloads (HMAC), retries on failure
- Events stored in the database
- **Done when:** agent on VM streams events to the server via Docker Compose

### Phase 5: Detection Engine
- Rule loader for YAML rules, each with id, title, ATT&CK technique, condition, severity
- Write 15 to 20 rules. Suggested set:
  - Office app spawning PowerShell or cmd (T1204, T1059)
  - Executable created in Temp or AppData (T1105)
  - New Run key or startup entry (T1547)
  - PowerShell with encoded command (T1059.001)
  - Scheduled task created via schtasks (T1053)
  - Process masquerading (system process name from wrong path) (T1036)
  - Mass file modification in short window (T1486)
  - Suspicious parent-child pairs (e.g., `winword.exe` → `cmd.exe`)
  - Outbound connection from unusual process
  - LOLBin abuse (certutil, mshta, rundll32 with odd args) (T1218)
- Alerts stored with the matching event and rule id
- **Done when:** each rule has a positive and a negative unit test

### Phase 6: Dashboard
- Live alert feed (WebSocket), severity filters
- Host list with last-seen status
- Process tree view for an alert
- ATT&CK technique heatmap or table
- **Done when:** triggering a rule makes an alert appear live in the browser

### Phase 7: Response, Anomaly Model, Hardening
- Response actions with `dry_run` default: kill process, quarantine file (move to a locked folder, keep hash), isolate host (firewall rule that allows only the server)
- Isolation Forest on features such as process spawn rate, file write rate, new connection rate; train on baseline data and flag outliers
- Hardening: API key rotation, HMAC verification, agent self-integrity check, rate limiting on the server
- Evidence log: append-only record of flagged files with hash, timestamp, host
- **Done when:** a simulated attack triggers an alert and, with response enabled, a quarantine

### Phase 8: Validation and Documentation
- Run Atomic Red Team tests for the techniques covered
- Produce `docs/coverage.md`: technique, test, rule id, detected (yes/no), notes, false positives observed
- Measure false positives on 1 to 2 hours of normal use
- README: architecture diagram, 5-minute setup, screenshots
- Record a 2 to 3 minute demo: attack, alert, response

---

## 6. Testing Strategy

- **Unit tests:** collectors (mocked), rule matcher, signing, schema validation
- **Integration tests:** agent → server → alert using Docker Compose
- **Lab validation:** Windows VM with snapshot, host-only network, Atomic Red Team
- **Metrics to report:** detection rate, false positive count, agent CPU and RAM usage, event latency

---

## 7. Safety and Lab Setup

- Run all tests in a VM with a snapshot you can revert to.
- Use a host-only or isolated network for the lab.
- Never run attack simulations on your main machine or on a network you do not own.
- Test isolation (firewall) rules on the VM first so you do not lock yourself out.

---

## 8. Deliverables Checklist

- [ ] Working agent, server, dashboard
- [ ] 15 to 20 ATT&CK-mapped rules with tests
- [ ] Coverage table with results
- [ ] README with architecture diagram and quick start
- [ ] Demo video
- [ ] Short write-up for portfolio or competition submission

---

## 9. Stretch Goals

- Linux agent parity (auditd or eBPF)
- Sysmon event ingestion on Windows
- Sigma rule import
- YARA scanning of quarantined files
- Export evidence bundle as a signed forensic report (PDF)

---

## 10. Resume Line

"Built a cross-platform endpoint detection agent with ATT&CK-mapped rules, real-time dashboard, and automated response; validated against Atomic Red Team techniques."
