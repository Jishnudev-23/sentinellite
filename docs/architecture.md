# Architecture

| Folder | Role | Built in |
|---|---|---|
| `common/` | Event schema shared by agent and server | Phase 1 |
| `agent/` | Collects events, sends them, runs response actions | Phases 2, 3, 4, 7 |
| `server/` | Receives, stores and scores events | Phases 4, 5, 7 |
| `rules/` | YAML detection rules | Phase 5 |
| `dashboard/` | Alerts, hosts, process tree, response | Phases 6, 7 |
| `validation/`, `tools/` | Lab validation runner and coverage report | Phase 8 |

## Agent flow

`agent/main.py` runs each collector in its own thread, so that a slow one cannot make another
miss activity. It wraps what they find in validated events and
appends them to the local log (`agent/event_log.py`). A collector that fails, or an event that
does not fit the schema, is logged and skipped so that the others keep working.

## Server flow

`agent/transport.py` reads the local log as a queue and posts signed batches. `server/api/deps.py`
checks who is calling, `server/api/agents.py` validates and stores events, and
`server/api/admin.py` reads them back. See [server and transport](server.md).

While storing events, the server passes each one to `server/engine/detector.py`, which returns the
rules from `server/engine/rules.py` that match. Alerts are saved together with the events, so
neither can exist without the other. See [detection rules](rules.md).

## Dashboard

The server serves the files in `dashboard/`. `server/live.py` passes each stored alert to open pages,
and `server/engine/tree.py` rebuilds process trees. See [dashboard](dashboard.md).

## Response

After sending events, the agent fetches commands from the server (`server/api/actions.py`) and runs
them through `agent/response.py`, which checks each target and only simulates unless enabled.
`server/evidence.py` keeps the evidence log, `server/engine/anomaly.py` the anomaly model,
`server/ratelimit.py` the rate limits, and `common/integrity.py` the agent's code fingerprint. See
[response actions](response.md) and [anomaly detection](anomaly.md).

## Decisions

- **Polling with psutil, not hooks or Sysmon.** It needs no driver or extra install. The cost
  is missing very short-lived processes; Sysmon ingestion is a stretch goal.
- **`common/` is an addition to the layout in PLAN.md.** Agent and server must agree on the
  schema, and one shared module is safer than two copies.
- **Pydantic validates events.** FastAPI depends on it already, so the server gains no
  extra dependency.
- **The event log is the send queue.** One file survives outages, crashes and restarts, so no
  second store is needed.
- **The agent sends with Python's own HTTP client** over one lasting connection. It needs no extra
  dependency, and the agent does not keep reporting its own traffic.
- **Own small rule language instead of full Sigma.** It covers what the 20 rules need, checks every
  field name when loading, and leaves out regular expressions, which attackers could abuse to
  stall the server. Importing Sigma rules is a stretch goal.
- **Plain JavaScript instead of React.** Three pages do not need a framework, and there is no build
  step, Node.js or extra set of dependencies to keep safe.
- **The agent fetches commands instead of listening for them.** It opens no port, and works
  behind NAT and the isolation firewall rules.
- **Own small Isolation Forest instead of scikit-learn**, which Smart App Control blocks. About
  220 lines, with no new dependency.
- **No database migration tool.** New columns may be empty, and `server/db.py` adds them to an
  older database when the server starts.
- **Dependencies are added in the phase that needs them**, pinned in
  `requirements-agent.txt` and `requirements-server.txt`.
  Test and lint tools are in `requirements-dev.txt`.
