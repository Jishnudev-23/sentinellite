# Architecture

| Folder | Role | Built in |
|---|---|---|
| `common/` | Event schema shared by agent and server | Phase 1 |
| `agent/` | Collects events, sends them, runs response actions | Phases 2, 3, 4, 7 |
| `server/` | Receives, stores and scores events | Phases 4, 5, 7 |
| `rules/` | YAML detection rules | Phase 5 |
| `dashboard/` | Alerts, hosts and process tree | Phase 6 |

## Decisions

- **`common/` is an addition to the layout in PLAN.md.** Agent and server must agree on the
  schema, and one shared module is safer than two copies.
- **Pydantic validates events.** FastAPI depends on it already, so the server gains no
  extra dependency.
- **Dependencies are added in the phase that needs them**, pinned in `requirements.txt`.
  Test and lint tools are in `requirements-dev.txt`.
