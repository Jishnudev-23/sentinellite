# Threat Model

SentinelLite is a learning project for one isolated lab. This page states what it protects,
from whom, and where it falls short.

## System and trust boundaries

```
 Lab VM (untrusted once attacked)        |   Server host (trusted)
                                         |
 collectors -> local JSONL -> transport ===> /ingest -> database -> detection engine
                                 ^       |                              |
 response (dry_run) <------------+       |                       dashboard (browser)
```

1. **Endpoint to server:** everything the agent sends is untrusted input.
2. **Server to dashboard:** event text is attacker-controlled and must be escaped.
3. **Server to agent:** response commands are powerful, so the agent must authenticate them.

## Assets

| Asset | Why it matters |
|---|---|
| Event and evidence integrity | Detection and forensics depend on it |
| API and HMAC keys | Let a holder forge events from a host |
| Response actions | Could kill processes or cut a host off the network |
| Event contents | Command lines and paths can hold personal data or secrets |
| Agent availability | No agent, no visibility |

## Attackers considered

- **A1, user-level malware on the endpoint.** The main case SentinelLite should detect.
- **A2, administrator-level attacker on the endpoint.** Can stop or alter a user-mode agent.
  Detecting the silence is the goal, not preventing it.
- **A3, attacker on the lab network.** Can read, change, replay or flood traffic.

## Threats and mitigations

| # | Threat (STRIDE) | Attacker | Mitigation | Status |
|---|---|---|---|---|
| T1 | Forged host or events (spoofing) | A1, A3 | API key enrollment, HMAC per payload, one key per host, no re-enrollment without revoking | Built |
| T2 | Events changed in transit (tampering) | A3 | HMAC verification | Built |
| T3 | Old payloads replayed (tampering) | A3 | Signed timestamp window, unique `event_id` | Built |
| T4 | Malformed or oversized events (tampering, denial of service) | A1, A3 | Strict schema with field length limits | Built, with a body size limit |
| T5 | Script injection through file names or command lines (elevation) | A1 | Event text is added only as text, strict content security policy | Built |
| T6 | Evidence altered or denied (repudiation) | A2 | Hashes, append-only and hash-chained evidence log on the server | Built |
| T7 | Secrets exposed in command lines (disclosure) | A3 | Isolated network, synthetic lab data only, no redaction | Accepted risk |
| T8 | Server flooded (denial of service) | A1, A3 | Batching and size limits, rate limiting | Built |
| T9 | Agent stopped or modified (denial of service) | A2 | Last-seen status, self-integrity check | Built; an administrator can fake the check |
| T10 | Response actions abused or misfired (elevation) | A1, A3 | `dry_run` by default, commands signed and tied to each request, run once, targets checked on the endpoint | Built |
| T11 | Keys leaked through the repository (disclosure) | Anyone | Keys from environment or ignored config files | Built |
| T12 | Event text crafted to stall rule matching (denial of service) | A1 | No regular expressions in rules, field length limits | Built |
| T13 | Rules avoided by renaming or disguising commands | A1 | Several rules per attack stage, anomaly model | Partly; slow attacks avoid the model |
| T14 | Another website uses a logged-in dashboard (spoofing) | Anyone | SameSite cookie, origin check on the live feed, header required for changes, no framing | Built |
| T15 | A stolen host key used for long (spoofing) | A2, A3 | Keys rotated every 7 days, revocation | Built |
| T16 | Admin key guessed (spoofing) | A3 | 32+ characters, login rate limit | Built |

## Known limits

- **Polling misses short-lived processes** that start and exit between polls. Sysmon
  ingestion (a stretch goal) would reduce this.
- **No kernel component.** An administrator or rootkit can hide from or stop the agent.
- **HMAC gives integrity, not secrecy.** Traffic is readable on the network unless TLS is
  added. This is acceptable only on an isolated lab network.
- **Keys cross the network in the clear when used:** the enrollment key and new host key during
  `/enroll`, and the admin key on every read. Enroll and read only on the isolated lab network.
- **The server stores host keys readable**, because checking an HMAC needs the key itself. Protect
  the database file.
- **Keys on a compromised endpoint are compromised.** An attacker there can sign false
  events for that host. Per-host keys keep this from affecting other hosts.
- **The anomaly model can be poisoned** if its baseline is recorded on an infected machine.
- **Commands are signed, not encrypted.** Someone on the network can see which actions are sent.
- **Isolation uses the Windows Firewall**, which an administrator on the endpoint can turn off.
- **Someone with the database file can rebuild the evidence chain.** Keep a copy of its latest hash.

## Out of scope

Kernel-level tampering, physical access, a compromised server host, supply chain attacks on
dependencies (versions are pinned, nothing more), and production use.

## Safety rules for the lab

- The agent only watches, so it may also run on your own development PC. Its log then holds
  your real activity, including command lines: do not share it, and delete it afterwards.
- Run attack simulations and enabled response actions only in a VM with a snapshot, on a
  host-only network.
- Response actions stay in `dry_run` unless explicitly enabled in config.
- Use synthetic accounts and files, never real credentials.
