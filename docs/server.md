# Server and Transport

## How an event travels

1. The agent writes it to the local log, `logs/events.jsonl`, which is also the send queue.
2. Every 2 seconds the agent signs up to 500 waiting events and posts them to `/ingest`.
3. The server checks the signature and each event, stores them, and saves an alert for every
   [rule](rules.md) that matches. The agent is not told about alerts.
4. Only after the server confirms does the agent move its position (`events.jsonl.sent`).

If the server is down, events wait in the log and the agent retries after 1 to 60 seconds. If a
confirmation is lost, the events are sent again and the server ignores the repeats. With nothing
to send, the agent sends an empty batch every 30 seconds so that "last seen" stays current.
Once everything is sent, a log over 20 MB is emptied.

## Keys

| Key | Who has it | Used for |
|---|---|---|
| `SENTINEL_ENROLL_KEY` | Server, and an agent on its first start | Enrolling a new host |
| Host key (`host.key`) | One agent and the server | Signing that host's events |
| `SENTINEL_ADMIN_KEY` | Server and you, never an endpoint | Reading hosts and events, revoking keys, response actions |

The server refuses to start if its two keys are missing or shorter than 32 characters. Host keys
are replaced every 7 days; see [response actions and hardening](response.md#hardening).

## Signature

`X-Signature` is the hex HMAC-SHA256, using the host key as text, of:

```
<X-Host-Id>\n<X-Timestamp>\n<exact request body>
```

`X-Timestamp` is Unix time in seconds and must be within 5 minutes of the server's clock.

## API

| Endpoint | Authentication | Purpose |
|---|---|---|
| `POST /enroll` | `X-Enroll-Key` | `{"host_id", "agent_version"}` returns `{"host_key"}`. 409 if already enrolled |
| `POST /ingest` | Signature | `{"events": [...]}`, at most 500 events and 4 MB. Returns accepted, duplicate and rejected counts |
| `GET /hosts` | `X-Api-Key` | Hosts with last-seen times, response mode, isolation, code check and baseline |
| `GET /events` | `X-Api-Key` | Newest first. Optional `host_id`, `event_type`, `limit`, `before_id` |
| `GET /alerts` | `X-Api-Key` | Newest first, with the event. Optional `host_id`, `severity`, `rule_id`, `limit`, `before_id` |
| `GET /rules` | `X-Api-Key` | The loaded detection rules |
| `GET /alerts/{id}`, `GET /alerts/{id}/tree` | `X-Api-Key` | One alert, and the process tree around it |
| `GET /alerts-by-severity`, `GET /techniques` | `X-Api-Key` | Numbers of alerts |
| `POST /login`, `POST /logout` | Admin key | Gives or ends a [dashboard](dashboard.md) cookie, accepted in place of `X-Api-Key` |
| `WebSocket /live` | Cookie | New alerts as they happen |
| `DELETE /hosts/{host_id}/key` | `X-Api-Key` | Revoke a host's key so that it can enroll again |
| `POST /hosts/{host_id}/baseline`, `DELETE ...` | `X-Api-Key` | Train or remove the [anomaly model](anomaly.md) |
| `POST /commands`, `POST /rotate-key`, `/actions`, `/evidence` | | See [response actions](response.md#api) |
| `GET /health` | None | Is the server running? |

Try them in the browser at `http://127.0.0.1:8000/docs`.

## Common problems

| Message | Cause and fix |
|---|---|
| `signing time is too far from the server's clock` | Reverting a VM snapshot also reverts its clock. Correct the VM's time |
| `host is already enrolled` | `host.key` was lost, for example by reverting a snapshot. Revoke the host's key, then restart the agent |
| `unknown host or wrong signature` | The server's database was deleted or the key was revoked. Delete `host.key` on the agent and enroll again |
| `too many requests` | Over a [rate limit](response.md#hardening). Wait the seconds in `Retry-After` |
| `cannot reach` | Check the address, `SENTINEL_BIND`, and that the server's firewall allows port 8000 from the lab network |
| `An Application Control policy has blocked this file` | Windows Smart App Control blocks SQLAlchemy's compiled files. Leave it on, and use the pure-Python build below |

```powershell
.\.venv\Scripts\python -m pip download sqlalchemy==2.1.10 --no-deps --only-binary=:all: --platform any -d wheels
```
```powershell
.\.venv\Scripts\python -m pip install --force-reinstall --no-deps wheels\sqlalchemy-2.1.10-py3-none-any.whl
```

## Manual check (Phase 4)

On the computer that runs the server:

1. Copy `.env.example` to `.env` and fill it in. Set `SENTINEL_BIND` to this computer's address on
   the host-only network, for example `192.168.56.1`.
2. Start the server:

   ```powershell
   .\.venv\Scripts\python -m server.main
   ```

On the VM, in an administrator PowerShell:

3. Copy `config.example.toml` to `config.local.toml` and set `server_url`, for example
   `server_url = "http://192.168.56.1:8000"`.
4. Enroll and start the agent, using the enrollment key from `.env`:

   ```powershell
   $env:SENTINEL_ENROLL_KEY = 'paste the enrollment key'
   ```
   ```powershell
   .\.venv\Scripts\python -m agent.main --config config.local.toml
   ```

   Expect `enrolled with http://192.168.56.1:8000`.
5. Open Notepad on the VM. Then, back on the server computer:

   ```powershell
   $key = 'paste the admin key'
   ```
   ```powershell
   Invoke-RestMethod http://192.168.56.1:8000/events?event_type=process -Headers @{ 'X-Api-Key' = $key } | ForEach-Object data | Format-Table name, parent_name, user
   ```

6. Test an outage: stop the server with `Ctrl+C`, open Notepad again on the VM, wait 10 seconds,
   start the server again, and repeat the query after a minute. The second Notepad is there.

With Docker, use `docker compose up --build -d`, `docker compose stop` and `docker compose start`
instead.

## Server settings

The server reads its settings from `.env` in the project folder. Use `--env-file` for another file.
Environment variables win over the file, and `--host` wins over `SENTINEL_BIND`. The file is only
read for plain `NAME=value` lines, with or without quotes; nothing in it is run.
