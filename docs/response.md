# Response Actions and Hardening

The agent can end a process, quarantine or restore a file, and isolate its host from the network.
**By default it only simulates them** (`response_mode = "dry_run"`): every safety check runs, and
the result says what would have been done, but nothing changes. Enable them only in a lab VM.

## Actions

| Action | What the agent does | Checks first |
|---|---|---|
| End process | Ends the process named in the alert | Not process 0 to 4, the agent or what started it, or a system process such as `lsass.exe`. The name must still match, and the process must not have started after the alert (a reused process ID) |
| Quarantine file | Moves it to `quarantine/<id>.bin`, with its original path, size and SHA-256 in `<id>.json`. Only Administrators, SYSTEM and the agent's account can open the folder | Absolute path, a regular file (not a link or folder), not in Windows, Program Files, the agent or its Python, and the same SHA-256 as in the alert |
| Restore file | Moves a quarantined file back | Nothing else is at that path now, and the file was not changed in quarantine |
| Isolate host | Saves the firewall settings, turns the firewall on and adds block rules named `SentinelLite isolation` for every address except the server, loopback and DHCP | Windows only. The server's address must be known |
| Release host | Puts the saved firewall settings back and removes the rules | The host is isolated |
| New host key | Fetches a new signing key from the server | None |

Isolation and ending processes need the agent to run as administrator. Without that, the result is
"Failed" with the reason.

## Who asks for an action

- **People**, with the buttons in an alert, on the Hosts page, or with `POST /actions`.
- **Rules** that have a `response` line. SL-008 (disguised program) quarantines the file and
  SL-020 (backups deleted) ends the process. Set `SENTINEL_AUTO_RESPONSE=false` to stop this.
  After someone restores a file, the same file (path and hash) is alerted on but not
  quarantined again. Isolation is never automatic.

The Response page lists every action with its result, newest first.

## How commands reach the agent

After sending its events, the agent posts to `/commands`, signed like `/ingest`, with its response
mode, whether it is isolated, a fingerprint of its code, and the results of earlier commands. The
server answers with waiting commands and signs the answer with the host key, tied to the
signature of the request:

```
X-Signature = HMAC-SHA256(host key, "\0reply\n<host id>\n<request signature>\n<answer body>")
```

So someone on the network can neither send commands of their own nor replay old ones. The agent
also remembers the last 1000 command ids in `state/handled-commands.json` and never runs one twice.

## Evidence log

Each rule alert about a file, and each quarantine and restore, adds an entry with the host, path,
SHA-256, size and time. The database refuses to change or delete entries, and each entry holds
the hash of the one before. `GET /evidence/verify` recomputes the chain. Someone with full access
to the database file can still rebuild the whole chain, so write down the latest hash somewhere
else if it matters.

## Hardening

- **Key rotation.** The agent gets a new host key every 7 days (`key_rotation_days`, 0 turns
  it off), or when asked from the Hosts page. The server accepts the old key until the agent first
  signs with the new one, so nothing is lost if the answer goes missing. To change the
  enrollment or admin key, edit `.env` and restart the server. Logins end when it restarts.
- **Self-integrity check.** The agent fingerprints its own `agent/` and `common/` Python files at
  start and every minute, logs an error if they change while it runs, and reports the
  fingerprint. The Hosts page shows "Verified" if it matches the server's copy of the agent code
  (or `SENTINEL_AGENT_HASHES`), and "Differs" otherwise. An administrator on the endpoint can fake
  the report, so this catches mistakes and simple tampering, not a determined attacker.
- **Rate limits** per address: 5 logins at once and then 1 every 10 seconds, 10 enrollments and
  then 1 every 5 seconds, 60 agent requests and then 5 a second per host, and 300 dashboard
  requests and then 30 a second. Over the limit, the answer is 429 with `Retry-After`.
- **Changes from a browser** need the `X-Dashboard` header, which another website cannot add.

## Settings

| Agent (`config.local.toml`) | Default |
|---|---|
| `response_mode` | `"dry_run"`. `"enabled"` really runs actions |
| `quarantine_path` | `quarantine` |
| `state_path` | `state` (handled commands, firewall backup) |
| `key_rotation_days` | `7` |

| Server (`.env`) | Default |
|---|---|
| `SENTINEL_AUTO_RESPONSE` | `true` |
| `SENTINEL_AGENT_HASHES` | Empty |

## API

| Endpoint | Authentication | Purpose |
|---|---|---|
| `POST /commands` | Signature | Agent status and results in, waiting commands out |
| `POST /rotate-key` | Signature | A new host key |
| `POST /actions` | `X-Api-Key` | `{"action", "alert_id"}`, `{"action", "host_id"}` or, to restore, `{"action": "restore_file", "item": <quarantine action id>}` |
| `GET /actions` | `X-Api-Key` | Newest first. Optional `host_id`, `alert_id`, `limit`, `before_id` |
| `GET /evidence`, `GET /evidence/verify` | `X-Api-Key` | The evidence log, and whether its chain is intact |

## Manual check (Phase 7)

Take a snapshot of the VM first. Start the server and agent as in the
[Phase 4 check](server.md#manual-check-phase-4), with the new code on both. The agent must run in an
administrator PowerShell.

**Dry run, the default**

1. On the VM:

   ```powershell
   Set-Content "$env:USERPROFILE\Downloads\report.pdf" 'MZ harmless test file'
   ```

   Within seconds the dashboard shows "Program disguised as another file type". Its Response
   actions section says the host is in dry run and lists "Quarantine file" with "Dry run, nothing
   changed". The file is still in Downloads. The Response page's evidence log has a Flagged entry.

**Enabled**

2. Stop the agent (Ctrl+C), add `response_mode = "enabled"` to `config.local.toml` and start it
   again. The log warns that response actions are enabled.
3. Run the command from step 1 again with `report2.pdf`. The file disappears from Downloads and
   appears as `quarantine\<id>.bin`. Check who can open it:

   ```powershell
   icacls .\quarantine
   ```

   Only Administrators, SYSTEM and your account are listed. The evidence log shows Quarantined.
4. In the alert, click "Restore file". The file is back in Downloads. It raises a new alert, but is
   not quarantined again.
5. A simulated attack with Atomic Red Team: list the hidden-window tests with
   `Invoke-AtomicTest T1564.003 -ShowDetailsBrief` and run one, or simply:

   ```powershell
   Start-Process powershell -ArgumentList '-NoProfile -WindowStyle Hidden -Command Start-Sleep 300'
   ```

   Open the alert "PowerShell with a hidden window" and click "End process". The result is
   "Done", and `Get-Process powershell` no longer lists it. Clicking it again gives "Refused",
   because the process has exited.
6. On the Hosts page, click "Isolate". The Network column shows "Isolated" and the host stays
   online. On the VM, `netsh advfirewall firewall show rule name="SentinelLite isolation"` lists
   four block rules. If the VM also has internet access through a second, NAT adapter,
   `Test-NetConnection 1.1.1.1 -Port 443` now fails. Click "Release": the rules are gone, and the
   test succeeds again. If something goes wrong, revert the snapshot.
7. Click "New key". The agent log says `rotated the host key`, and the host stays online.
8. Add a blank line to `agent\main.py` on the VM. Within two minutes the agent logs that its files
   changed and the Hosts page shows "Differs". Undo the change and restart the agent.
9. Log out, then log in 6 times with a wrong key. The sixth answer is "Too many requests".
10. Logged in, open `http://<server>:8000/evidence/verify`. It shows `"valid": true`.

For the anomaly model, see [its own check](anomaly.md#manual-check-phase-7). Revert the snapshot
when done.
