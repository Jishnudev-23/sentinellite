# Event Schema

The contract between the agent and the server. It is enforced by
[`common/schema.py`](../common/schema.py), and the unit tests validate every JSON
example on this page, so change the two together.

## Common fields

| Field | Type | Rules |
|---|---|---|
| `event_id` | string | UUID, unique per event |
| `host_id` | string | 1 to 128 characters: letters, digits, `.`, `_`, `-` |
| `timestamp` | string | ISO 8601 with a UTC offset (`Z` or `+00:00`), up to microseconds. Time the agent observed the event |
| `event_type` | string | `process`, `file`, `persistence` or `network`. Decides the shape of `data` |
| `data` | object | See below |
| `agent_version` | string | `MAJOR.MINOR.PATCH` |

## General rules

- **All fields are required.** If the agent cannot read a nullable value (access denied,
  process already gone), it sends `null`. It never omits the field or guesses.
- **Unknown fields are rejected**, so typos and unannounced schema changes fail loudly.
- **Numbers must be JSON integers.** `"443"` is rejected.
- **Hashes** are SHA-256, 64 lowercase hex characters.
- **Length limits:** paths, command lines and persistence values 32,768 characters;
  names and users 1,024. Collectors must truncate longer command lines and values.
- **All strings are untrusted input.** An attacker chooses file names and command lines.
  The dashboard must escape them, and the server must never execute them.

## `process`: a process started

| Field | Type | Nullable | Notes |
|---|---|---|---|
| `pid` | integer | no | 0 to 4294967295 |
| `ppid` | integer | yes | Parent process id |
| `name` | string | no | For example `cmd.exe` |
| `exe_path` | string | yes | Full path of the executable |
| `cmdline` | string | yes | Full command line. May contain secrets, see the threat model |
| `user` | string | yes | `DOMAIN\user` on Windows |
| `sha256` | string | yes | Hash of the executable |
| `parent_name` | string | yes | Null if the parent has exited |

```json
{
  "event_id": "3f2b8c1e-6a4d-4c57-9e0b-1d2f3a4b5c6d",
  "host_id": "lab-win11",
  "timestamp": "2026-01-15T10:30:00.123456Z",
  "event_type": "process",
  "data": {
    "pid": 4312,
    "ppid": 1204,
    "name": "notepad.exe",
    "exe_path": "C:\\Windows\\System32\\notepad.exe",
    "cmdline": "notepad.exe notes.txt",
    "user": "LAB\\student",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "parent_name": "explorer.exe"
  },
  "agent_version": "0.1.0"
}
```

## `file`: a file changed in a watched folder

| Field | Type | Nullable | Notes |
|---|---|---|---|
| `path` | string | no | Full path |
| `action` | string | no | `create`, `modify` or `delete` |
| `sha256` | string | yes | Executables and scripts only. Null if locked, over 256 MB or deleted |
| `size` | integer | yes | Bytes |
| `process_name` | string | yes | Usually null: watchdog does not report which process made the change |

```json
{
  "event_id": "8d0e7f5a-2b1c-4e3d-8f6a-7b9c0d1e2f3a",
  "host_id": "lab-win11",
  "timestamp": "2026-01-15T10:31:00Z",
  "event_type": "file",
  "data": {
    "path": "C:\\Users\\student\\AppData\\Local\\Temp\\setup.exe",
    "action": "create",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "size": 0,
    "process_name": null
  },
  "agent_version": "0.1.0"
}
```

## `persistence`: a new autostart entry

| Field | Type | Nullable | Notes |
|---|---|---|---|
| `mechanism` | string | no | `run_key`, `logon_setting`, `startup_folder`, `scheduled_task`, `cron` or `systemd` |
| `location` | string | no | Registry key and value name, file path or task path |
| `value` | string | yes | The command or target that will run |
| `process_name` | string | yes | Usually null: comparing snapshots does not show who made the change |

```json
{
  "event_id": "b1c2d3e4-f5a6-4b7c-8d9e-0f1a2b3c4d5e",
  "host_id": "lab-win11",
  "timestamp": "2026-01-15T10:32:00Z",
  "event_type": "persistence",
  "data": {
    "mechanism": "run_key",
    "location": "HKU\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SentinelTest",
    "value": "C:\\Windows\\System32\\notepad.exe",
    "process_name": null
  },
  "agent_version": "0.1.0"
}
```

## `network`: a new connection

| Field | Type | Nullable | Notes |
|---|---|---|---|
| `pid` | integer | yes | Null if the owner cannot be determined |
| `process_name` | string | yes | |
| `local_addr` | string | no | IPv4 or IPv6 address, without the port |
| `remote_addr` | string | no | IPv4 or IPv6 address, without the port |
| `remote_port` | integer | no | 1 to 65535 |
| `protocol` | string | no | `tcp` or `udp` |
| `direction` | string | no | `inbound` if this computer was listening on the port, otherwise `outbound` |

```json
{
  "event_id": "c9d8e7f6-a5b4-4c3d-9e2f-1a0b9c8d7e6f",
  "host_id": "lab-win11",
  "timestamp": "2026-01-15T10:33:00Z",
  "event_type": "network",
  "data": {
    "pid": 4312,
    "process_name": "curl.exe",
    "local_addr": "192.168.56.10",
    "remote_addr": "192.168.56.1",
    "remote_port": 8000,
    "protocol": "tcp",
    "direction": "outbound"
  },
  "agent_version": "0.1.0"
}
```

## Changing the schema

Update `common/schema.py`, this page and the tests in one commit. Because unknown fields
are rejected, update the server and the agents together. Events still waiting in an
agent's log in an older format are rejected and lost.

| Version | Change |
|---|---|
| 0.2.0 | Added `direction` to `network` |
