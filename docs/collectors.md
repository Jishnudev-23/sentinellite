# Collectors

Each collector compares a snapshot of the system with the previous one and reports what is
new. The first snapshot is the baseline, so whatever was already running is not reported.
Events go to `logs/events.jsonl`, one JSON document per line
([schema](event-schema.md)). The collectors only read; they never change the system.

## Running the agent

```powershell
.\.venv\Scripts\python -m agent.main
```

Use an administrator PowerShell, otherwise details of other users' processes are `null`.
Settings are optional, see [`config.example.toml`](../config.example.toml).

## Process

- The whole process table is read in one Windows call (`agent/collectors/process_list.py`),
  about 15 ms. Asking psutil instead took about 2 seconds without administrator rights, and
  processes were missed in between.
- A process that exits before its details are read is still reported, with those details `null`.
- A process is identified by its pid **and** start time, because the system reuses pids.
- `parent_name` is filled in even if the parent exited since the last poll. A "parent" that
  started after its child is a reused pid, so it is reported as `null`, not blamed.
- `sha256` is the hash of the executable, cached until the file changes. Files over 256 MB
  are not hashed.

## Network

- A connection is identified by protocol and both addresses and ports.
- Listening sockets are not reported.
- If a connection is already closing when first seen, Windows no longer knows its owner, so
  `pid` and `process_name` are `null`.

## Known limits

- **Short-lived activity can be missed.** Anything that starts and ends between two polls
  (0.5 seconds by default) leaves no event.
- **UDP is not seen on Windows**, because the system lists no remote address for it.
- **Direction is not recorded.** Incoming and outgoing connections look the same.
- **The log grows without limit.** Delete it between lab sessions.
- **Command lines are stored as they are**, including any secrets typed in them.

## Manual check (Phase 2)

1. In an administrator PowerShell, start the agent and leave it running.
2. In a second PowerShell, run `cmd.exe`, then inside it `notepad.exe`, then `exit`.
3. Still in the second window, open a connection that lasts three seconds:

   ```powershell
   $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 5555); $l.Start(); $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 5555); Start-Sleep 3; $c.Close(); $l.Stop()
   ```

4. Stop the agent with Ctrl+C and list the process events, then the network events:

   ```powershell
   Get-Content logs\events.jsonl | ConvertFrom-Json | Where-Object event_type -eq 'process' | ForEach-Object data | Format-Table pid, ppid, name, parent_name
   ```

   ```powershell
   Get-Content logs\events.jsonl | ConvertFrom-Json | Where-Object event_type -eq 'network' | ForEach-Object data | Format-Table process_name, remote_addr, remote_port
   ```

Expect `cmd.exe` with parent `powershell.exe`, `notepad.exe` with a `ppid` and parent, and
`powershell.exe` connected to `127.0.0.1` port 5555. On Windows 10 the parent of Notepad is
`cmd.exe`. On Windows 11 Notepad is a Store app, so there may be more than one Notepad event
and the last one may have a different parent.
