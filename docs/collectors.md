# Collectors

The process, network and persistence collectors compare a snapshot of the system with the
previous one and report what is new. The first snapshot is the baseline, so whatever already
existed is not reported. The file collector is told about changes by Windows.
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
- Listening sockets are not reported, but they show the `direction`: a connection on a port
  this computer listens on is `inbound`.
- If a connection is already closing when first seen, Windows no longer knows its owner, so
  `pid` and `process_name` are `null`.

## File

- Watches Downloads, Temp and the Startup folders, including subfolders. Change this with
  `watch_paths`.
- One event is reported once a file has been quiet for 1 second (10 seconds at most), so the
  hash is of the finished file.
- Programs and scripts are hashed. They are recognised by extension, or by content if renamed.
- A rename is reported as a `delete` and a `create`.
- The agent ignores its own log, which would otherwise trigger events forever.

## Persistence

- Checks these every 10 seconds and reports entries that are new or now run something else:
  - `run_key`: Run, RunOnce, RunOnceEx and Policies Run keys of the computer and of logged-in users
  - `logon_setting`: single values that decide what starts at boot or logon, such as the Winlogon
    shell, the boot programs and the place of the Startup folder. Reported only if it is not what
    Windows sets itself
  - `startup_folder`: files in the Startup folders
  - `scheduled_task`: tasks from the Task Scheduler, including hidden ones
- Run keys of users appear as `HKU\<user SID>\...`, which is the same place as that user's
  `HKCU\...`.

## Known limits

- **Short-lived activity can be missed.** A process or connection that starts and ends between
  two polls (0.5 seconds) leaves no event, nor does an autostart entry that exists for less
  than 10 seconds.
- **Changes made while the agent is off are not reported.** They become part of the baseline.
- **The process behind a file or autostart change is unknown**, so `process_name` is `null`.
- **Without administrator rights**, other users' Run keys, Startup folders and some scheduled
  tasks are not visible.
- **Very large bursts of file changes can lose events**, because the Windows buffer is limited.
- **A shortcut in a Startup folder is reported, but not where it points.**
- **Linux:** cron and systemd are not monitored yet.
- **UDP is not seen on Windows**, because the system lists no remote address for it.
- **Without a server the log grows without limit.** Delete it between lab sessions.
- **Command lines are stored as they are**, including any secrets typed in them.

## Manual check: processes and network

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

## Manual check: files and persistence

1. Start the agent and wait 5 seconds.
2. In a second PowerShell, create harmless test items:

   ```powershell
   New-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SentinelTest -Value 'notepad.exe'
   ```

   ```powershell
   'harmless test' | Out-File "$env:TEMP\sentinel-test.exe"
   ```

   ```powershell
   schtasks /create /tn SentinelTest /tr notepad.exe /sc once /st 23:59 /f
   ```

3. Wait 15 seconds, then stop the agent with Ctrl+C and list the events:

   ```powershell
   Get-Content logs\events.jsonl | ConvertFrom-Json | Where-Object event_type -in 'file','persistence' | ForEach-Object data | Where-Object { "$($_.path)$($_.location)" -match 'sentinel' } | Format-List
   ```

4. Remove the test items:

   ```powershell
   Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SentinelTest
   ```

   ```powershell
   Remove-Item "$env:TEMP\sentinel-test.exe"
   ```

   ```powershell
   schtasks /delete /tn SentinelTest /f
   ```

Expect one `run_key`, one `scheduled_task`, and one file `create` event with a SHA-256.
