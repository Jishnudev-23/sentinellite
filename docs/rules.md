# Detection Rules

The server checks every stored event against the rules in [`rules/`](../rules) and saves an alert
for each match, linked to the event. Read them with `GET /alerts` and `GET /rules`.

## The rules

| Id | Title | ATT&CK | Severity | Event |
|---|---|---|---|---|
| SL-001 | Office application started a shell or script host | T1204.002, T1059 | high | process |
| SL-002 | Browser started a shell or script host | T1204.002, T1059 | medium | process |
| SL-003 | WMI started a program | T1047 | medium | process |
| SL-004 | PowerShell with an encoded command | T1059.001, T1027.010 | high | process |
| SL-005 | PowerShell downloads from the internet | T1059.001, T1105 | medium | process |
| SL-006 | PowerShell with a hidden window | T1564.003, T1059.001 | medium | process |
| SL-007 | Program or script created in Temp, AppData or Downloads | T1105 | low | file |
| SL-008 | Program disguised as another file type | T1036.008 | high | file |
| SL-009 | New or changed Run key | T1547.001 | medium | persistence |
| SL-010 | New item in a Startup folder | T1547.001 | medium | persistence |
| SL-011 | New or changed scheduled task | T1053.005 | low | persistence |
| SL-012 | Scheduled task created from the command line | T1053.005 | medium | process |
| SL-013 | System process name in the wrong folder | T1036.005 | high | process |
| SL-014 | Certutil used to download or decode | T1105, T1140 | high | process |
| SL-015 | Mshta runs remote or inline script | T1218.005 | high | process |
| SL-016 | Rundll32 with unusual arguments | T1218.011 | high | process |
| SL-017 | Regsvr32 loads a script | T1218.010 | high | process |
| SL-018 | Outbound connection from a process that rarely needs one | T1071, T1218 | medium | network |
| SL-019 | Many files changed in a short time | T1486 | critical | file |
| SL-020 | Backups or recovery disabled | T1490 | critical | process |
| SL-021 | Windows tool used to run other code | T1218, T1218.011 | medium | process |
| SL-022 | Program started by a Windows tool that rarely starts any | T1218, T1218.005, T1218.010 | medium | process |
| SL-023 | Windows tool used to download a file | T1105 | medium | process |
| SL-024 | Program hidden with conhost | T1564.003 | high | process |
| SL-025 | Windows logon or startup setting changed | T1547.001, T1547.004 | high | persistence |

Each rule file also describes why it matters and its likely false alarms.

## Writing a rule

One rule per file, in a small subset of the Sigma style:

```yaml
id: SL-012
title: Scheduled task created from the command line
description: Why this is suspicious.
techniques: [T1053.005]
severity: medium                # low, medium, high or critical
event_type: process             # process, file, persistence or network
detection:
  selection:                    # any name; every line in it must match
    name: schtasks.exe
    cmdline|contains: [/create, -create]   # any value in a list is enough
  admin_script:
    parent_name: ourtool.exe
  condition: selection and not admin_script
false_positives: When this is harmless.
response: quarantine_file       # optional: kill_process or quarantine_file
```

- **Fields** are those of the [event schema](event-schema.md). Upper and lower case are the same.
- **Modifiers:** `contains`, `startswith`, `endswith`, and `exists` (`true` or `false`). Without one,
  the whole value must be equal. Add `|all` to need every value in the list.
- **Condition:** selection names with `and`, `or`, `not` and brackets.
- **A `null` field matches nothing** except `exists: false`. Take care with `not`: if the field is
  `null`, the excluded part does not match, so the rule can still fire.
- **Regular expressions are not supported.** Attackers choose the text being checked, and some
  patterns can be made to run for minutes.
- **`response`** asks the agent for that action on every alert, which it only simulates unless
  enabled. SL-008 quarantines and SL-020 ends the process. See [response actions](response.md).
- **`threshold`** alerts only after `count` different values of `field` within `seconds` on one
  host, and then stays quiet for the same time, so that one burst gives one alert.

The server refuses to start if a rule has a mistake, such as a misspelled field or an unused
selection. Restart it after changing rules. With Docker, use `docker compose up --build -d`.
Add cases to `tests/rule_cases.yaml` and a row to the table above; the tests require both.

## Known limits

- **Rules match names, so renaming a program avoids many of them.** Renaming PowerShell to
  `a.exe` avoids SL-004 to SL-006, for example.
- **Command lines can be disguised**, such as with extra quotes or variables.
- **Rules see only what the agent saw.** See the limits in [collectors](collectors.md). SL-014,
  SL-020 and SL-024 also check the shell command that starts a tool, because the tool itself often
  ends before the agent looks. Both can raise an alert for the same action.
- **Threshold counts are lost when the server restarts.**
- **SL-019 covers only watched folders.** Add folders such as Documents to `watch_paths`.

## Antivirus

Rules contain phrases found in real attacks, and antivirus may object to them. During development
Microsoft Defender blocked a command because it had many rules in its text. The rule files were
not blocked. Edit rules in an editor instead of pasting them into a command line, and do not turn
the antivirus off.

## Manual check (Phase 5)

With the server and agent running as in [server and transport](server.md), use the VM:

1. Create harmless test items:

   ```powershell
   New-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SentinelTest -Value 'notepad.exe'
   ```
   ```powershell
   schtasks /create /tn SentinelTest /tr notepad.exe /sc once /st 23:59 /f
   ```
   ```powershell
   'harmless test' | Out-File "$env:TEMP\sentinel-test.exe"
   ```

2. Wait 20 seconds. On the server computer, list the alerts:

   ```powershell
   $key = 'paste the admin key'
   ```
   ```powershell
   Invoke-RestMethod http://192.168.56.1:8000/alerts -Headers @{ 'X-Api-Key' = $key } | Format-Table rule_id, severity, title, host_id
   ```

   Expect SL-007, SL-009, SL-011 and SL-012.

3. Remove the test items:

   ```powershell
   Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name SentinelTest
   ```
   ```powershell
   schtasks /delete /tn SentinelTest /f
   ```
   ```powershell
   Remove-Item "$env:TEMP\sentinel-test.exe"
   ```

The other rules are for the attack simulations in Phase 8, which belong in the VM only.
