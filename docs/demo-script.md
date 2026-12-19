# Demo Script (2 to 3 minutes)

A plan for recording the demo: an attack, the alert, and the response. Record in the lab VM, with
the dashboard open on the server computer.

## Before recording

- Revert the VM to its snapshot, start the server, and start the agent with
  `response_mode = "enabled"`. Train the VM's baseline, if you want to show the anomaly alert.
- Open the dashboard on the Alerts page. Close other windows and hide anything with keys in it,
  such as `.env` and the PowerShell history.
- To also show that the internet is blocked, give the VM a second, NAT network adapter for the
  recording, and run `Test-NetConnection 1.1.1.1 -Port 443` before and after isolating.
- Record the screen with the Xbox Game Bar (`Win + Alt + R`) or OBS Studio, at 1080p.

## Shots

| Time | On screen | Say |
|---|---|---|
| 0:00 | Dashboard, Hosts page: the VM online, response enabled, code verified | "SentinelLite is a small EDR: an agent on this VM, a server, and this dashboard." |
| 0:15 | VM: run the "attack" below | "Many attacks start with a hidden, encoded PowerShell command. This one is harmless." |
| 0:30 | Dashboard: alerts appear by themselves. Open "PowerShell with an encoded command" | "Two rules fired within seconds, each mapped to MITRE ATT&CK." |
| 0:45 | Scroll through the process tree and the recommended response | "The process tree shows what started it." |
| 1:00 | Click "End process", confirm. The history shows Done | "One click ends it on the VM. The agent checks the process first, so it cannot end the wrong one." |
| 1:15 | VM: create the disguised file below. Dashboard: the alert, then the quarantine | "This file claims to be a PDF but is a program. It was quarantined automatically, with its hash in the evidence log." |
| 1:40 | Hosts page: click Isolate. VM: `netsh advfirewall firewall show rule name="SentinelLite isolation"` lists the block rules, and the host stays online in the dashboard | "Isolation cuts the VM off from everything except the server." |
| 2:00 | Click Release. The same command finds no rules | "And it can be undone." |
| 2:10 | ATT&CK page, then [coverage](coverage.md) | "Coverage across 25 rules was measured with Atomic Red Team." |
| 2:30 | End | "Everything runs in dry run by default. Code and results are on GitHub." |

## Commands for the VM

The "attack" only waits. Its encoded text is `Start-Sleep 300`:

```powershell
Start-Process powershell -ArgumentList '-NoProfile -WindowStyle Hidden -EncodedCommand UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAAMwAwADAA'
```

The disguised file:

```powershell
Set-Content "$env:USERPROFILE\Downloads\invoice.pdf" 'MZ harmless demo file'
```

For a real Office macro, run an Atomic Red Team test of T1204.002 instead, as in
[validation](validation.md). Revert the snapshot after recording.
