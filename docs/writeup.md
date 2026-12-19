# SentinelLite: a Mini EDR, Built in Eight Phases

## Summary

SentinelLite is a small endpoint detection and response system for Windows, built as a learning
project and tested in an isolated lab. An agent records process starts, network connections, file
changes and autostart entries. A server checks them against 25 detection rules mapped to MITRE
ATT&CK and a per-host anomaly model, shows alerts live in a dashboard, and can send response
actions back: end a process, quarantine a file, or isolate the host. Responses only simulate unless
enabled. Detection is measured with Atomic Red Team; see [detection coverage](coverage.md).

## What it does

| Part | What it does |
|---|---|
| Agent | One thread per collector, polling with psutil, file watching with watchdog, autostart checks of Run keys, Startup folders and scheduled tasks. A local log doubles as the send queue, so nothing is lost while the server is down |
| Transport | Signed batches (HMAC-SHA256, one key per host, 5-minute replay window) over one lasting connection, with backoff |
| Detection | A small Sigma-like rule language without regular expressions, so attackers cannot stall it with crafted text. Thresholds for bursts such as mass file changes |
| Anomaly | An Isolation Forest per host over per-minute counts of processes, file writes and connections, written in plain Python |
| Dashboard | Live alerts over a WebSocket, process trees, an ATT&CK heatmap, and response controls. Plain JavaScript, no build step |
| Response | End process, quarantine and restore, isolate and release with the Windows Firewall. Every target is checked on the endpoint, and commands are signed, tied to each request and never run twice |
| Evidence | An append-only log of flagged and quarantined files, each entry chained to the one before by its hash |

![Alerts with a process tree](images/alerts.png)

## Design decisions

- **Safe by default.** Response actions run in `dry_run` unless the agent's own config enables
  them, and the agent re-checks every target: a reused process ID, a file that changed since the
  alert, or a system folder all lead to a refusal.
- **Attacker-controlled text is data.** File names and command lines reach the dashboard only as
  text, under a strict content security policy. Rules have no regular expressions.
- **The agent pulls commands.** It opens no port, and still reaches the server while isolated.
- **Small, pinned dependencies.** No React, no scikit-learn. Windows Smart App Control blocked
  scikit-learn's compiled files, so the Isolation Forest is about 220 lines of Python.
- **One phase at a time**, each with tests, docs and a manual check before moving on. The project
  has about 540 test cases, run on Windows and Linux with Python 3.11 and 3.13, plus an end-to-end test
  against the Docker image.

## Security

A [threat model](threat-model.md) lists 16 threats with their mitigations. Among them: per-host
keys with rotation, signed and replay-proof commands, rate limits, a check of the agent's own code,
and a header that keeps other websites from using a logged-in dashboard. Known limits are stated
plainly: there is no kernel component, so an administrator can stop or fool the agent, and traffic
is signed but not encrypted.

## Validation

`validation/Invoke-Validation.ps1` runs every Windows test of Atomic Red Team for the covered
techniques in a VM, one at a time, and records normal use to count false positives.
`tools/coverage.py` then matches the alerts to each test's time window. Every test of the second
run is listed in [detection coverage](coverage.md).

First run, on 19 December 2026, with the rules as they were first written:

| Measure | Result |
|---|---|
| Techniques detected by at least one test | 9 of 15 |
| Tests detected by an expected rule | 33 of 127 (26%) |
| Alerts in 1 hour of normal use | 0 |
| Agent: average CPU, peak memory | 2.2% of 2 cores, 56 MB |
| Event latency, median and 95th percentile | 1.3 s, 7.7 s |

Why tests were missed:

- **The agent never saw the process.** In 20 of the 127 tests it recorded none of the processes the
  test started, because it looks twice a second and they ended sooner. In other tests it missed
  only the one that mattered, such as `certutil -decode`.
- **The rule is too narrow.** The rundll32 rule caught none of the tests that use built-in DLLs, such as
  `rundll32 url.dll,FileProtocolHandler`. The shadow copy rule does not know the PowerShell way.
- **Nothing looks there.** The agent did not watch the Winlogon keys, or `C:\`, where one
  ransomware test writes its files.
- **The lab has no internet**, so tests that download their next stage stop after the first step.

Three kinds of false alarm showed up outside the hour of normal use: Microsoft Defender and
Microsoft Office updating their own scheduled tasks, and Edge adding a Run key. One quiet hour is too
short to call the false positive rate zero. Microsoft Defender was on, and blocked 18 more tests,
most likely; they are left out of the rate.

Then the rules were improved, the agent learned to watch the Winlogon values and similar settings, and
all tests ran again on the same day:

| Measure | First run, first rules | Second run, improved rules |
|---|---|---|
| Techniques detected by at least one test | 9 of 15 | 14 of 16 |
| Tests detected by an expected rule | 33 of 127 (26%) | 76 of 131 (58%) |
| The same, without the added technique T1547.004 | 33 of 127 (26%) | 72 of 126 (57%) |
| Agent: average CPU, peak memory | 2.2% of 2 cores, 56 MB | 1.9% of 2 cores, 56 MB |

What these numbers do and do not show:

- **The second column is from a replay of the events recorded in the second run**, not from live
  alerts. By mistake the server still ran the first rules, which detected 32 of the 131 tests. It
  also refused 11 events of the new type, which were still in the agent's own log.
  `tools/replay.py` puts both together and runs the same detection code as the server.
- **The new logon rule was also checked live**, with the updated server and the five tests of
  T1547.004. It raised an alert for three. One test changes a setting that the agent does not watch.
  The other was caught in the second run but not this time, and the reason is not known.
- **It is not an independent result.** The recordings are new, but the rules were improved on these same
  Atomic Red Team tests, so expect less against other attacks. The rules describe how a tool is
  abused and name no file or command that is special to Atomic Red Team.
- **Results vary between runs.** Of the tests that ran both times, the improved rules caught 5 only in
  the first and 11 only in the second. The agent saw a short-lived process in one run and missed it
  in the other, and the new settings added some.
- **The improved rules raise no alert in the recorded hour of normal use**, but that hour is from the
  agent before it watched the new settings.
- **Latency depends on two clocks.** The VM's clock was several seconds off at times. In the second
  run no event arrived before its own time; its median was 1.1 s and its 95th percentile 2.1 s.

Still missed are T1204.002, whose tests need internet access, and T1486, where the test only writes
a note file in a place the agent does not watch.

## What was learned

- Polling misses processes that live less than a second; the agent reads the whole process table
  at once to reduce this, and Sysmon would close the gap.
- Testing on a real computer found bugs that unit tests did not: a quarantined file kept its old
  permissions, a restored file was quarantined straight back, and protecting the log's whole folder
  blocked quarantine in it.
- Detection logic is easy; trust is hard. Most of the work went into making sure that events,
  commands and evidence cannot be forged, replayed or quietly changed.

## Next steps

Sysmon ingestion, Sigma rule import, YARA scanning of quarantined files, a Linux agent, and a signed
evidence report.
