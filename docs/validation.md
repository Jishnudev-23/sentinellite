# Lab Validation

How to measure what SentinelLite detects, how many false alarms it raises, and what the agent
costs. The result is [detection coverage](coverage.md).

**Run this only in a Windows VM with a snapshot, on a host-only network.** The attack run executes
real attack techniques through Atomic Red Team. The script refuses to run them unless you add
`-ConfirmLabVM` and the computer reports itself as a virtual machine.

## 1. Prepare the VM

1. Set up the server and agent as in the [quick start](../README.md#quick-start-about-5-minutes).
   Leave the agent in `dry_run`, so that response actions do not stop tests halfway.
2. While the VM still has internet access, install Atomic Red Team in an administrator PowerShell:

   ```powershell
   IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics
   ```

   Microsoft Defender may remove some test files, or block tests while they run. Then a test counts
   as not detected even though it never really ran. In the VM only, you may add an exclusion for
   `C:\AtomicRedTeam`. Never do this on your own computer.
3. Take a snapshot. Then switch the VM to the host-only network.

## 2. Measure normal use

False positives are alerts during ordinary work. Let the agent run for an hour first and click
"Train baseline" for the VM on the Hosts page, so that the anomaly model counts too. Then:

```powershell
powershell -ExecutionPolicy Bypass -File .\validation\Invoke-Validation.ps1 -Mode Normal -Minutes 120
```

Use the VM as usual meanwhile: browse, edit documents, install an update. The script also samples the
agent's CPU and memory use.

## 3. Run the attacks

See which tests would run, without running anything:

```powershell
powershell -ExecutionPolicy Bypass -File .\validation\Invoke-Validation.ps1 -Mode Attacks -ConfirmLabVM -ListOnly
```

By default it takes every technique from `rules\*.yaml` and every Windows test of each. Use
`-Techniques T1564.003,T1490` to run fewer. Then run them:

```powershell
powershell -ExecutionPolicy Bypass -File .\validation\Invoke-Validation.ps1 -Mode Attacks -ConfirmLabVM
```

Each test runs alone, followed by a 20-second pause for the agent to notice it, and is then cleaned
up. With about 180 tests this can take two to three hours. A test that needs something the VM does not
have, such as Office, is not run, and the report says what was missing. Add `-GetPrereqs` if the VM
may download what some tests need. Tests that download something fail on a host-only network, but
still run their command, so a rule can detect them.

A test that is still running after three minutes is stopped together with everything it started, and
the report says so. Keep the computer plugged in and awake: if it sleeps, the VM pauses.

Both modes save a file in `validation\results\` (ignored by git), and update it as they go. If the
VM crashes, the results up to then are kept.

## 4. Make the report

Copy the result files to the computer with this folder, then, with the server's admin key:

```powershell
$env:SENTINEL_ADMIN_KEY = 'paste the admin key'
```
```powershell
python -m tools.coverage --server http://192.168.56.1:8000 --host LAB-WIN11 --attacks validation\results\attacks-....json --log validation\results\execution-log.csv --normal validation\results\normal-....json
```

`--log` is optional: it is Atomic Red Team's own log, `%TEMP%\Invoke-AtomicTest-ExecutionLog.csv` in
the VM, and adds the exit code of tests that ended with an error. Those still count. Tests that were
blocked, usually by Microsoft Defender, do not.

`--host` is the agent's `host_id`, which is the computer name unless set in its config. The tool
needs only Python. It writes `docs/coverage.md`:

- **Detected** means that a rule for the tested technique raised an alert during the test, or up
  to 20 seconds after. Alerts from its cleanup do not count. Other alerts at that time are listed as well.
- **False positives** are all alerts during the normal-use period.
- **Agent use** is average CPU (share of all cores) and peak memory.
- **Event latency** is the time from an event happening to the server receiving it.

### Try changed rules without a new run

The server keeps every event, so changed rules can be checked against the recorded ones. This only
reads the database:

```powershell
python -m tools.replay --database lab.db --host Windows --attacks validation\results\attacks-....json --log validation\results\execution-log.csv --normal validation\results\normal-....json
```

It prints the detection rate, the missed tests, and the alerts outside the tests. It cannot show what
the agent never recorded, so confirm a change with a real run.

**Repair the VM after T1547.004, or revert it.** The cleanup of tests 4 and 5 deletes the `Shell` and
`Userinit` values that Windows itself needs at logon. In the VM, as administrator:

```powershell
$key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $key Shell 'explorer.exe'
Set-ItemProperty $key Userinit 'C:\Windows\system32\userinit.exe,'
```

If the server refused events, for example because it was older than the agent, copy the agent's
`logs\events.jsonl` as well and add `--agent-log` with its path. `--out docs\coverage.md` writes the
full report, which says that it is from a replay.

Add notes to misses, for example why a rule did not fire, then revert the VM to its snapshot.
