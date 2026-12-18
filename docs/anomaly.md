# Anomaly Detection

Rules recognise known attacks. The anomaly model instead notices when a host suddenly does much
more than usual, as ransomware or a script running wild would, even if no rule matches.

## What it looks at

Each minute of a host becomes three counts: processes started, files written (created or
modified) and new network connections. Counts grow fast in a burst, so the model uses their
logarithm.

## How it works

An Isolation Forest (Liu, Ting and Zhou, 2008) builds 100 random trees from up to 256 minutes of
the baseline. Each tree splits the minutes at random values until each stands alone. An unusual
minute is separated after few splits, so a short average path means a high score, from 0 to 1.
It is written in plain Python in `server/engine/anomaly.py`, because Windows Smart App Control
blocks the compiled files of scikit-learn.

- **Threshold:** the score of the 99.5th percentile of the baseline minutes, but at least 0.6.
- **Far above:** the trees only split within the range they were trained on, so a count far beyond
  it scores no higher than the busiest normal minute. A count of at least 3 times the busy normal
  level (the 99th percentile), and at least 10 more, is therefore flagged directly.
- **Quiet minutes** are never flagged, only those where at least one count is above the busy
  normal level.
- A minute is flagged at most once, as soon as it becomes unusual.

The alert is "Unusual amount of activity" (medium, rule `ANOMALY`). Its details compare the
minute with a busy normal minute. It adds nothing to the evidence log, because it is about a whole
minute rather than one file.

## Training

On the Hosts page, click "Train baseline". It uses the host's last 24 hours of events, which must
cover at least 60 minutes, and counts quiet minutes as well. Everything in that time counts as
normal, so train only on a clean machine (see the threat model: the model can be poisoned).
Retrain after the host's use changes. Through the API:

| Endpoint | Purpose |
|---|---|
| `POST /hosts/{host_id}/baseline?hours=24` | Train, from 1 to 168 hours |
| `DELETE /hosts/{host_id}/baseline` | Stop anomaly detection for the host |

Models are stored in the database and loaded when the server starts.

## Known limits

- An attacker who works slowly stays below the threshold.
- Backups, updates and builds that were not part of the baseline raise alerts.
- One model per host. A new host needs at least an hour of history first.

## Manual check (Phase 7)

1. Let the agent run on the VM for at least an hour of ordinary use, then click "Train
   baseline" for it on the Hosts page. The Baseline column shows the number of minutes.
2. On the VM, write 300 files at once:

   ```powershell
   1..300 | ForEach-Object { Set-Content "$env:USERPROFILE\Downloads\burst-$_.txt" 'x' }
   ```

   An "Unusual amount of activity" alert appears. Its details show about 300 files written,
   against a handful in a busy normal minute. The rule SL-019 (many files changed) may alert too.
3. Delete the files. Writing a few files by hand raises no anomaly alert.
