# Dashboard

Open the server's address in a browser, for example `http://127.0.0.1:8000`, and log in with
`SENTINEL_ADMIN_KEY`. A login lasts 12 hours, or until the server restarts.

| Page | Shows |
|---|---|
| Alerts | New alerts as they happen, filtered by severity and host, with the totals of the last 24 hours. Open one for the event, its process tree, the recommended response, buttons for response actions with their history, and known false positives |
| Hosts | Every enrolled host with its alerts by severity, response mode, isolation, whether its code is verified, and anomaly baseline. Online means that it reported within the last 100 seconds. Buttons train the baseline, isolate or release, and give the host a new key |
| Response | Every response action and its result, and the evidence log with a check of its chain |
| ATT&CK | The techniques the rules cover, shaded by number of alerts |

The button above "Log out" switches between light and dark. Until you use it, the page follows the
system setting. The recommended response is general guidance, written per kind of event.

## How it works

Plain HTML, CSS and JavaScript in [`dashboard/`](../dashboard), served by the server. There is no
build step and nothing is loaded from the internet, so it works on an isolated network.

- **Live alerts** arrive over a WebSocket at `/live`. After an interruption the page reconnects and
  loads what it missed.
- **The process tree** is rebuilt from stored process events, from 24 hours before the alert to one
  hour after. A process that was already running when the agent started has only a name and pid.
- **File and autostart alerts have no tree**, because Windows does not say which process made the
  change.

## Security

- The key is swapped for a random cookie that scripts cannot read and other sites cannot use.
- `/live` also checks that the request comes from the dashboard's own page.
- Changes, such as response actions, need a header that other websites cannot add, and each one
  asks for confirmation first.
- Event text is chosen by attackers. The page adds it only as text, never as HTML, and a content
  security policy blocks any script that is not one of our files. Tests check both.
- Without HTTPS the key is readable on the network, so log in only on the isolated lab network or
  on the server itself.

Response actions and the anomaly model have their own pages: [response](response.md) and
[anomaly](anomaly.md), each with a manual check.

## Manual check (Phase 6)

1. Update and start the server, and open the dashboard. Log in and wait for **Live** at the top.
2. Start the agent on the VM and check that it is online on the Hosts page.
3. Keep the Alerts page open. On the VM, run:

   ```powershell
   schtasks /create /tn SentinelTest /tr notepad.exe /sc once /st 23:59 /f
   ```

   Within a few seconds "Scheduled task created from the command line" appears by itself. Open it:
   the tree shows `schtasks.exe` under `powershell.exe`.
4. Clean up:

   ```powershell
   schtasks /delete /tn SentinelTest /f
   ```
