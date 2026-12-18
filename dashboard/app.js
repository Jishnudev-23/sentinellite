// The SentinelLite dashboard.
//
// File names and command lines come from the monitored computers, so an attacker can choose
// them. They are only ever added to the page as text, through element() below, and never as
// HTML. tests/test_dashboard.py checks that.

const SEVERITIES = ["critical", "high", "medium", "low"];
const PAGE_SIZE = 100;
const MAX_ROWS = 1000;
const REFRESH_MS = 15_000;

const $ = (id) => document.getElementById(id);

const state = {
  severity: "", // "" means all
  host: "",
  selected: null, // id of the open alert
  rows: new Map(), // alert id -> table row
  counts: {},
  recent: {}, // alerts of the last 24 hours, for the summary
  hosts: [],
  rules: new Map(),
  page: "",
  unseen: 0,
  history: [], // response actions of the open alert
};

/** Create an element. Children are elements or text, and text is never parsed as HTML. */
function element(tag, { className, ...attributes } = {}, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

function icon(name) {
  const space = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(space, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(space, "use");
  use.setAttribute("href", `icons.svg#${name}`);
  svg.append(use);
  return svg;
}

const capital = (word) => word[0].toUpperCase() + word.slice(1);
const plural = (count, word, many = `${word}s`) => `${count.toLocaleString()} ${count === 1 ? word : many}`;
const sum = (counts) => SEVERITIES.reduce((total, name) => total + (counts[name] ?? 0), 0);

// Talking to the server

class LoggedOut extends Error {}

async function request(path, options = {}) {
  // The server accepts changes from a browser only with this header, which other websites
  // cannot add.
  const headers = { "X-Dashboard": "1", ...options.headers };
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401) throw new LoggedOut();
  if (!response.ok) {
    const answer = await response.json().catch(() => ({}));
    const detail = typeof answer.detail === "string" ? capital(answer.detail) : null;
    throw new Error(detail ?? `The server answered ${response.status}`);
  }
  return response.status === 204 ? null : response.json();
}

const send = (path, body) =>
  request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });

/** Run a task and show what went wrong, if anything. */
async function attempt(task) {
  try {
    await task();
    $("problem").hidden = true;
  } catch (error) {
    if (error instanceof LoggedOut) {
      showLogin();
    } else {
      $("problem").textContent = `Could not load the data. ${error.message}`;
      $("problem").hidden = false;
    }
  }
}

/** Run something the user asked for, and say so if it did not work. */
async function act(task) {
  try {
    await task();
    $("problem").hidden = true;
  } catch (error) {
    if (error instanceof LoggedOut) {
      showLogin();
    } else {
      $("problem").textContent = `That did not work. ${error.message}`;
      $("problem").hidden = false;
    }
  }
}

// Login

function showLogin() {
  live.stop();
  // Leave nothing behind in the page for the next person.
  state.rows.clear();
  state.selected = null;
  state.page = "";
  const filled = ["alert-rows", "host-rows", "detail", "heatmap", "summary", "action-rows", "evidence-rows"];
  for (const id of filled) $(id).replaceChildren();
  $("app").hidden = true;
  $("login").hidden = false;
  $("key").focus();
}

async function showApp() {
  const rules = await request("/rules"); // also finds out whether we are logged in
  state.rules = new Map(rules.map((rule) => [rule.id, rule]));
  $("login").hidden = true;
  $("app").hidden = false;
  live.start();
  await route();
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  try {
    await request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: $("key").value.trim() }),
    });
    $("key").value = "";
    await attempt(showApp);
  } catch (error) {
    $("login-error").textContent =
      error instanceof LoggedOut ? "That key is not right." : `Could not log in. ${error.message}`;
  }
});

$("logout").addEventListener("click", () =>
  attempt(async () => {
    await request("/logout", { method: "POST" });
    showLogin();
  }),
);

// Live alerts

const live = {
  socket: null,
  timer: 0,
  delay: 1000,
  wanted: false,

  start() {
    this.wanted = true;
    if (!this.socket) this.connect();
  },

  stop() {
    this.wanted = false;
    clearTimeout(this.timer);
    this.socket?.close();
  },

  connect() {
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const socket = new WebSocket(`${scheme}://${location.host}/live`);
    this.socket = socket;
    this.show(false);
    socket.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.type === "ready") {
        this.delay = 1000;
        this.show(true);
        // Load the list only now, so that no alert falls between loading and listening.
        attempt(loadAlerts);
      } else if (message.type === "alert") {
        receive(message.alert);
      } else if (message.type === "command") {
        receiveCommand(message.command);
      }
    };
    socket.onclose = () => {
      this.socket = null;
      this.show(false);
      if (!this.wanted) return;
      this.timer = setTimeout(() => {
        // Shows the login page if the session has ended.
        attempt(async () => {
          try {
            await request("/hosts");
          } finally {
            if (this.wanted && !this.socket) this.connect();
          }
        });
      }, this.delay);
      this.delay = Math.min(this.delay * 2, 30_000);
    };
  },

  show(on) {
    $("connection").textContent = on ? "Live" : "Reconnecting";
    $("connection").classList.toggle("on", on);
  },
};

function receive(alert) {
  if (state.rows.has(alert.id)) return; // it was in the list we just loaded
  state.recent[alert.severity] = (state.recent[alert.severity] ?? 0) + 1;
  showSummary();
  if (!state.host || state.host === alert.host_id) {
    state.counts[alert.severity] = (state.counts[alert.severity] ?? 0) + 1;
    showSeverities();
    if (!state.severity || state.severity === alert.severity) {
      const row = alertRow(alert);
      row.classList.add("new");
      $("alert-rows").prepend(row);
      showEmpty(false);
      if (state.rows.size > MAX_ROWS) {
        const oldest = Math.min(...state.rows.keys());
        state.rows.get(oldest).remove();
        state.rows.delete(oldest);
        $("older").hidden = false;
      }
    }
  }
  $("announcer").textContent = `New ${alert.severity} alert: ${alert.title} on ${alert.host_id}`;
  if (document.hidden) {
    state.unseen += 1;
    document.title = `(${state.unseen}) SentinelLite`;
  }
}

let responseReload = 0;

function receiveCommand(command) {
  if (state.page === "alerts" && command.alert_id !== null && command.alert_id === state.selected) {
    const others = state.history.filter((item) => item.id !== command.id);
    state.history = [command, ...others].sort((a, b) => b.id - a.id);
    showHistory();
  } else if (state.page === "response") {
    clearTimeout(responseReload); // several often arrive together
    responseReload = setTimeout(() => attempt(loadResponse), 500);
  }
  if (["done", "refused", "failed", "dry_run"].includes(command.status)) {
    const name = ACTION_NAMES[command.action] ?? command.action;
    $("announcer").textContent = `${name} on ${command.host_id}: ${STATUS_NAMES[command.status]}`;
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    state.unseen = 0;
    document.title = "SentinelLite";
  }
});

// Alerts page

function query(values) {
  const used = Object.entries(values).filter(([, value]) => value !== "" && value !== undefined);
  return new URLSearchParams(used).toString();
}

const time = (text) =>
  new Date(text).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });

function ago(text) {
  const minutes = Math.floor((Date.now() - new Date(text)) / 60_000);
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes} min ago`;
  return time(text);
}

const severityLabel = (severity) =>
  element("span", { className: `severity ${severity}` }, capital(severity));

/** The one thing an alert is about. */
function subject(event) {
  const data = event.data;
  return {
    process: () => data.cmdline ?? data.name,
    file: () => data.path,
    persistence: () => data.location,
    network: () => `${data.process_name ?? "unknown process"} → ${data.remote_addr}:${data.remote_port}`,
  }[event.event_type]();
}

function alertRow(alert) {
  const row = element(
    "tr",
    {},
    element("td", {}, severityLabel(alert.severity)),
    element(
      "td",
      {},
      element("a", { href: `#/alerts/${alert.id}` }, alert.title),
      element("span", { className: "subject" }, subject(alert.event).slice(0, 300)),
    ),
    element("td", { className: "host" }, alert.host_id),
    element("td", { className: "time" }, time(alert.event.timestamp)),
  );
  state.rows.set(alert.id, row);
  markRow(alert.id);
  return row;
}

/** Show whether this alert is the open one. */
function markRow(id) {
  const row = state.rows.get(id);
  if (!row) return;
  const open = id === state.selected;
  row.classList.toggle("selected", open);
  if (open) row.querySelector("a").setAttribute("aria-current", "true");
  else row.querySelector("a").removeAttribute("aria-current");
}

/** The last 24 hours and whether anything is being watched at all, in one line. */
function showSummary() {
  const found = SEVERITIES.filter((name) => state.recent[name]).map(
    (name) => `${state.recent[name].toLocaleString()} ${name}`,
  );
  const online = state.hosts.filter((host) => host.online).length;
  const hosts = state.hosts.length
    ? `${online} of ${plural(state.hosts.length, "host")} online`
    : "No hosts enrolled";
  $("summary").replaceChildren(
    `Last 24 hours: ${found.join(", ") || "no alerts"} · `,
    element("span", { className: online ? "status on" : "status" }, hosts),
  );
}

function showSeverities() {
  const filter = (value, label, count) => {
    const button = element(
      "button",
      { type: "button", "aria-pressed": String(state.severity === value) },
      element("span", { className: "label" }, label),
      element("span", { className: "count" }, count.toLocaleString()),
    );
    button.addEventListener("click", () => {
      state.severity = value;
      attempt(loadAlerts);
    });
    return button;
  };
  // Keep the keyboard focus on the same button when the counts change.
  const focused = [...$("severities").children].indexOf(document.activeElement);
  $("severities").replaceChildren(
    filter("", "All", sum(state.counts)),
    ...SEVERITIES.map((name) => filter(name, severityLabel(name), state.counts[name] ?? 0)),
  );
  if (focused >= 0) $("severities").children[focused].focus();
}

function showEmpty(empty) {
  $("alert-table").hidden = empty;
  $("no-alerts").hidden = !empty;
  $("no-alerts").textContent =
    state.severity || state.host ? "No alerts match the current filters." : "No alerts recorded.";
}

let latestLoad = 0;

async function loadAlerts() {
  const load = ++latestLoad;
  const { severity, host } = state;
  const [alerts, counts] = await Promise.all([
    request(`/alerts?${query({ limit: PAGE_SIZE, severity, host_id: host })}`),
    request(`/alerts-by-severity?${query({ host_id: host })}`),
  ]);
  if (load !== latestLoad) return; // the filter changed while we were waiting
  state.rows.clear();
  state.counts = counts;
  $("alert-rows").replaceChildren(...alerts.map(alertRow));
  $("older").hidden = alerts.length < PAGE_SIZE;
  showEmpty(alerts.length === 0);
  showSeverities();
}

$("older").addEventListener("click", () =>
  attempt(async () => {
    const load = latestLoad;
    const before = Math.min(...state.rows.keys());
    const values = { limit: PAGE_SIZE, severity: state.severity, host_id: state.host, before_id: before };
    const alerts = await request(`/alerts?${query(values)}`);
    if (load !== latestLoad) return;
    $("alert-rows").append(...alerts.map(alertRow));
    $("older").hidden = alerts.length < PAGE_SIZE;
  }),
);

$("host-filter").addEventListener("change", (event) => {
  state.host = event.target.value;
  attempt(loadAlerts);
});

// Alert details

function select(id) {
  const previous = state.selected;
  state.selected = id;
  markRow(previous);
  markRow(id);
  $("detail").hidden = id === null;
  $("alerts-layout").classList.toggle("open", id !== null);
}

function showMessage(text) {
  $("detail").replaceChildren(
    element("div", { className: "row" }, text, element("a", { href: "#/alerts" }, "Close")),
  );
}

// General guidance by kind of event
const RESPONSE = {
  process: [
    "Review the process tree and confirm whether the parent process is expected.",
    "Confirm the activity with the user of the host.",
    "If it cannot be explained, disconnect the host from the network and keep it powered on for investigation.",
  ],
  file: [
    "Do not open the file.",
    "Check whether it belongs to a known download, installation or update.",
    "Otherwise, scan it with antivirus and review other alerts from the same host.",
  ],
  persistence: [
    "Review the command that will be started.",
    "Check whether it belongs to a recently installed or updated program.",
    "Otherwise, scan the host and review other alerts from the same time.",
  ],
  network: [
    "Review the process tree and confirm whether the process is expected to use the network.",
    "Check who owns the remote address.",
    "If it cannot be explained, disconnect the host from the network and keep it powered on for investigation.",
  ],
};

const ANOMALY = {
  description:
    "In one minute this host started processes, wrote files or opened connections far more than in its baseline.",
  steps: [
    "Look at the host's other alerts and events around that minute.",
    "Check whether a backup, update, installation or scan was running.",
    "If it cannot be explained, isolate the host and keep it powered on for investigation.",
  ],
  falsePositives: "Backups, updates, installations and builds, if they were not part of the baseline.",
};

const ACTIVITY_NAMES = {
  process_starts: "Processes started",
  file_writes: "Files written",
  new_connections: "New connections",
};

const FIELD_NAMES = {
  pid: "Process ID",
  ppid: "Parent process ID",
  name: "Process",
  exe_path: "Executable",
  cmdline: "Command line",
  user: "User",
  sha256: "SHA-256",
  parent_name: "Parent process",
  path: "File",
  action: "Action",
  size: "Size (bytes)",
  process_name: "Process",
  mechanism: "Mechanism",
  location: "Location",
  value: "Command",
  local_addr: "Local address",
  remote_addr: "Remote address",
  remote_port: "Remote port",
  protocol: "Protocol",
  direction: "Direction",
};

async function showDetail(id) {
  select(id);
  if (id === null) return;
  if (matchMedia("(max-width: 1099px)").matches) scrollTo(0, 0); // the details replace the list
  showMessage("Loading…");
  let alert, tree;
  try {
    [alert, { tree }] = await Promise.all([
      request(`/alerts/${id}`),
      request(`/alerts/${id}/tree`),
    ]);
  } catch (error) {
    if (state.selected === id) showMessage("Could not load this alert.");
    throw error;
  }
  if (state.selected !== id) return; // another alert was opened meanwhile
  const rule = state.rules.get(alert.rule_id);
  const anomaly = alert.details ? alert.details : null;
  const description = rule?.description ?? (anomaly ? ANOMALY.description : null);
  const falsePositives = rule?.false_positives ?? (anomaly ? ANOMALY.falsePositives : null);
  const steps = anomaly ? ANOMALY.steps : RESPONSE[alert.event.event_type];

  const { event } = alert;
  const section = (title, ...content) => [element("h3", {}, title), ...content];

  state.history = [];
  $("detail").scrollTop = 0;
  $("detail").replaceChildren(
    element(
      "div",
      { className: "row" },
      severityLabel(alert.severity),
      element("a", { href: "#/alerts" }, "Close"),
    ),
    element("h2", {}, alert.title),
    description ? element("p", { className: "hint" }, description) : "",
    anomaly ? "" : element("code", { className: "command about" }, subject(event)),
    ...(anomaly ? section("Why this is unusual", anomalyTable(anomaly)) : []),
    ...section(
      "Overview",
      factsList([
        ["Host", alert.host_id],
        ["Time", time(event.timestamp)],
        ["Rule", anomaly ? "Anomaly model" : alert.rule_id],
        ["ATT&CK", alert.techniques.join(", ") || "None"],
      ]),
    ),
    ...section(
      "Process tree",
      tree
        ? element("ul", { className: `tree ${alert.severity}` }, treeNode(tree))
        : element(
            "p",
            { className: "hint" },
            "Not available. Windows does not report which process made this change.",
          ),
    ),
    ...section(
      "Recommended response",
      element("ol", {}, ...steps.map((step) => element("li", {}, step))),
    ),
    ...section("Response actions", responsePanel(alert)),
    ...(falsePositives ? section("Known false positives", element("p", {}, falsePositives)) : []),
    ...section(
      anomaly ? "Last event of that minute" : "Event data",
      factsList(
        Object.entries(event.data).map(([name, value]) => [FIELD_NAMES[name] ?? name, value ?? "Unknown"]),
      ),
    ),
  );
  await loadHistory(id);
}

function anomalyTable(details) {
  const rows = Object.entries(details.counts).map(([name, count]) =>
    element(
      "tr",
      {},
      element("td", {}, ACTIVITY_NAMES[name] ?? name),
      element("td", { className: "number" }, count.toLocaleString()),
      element("td", { className: "number" }, Math.round(details.usual[name]).toLocaleString()),
    ),
  );
  const reason =
    details.reason === "far above the baseline"
      ? "At least one count is far above anything in the baseline."
      : "This combination of counts did not occur in the baseline.";
  return element(
    "div",
    {},
    element(
      "table",
      { className: "compact" },
      element(
        "thead",
        {},
        element(
          "tr",
          {},
          element("th", {}, `Minute from ${time(details.minute)}`),
          element("th", { className: "number" }, "This minute"),
          element("th", { className: "number" }, "Busy normal minute"),
        ),
      ),
      element("tbody", {}, ...rows),
    ),
    element(
      "p",
      { className: "hint" },
      `${reason} Unusualness score ${details.score} (alerts from ${details.threshold}, on a scale of 0 to 1).`,
    ),
  );
}

// Response actions

const ACTION_NAMES = {
  kill_process: "End process",
  quarantine_file: "Quarantine file",
  restore_file: "Restore file",
  isolate_host: "Isolate host",
  release_host: "Release host",
  rotate_key: "New host key",
};

const STATUS_NAMES = {
  pending: "Waiting for the agent",
  sent: "Sent to the agent",
  dry_run: "Dry run, nothing changed",
  done: "Done",
  refused: "Refused by the agent",
  failed: "Failed",
};

const STATUS_TONES = { done: "on", refused: "bad", failed: "bad", dry_run: "neutral" };

/** What an action works on, in words. */
function target(command) {
  const values = command.arguments;
  if (command.action === "kill_process") return `${values.name} (process ID ${values.pid})`;
  if (command.action === "quarantine_file") return values.path;
  if (command.action === "restore_file") return `Quarantine item ${values.item}`;
  return command.host_id;
}

function statusMark(command) {
  const tone = STATUS_TONES[command.status] ?? "";
  return element("span", { className: `status ${tone}` }, STATUS_NAMES[command.status] ?? command.status);
}

/** What the agent of this alert's host could do about it. */
function possibleActions(alert, host) {
  const { event } = alert;
  const data = event.data;
  const found = [];
  if (!alert.details) {
    const process =
      event.event_type === "process"
        ? data.name
        : event.event_type === "network" && data.pid !== null
          ? data.process_name
          : null;
    if (process) found.push(["kill_process", `End ${process} (process ID ${data.pid})`]);
    const file =
      event.event_type === "file" && data.action !== "delete"
        ? data.path
        : event.event_type === "process"
          ? data.exe_path
          : null;
    if (file) found.push(["quarantine_file", `Move ${file} to quarantine`]);
  }
  if (host?.isolated) found.push(["release_host", `Release ${alert.host_id} from isolation`]);
  else found.push(["isolate_host", `Cut ${alert.host_id} off from every address except this server`]);
  return found;
}

function modeNotice(host) {
  if (host?.response_mode === "enabled") {
    return element(
      "p",
      { className: "notice enabled" },
      "Response actions are enabled on this host. They really run.",
    );
  }
  if (host?.response_mode === "dry_run") {
    return element(
      "p",
      { className: "notice" },
      "This host is in dry run: the agent checks each action and reports what it would do, but changes nothing.",
    );
  }
  return element("p", { className: "notice" }, "This host has not reported its response mode yet.");
}

function responsePanel(alert) {
  const host = state.hosts.find((item) => item.host_id === alert.host_id);
  const buttons = possibleActions(alert, host).map(([action, explanation]) => {
    const button = element(
      "button",
      { type: "button", className: action === "release_host" ? "" : "danger" },
      ACTION_NAMES[action],
    );
    button.addEventListener("click", () => {
      const dry = host?.response_mode === "enabled" ? "" : "\n\nThe host is in dry run, so nothing will change.";
      if (!confirm(`${explanation}?${dry}`)) return;
      act(async () => {
        const command = await send("/actions", { action, alert_id: alert.id });
        receiveCommand(command);
      });
    });
    return button;
  });
  return element(
    "div",
    {},
    modeNotice(host),
    element("div", { className: "actions" }, ...buttons),
    element("ul", { id: "history", className: "history" }),
  );
}

async function loadHistory(id) {
  const commands = await request(`/actions?${query({ alert_id: id })}`);
  if (state.selected !== id) return;
  state.history = commands;
  showHistory();
}

function showHistory() {
  const list = $("history");
  if (!list) return;
  if (!state.history.length) {
    list.replaceChildren(element("li", { className: "hint" }, "No actions requested for this alert."));
    return;
  }
  list.replaceChildren(
    ...state.history.map((command) => {
      const restore =
        command.action === "quarantine_file" && command.status === "done"
          ? element("button", { type: "button" }, "Restore file")
          : null;
      restore?.addEventListener("click", () => {
        if (!confirm(`Put ${command.arguments.path} back where it was?`)) return;
        act(async () => {
          const wanted = { action: "restore_file", alert_id: command.alert_id, item: command.id };
          receiveCommand(await send("/actions", wanted));
        });
      });
      return element(
        "li",
        {},
        element(
          "div",
          { className: "row" },
          element("strong", {}, ACTION_NAMES[command.action] ?? command.action),
          statusMark(command),
        ),
        element("p", { className: "hint" }, `${time(command.created_at)} · requested by ${command.requested_by}`),
        command.detail ? element("p", { className: "result" }, command.detail) : null,
        restore,
      );
    }),
  );
}

function factsList(facts) {
  return element(
    "dl",
    {},
    ...facts.flatMap(([name, value]) => [element("dt", {}, name), element("dd", {}, String(value))]),
  );
}

function treeNode(node) {
  const about = [
    `PID ${node.pid}`,
    node.user,
    node.started ? time(node.started) : "start not recorded",
  ];
  return element(
    "li",
    {},
    element(
      "div",
      node.focus ? { className: "node focus", "aria-current": "true" } : { className: "node" },
      element("span", { className: "name" }, node.name ?? "unknown"),
      " ",
      element("span", { className: "meta" }, about.filter(Boolean).join(" · ")),
      node.cmdline ? element("code", {}, node.cmdline) : null,
    ),
    node.children.length ? element("ul", {}, ...node.children.map(treeNode)) : null,
  );
}

// Hosts page

/** What the alerts page needs besides the list itself. */
async function loadOverview() {
  [state.hosts, state.recent] = await Promise.all([
    request("/hosts"),
    request("/alerts-by-severity?hours=24"),
  ]);
  const options = state.hosts.map((host) => element("option", { value: host.host_id }, host.host_id));
  $("host-filter").replaceChildren(element("option", { value: "" }, "All hosts"), ...options);
  $("host-filter").value = state.host;
  showSummary();
}

async function loadHosts() {
  const hosts = await request("/hosts");
  const counts = await Promise.all(
    hosts.map((host) => request(`/alerts-by-severity?${query({ host_id: host.host_id })}`)),
  );
  $("host-table").hidden = hosts.length === 0;
  $("no-hosts").hidden = hosts.length > 0;
  $("host-rows").replaceChildren(...hosts.map((host, index) => hostRow(host, counts[index])));
}

const INTEGRITY = {
  verified: ["Verified", "on", "The agent's code is the same as the server's copy."],
  differs: ["Differs", "bad", "The agent's code is not a version this server knows. It may have been changed."],
  unknown: ["Not reported", "neutral", "The agent has not reported a fingerprint of its code."],
};

function hostRow(host, counts) {
  const title = `Show its alerts. Enrolled ${time(host.enrolled_at)}.`;
  const name = element("a", { href: "#/alerts", title }, host.host_id);
  name.addEventListener("click", () => {
    state.host = host.host_id;
    state.severity = "";
    attempt(loadAlerts);
  });
  const status = host.online ? "Online" : "Offline";
  const mode = { enabled: "Enabled", dry_run: "Dry run" }[host.response_mode] ?? "Not reported";
  const network =
    host.isolated === true
      ? element("span", { className: "status bad" }, "Isolated")
      : element("span", { className: "status on" }, "Connected");
  const [check, tone, explanation] = INTEGRITY[host.integrity] ?? INTEGRITY.unknown;
  const baseline = host.baseline_trained_at
    ? element(
        "span",
        { title: `Trained ${time(host.baseline_trained_at)}` },
        `${plural(host.baseline_minutes, "minute")}`,
      )
    : element("span", { className: "zero" }, "Not trained");
  return element(
    "tr",
    {},
    element("td", {}, element("span", { className: host.online ? "status on" : "status" }, status)),
    element("td", {}, name),
    ...SEVERITIES.map((severity) => {
      const count = counts[severity] ?? 0;
      return element("td", { className: count ? "number" : "number zero" }, count.toLocaleString());
    }),
    element("td", {}, mode),
    element("td", {}, host.isolated === null ? element("span", { className: "zero" }, "Unknown") : network),
    element(
      "td",
      { title: explanation },
      element("span", { className: `status ${tone}` }, check),
      element("span", { className: "result" }, `Version ${host.agent_version}`),
    ),
    element("td", {}, baseline),
    element("td", { title: time(host.last_seen) }, ago(host.last_seen)),
    element("td", {}, hostActions(host)),
  );
}

function hostActions(host) {
  const button = (label, question, task) => {
    const item = element("button", { type: "button", className: "small" }, label);
    item.addEventListener("click", () => {
      if (confirm(question)) act(async () => {
        await task();
        await loadHosts();
      });
    });
    return item;
  };
  const isolation = host.isolated
    ? button("Release", `Release ${host.host_id} from isolation?`, () =>
        send("/actions", { action: "release_host", host_id: host.host_id }),
      )
    : button(
        "Isolate",
        `Cut ${host.host_id} off from every address except this server?` +
          (host.response_mode === "enabled" ? "" : "\n\nThe host is in dry run, so nothing will change."),
        () => send("/actions", { action: "isolate_host", host_id: host.host_id }),
      );
  return element(
    "div",
    { className: "actions tight" },
    button(
      host.baseline_trained_at ? "Retrain" : "Train baseline",
      `Train the anomaly model of ${host.host_id} on its last 24 hours?\n\nEverything it did in that time will count as normal.`,
      () => send(`/hosts/${encodeURIComponent(host.host_id)}/baseline?hours=24`),
    ),
    isolation,
    button("New key", `Give ${host.host_id} a new signing key the next time it reports?`, () =>
      send("/actions", { action: "rotate_key", host_id: host.host_id }),
    ),
  );
}

// ATT&CK page

const HEAT = [
  ["None", (count) => count === 0],
  ["1 to 4", (count) => count < 5],
  ["5 to 19", (count) => count < 20],
  ["20 or more", () => true],
];

async function loadTechniques() {
  const { tactics, techniques } = await request("/techniques");
  $("legend").replaceChildren(
    ...HEAT.map(([label], step) =>
      element("li", {}, element("i", { className: `heat-${step}` }), label),
    ),
  );
  const columns = tactics
    .map((tactic) => [tactic, techniques.filter((technique) => technique.tactic === tactic)])
    .filter(([, items]) => items.length);
  $("heatmap").replaceChildren(
    ...columns.map(([tactic, items]) =>
      element(
        "section",
        {},
        element("h2", {}, tactic),
        element("ul", {}, ...items.map(techniqueCell)),
      ),
    ),
  );
}

function techniqueCell(technique) {
  const step = HEAT.findIndex(([, matches]) => matches(technique.alerts));
  const rules = technique.rules.map((id) => `${id}: ${state.rules.get(id)?.title ?? ""}`);
  return element(
    "li",
    { className: `technique heat-${step}`, title: rules.join("\n") },
    element("span", {}, technique.name),
    element(
      "span",
      { className: "number", title: plural(technique.alerts, "alert") },
      technique.alerts.toLocaleString(),
    ),
    element("span", { className: "small" }, `${technique.id} · ${technique.rules.join(", ")}`),
  );
}

// Response page

const EVIDENCE_KINDS = { flagged: "Flagged", quarantined: "Quarantined", restored: "Restored" };

async function loadResponse() {
  const [commands, evidence, chain] = await Promise.all([
    request(`/actions?${query({ limit: PAGE_SIZE })}`),
    request(`/evidence?${query({ limit: PAGE_SIZE })}`),
    request("/evidence/verify"),
  ]);
  $("action-table").hidden = commands.length === 0;
  $("no-actions").hidden = commands.length > 0;
  $("action-rows").replaceChildren(...commands.map(actionRow));
  $("evidence-table").hidden = evidence.length === 0;
  $("no-evidence").hidden = evidence.length > 0;
  $("evidence-rows").replaceChildren(...evidence.map(evidenceRow));
  $("chain").replaceChildren(
    chain.valid
      ? element("span", { className: "status on" }, `Chain intact, ${plural(chain.entries, "entry", "entries")}`)
      : element("span", { className: "status bad" }, `Chain broken at entry ${chain.first_bad_id}`),
    chain.head ? element("span", { className: "hint" }, ` · Latest hash `, element("code", {}, chain.head)) : null,
  );
}

function actionRow(command) {
  const alert = command.alert_id
    ? element("a", { href: `#/alerts/${command.alert_id}` }, `Alert ${command.alert_id}`)
    : "None";
  return element(
    "tr",
    {},
    element(
      "td",
      {},
      element("span", { className: "time" }, time(command.created_at)),
      element("span", { className: "result" }, `By ${command.requested_by}`),
    ),
    element("td", {}, command.host_id),
    element(
      "td",
      { className: "wrap" },
      ACTION_NAMES[command.action] ?? command.action,
      element("span", { className: "result" }, target(command)),
    ),
    element(
      "td",
      { className: "wrap" },
      statusMark(command),
      command.detail ? element("span", { className: "result" }, command.detail) : null,
    ),
    element("td", {}, alert),
  );
}

function evidenceRow(entry) {
  return element(
    "tr",
    {},
    element("td", { className: "time" }, time(entry.recorded_at)),
    element("td", {}, entry.host_id),
    element("td", {}, EVIDENCE_KINDS[entry.kind] ?? entry.kind),
    element("td", { className: "wrap" }, entry.path, element("span", { className: "result" }, entry.note)),
    element(
      "td",
      {},
      entry.sha256 ? element("code", { className: "hash" }, entry.sha256) : element("span", { className: "zero" }, "Not hashed"),
    ),
  );
}

// Pages

const pages = {
  alerts: loadOverview,
  hosts: loadHosts,
  response: loadResponse,
  techniques: loadTechniques,
};

async function route() {
  const [, name, id] = location.hash.split("/");
  const page = name in pages ? name : "alerts";
  if (page !== state.page) {
    state.page = page;
    for (const other of Object.keys(pages)) {
      $(`page-${other}`).hidden = other !== page;
      const link = document.querySelector(`[data-page="${other}"]`);
      if (other === page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    await pages[page]();
  }
  if (page === "alerts") await showDetail(/^\d+$/.test(id ?? "") ? Number(id) : null);
}

window.addEventListener("hashchange", () => attempt(route));

setInterval(() => {
  if ($("app").hidden || document.hidden) return;
  attempt(() => pages[state.page]());
}, REFRESH_MS);

// Light and dark

const isDark = () =>
  (document.documentElement.dataset.theme ??
    (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark";

const showTheme = () =>
  $("theme").replaceChildren(
    icon(isDark() ? "sun" : "moon"),
    element("span", {}, isDark() ? "Light theme" : "Dark theme"),
  );

$("theme").addEventListener("click", () => {
  const theme = isDark() ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("theme", theme);
  showTheme();
});

showTheme();
attempt(showApp);
