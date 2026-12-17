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
const plural = (count, word) => `${count.toLocaleString()} ${word}${count === 1 ? "" : "s"}`;
const sum = (counts) => SEVERITIES.reduce((total, name) => total + (counts[name] ?? 0), 0);

// Talking to the server

class LoggedOut extends Error {}

async function request(path, options = {}) {
  const response = await fetch(path, options);
  if (response.status === 401) throw new LoggedOut();
  if (!response.ok) throw new Error(`The server answered ${response.status}`);
  return response.status === 204 ? null : response.json();
}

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

// Login

function showLogin() {
  live.stop();
  // Leave nothing behind in the page for the next person.
  state.rows.clear();
  state.selected = null;
  state.page = "";
  for (const id of ["alert-rows", "host-rows", "detail", "heatmap", "summary"]) $(id).replaceChildren();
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
  if (minutes < 1) return "Less than a minute ago";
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

  const { event } = alert;
  const section = (title, ...content) => [element("h3", {}, title), ...content];

  $("detail").scrollTop = 0;
  $("detail").replaceChildren(
    element(
      "div",
      { className: "row" },
      severityLabel(alert.severity),
      element("a", { href: "#/alerts" }, "Close"),
    ),
    element("h2", {}, alert.title),
    rule ? element("p", { className: "hint" }, rule.description) : "",
    element("code", { className: "command about" }, subject(event)),
    ...section(
      "Overview",
      factsList([
        ["Host", alert.host_id],
        ["Time", time(event.timestamp)],
        ["Rule", alert.rule_id],
        ["ATT&CK", alert.techniques.join(", ")],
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
      element("ol", {}, ...RESPONSE[event.event_type].map((step) => element("li", {}, step))),
    ),
    ...(rule ? section("Known false positives", element("p", {}, rule.false_positives)) : []),
    ...section(
      "Event data",
      factsList(
        Object.entries(event.data).map(([name, value]) => [FIELD_NAMES[name] ?? name, value ?? "Unknown"]),
      ),
    ),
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

function hostRow(host, counts) {
  const name = element("a", { href: "#/alerts", title: "Show its alerts" }, host.host_id);
  name.addEventListener("click", () => {
    state.host = host.host_id;
    state.severity = "";
    attempt(loadAlerts);
  });
  const status = host.online ? "Online" : "Offline";
  return element(
    "tr",
    {},
    element("td", {}, element("span", { className: host.online ? "status on" : "status" }, status)),
    element("td", {}, name),
    ...SEVERITIES.map((severity) => {
      const count = counts[severity] ?? 0;
      return element("td", { className: count ? "number" : "number zero" }, count.toLocaleString());
    }),
    element("td", { title: time(host.last_seen) }, ago(host.last_seen)),
    element("td", {}, time(host.enrolled_at)),
    element("td", {}, host.agent_version),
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

// Pages

const pages = { alerts: loadOverview, hosts: loadHosts, techniques: loadTechniques };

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
