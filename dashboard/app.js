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
  for (const id of ["alert-rows", "host-rows", "detail", "heatmap"]) $(id).replaceChildren();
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
  if (!state.host || state.host === alert.host_id) {
    state.counts[alert.severity] = (state.counts[alert.severity] ?? 0) + 1;
    showSeverities();
    if (!state.severity || state.severity === alert.severity) {
      const row = alertRow(alert);
      row.classList.add("new");
      $("alert-rows").prepend(row);
      $("no-alerts").hidden = true;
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

const severityLabel = (severity) =>
  element("span", { className: `severity ${severity}` }, severity[0].toUpperCase() + severity.slice(1));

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
  const about = subject(alert.event);
  const row = element(
    "tr",
    { "aria-selected": String(alert.id === state.selected) },
    element("td", { className: "time" }, time(alert.event.timestamp)),
    element("td", {}, severityLabel(alert.severity)),
    element(
      "td",
      {},
      element("a", { href: `#/alerts/${alert.id}` }, alert.title),
      element("span", { className: "subject" }, about.length > 160 ? `${about.slice(0, 160)}…` : about),
    ),
    element("td", {}, alert.host_id),
  );
  state.rows.set(alert.id, row);
  return row;
}

function showSeverities() {
  const total = SEVERITIES.reduce((sum, name) => sum + (state.counts[name] ?? 0), 0);
  const chip = (value, label, count) => {
    const button = element(
      "button",
      { type: "button", "aria-pressed": String(state.severity === value) },
      label,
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
    chip("", "All", total),
    ...SEVERITIES.map((name) => chip(name, severityLabel(name), state.counts[name] ?? 0)),
  );
  if (focused >= 0) $("severities").children[focused].focus();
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
  $("no-alerts").hidden = alerts.length > 0;
  $("no-alerts").textContent =
    severity || host ? "No alerts match these filters." : "No alerts yet. New ones appear here by themselves.";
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
  state.rows.get(state.selected)?.setAttribute("aria-selected", "false");
  state.selected = id;
  state.rows.get(id)?.setAttribute("aria-selected", "true");
  $("detail").hidden = id === null;
  $("alerts-layout").classList.toggle("open", id !== null);
}

async function showDetail(id) {
  select(id);
  if (id === null) return;
  $("detail").replaceChildren(element("p", { className: "hint" }, "Loading…"));
  let alert, tree;
  try {
    [alert, { tree }] = await Promise.all([
      request(`/alerts/${id}`),
      request(`/alerts/${id}/tree`),
    ]);
  } catch (error) {
    if (state.selected === id) {
      $("detail").replaceChildren(element("p", { className: "hint" }, "Could not load this alert."));
    }
    throw error;
  }
  if (state.selected !== id) return; // another alert was opened meanwhile
  const rule = state.rules.get(alert.rule_id);

  const facts = [
    ["Host", alert.host_id],
    ["Time", time(alert.event.timestamp)],
    ["Rule", alert.rule_id],
    ["ATT&CK", alert.techniques.join(", ")],
  ];
  const data = Object.entries(alert.event.data).map(([name, value]) => [name, value ?? "unknown"]);
  const close = element("a", { href: "#/alerts", className: "close" }, "Close");

  $("detail").replaceChildren(
    close,
    element("h2", {}, alert.title),
    element("p", {}, severityLabel(alert.severity)),
    ...(rule
      ? [
          element("p", {}, rule.description),
          element("p", { className: "hint" }, `Possible false alarm: ${rule.false_positives}`),
        ]
      : []),
    factsList(facts),
    element("h3", {}, "Process tree"),
    tree
      ? element("ul", { className: "tree" }, treeNode(tree))
      : element(
          "p",
          { className: "hint" },
          "Windows does not say which process made this change, so there is no tree to show.",
        ),
    element("h3", {}, `Event details (${alert.event.event_type})`),
    factsList(data),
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
    `pid ${node.pid}`,
    node.user,
    node.started ? `started ${time(node.started)}` : "details unknown, not seen starting",
  ];
  return element(
    "li",
    {},
    element(
      "div",
      { className: node.focus ? "node focus" : "node" },
      element("span", { className: "name" }, node.name ?? "unknown"),
      " ",
      element("span", { className: "meta" }, about.filter(Boolean).join(" · ")),
      node.focus ? element("span", { className: "meta" }, " · this alert") : null,
      node.cmdline ? element("code", {}, node.cmdline) : null,
    ),
    node.children.length ? element("ul", {}, ...node.children.map(treeNode)) : null,
  );
}

// Hosts page

function ago(text) {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(text)) / 1000));
  if (seconds < 60) return "less than a minute ago";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  return time(text);
}

async function loadHosts() {
  const hosts = await request("/hosts");
  const options = hosts.map((host) => element("option", { value: host.host_id }, host.host_id));
  $("host-filter").replaceChildren(element("option", { value: "" }, "All hosts"), ...options);
  $("host-filter").value = state.host;

  $("no-hosts").hidden = hosts.length > 0;
  $("host-rows").replaceChildren(
    ...hosts.map((host) =>
      element(
        "tr",
        {},
        element(
          "td",
          {},
          element(
            "span",
            { className: host.online ? "status online" : "status" },
            host.online ? "Online" : "Offline",
          ),
        ),
        element("td", {}, host.host_id),
        element("td", { title: time(host.last_seen) }, ago(host.last_seen)),
        element("td", {}, host.agent_version),
        element("td", { className: "time" }, time(host.enrolled_at)),
      ),
    ),
  );
}

// Techniques page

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
      element("section", {}, element("h2", {}, tactic), element("ul", {}, ...items.map(techniqueCell))),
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
      { className: "count", "aria-label": `${technique.alerts} alerts` },
      technique.alerts.toLocaleString(),
    ),
    element("span", { className: "small" }, `${technique.id} · ${technique.rules.join(", ")}`),
  );
}

// Pages

const pages = { alerts: loadHosts, hosts: loadHosts, techniques: loadTechniques };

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
  if (!$("app").hidden && !document.hidden) attempt(() => pages[state.page]());
}, REFRESH_MS);

attempt(showApp);
