// The SentinelLite dashboard.
//
// File names and command lines come from the monitored computers, so an attacker can choose
// them. They are only ever added to the page as text, through element() below, and never as
// HTML. tests/test_dashboard.py checks that.

const SEVERITIES = ["critical", "high", "medium", "low"];
const SEVERITY_HINTS = {
  "": "Show everything",
  critical: "Act now",
  high: "Check soon",
  medium: "Worth a look",
  low: "For information",
};
const PAGE_SIZE = 100;
const MAX_ROWS = 1000;
const REFRESH_MS = 15_000;

const $ = (id) => document.getElementById(id);

const state = {
  severity: "", // "" means all
  host: "",
  selected: null, // id of the open alert
  rows: new Map(), // alert id -> list item
  counts: {},
  recent: {}, // alerts of the last 24 hours, for the banner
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
  for (const id of ["alert-rows", "host-rows", "detail", "heatmap", "banner"]) $(id).replaceChildren();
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
  showBanner();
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

/** "5 min ago", with the exact time when pointing at it. Kept up to date by updateTimes(). */
const ago = (text) =>
  element("time", { datetime: text, title: time(text), "data-ago": "" }, sinceThen(text));

function sinceThen(text) {
  const minutes = Math.floor((Date.now() - new Date(text)) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 24 * 60) return `${Math.floor(minutes / 60)} h ago`;
  return time(text);
}

function updateTimes() {
  for (const node of document.querySelectorAll("[data-ago]")) {
    node.textContent = sinceThen(node.getAttribute("datetime"));
  }
}

const badge = (tone, text) => element("span", { className: `badge ${tone}` }, text);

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
  const link = element(
    "a",
    { href: `#/alerts/${alert.id}`, className: alert.severity },
    element("span", { className: "tile" }, icon(alert.event.event_type)),
    element(
      "span",
      { className: "body" },
      element("span", { className: "title" }, alert.title),
      element("span", { className: "subject" }, about.slice(0, 300)),
      element("span", { className: "meta" }, `${alert.host_id} · `, ago(alert.event.timestamp)),
    ),
    badge(alert.severity, capital(alert.severity)),
  );
  if (alert.id === state.selected) link.setAttribute("aria-current", "true");
  const row = element("li", {}, link);
  state.rows.set(alert.id, row);
  return row;
}

/** The most important thing to know, in plain words. */
function showBanner() {
  const online = state.hosts.filter((host) => host.online).length;
  const { critical = 0, high = 0 } = state.recent;
  const minor = sum(state.recent) - critical - high;
  const watching = online ? `Watching ${plural(online, "computer")}.` : "No computer is reporting now.";
  let tone, picture, title, text;
  if (critical) {
    [tone, picture] = ["critical", "alert"];
    title = `${plural(critical, "critical alert")} in the last 24 hours`;
    text = `Look at ${critical === 1 ? "this one" : "these"} first. ${watching}`;
  } else if (high) {
    [tone, picture] = ["high", "alert"];
    title = `${plural(high, "high alert")} in the last 24 hours`;
    text = `Worth checking soon. ${watching}`;
  } else if (!online) {
    // Silence means nothing if nobody is watching, so never call this quiet.
    [tone, picture] = ["medium", "computer"];
    title = "No computer is reporting";
    text = "Start an agent. Until then, SentinelLite cannot see anything.";
  } else if (minor) {
    [tone, picture] = ["low", "shield"];
    title = "Nothing urgent";
    text = `${plural(minor, "smaller alert")} in the last 24 hours. ${watching}`;
  } else {
    [tone, picture] = ["calm", "shield"];
    title = "All quiet";
    text = `No alerts in the last 24 hours. ${watching}`;
  }
  $("banner").className = `banner ${tone}`;
  $("banner").replaceChildren(
    element("span", { className: "tile" }, icon(picture)),
    element("div", {}, element("strong", {}, title), text),
  );
}

function showSeverities() {
  const card = (value, label, count) => {
    const button = element(
      "button",
      {
        type: "button",
        className: value || "all",
        "aria-pressed": String(state.severity === value),
      },
      element("span", { className: "label" }, label),
      element("span", { className: "number" }, count.toLocaleString()),
      element("span", { className: "small" }, SEVERITY_HINTS[value]),
    );
    button.addEventListener("click", () => {
      state.severity = value;
      location.hash = "#/alerts"; // show the list, also on a small screen
      attempt(loadAlerts);
    });
    return button;
  };
  // Keep the keyboard focus on the same button when the counts change.
  const focused = [...$("severities").children].indexOf(document.activeElement);
  $("severities").replaceChildren(
    card("", "All alerts", sum(state.counts)),
    ...SEVERITIES.map((name) => card(name, capital(name), state.counts[name] ?? 0)),
  );
  if (focused >= 0) $("severities").children[focused].focus();
  $("list-title").textContent = state.severity
    ? `${capital(state.severity)} alerts`
    : "Latest alerts";
}

function showEmpty(id, tone, picture, title, text) {
  $(id).replaceChildren(
    element("span", { className: `tile ${tone}` }, icon(picture)),
    element("strong", {}, title),
    text,
  );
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
  if (severity || host) {
    showEmpty("no-alerts", "low", "bell", "Nothing here", "No alerts match your choice above.");
  } else {
    showEmpty("no-alerts", "calm", "shield", "No alerts yet", "New ones appear here by themselves.");
  }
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
  state.rows.get(state.selected)?.firstChild.removeAttribute("aria-current");
  state.selected = id;
  state.rows.get(id)?.firstChild.setAttribute("aria-current", "true");
  $("detail").hidden = id === null;
  $("alerts-layout").classList.toggle("open", id !== null);
}

function showMessage(text) {
  $("detail").className = "detail";
  $("detail").replaceChildren(
    element(
      "div",
      { className: "content" },
      element("p", {}, text),
      element("a", { href: "#/alerts" }, "Back to the list"),
    ),
  );
}

// Advice for somebody who is not a security expert, by kind of event
const NEXT_STEPS = {
  process: [
    "Look at the process tree below. Do you know the program that started this?",
    "Ask whoever uses the computer whether they did it.",
    "If nobody can explain it, disconnect the computer from the network, but leave it switched on so that it can be examined.",
  ],
  file: [
    "Do not open the file.",
    "Think about whether you downloaded, installed or changed something at that time.",
    "If not, scan the file with your antivirus.",
  ],
  persistence: [
    "Look at what will be started, shown above.",
    "Think about whether you installed or updated a program at that time.",
    "If you do not know it, check the other alerts from the same time and scan the computer with your antivirus.",
  ],
  network: [
    "Look at the process tree below. Do you know the program that opened the connection?",
    "Check whether you know the address.",
    "If nobody can explain it, disconnect the computer from the network, but leave it switched on so that it can be examined.",
  ],
};

const FIELD_NAMES = {
  pid: "Process ID",
  ppid: "Parent process ID",
  name: "Program",
  exe_path: "Program file",
  cmdline: "Command",
  user: "User",
  sha256: "SHA-256",
  parent_name: "Started by",
  path: "File",
  action: "Change",
  size: "Size in bytes",
  process_name: "Program",
  mechanism: "Kind",
  location: "Place",
  value: "Runs",
  local_addr: "Own address",
  remote_addr: "Other address",
  remote_port: "Other port",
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
  const about = subject(event);
  const facts = [
    ["Rule", alert.rule_id],
    ["ATT&CK", alert.techniques.join(", ")],
    ...Object.entries(event.data).map(([name, value]) => [FIELD_NAMES[name] ?? name, value ?? "unknown"]),
  ];

  $("detail").className = `detail ${alert.severity}`;
  $("detail").scrollTop = 0;
  $("detail").replaceChildren(
    element(
      "div",
      { className: "top" },
      element(
        "div",
        { className: "row" },
        badge(alert.severity, `${capital(alert.severity)}: ${SEVERITY_HINTS[alert.severity].toLowerCase()}`),
        element("a", { href: "#/alerts" }, "Close"),
      ),
      element("h2", {}, alert.title),
      element("p", {}, `${alert.host_id} · ${time(event.timestamp)}`),
    ),
    element(
      "div",
      { className: "content" },
      element("h3", {}, "What happened"),
      rule ? element("p", {}, rule.description) : null,
      element("p", { className: "about" }, element("code", {}, about)),
      event.event_type === "persistence" && event.data.value
        ? element("p", { className: "about" }, "This will start: ", element("code", {}, event.data.value))
        : null,
      element("h3", {}, "What to do"),
      element("ol", {}, ...NEXT_STEPS[event.event_type].map((step) => element("li", {}, step))),
      rule ? element("h3", {}, "When this is harmless") : null,
      rule ? element("p", {}, rule.false_positives) : null,
      element("h3", {}, "Process tree"),
      tree
        ? element("ul", { className: "tree" }, treeNode(tree))
        : element(
            "p",
            { className: "hint" },
            "Windows does not say which program made this change, so there is no tree to show.",
          ),
      element("details", {}, element("summary", {}, "Technical details"), factsList(facts)),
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
    node.started ? `Started ${time(node.started)}` : "Not seen starting",
    node.user,
    `process ID ${node.pid}`,
  ];
  return element(
    "li",
    {},
    element(
      "div",
      { className: node.focus ? "node focus" : "node" },
      element("span", { className: "name" }, node.name ?? "unknown"),
      node.focus ? element("span", { className: "badge" }, "This alert") : null,
      element("span", { className: "meta" }, about.filter(Boolean).join(" · ")),
      node.cmdline ? element("code", {}, node.cmdline) : null,
    ),
    node.children.length ? element("ul", {}, ...node.children.map(treeNode)) : null,
  );
}

// Computers page

/** What the alerts page needs besides the list itself. */
async function loadOverview() {
  [state.hosts, state.recent] = await Promise.all([
    request("/hosts"),
    request("/alerts-by-severity?hours=24"),
  ]);
  const options = state.hosts.map((host) => element("option", { value: host.host_id }, host.host_id));
  $("host-filter").replaceChildren(element("option", { value: "" }, "All"), ...options);
  $("host-filter").value = state.host;
  showBanner();
}

async function loadHosts() {
  const hosts = await request("/hosts");
  const counts = await Promise.all(
    hosts.map((host) => request(`/alerts-by-severity?${query({ host_id: host.host_id })}`)),
  );
  $("no-hosts").hidden = hosts.length > 0;
  showEmpty(
    "no-hosts",
    "low",
    "computer",
    "No computers yet",
    "Start an agent with server_url set to this server, and it appears here.",
  );
  $("host-rows").replaceChildren(...hosts.map((host, index) => hostCard(host, counts[index])));
}

function hostCard(host, counts) {
  const found = SEVERITIES.filter((name) => counts[name]);
  const show = element("a", { href: "#/alerts" }, "Show its alerts");
  show.addEventListener("click", () => {
    state.host = host.host_id;
    state.severity = "";
    attempt(loadAlerts);
  });
  return element(
    "li",
    {},
    element(
      "div",
      { className: "top" },
      element("span", { className: `tile ${host.online ? "calm" : "medium"}` }, icon("computer")),
      element("h2", {}, host.host_id),
      badge(host.online ? "calm" : "medium", host.online ? "Online" : "Offline"),
    ),
    element(
      "dl",
      {},
      element("dt", {}, "Last seen"),
      element("dd", {}, ago(host.last_seen)),
      element("dt", {}, "Added"),
      element("dd", {}, time(host.enrolled_at)),
      element("dt", {}, "Agent version"),
      element("dd", {}, host.agent_version),
    ),
    element(
      "div",
      { className: "badges" },
      ...(found.length
        ? found.map((name) => badge(name, `${counts[name].toLocaleString()} ${name}`))
        : [badge("calm", "No alerts")]),
    ),
    found.length ? show : null,
  );
}

// Coverage page

const TACTIC_HINTS = {
  Execution: "Running the attacker's code",
  Persistence: "Coming back after a restart",
  "Defense Evasion": "Hiding from you and your antivirus",
  "Command and Control": "Talking to the attacker's computers",
  Impact: "Destroying or locking your files",
};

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
        element("p", {}, TACTIC_HINTS[tactic] ?? ""),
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
  updateTimes();
  attempt(() => pages[state.page]());
}, REFRESH_MS);

// Light and dark

const isDark = () =>
  (document.documentElement.dataset.theme ??
    (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark";

const showTheme = () => $("theme").replaceChildren(icon(isDark() ? "sun" : "moon"));

$("theme").addEventListener("click", () => {
  const theme = isDark() ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("theme", theme);
  showTheme();
});

showTheme();
attempt(showApp);
