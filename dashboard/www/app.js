// ============================================================
// Kitsune dashboard — app.js
// Plain vanilla JS, no frameworks/build step — this file is just
// loaded directly by index.html via <script src="/app.js">.
//
// Everything talks to server.py's JSON API with fetch(). Each
// section below corresponds to one tab in the UI.
// ============================================================

// ---- Tab switching ----
// Every button with class "tab-btn" has a data-tab attribute matching
// the id of the <section> it should reveal. We hide all panels, show
// the one that matches, and update which button looks "active".
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => showTab(btn.dataset.tab));
});

function showTab(name) {
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  document.getElementById(name).classList.add("active");
  document.querySelector(`.tab-btn[data-tab="${name}"]`).classList.add("active");
  // Immediately fill the tab you just opened, instead of waiting up to
  // a full polling interval for its first refresh. refreshTabNow() is
  // defined further down with the polling setup; it's hoisted, so it's
  // callable here even though it appears later in the file.
  refreshTabNow(name);
}

// Called by clicking a stat card on the Status tab (see index.html's
// stats-row). Switches to whichever tab actually holds that stat's
// list, then scrolls the matching element into view -- so "APs seen
// today: 24" is a link to the 24 APs, not just a number sitting there.
// scrollIntoView's "smooth" behavior is just a nice-to-have animation;
// every browser that runs this dashboard supports it.
function goToStat(tab, anchorId) {
  showTab(tab);
  const el = document.getElementById(anchorId);
  if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Small helper so every fetch() call below doesn't repeat the same
// boilerplate. method defaults to GET; pass a body object for POSTs.
async function api(path, method = "GET", body = null) {
  const opts = { method };
  if (body) {
    opts.headers = { "Content-Type": "application/json" };
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  return res.json();
}

// Generic "Clear entries" action, shared by every section's clear
// button and the Status-tab global buttons. Clears are destructive, so
// we always confirm first. `label` is what shows in the prompt; after
// clearing we repaint the active tab so the now-empty section updates.
async function clearData(target, label) {
  if (!confirm(`Clear ${label}?\n\nThis permanently deletes that data on the box and can't be undone.`)) return;
  const res = await api("/api/clear", "POST", { target });
  if (res && res.ok === false) {
    alert("Couldn't clear: " + (res.message || "unknown error"));
    return;
  }
  const active = document.querySelector(".tab-panel.active");
  if (active) refreshTabNow(active.id);
}

// The Traffic-analysis result tables hold a one-shot capture that lives
// only in the page (nothing is stored server-side), so clearing them is
// purely a client-side wipe -- no /api/clear call needed.
function clearTrafficAnalysis() {
  document.getElementById("traffic-state").textContent = "";
  for (const sel of ["#traffic-proto-table tbody", "#traffic-talkers-table tbody",
                     "#traffic-discovery-table tbody"]) {
    document.querySelector(sel).innerHTML = "";
  }
}

// Copies a plain-text string to the clipboard, with visual feedback
// on whichever button triggered it (briefly shows "Copied!"). Tries
// the modern navigator.clipboard API first, but that API is only
// allowed by the browser on a "secure context" (https:// or
// localhost) -- this dashboard is usually plain http:// on your LAN,
// so that API can silently be unavailable. The execCommand fallback
// is older and officially deprecated, but it still works over plain
// http:// in every browser that matters here, so it's the right
// backup for exactly this situation rather than a nice-to-have.
function copyText(text, btnEl) {
  function showCopied() {
    if (!btnEl) return;
    const original = btnEl.textContent;
    btnEl.textContent = "Copied!";
    setTimeout(() => { btnEl.textContent = original; }, 1200);
  }

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(showCopied).catch(() => fallbackCopy(text, showCopied));
  } else {
    fallbackCopy(text, showCopied);
  }
}

function fallbackCopy(text, onDone) {
  // The old-school way: stuff the text into an off-screen textarea,
  // select it, and ask the browser to copy the current selection.
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px"; // off-screen, never visible
  document.body.appendChild(textarea);
  textarea.select();
  try {
    document.execCommand("copy");
    onDone();
  } catch (e) {
    alert("Couldn't copy automatically -- here's the text:\n\n" + text);
  }
  document.body.removeChild(textarea);
}

// ============================================================
// STATUS TAB
// ============================================================
async function refreshStatus() {
  const data = await api("/api/status");
  document.getElementById("status-interfaces").textContent = data.interfaces;
  document.getElementById("status-overlay").textContent = data.overlay_space;
  document.getElementById("status-data").textContent = data.data_space;
  document.getElementById("status-uptime").textContent = data.uptime;

  // Rebuild the jobs table from the {recon: {...}, capture: {...}, wps: {...}}
  // object the API gives us.
  const tbody = document.querySelector("#status-jobs tbody");
  tbody.innerHTML = "";
  for (const [name, job] of Object.entries(data.jobs)) {
    const row = document.createElement("tr");
    const stateClass = job.running ? "state-running" : "state-stopped";
    const stateText = job.running ? "running" : "stopped";
    row.innerHTML = `
      <td>${name}</td>
      <td class="${stateClass}">${stateText}</td>
      <td>${job.pid ?? "-"}</td>
      <td>${job.cmd ? job.cmd.join(" ") : "-"}</td>
    `;
    tbody.appendChild(row);
  }
}

async function rebootSystem() {
  if (!confirm("Reboot the router now? Any running jobs will be stopped.")) return;
  try {
    const data = await api("/api/system/reboot", "POST");
    alert(data.message);
  } catch (e) {
    alert("Reboot command sent (connection dropped as expected).");
  }
}

async function shutdownSystem() {
  if (!confirm("Shut down the router now? You'll need to power-cycle it to bring it back.")) return;
  try {
    const data = await api("/api/system/shutdown", "POST");
    alert(data.message);
  } catch (e) {
    alert("Shutdown command sent (connection dropped as expected).");
  }
}

async function enableMonitor() {
  const data = await api("/api/monitor/enable", "POST");
  alert(data.message);
  refreshStatus();
}

// "Today" + "right now" stats row -- GET /api/stats. See
// get_daily_stats() in server.py for where each number comes from.
async function refreshStats() {
  const data = await api("/api/stats");
  document.getElementById("stat-aps").textContent = data.aps_seen_today;
  document.getElementById("stat-ssids").textContent = data.ssids_seen_today;
  document.getElementById("stat-clients").textContent = data.clients_probed_today;
  document.getElementById("stat-captures").textContent = data.captures_today;
  document.getElementById("stat-captures-total").textContent = data.captures_total;
  document.getElementById("stat-connected").textContent = data.clients_connected_now;
  document.getElementById("stat-jobs-running").textContent = data.jobs_running_count;
}

// "Connected now" widget (Status tab) -- GET /api/radios/clients. One
// card per AP-mode radio (radio0/radio1 if not flipped to a WiFi
// uplink, plus mana0 if mana is running) -- see get_connected_clients()
// in server.py for exactly which radios can show up here.
async function pollConnectedClients() {
  const data = await api("/api/radios/clients");
  const wrap = document.getElementById("client-groups");

  // Total connected clients across all AP radios -> feeds the "new
  // client" sound alert (beeps when this count goes up).
  const total = (data.groups || []).reduce((n, g) => n + (g.clients ? g.clients.length : 0), 0);
  checkClientAlert(total);

  if (data.groups.length === 0) {
    wrap.innerHTML = `<p class="muted-note">No radios are currently broadcasting an AP (every radio is off or in STA role, and mana isn't running).</p>`;
    return;
  }

  wrap.innerHTML = "";
  for (const group of data.groups) {
    const card = document.createElement("div");
    card.className = "client-group";

    const ssidLabel = group.ssid || "(no SSID)";
    let rows = `<p class="muted-note">No clients connected.</p>`;
    if (group.clients.length > 0) {
      rows = group.clients.map((c) => `
        <div class="client-row">
          <span class="client-mac">${c.mac}</span>
          <span class="client-vendor">${c.vendor || "Unknown"}</span>
          <span class="client-signal">${c.signal_dbm ? c.signal_dbm + " dBm" : "-"}</span>
        </div>
      `).join("");
    }

    card.innerHTML = `
      <h4>${group.radio} -- ${ssidLabel} <span class="client-count">(${group.clients.length})</span></h4>
      ${rows}
    `;
    wrap.appendChild(card);
  }
}

// Session export -- POST builds the zip, then we just show a plain
// download link pointing at the filename it handed back. No JS file
// download magic needed -- GET /api/session/download already sends
// the right Content-Disposition header for the browser to save it.
async function exportSession() {
  const note = document.getElementById("export-note");
  note.textContent = "Building export...";
  const data = await api("/api/session/export", "POST");
  if (!data.ok) {
    note.textContent = "Export failed.";
    return;
  }
  const url = `/api/session/download?file=${encodeURIComponent(data.file)}`;
  note.innerHTML = `Ready (${data.size_kb} KB): <a href="${url}">${data.file}</a>`;
}

// ============================================================
// UPLINK TAB
// ============================================================
// NOTE: every function in this section was MISSING ENTIRELY until
// now -- index.html's buttons called setUplinkMode()/scanUplink()/
// connectUplink()/toggleRadioRole(), none of which existed anywhere
// in this file, so the whole tab was decorative (clicking anything
// on it just silently did nothing, no error even visible in the
// console since onclick on a nonexistent function fails quietly in
// a plain inline handler). Found while adding the Off role for
// radio0/radio1 and the Alfa's on/off switch -- building the rest of
// the tab's wiring at the same time since it's all one connected set
// of controls and leaving the other buttons dead while only fixing
// the new ones would be a strange half-measure.

// Tracks which radios the hardware can actually run. Filled by
// pollRadioRoles() from /api/radios/status, and read by loadApConfig()
// so it doesn't overwrite the "unavailable" note on a dead radio's row.
const radioAvailable = { radio0: true, radio1: true };

// Greys out (or re-enables) every control for one radio's role row and
// AP-config row, based on whether its hardware has any usable channel.
// A radio like the R8000's Broadcom radio1 -- whose channels are all
// driver-disabled -- can't do anything, so we disable its buttons and
// inputs rather than letting you click controls that silently fail.
function applyRadioAvailability(radio, available) {
  radioAvailable[radio] = available;

  // The role radio-buttons and the AP SSID/password inputs all have
  // predictable ids, so we can disable them directly.
  const controlIds = [
    `${radio}-role-off`, `${radio}-role-ap`, `${radio}-role-sta`,
    `${radio}-ap-ssid`, `${radio}-ap-password`,
  ];
  for (const id of controlIds) {
    const el = document.getElementById(id);
    if (el) el.disabled = !available;
  }

  // The AP-row Save button has no id of its own, so reach it through
  // the password input's table row.
  const apRow = document.getElementById(`${radio}-ap-password`)?.closest("tr");
  const saveBtn = apRow ? apRow.querySelector("button") : null;
  if (saveBtn) saveBtn.disabled = !available;

  // Dim both rows when unavailable, and say so in the "Currently" cell.
  const roleRow = document.getElementById(`${radio}-role-off`)?.closest("tr");
  const current = document.getElementById(`${radio}-ap-current`);
  if (roleRow) roleRow.style.opacity = available ? "" : "0.45";
  if (apRow) apRow.style.opacity = available ? "" : "0.45";
  if (!available && current) {
    current.textContent = "unavailable — no usable channels (driver can't bring this radio up)";
  }
}

// Reflects the CURRENT off/AP/STA role of radio0/radio1, and the
// Alfa's on/off state, by checking the matching radio button --
// called on page load and after every change so the UI never shows a
// stale selection. Also greys out any radio the hardware can't run.
async function pollRadioRoles() {
  const data = await api("/api/radios/status");
  for (const radio of ["radio0", "radio1"]) {
    const info = data[radio];
    // Treat a radio as available unless the server explicitly says it
    // isn't -- so a missing/old field never hides a working radio.
    const available = info ? info.available !== false : true;
    applyRadioAvailability(radio, available);

    // Only track the selected role for radios that can actually run;
    // a dead radio's buttons are disabled anyway.
    if (available) {
      const role = info ? info.role : null;
      const input = document.getElementById(`${radio}-role-${role}`);
      if (input) input.checked = true;
    }
  }
  const alfaRole = data.alfa ? data.alfa.role : null; // "on" or "off"
  const alfaInput = document.getElementById(`alfa-power-${alfaRole}`);
  if (alfaInput) alfaInput.checked = true;
}

// Called by clicking one of the Off/AP/STA radio buttons for
// radio0/radio1.
async function setRadioRole(radio, role) {
  const data = await api("/api/radios/role", "POST", { radio, role });
  document.getElementById("radio-roles-state").textContent = data.message;
  // A role change can change which AP groups show up in "Connected
  // now" on the Status tab (an AP that just went Off/STA drops out,
  // one that just became AP appears) -- refresh both.
  pollRadioRoles();
  pollConnectedClients();
}

// Called by clicking the Alfa's On/Off radio button.
async function setAlfaPower(turnOn) {
  const data = await api("/api/alfa/power", "POST", { on: turnOn });
  document.getElementById("alfa-power-state").textContent = data.message;
  // If the server refused this (a job's still using the Alfa), this
  // puts the radio button back to whatever's ACTUALLY true instead of
  // leaving the UI showing a click that didn't really take effect.
  pollRadioRoles();
}

// Loads each radio's CURRENT AP SSID into its input field, and shows
// whether it's open or password-protected -- but never the actual
// password (the server never sends it back out, see get_ap_config()'s
// docstring in server.py for why). Deliberately called only ONCE on
// page load, not on a repeating timer -- unlike the status polling
// above, nothing else on the router changes these values over time,
// and polling it every few seconds would risk overwriting an SSID
// you're still in the middle of typing.
async function loadApConfig() {
  const data = await api("/api/radios/ap_config");
  for (const radio of ["radio0", "radio1"]) {
    // Skip radios the hardware can't run -- pollRadioRoles() has already
    // put an "unavailable" note in their Currently cell, and we don't
    // want to overwrite it with an open/password-set state that can
    // never actually take effect.
    if (radioAvailable[radio] === false) continue;
    const cfg = data[radio];
    if (!cfg) continue;
    document.getElementById(`${radio}-ap-ssid`).value = cfg.ssid || "";
    document.getElementById(`${radio}-ap-current`).textContent = cfg.open ? "open" : "password set";
  }
}

// Called by a row's Save button in "AP SSID & password".
async function saveApConfig(radio) {
  const ssid = document.getElementById(`${radio}-ap-ssid`).value.trim();
  const password = document.getElementById(`${radio}-ap-password`).value;
  const data = await api("/api/radios/ap_config", "POST", { radio, ssid, password });
  document.getElementById("radio-ap-config-state").textContent = data.message;
  if (data.ok) {
    // Clear the password FIELD after a successful save -- there's no
    // reason for whatever was just typed in to keep sitting there in
    // plain text once it's been sent and saved.
    document.getElementById(`${radio}-ap-password`).value = "";
    loadApConfig(); // refreshes the "Currently open/password set" column
  }
}

// Fetch and display the "scan to join" WiFi QR for a radio's AP. The
// server returns the QR as an SVG string (the password is only inside
// the code, never as separate text). We inject the SVG as-is -- it
// contains only <rect> shapes with numeric coordinates, no user text,
// so there's nothing in it that could be interpreted as markup.
async function showJoinQr(radio) {
  const caption = document.getElementById("join-qr-caption");
  const box = document.getElementById("join-qr");
  caption.textContent = "Building QR...";
  box.innerHTML = "";
  const data = await api(`/api/ap/qr?radio=${encodeURIComponent(radio)}`);
  if (!data || !data.ok) {
    caption.textContent = (data && data.message) || "Couldn't build the QR.";
    return;
  }
  caption.textContent = data.open
    ? `Open network "${data.ssid}" -- scan to join (no password).`
    : `Network "${data.ssid}" -- scan to join (password is encoded in the code).`;
  box.innerHTML = data.svg;
}

// ============================================================
// Captive Portal tab -- switch which opennds splash page is live.
// ============================================================

// Load the available captive-portal splash options and render a card
// for each, marking the one that's currently live. Called when the
// Portal tab is opened, and again after an Apply so the badge moves.
async function loadPortals() {
  const data = await api("/api/portal/list");
  const listEl = document.getElementById("portal-list");
  const currentEl = document.getElementById("portal-current");
  const portals = data.portals || [];

  // Sync the master on/off switch to whether opennds is actually running.
  const powerBox = document.getElementById("portal-power");
  const portalOn = data.portal_on !== false;
  if (powerBox) powerBox.checked = portalOn;

  // A portal only counts as "live" (green Active badge, no Apply button)
  // when it's BOTH the configured one AND the captive portal is actually
  // powered on. With the master switch off, opennds isn't serving any
  // splash at all, so nothing should read as Active -- every card goes
  // back to showing an Apply button.
  const isLive = (p) => p.active && portalOn;

  // Nothing found -- the theme_*.sh scripts aren't on the box yet.
  if (portals.length === 0) {
    currentEl.textContent =
      "No portal scripts found in /usr/lib/opennds/. Copy the theme_*.sh files over first.";
    listEl.innerHTML = "";
    return;
  }

  // Summary line: which portal is live right now. If the portal is
  // switched off, say so plainly rather than naming a configured-but-
  // dormant portal.
  const active = portals.find(isLive);
  if (active) {
    currentEl.textContent = `Currently serving: ${active.name}`;
  } else if (!portalOn) {
    currentEl.textContent =
      "Captive portal is OFF -- clients pass straight through, no splash.";
  } else {
    currentEl.textContent = "No recognized portal is currently active.";
  }

  // Rebuild the card list from scratch each load. We use DOM methods
  // (createElement + textContent) rather than innerHTML string-building
  // so the portal name/description text can never be interpreted as
  // HTML -- defensive habit, even though these strings come from the
  // server's own fixed list.
  listEl.innerHTML = "";
  for (const p of portals) {
    const card = document.createElement("div");
    card.className = "portal-card" + (isLive(p) ? " portal-active" : "");

    const head = document.createElement("div");
    head.className = "portal-head";

    const name = document.createElement("span");
    name.className = "portal-name";
    name.textContent = p.name;
    head.appendChild(name);

    if (isLive(p)) {
      // The live one gets a badge instead of a button.
      const badge = document.createElement("span");
      badge.className = "portal-badge";
      badge.textContent = "Active";
      head.appendChild(badge);
    } else {
      // Everything else gets an Apply button that switches to it.
      const btn = document.createElement("button");
      btn.textContent = "Apply";
      btn.onclick = () => applyPortal(p.id);
      head.appendChild(btn);
    }

    const desc = document.createElement("div");
    desc.className = "portal-desc";
    desc.textContent = p.description;

    card.appendChild(head);
    card.appendChild(desc);
    listEl.appendChild(card);
  }
}

// Switch to the chosen portal, then refresh the list. opennds restarts
// server-side, so this takes a few seconds -- we show a "switching..."
// note in the meantime, then reload to move the Active badge.
async function applyPortal(id) {
  const currentEl = document.getElementById("portal-current");
  currentEl.textContent = "Switching portal (restarting opennds, ~5s)...";
  const res = await api("/api/portal/set", "POST", { portal: id });
  if (!res.ok) {
    currentEl.textContent = "Couldn't switch: " + (res.message || "unknown error");
    return;
  }
  await loadPortals();
}

// Master on/off for the whole captive portal (opennds). Off = no splash,
// clients pass straight through.
async function togglePortalPower() {
  const on = document.getElementById("portal-power").checked;
  const currentEl = document.getElementById("portal-current");
  currentEl.textContent = on ? "Starting captive portal..." : "Stopping captive portal...";
  const res = await api("/api/portal/power", "POST", { on });
  if (!res.ok) {
    currentEl.textContent = "Couldn't change portal power: " + (res.message || "unknown error");
    return;
  }
  await loadPortals();
}

// ============================================================
// Extras: session scoreboard, evil-twin watch, locate sparkline,
// and sound alerts on handshake / new client.
// ============================================================

// --- Scoreboard: fills the Handshakes + Uptime cards on Status, and
//     feeds the handshake sound-alert check. ---
async function refreshScoreboard() {
  const s = await api("/api/stats/session");
  document.getElementById("stat-handshakes").textContent = s.handshakes;
  document.getElementById("stat-uptime").textContent = formatUptime(s.uptime_secs);
  checkHandshakeAlert(s.handshakes);
}

// Seconds -> compact "2h 5m" / "3m 10s" / "45s".
function formatUptime(secs) {
  if (secs == null) return "-";
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const sec = secs % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}

// --- Evil-twin watch table (Recon tab). Hidden entirely when there's
//     nothing conflicting; one row per BSSID, grouped under each name. ---
async function pollEvilTwins() {
  const data = await api("/api/recon/eviltwins");
  const wrap = document.getElementById("eviltwin-wrap");
  const tbody = document.querySelector("#eviltwin-table tbody");
  const twins = data.twins || [];
  if (twins.length === 0) {
    wrap.style.display = "none";
    tbody.innerHTML = "";
    return;
  }
  wrap.style.display = "";
  tbody.innerHTML = "";
  for (const twin of twins) {
    twin.aps.forEach((ap, i) => {
      const tr = document.createElement("tr");
      tr.className = "eviltwin-row";
      // Show the name only on the first row of each group so the
      // repeated BSSIDs read as "all of these claim this one name".
      const cells = [i === 0 ? twin.essid : "", ap.bssid, ap.channel, ap.power, ap.vendor];
      for (const val of cells) {
        const td = document.createElement("td");
        td.textContent = val || "";
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    });
  }
}

// --- Locate signal sparkline: a rolling line of recent dBm readings so
//     you can see "getting warmer / colder" as you walk, not just the
//     single current number. pollLocateRssi() calls pushLocateSample(). ---
const locateSpark = [];
const LOCATE_SPARK_MAX = 60; // keep ~last 60 readings

function pushLocateSample(dbm) {
  locateSpark.push(dbm);
  if (locateSpark.length > LOCATE_SPARK_MAX) locateSpark.shift();
  drawLocateSparkline();
}

function drawLocateSparkline() {
  const c = document.getElementById("locate-spark");
  if (!c || !c.getContext) return;
  const ctx = c.getContext("2d");
  ctx.clearRect(0, 0, c.width, c.height);
  if (locateSpark.length < 2) return;
  // x spreads samples across the width; y maps dBm (floor..ceil, same
  // scale as the bar) to bottom..top.
  const xOf = (i) => (i / (LOCATE_SPARK_MAX - 1)) * c.width;
  const yOf = (dbm) => {
    const clamped = Math.max(LOCATE_DBM_FLOOR, Math.min(LOCATE_DBM_CEIL, dbm));
    const pct = (clamped - LOCATE_DBM_FLOOR) / (LOCATE_DBM_CEIL - LOCATE_DBM_FLOOR);
    return c.height - pct * c.height;
  };
  ctx.beginPath();
  ctx.lineWidth = 2;
  ctx.strokeStyle = "#4caf50";
  locateSpark.forEach((dbm, i) => {
    const px = xOf(i), py = yOf(dbm);
    if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
  });
  ctx.stroke();
}

// --- Sound alerts: chime + title flash on a new handshake or new
//     client. Off by default; remembered per-browser in localStorage. ---
let soundAlertsOn = false;
let prevHandshakes = null;   // last handshake count we saw
let prevClientTotal = null;  // last connected-client total we saw

function toggleSoundAlerts() {
  soundAlertsOn = document.getElementById("sound-alerts").checked;
  try { localStorage.setItem("soundAlerts", soundAlertsOn ? "1" : "0"); } catch (e) {}
}

function initSoundAlerts() {
  let saved = "0";
  try { saved = localStorage.getItem("soundAlerts") || "0"; } catch (e) {}
  soundAlertsOn = saved === "1";
  const box = document.getElementById("sound-alerts");
  if (box) box.checked = soundAlertsOn;
}

// Short WebAudio beep -- no audio file to ship. Wrapped in try/catch
// because browsers can block audio until the page has had a user
// gesture (toggling the checkbox counts), and we just ignore it if so.
function playChime() {
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    const ctx = new AC();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain); gain.connect(ctx.destination);
    osc.type = "sine";
    osc.frequency.value = 880;
    gain.gain.setValueAtTime(0.0001, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.3, ctx.currentTime + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.4);
    osc.start();
    osc.stop(ctx.currentTime + 0.4);
    osc.onended = () => ctx.close();
  } catch (e) { /* no audio available -- fine */ }
}

// Briefly flash the browser-tab title so an alert registers even muted.
function flashTitle(msg) {
  document.title = msg;
  setTimeout(() => { document.title = "Kitsune"; }, 2500);
}

function alertEvent(msg) {
  if (!soundAlertsOn) return;
  playChime();
  flashTitle("🔔 " + msg);
}

// Fed by refreshScoreboard(): beep when the handshake count climbs.
function checkHandshakeAlert(count) {
  if (prevHandshakes !== null && count > prevHandshakes) alertEvent("Handshake captured!");
  prevHandshakes = count;
}

// Fed by pollConnectedClients(): beep when the client total climbs.
function checkClientAlert(total) {
  if (prevClientTotal !== null && total > prevClientTotal) alertEvent("New client connected");
  prevClientTotal = total;
}

// ============================================================
// Traffic tab: DNS-seen (opt-in) + channel busy survey.
// ============================================================

// Load recent DNS lookups + sync the logging toggle to the server's
// real state. Only populated while logging is enabled.
async function loadDnsSeen() {
  const data = await api("/api/dns/seen");
  const box = document.getElementById("dns-logging");
  if (box) box.checked = !!data.enabled;
  const state = document.getElementById("dns-state");
  const tbody = document.querySelector("#dns-table tbody");
  const queries = data.queries || [];

  if (!data.enabled) {
    state.textContent = "Logging is off -- flip the switch to start capturing DNS lookups.";
    tbody.innerHTML = "";
    return;
  }
  state.textContent = queries.length
    ? `${queries.length} recent domain/client pairs`
    : "Logging on -- waiting for lookups...";
  tbody.innerHTML = "";
  for (const q of queries) {
    const tr = document.createElement("tr");
    for (const val of [q.domain, q.qtype, q.client, q.count]) {
      const td = document.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

// Turn DNS logging on/off (restarts dnsmasq server-side), then reload.
async function toggleDnsLogging() {
  const on = document.getElementById("dns-logging").checked;
  const state = document.getElementById("dns-state");
  state.textContent = on ? "Enabling (restarting dnsmasq)..." : "Disabling...";
  const res = await api("/api/dns/logging", "POST", { on });
  if (!res.ok) {
    state.textContent = "Error: " + (res.message || "failed");
    return;
  }
  await loadDnsSeen();
}

// Per-channel airtime busy%, with a little bar per row.
async function pollChannelSurvey() {
  const data = await api("/api/channels/survey");
  const tbody = document.querySelector("#channel-table tbody");
  const chans = data.channels || [];
  tbody.innerHTML = "";
  if (chans.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "muted";
    td.textContent = "No survey data yet -- start a Recon scan so the radio hops channels.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const c of chans) {
    const tr = document.createElement("tr");

    const tdF = document.createElement("td");
    tdF.textContent = c.freq + " MHz" + (c.in_use ? " (in use)" : "");
    tr.appendChild(tdF);

    const tdB = document.createElement("td");
    tdB.textContent = c.busy_pct + "%";
    tr.appendChild(tdB);

    const tdN = document.createElement("td");
    tdN.textContent = c.noise ? c.noise + " dBm" : "-";
    tr.appendChild(tdN);

    // Little inline busy bar.
    const tdBar = document.createElement("td");
    const bar = document.createElement("div");
    bar.className = "chan-bar";
    const fill = document.createElement("div");
    fill.className = "chan-bar-fill";
    fill.style.width = Math.min(100, c.busy_pct) + "%";
    bar.appendChild(fill);
    tdBar.appendChild(bar);
    tr.appendChild(tdBar);

    tbody.appendChild(tr);
  }
}

// Turn a raw byte count into something human ("1.4 MB", "812 B").
function formatBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(1) + " MB";
}

// Small helper: wipe a table body and refill it from `rows`, where
// `cols` is a function mapping a row object to an array of cell values.
// Using textContent (not innerHTML) keeps any captured name/service
// text from ever being interpreted as HTML.
function fillTable(selector, rows, cols, emptyMsg) {
  const tbody = document.querySelector(selector);
  tbody.innerHTML = "";
  if (!rows || rows.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 3;
    td.className = "muted";
    td.textContent = emptyMsg;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const val of cols(row)) {
      const td = document.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

// Wave 2b: run one short capture and fill the three result tables.
// This blocks server-side for the capture window, so we disable the
// button and show a countdown-ish status while it runs.
async function runTrafficCapture() {
  const btn = document.getElementById("traffic-go");
  const state = document.getElementById("traffic-state");
  const secs = parseInt(document.getElementById("traffic-secs").value, 10) || 8;

  btn.disabled = true;
  state.textContent = `Capturing ${secs}s of traffic, then analyzing...`;

  // POST blocks for ~secs; give fetch a little longer than the capture.
  const data = await api("/api/traffic/capture", "POST", { seconds: secs });

  btn.disabled = false;

  if (!data || data.ok === false) {
    state.textContent = (data && data.message) || "Capture failed.";
    // Clear stale rows so an old result doesn't look like a new one.
    fillTable("#traffic-proto-table tbody", [], () => [], "-");
    fillTable("#traffic-talkers-table tbody", [], () => [], "-");
    fillTable("#traffic-discovery-table tbody", [], () => [], "-");
    return;
  }

  const nProto = (data.protocols || []).length;
  const nTalk = (data.talkers || []).length;
  const nDisc = (data.discovered || []).length;
  state.textContent =
    `Captured on ${data.iface} -- ${nProto} protocols, ${nTalk} talkers, ${nDisc} discovered.`;

  fillTable("#traffic-proto-table tbody", data.protocols,
    (p) => [p.proto, p.packets, formatBytes(p.bytes)],
    "No IP traffic seen -- have a device browse, then recapture.");

  fillTable("#traffic-talkers-table tbody", data.talkers,
    (t) => [t.client, t.packets, formatBytes(t.bytes)],
    "No client traffic seen.");

  fillTable("#traffic-discovery-table tbody", data.discovered,
    (d) => [d.client, d.kind, d.detail],
    "Nothing advertised during the capture (this is bursty -- try again).");
}

// Snapshot of which uplink is active (Ethernet / a radio / none),
// whether that radio's WiFi side actually has an IP yet, and whether
// a captive portal is in the way.
async function refreshUplinkStatus() {
  const data = await api("/api/uplink/status");

  const modeLabels = { wan: "Ethernet", radio0: "radio0 WiFi", radio1: "radio1 WiFi", none: "none" };
  let text = `Active uplink: ${modeLabels[data.mode] || data.mode}`;
  if (data.mode !== "none" && data.mode !== "wan") {
    text += data.wifi_connected ? ` -- connected, IP ${data.wifi_ip || "(none yet)"}` : " -- not connected yet";
  }
  document.getElementById("uplink-status").textContent = text;

  const portalEl = document.getElementById("uplink-portal");
  if (data.portal_detected) {
    portalEl.textContent = data.redirected_to
      ? `Captive portal detected -- open ${data.redirected_to} in a browser on a device connected to an AP to log in.`
      : "Captive portal detected (or no real internet access yet) -- a login page may need opening by hand.";
  } else {
    portalEl.textContent = "";
  }

  // Highlights whichever of the three buttons matches the active
  // mode -- style.css already has a ".uplink-toggle button.active"
  // rule waiting for exactly this.
  for (const btnMode of ["wan", "radio0", "radio1"]) {
    document.getElementById(`uplink-mode-${btnMode}`).classList.toggle("active", data.mode === btnMode);
  }
}

// Called by the Ethernet/radio0 WiFi/radio1 WiFi buttons under
// "Active uplink".
async function setUplinkMode(mode) {
  const data = await api("/api/uplink/mode", "POST", { mode });
  document.getElementById("uplink-status").textContent = data.message;
  refreshUplinkStatus();
}

// Called by the "Scan" button under "Connect a radio to a WiFi
// network". Populates the networks table with a "Use this" button
// per row that fills in the SSID field below, rather than requiring
// it to be typed out by hand.
async function scanUplink() {
  const radio = document.getElementById("uplink-radio-select").value;
  const tbody = document.querySelector("#uplink-networks tbody");
  tbody.innerHTML = `<tr><td colspan="4" class="muted-note">Scanning...</td></tr>`;

  const data = await api("/api/uplink/scan", "POST", { radio });
  tbody.innerHTML = "";
  if (!data.ok) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted-note">${data.message}</td></tr>`;
    return;
  }
  if (data.networks.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted-note">No networks found.</td></tr>`;
    return;
  }

  for (const net of data.networks) {
    const row = document.createElement("tr");
    const ssidCell = document.createElement("td");
    // textContent, not innerHTML -- an SSID is whatever text a nearby
    // AP is broadcasting, not something typed into this app.
    ssidCell.textContent = net.ssid || "(hidden)";
    const signalCell = document.createElement("td");
    signalCell.textContent = net.signal_dbm != null ? `${net.signal_dbm} dBm` : "-";
    const encCell = document.createElement("td");
    encCell.textContent = net.encryption || "-";
    const pickCell = document.createElement("td");
    const pickBtn = document.createElement("button");
    pickBtn.textContent = "Use this";
    pickBtn.onclick = () => { document.getElementById("uplink-ssid").value = net.ssid; };
    pickCell.appendChild(pickBtn);

    row.appendChild(ssidCell);
    row.appendChild(signalCell);
    row.appendChild(encCell);
    row.appendChild(pickCell);
    tbody.appendChild(row);
  }
}

// Called by the "Connect" button -- writes the SSID/password into
// that radio's STA config and brings its uplink network up (see
// /api/uplink/connect in server.py for exactly what that does).
async function connectUplink() {
  const radio = document.getElementById("uplink-radio-select").value;
  const ssid = document.getElementById("uplink-ssid").value.trim();
  const password = document.getElementById("uplink-password").value;
  const data = await api("/api/uplink/connect", "POST", { radio, ssid, password });
  document.getElementById("uplink-connect-state").textContent = data.message;
  refreshUplinkStatus();
}

// ============================================================
// MOOD FOX (header widget) -- GET /api/mood
// ============================================================
// The SVG shapes in index.html never change; we only ever swap which
// mood-<name> class is on the wrapper, and style.css does the rest
// (ear rotation, eye scale, bounce/breathe animations per mood).
async function pollMood() {
  const data = await api("/api/mood");
  const el = document.getElementById("mood-fox");
  // Strip any previous mood-* class before adding the new one -- a
  // plain className reset is simplest here since this element only
  // ever carries "mood-fox" plus exactly one mood-<name> class.
  el.className = "mood-fox";
  el.classList.add(`mood-${data.mood}`);
  el.title = data.jobs_running.length
    ? `${data.mood} -- running: ${data.jobs_running.join(", ")}`
    : data.mood;
  document.getElementById("mood-label").textContent = data.mood;
}

// ============================================================
// RECON TAB (airodump-ng)
// ============================================================
async function startRecon() {
  const data = await api("/api/recon/start", "POST");
  document.getElementById("recon-state").textContent = data.message;
}

async function stopRecon() {
  const data = await api("/api/recon/stop", "POST");
  document.getElementById("recon-state").textContent = data.message;
}

async function pollReconLog() {
  // Auto-refresh checkbox: skip the fetch entirely when unchecked, so
  // the log freezes exactly as-is for reading.
  if (!document.getElementById("recon-autorefresh").checked) return;
  const data = await api("/api/logs?job=recon");
  const el = document.getElementById("recon-log");
  el.textContent = data.lines.join("");
  // Autoscroll checkbox: only snap to the bottom if checked, so you can
  // scroll up and read older lines without it yanking you back down.
  if (document.getElementById("recon-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

// Kept around so the Clients table's "Deauth this" button can look up
// an associated BSSID's channel -- the STATION section of an airodump
// CSV doesn't carry channel itself, only the AP section does.
let lastReconAps = [];

// Pulls the parsed AP list from the latest recon CSV and rebuilds the
// Discovered APs table, each row with "Target this" (WPS) and "Deauth
// this" buttons.
async function pollReconAps() {
  const data = await api("/api/recon/aps");
  lastReconAps = data.aps;
  const tbody = document.querySelector("#recon-aps tbody");
  tbody.innerHTML = "";
  for (const ap of data.aps) {
    const row = document.createElement("tr");
    const bssidSafe = ap.bssid.replace(/'/g, "");
    const channelSafe = ap.channel.replace(/'/g, "");
    row.innerHTML = `
      <td>${ap.bssid}</td>
      <td>${ap.channel}</td>
      <td>${ap.privacy}</td>
      <td>${ap.power}</td>
      <td>${ap.essid}</td>
      <td>${ap.vendor}</td>
      <td><button onclick="targetAp('${bssidSafe}', '${channelSafe}')">Target this</button></td>
      <td><button onclick="targetDeauth('${bssidSafe}', '${channelSafe}', '')">Deauth this</button></td>
    `;
    tbody.appendChild(row);
  }
}

// Pulls the parsed STATION section (every device seen, associated or
// just probing) from the latest recon CSV -- same source file as
// pollReconAps(), just the other half of it.
async function pollReconClients() {
  const data = await api("/api/recon/clients");
  const tbody = document.querySelector("#recon-clients tbody");
  tbody.innerHTML = "";
  for (const c of data.clients) {
    const row = document.createElement("tr");
    const macSafe = c.mac.replace(/'/g, "");
    const bssidSafe = c.bssid.replace(/'/g, "");
    // The client's own row has no channel -- look its associated
    // BSSID up in the AP table (lastReconAps) so the Deauth tab still
    // gets a channel to lock onto when we have one on hand.
    const matchingAp = lastReconAps.find((ap) => ap.bssid === c.bssid);
    const channelSafe = matchingAp ? matchingAp.channel.replace(/'/g, "") : "";
    row.innerHTML = `
      <td>${c.mac}</td>
      <td>${c.power}</td>
      <td>${c.bssid}</td>
      <td>${c.probed_essids}</td>
      <td>${c.vendor}</td>
      <td><button onclick="targetDeauth('${bssidSafe}', '${channelSafe}', '${macSafe}')">Deauth this</button></td>
    `;
    tbody.appendChild(row);
  }
}

// "Seen before" table -- the persistent history server.py builds up
// in the background every time pollReconAps() runs (see
// update_recon_history() in server.py). This is a separate fetch from
// pollReconAps() itself: that one only ever shows the CURRENT scan,
// this one shows everything ever recorded.
async function refreshReconHistory() {
  const data = await api("/api/recon/history");
  const tbody = document.querySelector("#recon-history tbody");
  tbody.innerHTML = "";
  if (data.history.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted-note">Nothing recorded yet -- run Recon for a while.</td></tr>`;
    return;
  }
  for (const h of data.history) {
    const row = document.createElement("tr");
    const bssidCell = document.createElement("td");
    bssidCell.textContent = h.bssid;
    const essidCell = document.createElement("td");
    // textContent, not innerHTML -- an ESSID is whatever text a
    // nearby AP is broadcasting, not something typed into this app.
    essidCell.textContent = h.essid;
    const vendorCell = document.createElement("td");
    vendorCell.textContent = h.vendor || "Unknown";
    const firstCell = document.createElement("td");
    firstCell.textContent = new Date(h.first_seen * 1000).toLocaleString();
    const lastCell = document.createElement("td");
    lastCell.textContent = new Date(h.last_seen * 1000).toLocaleString();
    const timesCell = document.createElement("td");
    timesCell.textContent = h.times_seen;
    row.appendChild(bssidCell);
    row.appendChild(essidCell);
    row.appendChild(vendorCell);
    row.appendChild(firstCell);
    row.appendChild(lastCell);
    row.appendChild(timesCell);
    tbody.appendChild(row);
  }
}

// Called by the "Clear history" button. Confirms first -- this wipes
// accumulated data that can't be recovered (not a live job, just a
// JSON file on disk).
async function clearReconHistory() {
  if (!confirm("Clear all 'seen before' history? This can't be undone.")) return;
  await api("/api/recon/history/clear", "POST");
  refreshReconHistory();
}

// Called by a Recon row's "Target this" button. Fills the WPS tab's
// fields and switches to it, so there's no manual copy-paste of BSSIDs
// between tabs.
function targetAp(bssid, channel) {
  document.getElementById("wps-bssid").value = bssid;
  document.getElementById("wps-channel").value = channel;
  showTab("wps");
}

// Called by a "Deauth this" button (on either the AP table or the
// Clients table). client is "" for a broadcast deauth (every client on
// that AP) when called from the AP table.
function targetDeauth(bssid, channel, client) {
  document.getElementById("deauth-bssid").value = bssid;
  document.getElementById("deauth-channel").value = channel;
  document.getElementById("deauth-client").value = client;
  showTab("deauth");
}

// ============================================================
// DEAUTH TAB (aireplay-ng + airodump-ng)
// ============================================================
async function startDeauth() {
  document.getElementById("deauth-handshake").style.display = "none"; // hide any banner from a previous run
  const payload = {
    bssid: document.getElementById("deauth-bssid").value.trim(),
    channel: document.getElementById("deauth-channel").value.trim(),
    client: document.getElementById("deauth-client").value.trim(),
  };
  const data = await api("/api/deauth/start", "POST", payload);
  document.getElementById("deauth-state").textContent = data.message;
}

async function stopDeauth() {
  const data = await api("/api/deauth/stop", "POST");
  document.getElementById("deauth-state").textContent = data.message;
  // The backend already scanned the whole log for "HANDSHAKE CAPTURED"
  // on stop, so we don't need to re-check it here -- just show/hide
  // the banner based on what it found.
  document.getElementById("deauth-handshake").style.display = data.handshake_captured ? "block" : "none";
}

// ---- KTO flood -----------------------------------------------------
// Show only the input fields the chosen flood mode actually uses.
function updateKtoFields() {
  const mode = document.getElementById("kto-mode").value;
  const vis = {
    ".kto-bssid-field":   mode === "deauth" || mode === "auth",
    ".kto-ssid-field":    mode === "beacon",
    ".kto-channel-field": true,                 // all modes can pin a channel
    ".kto-client-field":  mode === "deauth",    // single-client targeting only for deauth
  };
  for (const sel in vis) {
    document.querySelector(sel).style.display = vis[sel] ? "block" : "none";
  }
}

async function startKto() {
  const payload = {
    mode: document.getElementById("kto-mode").value,
    bssid: document.getElementById("kto-bssid").value.trim(),
    channel: document.getElementById("kto-channel").value.trim(),
    client: document.getElementById("kto-client").value.trim(),
    ssid: document.getElementById("kto-ssid").value.trim(),
  };
  const data = await api("/api/kto/start", "POST", payload);
  document.getElementById("kto-state").textContent = data.message;
}

async function stopKto() {
  const data = await api("/api/kto/stop", "POST");
  document.getElementById("kto-state").textContent = data.message;
}

async function pollKtoLog() {
  if (!document.getElementById("kto-autorefresh").checked) return;
  const data = await api("/api/logs?job=kto");
  const el = document.getElementById("kto-log");
  el.textContent = data.lines.join("");
  if (document.getElementById("kto-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

async function pollDeauthLog() {
  if (!document.getElementById("deauth-autorefresh").checked) return;
  const data = await api("/api/logs?job=deauth");
  const el = document.getElementById("deauth-log");
  el.textContent = data.lines.join("");
  if (document.getElementById("deauth-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
  // Catch a handshake WHILE the job is still running too, not just on
  // stop -- same "HANDSHAKE CAPTURED" marker the backend writes to the
  // log right after a successful check.
  if (data.lines.some((line) => line.includes("HANDSHAKE CAPTURED"))) {
    document.getElementById("deauth-handshake").style.display = "block";
  }
}

// ============================================================
// CAPTURE TAB (tcpdump)
// ============================================================
async function startCapture() {
  const data = await api("/api/capture/start", "POST");
  document.getElementById("capture-state").textContent = data.message;
  refreshCaptures();
}

async function stopCapture() {
  const data = await api("/api/capture/stop", "POST");
  document.getElementById("capture-state").textContent = data.message;
  refreshCaptures();
}

async function refreshCaptures() {
  const data = await api("/api/captures");
  const tbody = document.querySelector("#capture-list tbody");
  tbody.innerHTML = "";
  if (data.captures.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted-note">No captures saved yet.</td></tr>`;
    return;
  }
  for (const f of data.captures) {
    const row = document.createElement("tr");
    // File names come straight off the filesystem (airodump-ng/tcpdump
    // name them, not a person typing freely), but textContent is still
    // the safer habit -- costs nothing and there's no reason to risk it.
    const nameCell = document.createElement("td");
    nameCell.textContent = f.name;
    const sizeCell = document.createElement("td");
    sizeCell.textContent = f.size_kb;
    const modCell = document.createElement("td");
    modCell.textContent = f.modified;

    // Download: a plain link to the new GET endpoint. The browser's
    // own "Save As" flow handles the actual file transfer -- no JS
    // needed beyond pointing it at the right URL with the filename
    // safely escaped for use in a query string.
    const downloadCell = document.createElement("td");
    const downloadLink = document.createElement("a");
    downloadLink.href = `/api/captures/download?name=${encodeURIComponent(f.name)}`;
    downloadLink.textContent = "Download";
    downloadCell.appendChild(downloadLink);

    const deleteCell = document.createElement("td");
    const deleteBtn = document.createElement("button");
    deleteBtn.textContent = "Delete";
    deleteBtn.onclick = () => deleteCapture(f.name);
    deleteCell.appendChild(deleteBtn);

    row.appendChild(nameCell);
    row.appendChild(sizeCell);
    row.appendChild(modCell);
    row.appendChild(downloadCell);
    row.appendChild(deleteCell);
    tbody.appendChild(row);
  }
}

// Called by a row's Delete button. Confirms first since this is a
// real, irreversible file delete on the router's own storage -- not
// something a misclick should be able to do silently.
async function deleteCapture(name) {
  if (!confirm(`Delete ${name}? This can't be undone.`)) return;
  const data = await api("/api/captures/delete", "POST", { name });
  alert(data.message);
  refreshCaptures();
}

// ============================================================
// WPS TAB (reaver)
// ============================================================
async function startWps() {
  const bssid = document.getElementById("wps-bssid").value.trim();
  const channel = document.getElementById("wps-channel").value.trim();
  const data = await api("/api/wps/start", "POST", { bssid, channel });
  document.getElementById("wps-state").textContent = data.message;
}

async function stopWps() {
  const data = await api("/api/wps/stop", "POST");
  document.getElementById("wps-state").textContent = data.message;
}

async function pollWpsLog() {
  // Auto-refresh checkbox: skip the fetch entirely when unchecked, so
  // the log freezes exactly as-is for reading.
  if (!document.getElementById("wps-autorefresh").checked) return;
  const data = await api("/api/logs?job=wps");
  const el = document.getElementById("wps-log");
  el.textContent = data.lines.join("");
  // Autoscroll checkbox: only snap to the bottom if checked, so you can
  // scroll up and read older lines without it yanking you back down.
  if (document.getElementById("wps-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

// ============================================================
// MANA TAB (hostapd-mana)
// ============================================================
async function startMana() {
  const config = document.getElementById("mana-config").value.trim();
  // Only send a config field if she actually typed one -- otherwise
  // let server.py fall back to its own default path.
  const data = config
    ? await api("/api/mana/start", "POST", { config })
    : await api("/api/mana/start", "POST");
  document.getElementById("mana-state").textContent = data.message;
}

async function stopMana() {
  const data = await api("/api/mana/stop", "POST");
  document.getElementById("mana-state").textContent = data.message;
}

async function reloadMana() {
  const data = await api("/api/mana/reload", "POST");
  document.getElementById("mana-state").textContent = data.message;
}

// Copies a MAC address to the clipboard so it can be pasted straight
// into mana-allowed-macs.txt -- avoids retyping (and mistyping) a MAC
// by hand. navigator.clipboard needs a secure context; falls back to
// just showing it in the status line if that API isn't available.
async function copyMac(mac) {
  try {
    await navigator.clipboard.writeText(mac);
    document.getElementById("mana-state").textContent = `Copied ${mac} -- paste into mana-allowed-macs.txt`;
  } catch (e) {
    document.getElementById("mana-state").textContent = `Clipboard unavailable -- MAC is ${mac}`;
  }
}

async function pollManaLog() {
  // Auto-refresh checkbox: skip the fetch entirely when unchecked, so
  // the log freezes exactly as-is for reading.
  if (!document.getElementById("mana-autorefresh").checked) return;
  const data = await api("/api/logs?job=mana");
  const el = document.getElementById("mana-log");
  el.textContent = data.lines.join("");
  // Autoscroll checkbox: only snap to the bottom if checked, so you can
  // scroll up and read older lines without it yanking you back down.
  if (document.getElementById("mana-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

async function pollManaProbed() {
  if (!document.getElementById("mana-autorefresh").checked) return;
  const data = await api("/api/mana/probed");
  const tbody = document.querySelector("#mana-probed tbody");
  tbody.innerHTML = "";
  for (const p of data.probed) {
    const row = document.createElement("tr");
    const macSafe = p.mac.replace(/'/g, "");
    row.innerHTML = `
      <td>${p.ssid}</td>
      <td>${p.mac}</td>
      <td><button onclick="copyMac('${macSafe}')">Copy MAC</button></td>
    `;
    tbody.appendChild(row);
  }
}

// ---- SSID Pool ----
// Whitelist of SSIDs mana will impersonate. Saved on the server
// immediately, but only actually takes effect in hostapd-mana on the
// next Start or Reload (server.py patches the conf file right before
// launching it -- see apply_mana_directives()).

async function pollManaPool() {
  const data = await api("/api/mana/pool");
  const list = document.getElementById("mana-pool-list");
  list.innerHTML = "";
  for (const ssid of data.ssids) {
    const li = document.createElement("li");
    li.className = "chip";
    // Build with textContent + a real button element (not a big
    // innerHTML template like the tables above) so an SSID containing
    // a literal quote or apostrophe can't break out of an onclick
    // attribute string -- SSIDs are free-text, unlike MACs/BSSIDs.
    const label = document.createElement("span");
    label.textContent = ssid;
    const removeBtn = document.createElement("button");
    removeBtn.textContent = "×";
    removeBtn.onclick = () => removeManaPoolSsid(ssid);
    li.appendChild(label);
    li.appendChild(removeBtn);
    list.appendChild(li);
  }
}

async function addManaPoolSsid() {
  const input = document.getElementById("mana-pool-input");
  const ssid = input.value.trim();
  if (!ssid) return;
  await api("/api/mana/pool/add", "POST", { ssid });
  input.value = "";
  pollManaPool();
}

async function removeManaPoolSsid(ssid) {
  await api("/api/mana/pool/remove", "POST", { ssid });
  pollManaPool();
}

async function captureManaPool() {
  // Server-side harvest of every SSID currently visible in the latest
  // Recon scan plus every SSID mana has already seen probed for.
  const data = await api("/api/mana/pool/capture", "POST");
  document.getElementById("mana-state").textContent =
    data.added.length ? `Added ${data.added.length} SSID(s) to the pool.` : "Nothing new to add.";
  pollManaPool();
}

// ---- Client Filters ----
// Allow/deny mana's responses by client MAC. Same "saved now, applied
// on next Start/Reload" timing as the SSID pool above.

async function pollManaFilters() {
  const data = await api("/api/mana/filters");
  // Tick the radio button matching the current mode.
  const radio = document.querySelector(`input[name="mana-filter-mode"][value="${data.mode}"]`);
  if (radio) radio.checked = true;

  const list = document.getElementById("mana-filter-list");
  list.innerHTML = "";
  for (const mac of data.macs) {
    const li = document.createElement("li");
    li.className = "chip";
    const label = document.createElement("span");
    label.textContent = mac;
    const removeBtn = document.createElement("button");
    removeBtn.textContent = "×";
    removeBtn.onclick = () => removeManaFilterMac(mac);
    li.appendChild(label);
    li.appendChild(removeBtn);
    list.appendChild(li);
  }
}

async function setManaFilterMode(mode) {
  await api("/api/mana/filters/mode", "POST", { mode });
  pollManaFilters();
}

async function addManaFilterMac() {
  const input = document.getElementById("mana-filter-input");
  const mac = input.value.trim();
  if (!mac) return;
  const data = await api("/api/mana/filters/add", "POST", { mac });
  if (data.ok === false) {
    document.getElementById("mana-state").textContent = data.message;
    return;
  }
  input.value = "";
  pollManaFilters();
}

async function removeManaFilterMac(mac) {
  await api("/api/mana/filters/remove", "POST", { mac });
  pollManaFilters();
}

// ============================================================
// DNS TAB (dnsmasq on mana0)
// ============================================================
async function startManaDns() {
  const config = document.getElementById("mana_dns-config").value.trim();
  const data = config
    ? await api("/api/mana_dns/start", "POST", { config })
    : await api("/api/mana_dns/start", "POST");
  document.getElementById("mana_dns-state").textContent = data.message;
}

async function stopManaDns() {
  const data = await api("/api/mana_dns/stop", "POST");
  document.getElementById("mana_dns-state").textContent = data.message;
}

async function reloadManaDns() {
  const data = await api("/api/mana_dns/reload", "POST");
  document.getElementById("mana_dns-state").textContent = data.message;
}

async function pollManaDnsLog() {
  if (!document.getElementById("mana_dns-autorefresh").checked) return;
  const data = await api("/api/logs?job=mana_dns");
  const el = document.getElementById("mana_dns-log");
  el.textContent = data.lines.join("");
  if (document.getElementById("mana_dns-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

async function pollManaDnsRules() {
  if (!document.getElementById("mana_dns-autorefresh").checked) return;
  const data = await api("/api/mana_dns/rules");
  const tbody = document.querySelector("#mana_dns-rules tbody");
  tbody.innerHTML = "";
  for (const rule of data.rules) {
    const row = document.createElement("tr");
    row.innerHTML = `<td>${rule.domain}</td><td>${rule.ip}</td>`;
    tbody.appendChild(row);
  }
}

// ============================================================
// WIDS TAB (passive monitoring -- never transmits anything)
// ============================================================

async function startWids() {
  const data = await api("/api/wids/start", "POST");
  document.getElementById("wids-state").textContent = data.message;
}

async function stopWids() {
  const data = await api("/api/wids/stop", "POST");
  document.getElementById("wids-state").textContent = data.message;
}

async function pollWidsLog() {
  if (!document.getElementById("wids-autorefresh").checked) return;
  const data = await api("/api/logs?job=wids");
  const el = document.getElementById("wids-log");
  el.textContent = data.lines.join("");
  if (document.getElementById("wids-autoscroll").checked) {
    el.scrollTop = el.scrollHeight;
  }
}

// Tracks the newest alert we've already announced (sound/flash), so
// we only ever ping for alerts that are ACTUALLY new since the last
// poll, never the whole backlog. Starts at 0 so the very first poll
// after a page load never fires a ping for old history -- see the
// "is this the first poll" check inside the function below.
let _widsLastAnnouncedTs = 0;
let _widsAlertsFirstPoll = true;

async function pollWidsAlerts() {
  const data = await api("/api/wids/alerts");
  const tbody = document.querySelector("#wids-alerts tbody");
  tbody.innerHTML = "";
  for (const a of data.alerts) {
    const row = document.createElement("tr");
    const timeCell = document.createElement("td");
    timeCell.textContent = a.ts ? new Date(a.ts * 1000).toLocaleTimeString() : "?";
    const kindCell = document.createElement("td");
    kindCell.textContent = a.kind;
    const detailsCell = document.createElement("td");
    // Built with textContent, not innerHTML -- an alert's ssid/bssid
    // fields come straight from whatever a nearby AP is broadcasting,
    // which is attacker-controlled text, not something we typed in.
    const detailsText = formatWidsAlertDetails(a);
    detailsCell.textContent = detailsText;

    const copyCell = document.createElement("td");
    const copyBtn = document.createElement("button");
    copyBtn.textContent = "📋 Copy";
    const timeText = a.ts ? new Date(a.ts * 1000).toLocaleString() : "unknown time";
    copyBtn.onclick = () => copyText(`[${timeText}] ${a.kind}: ${detailsText}`, copyBtn);
    copyCell.appendChild(copyBtn);

    row.appendChild(timeCell);
    row.appendChild(kindCell);
    row.appendChild(detailsCell);
    row.appendChild(copyCell);
    row.appendChild(buildLocateButtonsForAlert(a));
    tbody.appendChild(row);
  }

  // Alert ping: data.alerts is newest-first (see parse_wids_log() in
  // server.py), so data.alerts[0] is the single most recent alert. If
  // its timestamp is newer than the last one we announced, something
  // genuinely new came in since the last poll.
  if (data.alerts.length > 0) {
    const newestTs = data.alerts[0].ts;
    if (_widsAlertsFirstPoll) {
      // Just establish the baseline on page load -- don't ping for
      // every alert that happened before this page was even open.
      _widsLastAnnouncedTs = newestTs;
      _widsAlertsFirstPoll = false;
    } else if (newestTs > _widsLastAnnouncedTs) {
      _widsLastAnnouncedTs = newestTs;
      announceNewWidsAlert();
    }
  }
}

// Fires the sound + visual flash for a brand-new WIDS alert, if the
// "Alert ping" checkbox is turned on. Useful at a noisy con where
// you're not staring at this tab every second.
function announceNewWidsAlert() {
  const pingEnabled = document.getElementById("wids-alert-ping");
  if (!pingEnabled || !pingEnabled.checked) return;

  playAlertPing();

  // Only flash the WIDS nav button if you're NOT already looking at
  // the WIDS tab -- no point flashing a button for the tab you're
  // already sitting on.
  const widsTabBtn = document.querySelector('.tab-btn[data-tab="wids"]');
  if (widsTabBtn && !widsTabBtn.classList.contains("active")) {
    widsTabBtn.classList.add("alert-flash");
    setTimeout(() => widsTabBtn.classList.remove("alert-flash"), 4000);
  }
}

// A short, simple beep built with the Web Audio API -- no sound file
// to ship or load, just a tone generated on the spot. Two quick beeps
// read as "something happened" without being obnoxious.
function playAlertPing() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const playBeep = (startTime) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.frequency.value = 880; // a clear, mid-high beep (A5)
      gain.gain.value = 0.15; // quiet -- this should notice you, not startle you
      osc.start(startTime);
      osc.stop(startTime + 0.12);
    };
    const now = ctx.currentTime;
    playBeep(now);
    playBeep(now + 0.18); // second beep right after the first
  } catch (e) {
    // Some browsers block audio until the user has clicked something
    // on the page at least once -- if it fails, the visual flash
    // still does its job, so just move on quietly.
  }
}

function buildLocateButtonsForAlert(a) {
  // One Locate button per MAC worth hunting down for this alert kind.
  // deauth_flood gives two candidates (either address in the pair
  // could be the attacker's real radio, since the other is often the
  // legitimate device they're impersonating) -- label each button
  // with the actual MAC so there's no guessing which is which.
  const cell = document.createElement("td");
  if (a.kind === "deauth_flood") {
    cell.appendChild(makeLocateButton(a.addr1, "deauth"));
    cell.appendChild(makeLocateButton(a.addr2, "deauth"));
  } else if (a.kind === "rogue_ap" || a.kind === "privacy_downgrade") {
    cell.appendChild(makeLocateButton(a.bssid, "any"));
  }
  return cell;
}

function makeLocateButton(mac, filterMode) {
  const btn = document.createElement("button");
  btn.textContent = `📍 ${mac}`;
  btn.onclick = () => startLocate(mac, filterMode);
  return btn;
}

// Small helper: a <td> whose text is `val`, or an em-dash when blank,
// so empty enrichment fields read as "nothing here" instead of a gap.
function td(val) {
  const cell = document.createElement("td");
  cell.textContent = (val === undefined || val === null || val === "") ? "—" : val;
  return cell;
}

async function pollWidsPmf() {
  const data = await api("/api/wids/pmf");
  const tbody = document.querySelector("#wids-pmf tbody");
  tbody.innerHTML = "";
  for (const row of data.pmf) {
    const tr = document.createElement("tr");
    tr.appendChild(td(row.bssid));
    tr.appendChild(td(row.essid));                        // network name
    tr.appendChild(td(row.status));                       // PMF
    tr.appendChild(td(row.channel));                      // channel
    tr.appendChild(td(row.signal ? row.signal + " dBm" : ""));
    tr.appendChild(td(row.vendor || "Unknown"));
    tr.appendChild(td(row.ip));                           // usually blank for an AP
    tr.appendChild(td(row.hostname));
    tr.appendChild(td(row.random_mac ? "yes" : "no"));
    const locateCell = document.createElement("td");
    locateCell.appendChild(makeLocateButton(row.bssid, "any"));
    tr.appendChild(locateCell);
    tbody.appendChild(tr);
  }
}

// Client-side PMF: one row per client caught (re)associating, showing
// whether 802.11w is on for that client -- i.e. whether a deauth would
// land. "required" = protected (deauth fails); "disabled"/"n/a" =
// deauthable. Populated as clients join; empty until one does.
async function pollWidsClientPmf() {
  const data = await api("/api/wids/client_pmf");
  const tbody = document.querySelector("#wids-client-pmf tbody");
  tbody.innerHTML = "";
  const rows = data.clients || [];
  if (rows.length === 0) {
    const tr = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 9;
    cell.className = "muted";
    cell.textContent = "No client associations seen yet -- deauth a client to force a reconnect, or wait for one to join.";
    tr.appendChild(cell);
    tbody.appendChild(tr);
    return;
  }
  for (const row of rows) {
    const tr = document.createElement("tr");
    tr.appendChild(td(row.client));
    tr.appendChild(td(row.hostname));
    tr.appendChild(td(row.ip));
    tr.appendChild(td(row.status));          // PMF
    tr.appendChild(td(row.ap));              // joined AP BSSID
    tr.appendChild(td(row.essid));           // network name
    tr.appendChild(td(row.vendor || "Unknown"));
    tr.appendChild(td(row.random_mac ? "yes" : "no"));
    const locateCell = document.createElement("td");
    locateCell.appendChild(makeLocateButton(row.client, "any"));
    tr.appendChild(locateCell);
    tbody.appendChild(tr);
  }
}

// ---- CSA tab -------------------------------------------------------
// Flip the detection mode (simple / corroborated). The server writes a
// mode file the running monitor re-reads each window, so it takes effect
// within a cycle.
async function setCsaMode(mode) {
  const res = await api("/api/csa/mode", "POST", { mode });
  const st = document.getElementById("csa-state");
  if (res && res.ok) {
    st.textContent = `Mode: ${res.mode}. Takes effect within one scan window.`;
  } else {
    st.textContent = "Couldn't set mode: " + ((res && res.message) || "error");
  }
  pollCsa();
}

// Inject a spoofed-CSA burst, then refresh the tables so the detection
// shows up right away.
async function sendCsa() {
  const btn = document.getElementById("csa-send-btn");
  const st = document.getElementById("csa-send-state");
  const payload = {
    bssid: document.getElementById("csa-bssid").value.trim(),
    cur_channel: document.getElementById("csa-cur").value.trim(),
    new_channel: document.getElementById("csa-new").value.trim(),
    ssid: document.getElementById("csa-ssid").value.trim(),
    count: parseInt(document.getElementById("csa-tx-count").value, 10) || 40,
  };
  btn.disabled = true;
  st.textContent = "Injecting CSA burst…";
  const data = await api("/api/csa/send", "POST", payload);
  btn.disabled = false;
  st.textContent = (data && data.message) || "Send failed.";
  pollCsa();   // repaint detections so the catch shows immediately
}

// Poll CSA detections: fill the flagged table + the (corroborated-only)
// pending table, and keep the mode radio in sync with the server.
async function pollCsa() {
  const data = await api("/api/csa/events");
  const mode = data.mode || "simple";
  const radio = document.querySelector(`input[name="csa-mode"][value="${mode}"]`);
  if (radio) radio.checked = true;

  const fb = document.querySelector("#csa-flagged tbody");
  fb.innerHTML = "";
  const flagged = data.flagged || [];
  if (flagged.length === 0) {
    const tr = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 7; cell.className = "muted";
    cell.textContent = "No CSA attacks flagged yet. Start the WIDS monitor (WIDS tab) and watch here.";
    tr.appendChild(cell); fb.appendChild(tr);
  } else {
    for (const e of flagged) {
      const tr = document.createElement("tr");
      tr.appendChild(td(e.bssid));
      tr.appendChild(td(e.vendor || "Unknown"));
      tr.appendChild(td(e.new_channel));
      tr.appendChild(td(e.observed_channel));   // only set for corroborated spoof catches
      tr.appendChild(td(e.mode));
      tr.appendChild(td(e.reason));
      tr.appendChild(td(e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : ""));
      fb.appendChild(tr);
    }
  }

  const pb = document.querySelector("#csa-pending tbody");
  pb.innerHTML = "";
  const pending = data.pending || [];
  if (pending.length === 0) {
    const tr = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4; cell.className = "muted";
    cell.textContent = (mode === "corroborated")
      ? "Nothing pending right now."
      : "Only used in corroborated mode.";
    tr.appendChild(cell); pb.appendChild(tr);
  } else {
    for (const e of pending) {
      const tr = document.createElement("tr");
      tr.appendChild(td(e.bssid));
      tr.appendChild(td(e.vendor || "Unknown"));
      tr.appendChild(td(e.new_channel));
      tr.appendChild(td("watching for the move…"));
      pb.appendChild(tr);
    }
  }
}

// ---- PMF tab -------------------------------------------------------
// List the devices currently on our own APs -- the valid targets for the
// deauth-vs-PMF test (we can only read the before/after station table for
// clients of our own AP).
async function loadPmfClients() {
  const data = await api("/api/pmf/clients");
  const tbody = document.querySelector("#pmf-clients tbody");
  tbody.innerHTML = "";
  let any = false;
  for (const g of (data.groups || [])) {
    for (const c of g.clients) {
      any = true;
      const tr = document.createElement("tr");
      tr.appendChild(td(c.mac));
      tr.appendChild(td(c.vendor || "Unknown"));
      tr.appendChild(td(c.signal_dbm ? c.signal_dbm + " dBm" : ""));
      tr.appendChild(td(g.ssid ? `${g.ssid} (${g.radio})` : g.radio));
      const testCell = document.createElement("td");
      const b = document.createElement("button");
      b.className = "clear-btn";
      b.textContent = "Test";
      b.onclick = () => runPmfTest(c.mac);
      testCell.appendChild(b);
      tr.appendChild(testCell);
      tbody.appendChild(tr);
    }
  }
  if (!any) {
    const tr = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5; cell.className = "muted";
    cell.textContent = "No clients on your AP right now — connect a test device to the Kitsune AP.";
    tr.appendChild(cell); tbody.appendChild(tr);
  }
}

// Fire the test. `mac` comes from a row's Test button; if absent we read
// the manual field. Blocks a few seconds while the deauth burst + recheck
// runs server-side, then shows a clear protected / not-protected verdict.
async function runPmfTest(mac) {
  const macInput = document.getElementById("pmf-mac");
  const target = mac || macInput.value.trim();
  if (mac) macInput.value = mac;
  const count = parseInt(document.getElementById("pmf-count").value, 10) || 10;
  const result = document.getElementById("pmf-result");
  const btn = document.getElementById("pmf-go");
  if (!target) { result.textContent = "Enter or pick a client MAC first."; return; }
  btn.disabled = true;
  result.textContent = `Firing ${count} spoofed deauth frames at ${target} and watching your AP…`;
  const data = await api("/api/pmf/test", "POST", { client: target, count });
  btn.disabled = false;
  if (!data || data.ok === false) {
    result.innerHTML = `<div class="pmf-fail">${(data && data.message) || "Test failed."}</div>`;
    return;
  }
  const cls = data.protected ? "pmf-protected" : "pmf-vuln";
  const before = (data.baseline_ct == null) ? "—" : data.baseline_ct + "s";
  const after = (data.after_ct == null) ? "gone" : data.after_ct + "s";
  result.innerHTML =
    `<div class="${cls}"><strong>${data.verdict}</strong></div>` +
    `<div class="muted">${data.client} on ${data.ssid || data.radio} (ch ${data.channel}) · ` +
    `connected-time before ${before}, after ${after}</div>`;
  loadPmfClients();
}

function formatWidsAlertDetails(a) {
  if (a.kind === "rogue_ap") {
    return `SSID '${a.ssid}' seen from ${a.bssid} (known: ${a.known_bssids.join(", ")})`;
  }
  if (a.kind === "privacy_downgrade") {
    return `'${a.ssid}' (${a.bssid}) now ${a.seen_privacy}, expected ${a.expected_privacy}`;
  }
  if (a.kind === "deauth_flood") {
    return `${a.count} deauth/disassoc frames in ${a.window_sec}s between ${a.addr1} and ${a.addr2}`;
  }
  if (a.kind === "beacon_flood") {
    return `Beacon flood — ${a.count} distinct fake-AP BSSIDs in ${a.window_sec}s`;
  }
  if (a.kind === "auth_flood") {
    return `Auth flood — ${a.count} auth frames from ${a.sources} senders hitting ${a.addr1} in ${a.window_sec}s`;
  }
  if (a.kind === "csa") {
    // Channel Switch Announcement: someone's telling clients to move channels.
    const chan = (a.new_channel === null || a.new_channel === undefined)
      ? "an unspecified channel" : `channel ${a.new_channel}`;
    const via = a.source === "action" ? "action frame (injected-style)" : "beacon";
    const kind = a.ext ? "extended CSA" : "CSA";
    const vendor = a.vendor && a.vendor !== "Unknown" ? ` [${a.vendor}]` : "";
    return `${kind} from ${a.addr2}${vendor} via ${via} → switch clients to ${chan}`
         + (a.count != null ? ` in ${a.count} beacons` : "");
  }
  return JSON.stringify(a);
}

async function pollWidsKnown() {
  const data = await api("/api/wids/known");
  const list = document.getElementById("wids-known-list");
  list.innerHTML = "";
  for (const n of data.networks) {
    const li = document.createElement("li");
    li.className = "chip";
    const label = document.createElement("span");
    label.textContent = n.privacy ? `${n.ssid} (${n.bssid}, ${n.privacy})` : `${n.ssid} (${n.bssid})`;
    const removeBtn = document.createElement("button");
    removeBtn.textContent = "×";
    removeBtn.onclick = () => removeWidsKnownNetwork(n.ssid, n.bssid);
    li.appendChild(label);
    li.appendChild(removeBtn);
    list.appendChild(li);
  }
}

async function addWidsKnownNetwork() {
  const ssid = document.getElementById("wids-known-ssid").value.trim();
  const bssid = document.getElementById("wids-known-bssid").value.trim();
  const privacy = document.getElementById("wids-known-privacy").value.trim();
  if (!ssid || !bssid) return;
  const data = await api("/api/wids/known/add", "POST", { ssid, bssid, privacy });
  if (data.ok === false) {
    document.getElementById("wids-state").textContent = data.message;
    return;
  }
  document.getElementById("wids-known-ssid").value = "";
  document.getElementById("wids-known-bssid").value = "";
  document.getElementById("wids-known-privacy").value = "";
  pollWidsKnown();
}

async function removeWidsKnownNetwork(ssid, bssid) {
  await api("/api/wids/known/remove", "POST", { ssid, bssid });
  pollWidsKnown();
}

async function captureWidsKnown() {
  const data = await api("/api/wids/known/capture", "POST");
  document.getElementById("wids-state").textContent =
    data.added.length ? `Added ${data.added.length} network(s) to the baseline.` : "Nothing new to add.";
  pollWidsKnown();
}

// ---- Locate (live RSSI meter) ----
// A Locate button elsewhere on the page calls this with a MAC/filter
// already decided; the manual form below it calls it with whatever's
// typed in. Either way, this fills the manual inputs too, so the UI
// always shows what's actually running, even if it was started by
// clicking a button rather than typing.

// Tune these two numbers if the meter feels off for your hardware --
// they're just "what dBm counts as weak/strong", not a hard spec.
const LOCATE_DBM_FLOOR = -90;  // 0% on the bar -- barely audible
const LOCATE_DBM_CEIL = -30;   // 100% on the bar -- right on top of it

async function startLocate(mac, filterMode) {
  document.getElementById("locate-mac").value = mac;
  document.getElementById("locate-filter").value = filterMode;
  const data = await api("/api/locate/start", "POST", { mac, filter: filterMode });
  document.getElementById("locate-state").textContent = data.message;
}

async function stopLocate() {
  const data = await api("/api/locate/stop", "POST");
  document.getElementById("locate-state").textContent = data.message;
  document.getElementById("locate-dbm").textContent = "--";
  document.getElementById("locate-sub").textContent = "Not running.";
  setLocateBarFill(0, "");
}

function setLocateBarFill(percent, strengthClass) {
  const fill = document.getElementById("locate-bar-fill");
  fill.style.width = `${percent}%`;
  fill.classList.remove("weak", "medium", "strong");
  if (strengthClass) fill.classList.add(strengthClass);
}

async function pollLocateRssi() {
  const data = await api("/api/locate/rssi");

  if (data.dbm === null) {
    document.getElementById("locate-dbm").textContent = "--";
    setLocateBarFill(0, "");
    document.getElementById("locate-sub").textContent = data.mac
      ? `Locating ${data.mac} -- no signal heard yet.`
      : "Not running.";
    return;
  }

  document.getElementById("locate-dbm").textContent = data.avg_dbm;

  const clamped = Math.max(LOCATE_DBM_FLOOR, Math.min(LOCATE_DBM_CEIL, data.avg_dbm));
  const percent = Math.round(((clamped - LOCATE_DBM_FLOOR) / (LOCATE_DBM_CEIL - LOCATE_DBM_FLOOR)) * 100);
  const strengthClass = data.avg_dbm <= -75 ? "weak" : data.avg_dbm <= -55 ? "medium" : "strong";
  setLocateBarFill(percent, strengthClass);

  document.getElementById("locate-sub").textContent =
    `${data.mac} -- last heard ${data.age_sec}s ago (instant reading: ${data.dbm} dBm)`;

  // Feed the rolling sparkline with this reading.
  pushLocateSample(data.avg_dbm);
}

// ============================================================
// LOGS TAB (generic viewer for any job's log)
// ============================================================
async function refreshLogs() {
  const job = document.getElementById("logs-job").value;
  const data = await api(`/api/logs?job=${job}`);
  document.getElementById("logs-view").textContent = data.lines.join("");
}

// ============================================================
// Polling — only the tab you're actually looking at polls.
//
// Every .tab-panel except the active one is hidden, so polling the
// hidden ones just burns requests. On this little router that pile of
// wasted requests was exhausting the browser's per-site connection
// pool -- that's what the "ERR_INSUFFICIENT_RESOURCES" console errors
// were. Each poller below is tagged with the tab it belongs to and
// only actually runs while that tab is the visible one.
// ============================================================

// Each repeating poller: which function to call, which tab it belongs
// to, and how often (ms) to run it while that tab is open.
const POLL_JOBS = [
  { fn: refreshStatus,        tab: "status",   every: 3000 },
  { fn: refreshStats,         tab: "status",   every: 3000 },
  { fn: pollConnectedClients, tab: "status",   every: 3000 },
  { fn: refreshScoreboard,    tab: "status",   every: 5000 },
  { fn: pollRadioRoles,       tab: "uplink",   every: 3000 },
  { fn: refreshUplinkStatus,  tab: "uplink",   every: 3000 },
  { fn: pollReconLog,         tab: "recon",    every: 3000 },
  { fn: pollReconAps,         tab: "recon",    every: 3000 },
  { fn: pollReconClients,     tab: "recon",    every: 3000 },
  // History changes slowly on the server side, so it polls far less often.
  { fn: refreshReconHistory,  tab: "recon",    every: 15000 },
  { fn: pollEvilTwins,        tab: "recon",    every: 5000 },
  { fn: pollDeauthLog,        tab: "deauth",   every: 3000 },
  { fn: pollKtoLog,           tab: "kto",      every: 3000 },
  { fn: pollWpsLog,           tab: "wps",      every: 3000 },
  { fn: pollManaLog,          tab: "mana",     every: 3000 },
  { fn: pollManaProbed,       tab: "mana",     every: 3000 },
  { fn: pollManaDnsLog,       tab: "mana_dns", every: 3000 },
  { fn: pollManaDnsRules,     tab: "mana_dns", every: 3000 },
  { fn: pollWidsLog,          tab: "wids",     every: 3000 },
  { fn: pollWidsAlerts,       tab: "wids",     every: 3000 },
  { fn: pollWidsPmf,          tab: "wids",     every: 3000 },
  { fn: pollWidsClientPmf,    tab: "wids",     every: 3000 },
  { fn: pollCsa,              tab: "csa",      every: 3000 },
  { fn: loadDnsSeen,          tab: "traffic",  every: 5000 },
  { fn: pollChannelSurvey,    tab: "traffic",  every: 5000 },
  // The Locate signal meter lives on the WIDS tab and wants a fast,
  // "walk around and watch the number" refresh.
  { fn: pollLocateRssi,       tab: "wids",     every: 1000 },
];

// One-time loads that run when a tab is first OPENED, not on a timer.
// These are for data only this page ever changes (AP config, capture
// list, mana SSID pool / client filters, WIDS known-networks). Loading
// them on first open keeps them fresh without a timer that could
// clobber something you're in the middle of typing.
const ON_TAB_OPEN = {
  uplink:  [loadApConfig],
  capture: [refreshCaptures],
  mana:    [pollManaPool, pollManaFilters],
  wids:    [pollWidsKnown],
  portal:  [loadPortals],
  pmf:     [loadPmfClients],
  kto:     [updateKtoFields],
};

// Remembers which tabs have already had their one-time ON_TAB_OPEN
// loads run, so re-opening a tab doesn't reload (and possibly overwrite
// something you typed).
const tabsAlreadyOpened = new Set();

// True only when `name`'s panel is the one currently showing.
function tabIsActive(name) {
  const panel = document.getElementById(name);
  return panel && panel.classList.contains("active");
}

// Run a tab's pollers right away (and its one-time loads the first
// time). Called the moment a tab is opened, so it shows fresh data at
// once instead of waiting a whole interval.
function refreshTabNow(name) {
  for (const job of POLL_JOBS) {
    if (job.tab === name) job.fn();
  }
  if (!tabsAlreadyOpened.has(name)) {
    tabsAlreadyOpened.add(name);
    for (const fn of ON_TAB_OPEN[name] || []) fn();
  }
}

// Arm every poller on its own interval, each gated so it only fires
// while its tab is the visible one.
for (const job of POLL_JOBS) {
  setInterval(() => {
    if (tabIsActive(job.tab)) job.fn();
  }, job.every);
}

// The mood fox sits in the header and is visible on every tab, so it
// polls no matter which tab is open.
setInterval(pollMood, 3000);

// Initial load: the header's mood fox, plus whichever tab we open on
// (Status by default, per the "active" classes in index.html).
initSoundAlerts();  // restore the saved 🔔 Alerts toggle state
pollMood();
refreshTabNow(document.querySelector(".tab-panel.active")?.id || "status");
