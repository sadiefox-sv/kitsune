"""
DashboardHandler: the HTTP request handler. This is the
routing layer only -- every /api/* endpoint here just validates the
request and calls into the modules above to actually do the work.
"""
from datetime import datetime
import base64
import http.server
import json
import os
import shlex
import subprocess
import threading
import time
import urllib.parse
from auth import _AUTH, _check_credentials, _set_password
from clients import check_captive_portal, get_active_uplink_mode, get_connected_clients, get_interface_ip, get_interface_status, pmf_deauth_test, scan_uplink_networks
from config import CAPTURES_DIR, CONFIG, CSA_LOG, CSA_MODE_FILE, EXPORTS_DIR, FLOOD_TOOL_SCRIPT, KNOWN_NETWORKS_FILE, LOGS_DIR, MAC_RE, MANA_SSID_POOL_FILE, WIDS_MONITOR_SCRIPT, WWW_DIR
from jobs import job_status, run_quiet, start_job, stop_job
from leds import flash_led
from logs import do_clear, get_session_stats
from mana import apply_mana_directives, ensure_mana_iface, get_mana_outfile_path, load_mana_filters, parse_mana_dns_rules, parse_mana_probed, read_list_file, save_mana_filters, write_list_file
from portals import _dhcp_lease_map, _recon_bssid_map, detect_evil_twins, get_portal_power, list_portals, set_active_portal, set_portal_power
from radios import ensure_monitor_iface, get_ap_config, get_ap_qr, get_radio_role, is_alfa_disabled, is_radio_available, set_alfa_power, set_ap_config, set_radio_role
from recon import clear_recon_history, find_latest_recon_csv, load_known_networks, load_recon_history, parse_recon_aps, parse_recon_clients, save_known_networks, update_recon_history
from stats import build_session_report, get_daily_stats, get_mood, get_system_status
from traffic import capture_and_analyze, get_channel_survey, get_dns_logging, get_dns_seen, set_dns_logging
from utils import tail_lines
from wids import csa_send, get_csa_mode, parse_csa_log, parse_locate_log, parse_wids_log, set_csa_mode

_mana_dns_conf_path = "/mnt/data/kitsune-dashboard/dnsmasq/dnsmasq-mana-sample.conf"

_mana_conf_path = "/mnt/data/approot/etc/hostapd-mana/mana-sample.conf"

def _delayed_system_cmd(cmd):
    """Give the HTTP response a moment to actually reach the browser
    before the system goes down for real."""
    time.sleep(1)
    subprocess.run(cmd)

class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    """
    Handles every incoming HTTP request. Two kinds come in:
      - Plain file requests (/, /style.css, /app.js) -> served as static
        files out of www/, via the parent class (SimpleHTTPRequestHandler
        already knows how to do this — we just redirect where it looks).
      - API calls (/api/...) -> handled by us below, returning JSON.
    """

    def translate_path(self, path):
        # Point the built-in static-file logic at WWW_DIR instead of
        # whatever directory the server happened to be launched from.
        path = path.split("?", 1)[0]
        if path == "/":
            return os.path.join(WWW_DIR, "index.html")
        return os.path.join(WWW_DIR, path.lstrip("/"))

    def end_headers(self):
        # This dashboard's files get redeployed constantly during
        # development -- without this, a browser that already cached
        # an old app.js/index.html/style.css can keep serving that
        # stale copy even after a brand new file lands on disk here,
        # which looks EXACTLY like "my change didn't take effect" even
        # though the deploy worked fine. SimpleHTTPRequestHandler
        # (the static-file half of this class) doesn't send any
        # Cache-Control header on its own, so browsers fall back to
        # their own heuristic caching -- this header overrides that
        # for every single response (static files AND the JSON API
        # calls below both funnel through end_headers()), telling the
        # browser to always refetch instead of trusting its cache.
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def _authenticated(self):
        """
        Checks this request's Authorization header against the stored
        login. Gates EVERY request -- static files included, not just
        /api/* -- because the recon/capture data shown on the page
        itself is exactly as sensitive as the actions that produce it.
        """
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[len("Basic "):]).decode()
        except Exception:
            return False
        user, _, password = decoded.partition(":")
        return _check_credentials(user, password)

    def _require_auth(self):
        """
        Sends the 401 that makes the browser pop up its own native
        login prompt. 'realm=...' is just the label that popup shows --
        it's not a path or a secret, just a display string.
        """
        body = b"login required"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Kitsune"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---- GET: status checks, log/capture listings ----
    def do_GET(self):
        if not self._authenticated():
            return self._require_auth()

        parsed = urllib.parse.urlparse(self.path)

        if parsed.path == "/api/status":
            return self._send_json(get_system_status())

        if parsed.path == "/api/captures":
            # List every saved capture file, newest first, with size in KB.
            files = []
            for fname in os.listdir(CAPTURES_DIR):
                full = os.path.join(CAPTURES_DIR, fname)
                files.append({
                    "name": fname,
                    "size_kb": round(os.path.getsize(full) / 1024, 1),
                    "modified": datetime.fromtimestamp(os.path.getmtime(full)).isoformat(),
                })
            files.sort(key=lambda f: f["modified"], reverse=True)
            return self._send_json({"captures": files})

        if parsed.path == "/api/captures/download":
            # ?name=whatever.cap -- streams one saved capture file back
            # to the browser as a download. os.path.basename() strips
            # out any "/" or "..", so a request like
            # "?name=../../etc/passwd" just becomes "passwd" and then
            # fails the "does this exact file exist inside
            # CAPTURES_DIR" check below -- it can never walk outside
            # that one folder, however it's crafted.
            qs = urllib.parse.parse_qs(parsed.query)
            requested = qs.get("name", [""])[0]
            safe_name = os.path.basename(requested)
            full_path = os.path.join(CAPTURES_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "capture not found"}, status=404)

            with open(full_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            # Generic binary type -- these are .cap/.pcap files, not
            # something a browser should ever try to render itself.
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/recon/aps":
            csv_path = find_latest_recon_csv()
            if not csv_path:
                return self._send_json({"aps": []})
            aps = parse_recon_aps(csv_path)
            update_recon_history(aps)  # feeds the "Seen before" history tab
            return self._send_json({"aps": aps})

        if parsed.path == "/api/recon/history":
            # Backs the "Seen before" table -- every BSSID Recon has
            # EVER seen (not just the current scan), newest-last-seen
            # first so whatever's active right now floats to the top.
            history = load_recon_history()
            rows = [dict(entry, bssid=bssid) for bssid, entry in history.items()]
            rows.sort(key=lambda r: r["last_seen"], reverse=True)
            return self._send_json({"history": rows})

        if parsed.path == "/api/recon/clients":
            # Same latest-CSV source as /api/recon/aps, just the
            # STATION section instead of the AP section -- backs the
            # Recon tab's "Clients seen" table (and is what the
            # Status tab's "Clients probed today" stat card links to).
            csv_path = find_latest_recon_csv()
            if not csv_path:
                return self._send_json({"clients": []})
            return self._send_json({"clients": parse_recon_clients(csv_path)})

        if parsed.path == "/api/radios/clients":
            # Backs the Status tab's "Connected now" widget -- see
            # get_connected_clients() for which radios get included.
            return self._send_json({"groups": get_connected_clients()})

        if parsed.path == "/api/uplink/status":
            # Snapshot for the Uplink tab: which mode is active ('wan',
            # a radio name, or 'none'), whether that radio's WiFi side
            # has an IP yet, and whether a captive portal is blocking
            # real internet access right now. Skip the portal check
            # entirely if nothing is up -- nothing to check yet, and it
            # would just time out slowly.
            mode = get_active_uplink_mode()
            if mode in CONFIG["RADIOS"]:
                wifi_status = get_interface_status(CONFIG["RADIOS"][mode]["network"])
                wifi_connected = wifi_status.get("up", False)
                wifi_ip = get_interface_ip(wifi_status)
            else:
                wifi_connected = False
                wifi_ip = None
            portal = check_captive_portal() if mode != "none" else {"portal_detected": False}
            return self._send_json({
                "mode": mode,
                "wifi_connected": wifi_connected,
                "wifi_ip": wifi_ip,
                **portal,
            })

        if parsed.path == "/api/radios/status":
            # Current off/AP/STA role of every flip-able router radio,
            # PLUS the Alfa's separate on/off power switch, all for the
            # Uplink tab's "Radio roles" controls in one call.
            status = {radio: {"role": get_radio_role(radio),
                              "available": is_radio_available(radio)}
                      for radio in CONFIG["RADIOS"]}
            status["alfa"] = {"role": "off" if is_alfa_disabled() else "on"}
            return self._send_json(status)

        if parsed.path == "/api/radios/ap_config":
            # Current SSID + open/password-protected state of each
            # router radio's own AP, for the Uplink tab's "AP SSID &
            # password" form. Never includes the actual password --
            # see get_ap_config()'s docstring for why.
            return self._send_json({
                radio: get_ap_config(radio) for radio in CONFIG["RADIOS"]
            })

        if parsed.path == "/api/logs":
            # ?job=recon|capture|wps picks which log to tail; default recon.
            qs = urllib.parse.parse_qs(parsed.query)
            job = qs.get("job", ["recon"])[0]
            logfile = os.path.join(LOGS_DIR, f"{job}.log")
            if not os.path.exists(logfile):
                return self._send_json({"lines": []})
            lines = tail_lines(logfile, n=200)
            return self._send_json({"lines": lines})

        if parsed.path == "/api/mana_dns/rules":
            return self._send_json({"rules": parse_mana_dns_rules(_mana_dns_conf_path)})

        if parsed.path == "/api/mana/probed":
            # Backs the Mana tab's probed-clients table. _mana_conf_path
            # is whichever hostapd-mana config /api/mana/start last used
            # -- we read ITS mana_outfile= line to find the actual probe
            # log, rather than assuming a fixed path.
            outfile_path = get_mana_outfile_path(_mana_conf_path)
            return self._send_json({"probed": parse_mana_probed(outfile_path)})

        if parsed.path == "/api/mana/pool":
            # Backs the Mana tab's SSID Pool list -- just the saved
            # file, read back out. Empty list = pool feature is off,
            # mana responds to every probed SSID like before.
            return self._send_json({"ssids": read_list_file(MANA_SSID_POOL_FILE)})

        if parsed.path == "/api/mana/filters":
            # Backs the Mana tab's client-filter controls (mode +
            # the MAC list for whichever mode is active).
            return self._send_json(load_mana_filters())

        if parsed.path == "/api/wids/known":
            # Backs the WIDS tab's "known networks" baseline list --
            # the SSIDs/BSSIDs the monitor diffs every Recon scan
            # against to catch an evil twin or a weakened network.
            return self._send_json({"networks": load_known_networks()})

        if parsed.path == "/api/wids/alerts":
            # Backs the WIDS tab's alert history table. Reads
            # wids_monitor.py's own log -- see parse_wids_log() for
            # why that log file IS the alert history, not a separate
            # database.
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            return self._send_json({"alerts": data["alerts"], "last_heartbeat": data["last_heartbeat"]})

        if parsed.path == "/api/wids/pmf":
            # Backs the WIDS tab's "PMF posture" table -- one row per
            # nearby AP showing whether 802.11w (Management Frame
            # Protection) is required, capable/optional, disabled, or
            # not applicable (open/WEP network).
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            recon = _recon_bssid_map()
            leases = _dhcp_lease_map()
            rows = []
            for row in data["pmf"].values():
                row = dict(row)
                b = row.get("bssid", "").upper()
                info = recon.get(b, {})
                lease = leases.get(b, {})   # an AP is rarely our DHCP client,
                                            # but a repeater/mesh node can be
                row["essid"] = info.get("essid", "")
                row["channel"] = info.get("channel", "")
                row["signal"] = info.get("signal", "")
                row["ip"] = lease.get("ip", "")
                row["hostname"] = lease.get("hostname", "")
                rows.append(row)
            return self._send_json({"pmf": rows})

        if parsed.path == "/api/pmf/clients":
            # Devices on our own APs -- the candidates for the PMF deauth test.
            return self._send_json({"groups": get_connected_clients()})

        if parsed.path == "/api/csa/events":
            # Backs the dedicated CSA tab: flagged detections + (in
            # corroborated mode) the BSSIDs currently being verified, plus
            # the active mode so the toggle reflects reality.
            data = parse_csa_log()
            data["mode"] = get_csa_mode()
            return self._send_json(data)

        if parsed.path == "/api/wids/client_pmf":
            # Backs the WIDS tab's "Client PMF" table -- one row per
            # client seen (re)associating, showing whether 802.11w is
            # required/capable/disabled on the CLIENT side, i.e. whether
            # a deauth against it would actually work. Enriched with the
            # joined AP's network name (from recon) and the client's IP +
            # hostname (from our DHCP leases, if it's on our network).
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            recon = _recon_bssid_map()
            leases = _dhcp_lease_map()
            rows = []
            for row in data["client_pmf"].values():
                row = dict(row)
                row["essid"] = recon.get(row.get("ap", "").upper(), {}).get("essid", "")
                lease = leases.get(row.get("client", "").upper(), {})
                row["ip"] = lease.get("ip", "")
                row["hostname"] = lease.get("hostname", "")
                rows.append(row)
            return self._send_json({"clients": rows})

        if parsed.path == "/api/portal/list":
            # Backs the Captive Portal tab: the splash options available
            # on this box plus which one opennds is currently serving.
            portals, active = list_portals()
            return self._send_json({
                "portals": portals,
                "active": active,
                "portal_on": get_portal_power(),
            })

        if parsed.path == "/api/recon/eviltwins":
            # Named networks seen under more than one BSSID in the latest
            # recon scan -- the evil-twin "worth a look" flag.
            return self._send_json({"twins": detect_evil_twins()})

        if parsed.path == "/api/stats/session":
            # The session scoreboard counters (all counted from existing
            # files/logs -- nothing new recorded).
            return self._send_json(get_session_stats())

        if parsed.path == "/api/dns/seen":
            # Recent DNS lookups from connected clients (only populated
            # while logging is on). Plus the toggle's current state so
            # the tab can show on/off correctly.
            return self._send_json({
                "enabled": get_dns_logging(),
                "queries": get_dns_seen(),
            })

        if parsed.path == "/api/channels/survey":
            # Per-channel airtime busy% from the radio's own survey data.
            return self._send_json({"channels": get_channel_survey()})

        if parsed.path == "/api/ap/qr":
            # "Scan to join" WiFi QR for a radio's AP (defaults radio0).
            radio = urllib.parse.parse_qs(parsed.query).get("radio", ["radio0"])[0]
            return self._send_json(get_ap_qr(radio))

        if parsed.path == "/api/locate/rssi":
            # Backs the live RSSI meter -- just the single latest
            # reading plus its age, not a history (see
            # parse_locate_log() for why).
            return self._send_json(parse_locate_log(os.path.join(LOGS_DIR, "locate.log")))

        if parsed.path == "/api/stats":
            # "Today" numbers for the Status tab -- see get_daily_stats()
            # for why these are computed fresh from disk every time
            # rather than kept as counters that could drift. Two more
            # LIVE numbers get merged in here rather than living in
            # get_daily_stats() itself, since they're not "today"
            # totals at all -- they're "right now" snapshots.
            stats = get_daily_stats()
            stats["clients_connected_now"] = sum(
                len(group["clients"]) for group in get_connected_clients()
            )
            stats["jobs_running_count"] = sum(
                1 for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")
                if job_status(name)["running"]
            )
            return self._send_json(stats)

        if parsed.path == "/api/mood":
            # Feeds the little fox-face widget. See get_mood() for the
            # (deliberately simple) logic behind which word comes back.
            return self._send_json(get_mood())

        if parsed.path == "/api/session/download":
            # ?file=session-TIMESTAMP.zip -- the file a prior POST
            # /api/session/export just built. basename() + checking it
            # actually lives in EXPORTS_DIR stops a crafted
            # "../../etc/passwd"-style path from walking out of that
            # folder; anything that doesn't resolve to a real file we
            # already created in there is just "not found", nothing more.
            qs = urllib.parse.parse_qs(parsed.query)
            requested = qs.get("file", [""])[0]
            safe_name = os.path.basename(requested)
            full_path = os.path.join(EXPORTS_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "export not found"}, status=404)

            with open(full_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        # Anything else (/, /style.css, /app.js, ...) is a static file.
        return super().do_GET()

    # ---- POST: start/stop actions ----
    def do_POST(self):
        if not self._authenticated():
            return self._require_auth()

        # declared up front: do_clear() below reads the CURRENT value,
        # and the /api/mana_dns/start branch further down reassigns it
        global _mana_dns_conf_path

        parsed = urllib.parse.urlparse(self.path)
        body = self._read_json_body()

        iface = ensure_monitor_iface()
        iface_dependent_paths = {
            "/api/recon/start", "/api/capture/start", "/api/deauth/start",
            "/api/kto/start",
            "/api/wps/start", "/api/monitor/enable", "/api/mana/start",
            "/api/wids/start", "/api/locate/start",
        }
        # "/api/deauth/start" was missing from this set -- it uses
        # `iface` directly below (passed straight into the airodump-ng
        # command) just like Recon/Capture/WPS, but without this gate
        # that would have meant literally the string "None" getting
        # passed to airodump-ng instead of a clean error. Caught while
        # adding the Alfa off-switch below, since turning the Alfa off
        # makes iface is None a routine, on-purpose situation now
        # instead of only "it's unplugged" -- worth fixing regardless
        # of which path led to None.
        if iface is None and parsed.path in iface_dependent_paths:
            if is_alfa_disabled():
                message = (
                    "Alfa radio is turned off -- turn it back on from "
                    "the Uplink tab first."
                )
            else:
                message = (
                    "Alfa not detected -- no rtw88_8812au-bound radio "
                    "found. Check it's plugged in (hub or direct port) "
                    "and try again."
                )
            return self._send_json({"ok": False, "message": message}, status=503)

        if parsed.path == "/api/recon/start":
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            prefix = os.path.join(CAPTURES_DIR, f"recon-{ts}")
            # airodump-ng: passive scan, writes CSV + pcap at this prefix.
            # --write-interval keeps the CSV fresh on disk every second
            # instead of only when the process exits.
            cmd = ["airodump-ng", "--write-interval", "1", "--write", prefix, iface]
            ok, msg = start_job("recon", cmd, os.path.join(LOGS_DIR, "recon.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/recon/stop":
            ok, msg = stop_job("recon")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/capture/start":
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            outfile = os.path.join(CAPTURES_DIR, f"capture-{ts}.pcap")
            cmd = ["tcpdump", "-i", iface, "-w", outfile]
            ok, msg = start_job("capture", cmd, os.path.join(LOGS_DIR, "capture.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/capture/stop":
            ok, msg = stop_job("capture")
            if ok:
                # Momentary "got something" flash -- separate from the
                # steady-state LEDs sync_leds() maintains, since this is
                # a one-off event, not an ongoing state.
                flash_led(CONFIG["LEDS"]["capture_alert"])
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/pmf/test":
            # Live deauth-vs-PMF test against a client on our own AP.
            client = (body or {}).get("client", "").strip()
            if not client or not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "A valid client MAC is required."}, status=400)
            try:
                count = int((body or {}).get("count", 10))
            except (TypeError, ValueError):
                count = 10
            count = max(1, min(32, count))   # keep the burst sane
            return self._send_json(pmf_deauth_test(client, count))

        if parsed.path == "/api/csa/send":
            # Inject a spoofed-CSA burst so you can watch the detector catch
            # it. bssid = the AP to impersonate; new_channel = the move it
            # announces; cur_channel = where to transmit (and claim to be on).
            b = body or {}
            bssid = b.get("bssid", "").strip()
            cur = b.get("cur_channel", "").strip()
            new = b.get("new_channel", "").strip()
            if not bssid or not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "A valid spoof/target BSSID is required."}, status=400)
            if not new or not new.isdigit():
                return self._send_json({"ok": False, "message": "A numeric 'new channel' to announce is required."}, status=400)
            if cur and not cur.isdigit():
                return self._send_json({"ok": False, "message": "Current channel must be a number."}, status=400)
            try:
                count = int(b.get("count", 40))
            except (TypeError, ValueError):
                count = 40
            count = max(1, min(500, count))
            return self._send_json(csa_send(bssid, cur, new, count, b.get("ssid", "").strip()))

        if parsed.path == "/api/csa/mode":
            # Flip the CSA detection mode. The running monitor re-reads the
            # mode file every window, so this takes effect within one cycle.
            ok, msg = set_csa_mode((body or {}).get("mode", ""))
            return self._send_json({"ok": ok, "message": msg, "mode": msg if ok else get_csa_mode()})

        if parsed.path == "/api/clear":
            # Wipe the data behind one section, or everything. The target
            # is validated against the allow-list inside do_clear().
            target = (body or {}).get("target", "")
            ok, msg = do_clear(target, _mana_dns_conf_path)
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/traffic/capture":
            # Wave 2b: short synchronous capture + analysis. Blocks for
            # `seconds` while tcpdump runs, then returns the protocol
            # breakdown, top talkers and mDNS/SSDP discovery in one shot.
            try:
                secs = int(body.get("seconds", 8))
            except (TypeError, ValueError):
                secs = 8
            secs = max(3, min(120, secs))   # clamp to a sane 3-120s window
            return self._send_json(capture_and_analyze(seconds=secs))

        if parsed.path == "/api/deauth/start":
            # Classic deauth + handshake capture: lock airodump-ng onto
            # the target AP's channel, fire repeated aireplay-ng deauth
            # bursts to kick a client into reconnecting, and after each
            # burst check the capture for a WPA handshake. All of that
            # runs as ONE background job (a small shell script) so
            # stop_job() can tear down airodump-ng and the deauth loop
            # together with a single killpg() -- see start_job()'s own
            # docstring for why that matters.
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            client = body.get("client", "").strip()

            if not bssid:
                return self._send_json({"ok": False, "message": "Target BSSID is required."}, status=400)
            if not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "Target BSSID doesn't look like a MAC address."}, status=400)
            if client and not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "Client MAC doesn't look like a MAC address."}, status=400)
            if channel and not channel.isdigit():
                return self._send_json({"ok": False, "message": "Channel must be a number."}, status=400)

            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            prefix = os.path.join(CAPTURES_DIR, f"deauth-{ts}")
            cap_file = f"{prefix}-01.cap"

            # airodump-ng: locked to this one AP (and its channel, if we
            # were given one) instead of a full passive scan -- this is
            # what's actually writing the capture file we check below.
            airodump_cmd = ["airodump-ng", "--bssid", bssid, "--write-interval", "1", "--write", prefix]
            if channel:
                airodump_cmd += ["--channel", channel]
            airodump_cmd.append(iface)

            # aireplay-ng: --deauth 5 sends 5 deauth frames to the AP and
            # 5 to the client (or broadcast, if no client MAC was given)
            # -- enough to provoke a reconnect without being needlessly
            # loud on the air. Repeated below every 8s until stopped.
            aireplay_cmd = ["aireplay-ng", "--deauth", "5", "-a", bssid]
            if client:
                aireplay_cmd += ["-c", client]
            aireplay_cmd.append(iface)

            # aircrack-ng -b <bssid> auto-selects that one network instead
            # of prompting interactively, and `< /dev/null` guarantees it
            # gets an immediate EOF instead of hanging on stdin even if it
            # tries to prompt anyway -- verified against real-world usage
            # (aircrack-ng's own summary table prints "(1 handshake)" next
            # to a network once one's been seen, which is what we grep for).
            check_cmd = ["aircrack-ng", "-b", bssid, cap_file]

            # Every piece above is shlex.join'd into its OWN quoted argv
            # string before going anywhere near this script -- bssid/
            # channel/client are already validated as MAC/digits-only
            # above, but quoting them too is a free extra layer rather
            # than trusting validation alone.
            script = (
                f"{shlex.join(airodump_cmd)} &\n"
                f"sleep 3\n"  # give airodump a moment to lock onto the channel first
                f"while true; do\n"
                f"  echo \"--- deauth burst $(date) ---\"\n"
                f"  {shlex.join(aireplay_cmd)}\n"
                f"  sleep 8\n"
                f"  if {shlex.join(check_cmd)} < /dev/null 2>/dev/null | grep -q '1 handshake'; then\n"
                f"    echo 'HANDSHAKE CAPTURED'\n"
                f"  fi\n"
                f"done\n"
            )
            cmd = ["sh", "-c", script]
            ok, msg = start_job("deauth", cmd, os.path.join(LOGS_DIR, "deauth.log"))
            return self._send_json({"ok": ok, "message": msg, "capture_file": cap_file})

        if parsed.path == "/api/deauth/stop":
            ok, msg = stop_job("deauth")
            # Tell the caller whether a handshake ever showed up during
            # this run, so the Deauth tab can say so plainly on stop
            # instead of making you go read the log yourself.
            handshake = False
            logfile = os.path.join(LOGS_DIR, "deauth.log")
            if os.path.exists(logfile):
                handshake = any("HANDSHAKE CAPTURED" in line for line in tail_lines(logfile, n=500))
            return self._send_json({"ok": ok, "message": msg, "handshake_captured": handshake})

        if parsed.path == "/api/kto/start":
            # KTO -- flood tools, three modes (one job at a time):
            #   deauth : continuous deauth/disassoc flood (aireplay --deauth 0)
            #   beacon : fake-AP beacon spam           (mdk4 <if> b)
            #   auth   : auth-request flood on a target (mdk4 <if> a -a <bssid>)
            # Beacon/auth need mdk4; deauth uses aireplay-ng (always present).
            mode = body.get("mode", "deauth").strip()
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            client = body.get("client", "").strip()
            ssid = body.get("ssid", "").strip()

            if channel and not channel.isdigit():
                return self._send_json({"ok": False, "message": "Channel must be a number."}, status=400)
            if bssid and not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "Target BSSID doesn't look like a MAC address."}, status=400)
            if client and not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "Client MAC doesn't look like a MAC address."}, status=400)

            # Optional channel lock first (so the flood lands on the target's
            # channel); shlex.join quotes every already-validated value.
            lines = []
            if channel:
                lines.append(shlex.join(["iw", "dev", iface, "set", "channel", channel]))

            if mode == "deauth":
                if not bssid:
                    return self._send_json({"ok": False, "message": "A target BSSID is required for a deauth flood."}, status=400)
                cmd = ["aireplay-ng", "--deauth", "0", "-a", bssid]
                if client:
                    cmd += ["-c", client]
                cmd.append(iface)
                lines.append(shlex.join(cmd))
            elif mode == "beacon":
                # Our own flooder (mdk4 isn't packaged for this target).
                cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", iface, "--mode", "beacon"]
                if channel:
                    cmd += ["--channel", channel]
                if ssid:
                    cmd += ["--ssid", ssid]
                lines.append(shlex.join(cmd))
            elif mode == "auth":
                if not bssid:
                    return self._send_json({"ok": False, "message": "A target BSSID is required for an auth flood."}, status=400)
                cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", iface, "--mode", "auth", "--bssid", bssid]
                if channel:
                    cmd += ["--channel", channel]
                lines.append(shlex.join(cmd))
            else:
                return self._send_json({"ok": False, "message": f"Unknown flood mode '{mode}'."}, status=400)

            script = "\n".join(lines) + "\n"
            ok, msg = start_job("kto", ["sh", "-c", script], os.path.join(LOGS_DIR, "kto.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/kto/stop":
            ok, msg = stop_job("kto")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wps/start":
            # Reaver needs to know which AP to target (bssid), and
            # optionally which channel to lock to instead of hopping.
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            if not bssid:
                return self._send_json({"ok": False, "message": "bssid is required"}, status=400)
            cmd = ["reaver", "-i", iface, "-b", bssid, "-vv"]
            if channel:
                cmd += ["-c", channel]
            ok, msg = start_job("wps", cmd, os.path.join(LOGS_DIR, "wps.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wps/stop":
            ok, msg = stop_job("wps")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/radios/role":
            # Flip one router radio's off/AP/STA role. Independent of
            # /api/uplink/mode below -- flipping a radio to STA doesn't
            # by itself make it the active uplink; you still pick that
            # separately.
            radio = body.get("radio", "").strip()
            role = body.get("role", "").strip()
            ok, msg = set_radio_role(radio, role)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/radios/ap_config":
            # Change a radio's own AP SSID and/or password. Body:
            # {"radio": "radio0"|"radio1", "ssid": "...", "password": "..."}
            # -- empty password means open network.
            radio = body.get("radio", "").strip()
            ssid = body.get("ssid", "").strip()
            password = body.get("password", "")
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio"}, status=400)
            ok, msg = set_ap_config(radio, ssid, password)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/alfa/power":
            # The Alfa's own on/off switch -- separate control from the
            # router radios above (see set_alfa_power()'s docstring for
            # why it's a plain on/off rather than off/AP/STA).
            turn_on = bool(body.get("on"))
            ok, msg = set_alfa_power(turn_on)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 409)

        if parsed.path == "/api/portal/set":
            # Switch the captive portal splash. set_active_portal()
            # only accepts a filename from the PORTALS allow-list that
            # also exists on disk, so the request can't point opennds at
            # an arbitrary file.
            script = body.get("portal", "").strip()
            ok, msg = set_active_portal(script)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/portal/power":
            # Master on/off for the captive portal (opennds). Off lets
            # clients through with no splash at all.
            ok, msg = set_portal_power(bool(body.get("on")))
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/dns/logging":
            # Turn client DNS-query logging on/off. Off by default --
            # this is opt-in per demo, not a standing tap.
            ok, msg = set_dns_logging(bool(body.get("on")))
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/uplink/scan":
            radio = body.get("radio", "").strip()
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio", "networks": []}, status=400)
            if get_radio_role(radio) != "sta":
                return self._send_json({
                    "ok": False,
                    "message": f"{radio} isn't in STA role -- flip it first",
                    "networks": [],
                })
            return self._send_json({"ok": True, "networks": scan_uplink_networks(radio)})

        if parsed.path == "/api/uplink/connect":
            radio = body.get("radio", "").strip()
            ssid = body.get("ssid", "").strip()
            password = body.get("password", "")
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio"}, status=400)
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            if get_radio_role(radio) != "sta":
                return self._send_json({"ok": False, "message": f"{radio} isn't in STA role -- flip it first"})

            section = CONFIG["RADIOS"][radio]["sta_section"]
            # Write the chosen network into that radio's STA wifi-iface
            # section. Open networks get encryption=none and no key;
            # anything with a password gets WPA2-PSK, which covers the
            # overwhelming majority of hotel/conference/home networks.
            run_quiet(["uci", "set", f"wireless.{section}.ssid={ssid}"])
            if password:
                run_quiet(["uci", "set", f"wireless.{section}.encryption=psk2"])
                run_quiet(["uci", "set", f"wireless.{section}.key={password}"])
            else:
                run_quiet(["uci", "set", f"wireless.{section}.encryption=none"])
            run_quiet(["uci", "commit", "wireless"])

            # Reload the radio with the new SSID/key, then bring that
            # radio's own logical network up so it actually requests a
            # DHCP lease. This does NOT touch "wan" or the other radio
            # -- call /api/uplink/mode separately to make this radio's
            # network the active default route.
            run_quiet(["wifi", "reload"])
            run_quiet(["ifup", CONFIG["RADIOS"][radio]["network"]])

            return self._send_json({"ok": True, "message": f"attempting connection to {ssid} on {radio}"})

        if parsed.path == "/api/uplink/mode":
            # Switches which uplink is the active default route: "wan",
            # or a radio name ("radio0"/"radio1"). Always brings every
            # OTHER uplink-capable interface down first -- running more
            # than one at once just means them racing for the default
            # route. Picking a radio here does NOT flip its role for
            # you -- it has to already be in STA role (via
            # /api/radios/role) or there's nothing to bring up.
            mode = body.get("mode", "").strip()
            wifi_networks = [cfg["network"] for cfg in CONFIG["RADIOS"].values()]

            if mode == "wan":
                for net in wifi_networks:
                    run_quiet(["ifdown", net])
                run_quiet(["ifup", "wan"])
            elif mode in CONFIG["RADIOS"]:
                if get_radio_role(mode) != "sta":
                    return self._send_json({
                        "ok": False,
                        "message": f"{mode} isn't in STA role yet -- flip it first",
                    })
                run_quiet(["ifdown", "wan"])
                for net in wifi_networks:
                    if net != CONFIG["RADIOS"][mode]["network"]:
                        run_quiet(["ifdown", net])
                run_quiet(["ifup", CONFIG["RADIOS"][mode]["network"]])
            else:
                return self._send_json({"ok": False, "message": "mode must be 'wan' or a radio name"}, status=400)

            return self._send_json({"ok": True, "message": f"switched to {mode}"})

        if parsed.path == "/api/mana/start":
            global _mana_conf_path
            # ensure_monitor_iface() (top of do_POST) already confirmed
            # the Alfa is present via iface_dependent_paths above. Now
            # create mana's own AP-mode interface -- separate from mon0,
            # so Recon/Capture/WPS keep working on mon0 untouched.
            mana_iface = ensure_mana_iface()
            if mana_iface is None:
                message = (
                    "Alfa radio is turned off -- turn it back on from the Uplink tab first."
                    if is_alfa_disabled() else
                    "Alfa not detected -- couldn't create mana0."
                )
                return self._send_json({"ok": False, "message": message}, status=503)

            # Config path is optional in the request body; defaults to
            # the sample conf dropped in /etc/hostapd-mana/.
            conf_path = body.get("config", "/mnt/data/approot/etc/hostapd-mana/mana-sample.conf").strip()
            if not os.path.exists(conf_path):
                return self._send_json({
                    "ok": False,
                    "message": f"config not found: {conf_path}",
                }, status=400)

            # Make sure the log-output directory the conf's
            # mana_outfile= points at actually exists before we launch.
            os.makedirs(os.path.join(CONFIG["DATA_DIR"], "mana"), exist_ok=True)

            # Remember this path -- Reload and the probed-clients table
            # (/api/mana/probed, which reads THIS file's mana_outfile=
            # line) both need to know which config is actually live.
            _mana_conf_path = conf_path

            # Patch in whatever SSID pool / MAC filters are currently
            # saved on the dashboard BEFORE hostapd-mana reads this
            # file. If nothing's saved (pool empty, filters "off"),
            # this is a no-op and mana behaves exactly as it always
            # did -- respond to every SSID, no MAC filtering.
            apply_mana_directives(conf_path)

            cmd = ["hostapd-mana", conf_path]
            ok, msg = start_job("mana", cmd, os.path.join(LOGS_DIR, "mana.log"))
            return self._send_json({"ok": ok, "message": msg, "iface": mana_iface})

        if parsed.path == "/api/mana/stop":
            ok, msg = stop_job("mana")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana/reload":
            # Stop + start again with the SAME config path it was last
            # running with -- mirrors /api/mana_dns/reload below. Lets
            # you edit mana-sample.conf by hand (new SSIDs, allowed-MACs
            # list, etc.) and pick the change up with one click.
            if not job_status("mana")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "mana isn't running -- nothing to reload.",
                }, status=400)
            stop_job("mana")
            # Re-apply the current pool/filter settings too, in case
            # they were changed on the dashboard since mana last
            # started (this is exactly what "Reload" is for).
            apply_mana_directives(_mana_conf_path)
            cmd = ["hostapd-mana", _mana_conf_path]
            ok, msg = start_job("mana", cmd, os.path.join(LOGS_DIR, "mana.log"))
            return self._send_json({"ok": ok, "message": f"reloaded: {msg}"})

        # ---- Mana SSID Pool ----
        # A curated whitelist of SSIDs for mana to impersonate, instead
        # of the hostapd-mana default of "respond to literally every
        # SSID any nearby device probes for." Saved to disk immediately;
        # doesn't take effect on an already-running mana until the next
        # Start or Reload (both call apply_mana_directives() above).

        if parsed.path == "/api/mana/pool/add":
            ssid = (body.get("ssid") or "").strip()
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            pool = read_list_file(MANA_SSID_POOL_FILE)
            pool.append(ssid)
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "ssids": read_list_file(MANA_SSID_POOL_FILE)})

        if parsed.path == "/api/mana/pool/remove":
            ssid = (body.get("ssid") or "").strip()
            pool = [s for s in read_list_file(MANA_SSID_POOL_FILE) if s != ssid]
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "ssids": pool})

        if parsed.path == "/api/mana/pool/capture":
            # One-click harvest: pulls every ESSID currently visible in
            # the latest recon scan AND every ESSID mana has already
            # seen a client probe for, then adds anything new to the
            # pool. Lets you build a pool from what's actually around
            # you instead of typing SSIDs in by hand.
            harvested = set()
            csv_path = find_latest_recon_csv()
            if csv_path:
                for ap in parse_recon_aps(csv_path):
                    if ap["essid"]:
                        harvested.add(ap["essid"])
            outfile_path = get_mana_outfile_path(_mana_conf_path)
            for probe in parse_mana_probed(outfile_path):
                if probe["ssid"]:
                    harvested.add(probe["ssid"])
            pool = read_list_file(MANA_SSID_POOL_FILE)
            added = [s for s in harvested if s not in pool]
            pool.extend(added)
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "added": added, "ssids": pool})

        # ---- Mana Client Filters ----
        # Allow/deny list of client MACs mana will respond to at all
        # (mana_macacl=1 makes this suppress even probe responses, not
        # just association -- see apply_mana_directives() for exactly
        # which hostapd-mana directives this maps to).

        if parsed.path == "/api/mana/filters/mode":
            mode = (body.get("mode") or "").strip()
            if mode not in ("off", "allow", "deny"):
                return self._send_json({"ok": False, "message": "mode must be 'off', 'allow', or 'deny'"}, status=400)
            filters = load_mana_filters()
            filters["mode"] = mode
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        if parsed.path == "/api/mana/filters/add":
            mac = (body.get("mac") or "").strip()
            if not MAC_RE.match(mac):
                return self._send_json({"ok": False, "message": "mac must look like AA:BB:CC:DD:EE:FF"}, status=400)
            filters = load_mana_filters()
            if mac not in filters["macs"]:
                filters["macs"].append(mac)
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        if parsed.path == "/api/mana/filters/remove":
            mac = (body.get("mac") or "").strip()
            filters = load_mana_filters()
            filters["macs"] = [m for m in filters["macs"] if m != mac]
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        # ---- WIDS (Wireless Intrusion Detection) ----
        # Starts wids_monitor.py (a separate, standalone script -- see
        # its own docstring) as a background job, same start_job()/
        # stop_job() mechanism as every other feature on this
        # dashboard. It's entirely passive: it only ever LISTENS on
        # the monitor interface, never transmits -- see the big
        # comment at the top of wids_monitor.py if that needs
        # double-checking.

        if parsed.path == "/api/wids/start":
            # Optional tuning knobs, both with sane defaults so a
            # plain "Start" click with no body works fine.
            window = body.get("window", 5)
            threshold = body.get("deauth_threshold", 20)
            try:
                window = float(window)
                threshold = int(threshold)
            except (TypeError, ValueError):
                return self._send_json({"ok": False, "message": "window/deauth_threshold must be numbers"}, status=400)

            cmd = [
                "python3", "-u", WIDS_MONITOR_SCRIPT,
                "--iface", iface,
                "--recon-dir", CAPTURES_DIR,
                "--known-file", KNOWN_NETWORKS_FILE,
                "--window", str(window),
                "--deauth-threshold", str(threshold),
                "--csa-file", CSA_LOG,
                "--csa-mode-file", CSA_MODE_FILE,
            ]
            ok, msg = start_job("wids", cmd, os.path.join(LOGS_DIR, "wids.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wids/stop":
            ok, msg = stop_job("wids")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wids/known/add":
            ssid = (body.get("ssid") or "").strip()
            bssid = (body.get("bssid") or "").strip()
            privacy = (body.get("privacy") or "").strip()  # optional -- enables downgrade detection for this entry
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            if not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "bssid must look like AA:BB:CC:DD:EE:FF"}, status=400)
            networks = load_known_networks()
            # Replace any existing entry for this exact (ssid, bssid) pair
            # rather than piling up duplicates if "privacy" gets edited later.
            networks = [n for n in networks if not (n["ssid"] == ssid and n["bssid"].upper() == bssid.upper())]
            entry = {"ssid": ssid, "bssid": bssid}
            if privacy:
                entry["privacy"] = privacy
            networks.append(entry)
            save_known_networks(networks)
            return self._send_json({"ok": True, "networks": networks})

        if parsed.path == "/api/wids/known/remove":
            ssid = (body.get("ssid") or "").strip()
            bssid = (body.get("bssid") or "").strip()
            networks = load_known_networks()
            networks = [n for n in networks if not (n["ssid"] == ssid and n["bssid"].upper() == bssid.upper())]
            save_known_networks(networks)
            return self._send_json({"ok": True, "networks": networks})

        if parsed.path == "/api/wids/known/capture":
            # One-click bootstrap: trust everything currently visible
            # in the latest Recon scan. Meant for "I'm standing in my
            # own home/office right now" -- review the list afterward
            # and remove anything that shouldn't be trusted.
            csv_path = find_latest_recon_csv()
            added = []
            if csv_path:
                networks = load_known_networks()
                existing = {(n["ssid"], n["bssid"].upper()) for n in networks}
                for ap in parse_recon_aps(csv_path):
                    if not ap["essid"]:
                        continue  # hidden SSID -- nothing to key the baseline on
                    key = (ap["essid"], ap["bssid"].upper())
                    if key not in existing:
                        entry = {"ssid": ap["essid"], "bssid": ap["bssid"]}
                        if ap["privacy"]:
                            entry["privacy"] = ap["privacy"]
                        networks.append(entry)
                        existing.add(key)
                        added.append(entry)
                save_known_networks(networks)
            return self._send_json({"ok": True, "added": added, "networks": load_known_networks()})

        # ---- Locate: live RSSI meter for one MAC ----
        # The ham-radio fox-hunt technique -- walk around and watch a
        # single signal-strength number, no multi-antenna hardware or
        # triangulation involved. Entirely passive, exactly like WIDS
        # itself: wids_monitor.py's --locate mode only ever listens.

        if parsed.path == "/api/locate/start":
            mac = (body.get("mac") or "").strip()
            # "deauth" restricts readings to just deauth/disassoc frames
            # from this MAC -- see locate_loop()'s docstring in
            # wids_monitor.py for why that matters when the target is a
            # spoofed BSSID rather than a device's own real address.
            filter_mode = body.get("filter", "any")
            if not MAC_RE.match(mac):
                return self._send_json({"ok": False, "message": "mac must look like AA:BB:CC:DD:EE:FF"}, status=400)
            if filter_mode not in ("any", "deauth"):
                return self._send_json({"ok": False, "message": "filter must be 'any' or 'deauth'"}, status=400)

            cmd = [
                "python3", "-u", WIDS_MONITOR_SCRIPT,
                "--iface", iface,
                "--recon-dir", CAPTURES_DIR,
                "--known-file", KNOWN_NETWORKS_FILE,
                "--locate", mac,
                "--locate-filter", filter_mode,
            ]
            ok, msg = start_job("locate", cmd, os.path.join(LOGS_DIR, "locate.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/locate/stop":
            ok, msg = stop_job("locate")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/start":
            # A DHCP/DNS server with no AP behind it has nothing to serve
            # -- gate explicitly on mana actually running, rather than
            # silently starting into a no-op state.
            if not job_status("mana")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "start mana first (Mana tab) -- mana_dns needs mana0 actually broadcasting.",
                }, status=400)

            # Re-assert mana0's IP in case mana was started some other
            # way (defensive, cheap, idempotent).
            ensure_mana_iface()

            conf_path = body.get(
                "config",
                "/mnt/data/kitsune-dashboard/dnsmasq/dnsmasq-mana-sample.conf",
            ).strip()
            if not os.path.exists(conf_path):
                return self._send_json({
                    "ok": False,
                    "message": f"config not found: {conf_path}",
                }, status=400)

            # dnsmasq's log-facility= in the conf points here -- make
            # sure it exists before dnsmasq tries to open it.
            os.makedirs(os.path.join(CONFIG["DATA_DIR"], "dnsmasq"), exist_ok=True)

            # Remember this path -- Reload and the Active-rules panel
            # both need to know which file is actually live.
            _mana_dns_conf_path = conf_path

            # --no-daemon keeps it in the foreground so start_job's
            # process-group-based stop_job() can actually find and
            # signal it, same as every other job here.
            cmd = ["dnsmasq", f"--conf-file={conf_path}", "--no-daemon"]
            ok, msg = start_job("mana_dns", cmd, os.path.join(LOGS_DIR, "mana_dns.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/stop":
            ok, msg = stop_job("mana_dns")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/reload":
            # Stop + start again with the SAME config path it was last
            # running with -- this is what lets you edit the file by
            # hand and pick the change up with one click, without the
            # dashboard ever accepting new rules directly itself.
            if not job_status("mana_dns")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "mana_dns isn't running -- nothing to reload.",
                }, status=400)
            stop_job("mana_dns")
            cmd = ["dnsmasq", f"--conf-file={_mana_dns_conf_path}", "--no-daemon"]
            ok, msg = start_job("mana_dns", cmd, os.path.join(LOGS_DIR, "mana_dns.log"))
            return self._send_json({"ok": ok, "message": f"reloaded: {msg}"})

        if parsed.path == "/api/monitor/enable":
            return self._send_json({
                "ok": True,
                "message": f"monitor interface ready: {iface}",
            })

        if parsed.path == "/api/system/reboot":
            # Run the actual reboot after a short delay, in its own
            # thread, so this HTTP response has time to reach the
            # browser before the box goes down -- otherwise the
            # connection just drops mid-response and the button looks
            # broken even though it worked.
            threading.Thread(target=_delayed_system_cmd, args=(["reboot"],), daemon=True).start()
            return self._send_json({"ok": True, "message": "Rebooting now..."})

        if parsed.path == "/api/system/shutdown":
            threading.Thread(target=_delayed_system_cmd, args=(["poweroff"],), daemon=True).start()
            return self._send_json({"ok": True, "message": "Shutting down now..."})

        if parsed.path == "/api/session/export":
            # Builds the zip synchronously -- it's just reading a CSV
            # already on disk and copying a handful of files, so this
            # finishes in well under a second even with a lot of
            # captures sitting in CAPTURES_DIR.
            zip_path = build_session_report()
            return self._send_json({
                "ok": True,
                "file": os.path.basename(zip_path),
                "size_kb": round(os.path.getsize(zip_path) / 1024, 1),
            })

        if parsed.path == "/api/captures/delete":
            # Same basename-only safety as the download endpoint above
            # -- the request body can only ever name a file that's
            # already sitting directly inside CAPTURES_DIR, never
            # anything above or outside it.
            requested = body.get("name", "")
            safe_name = os.path.basename(requested)
            full_path = os.path.join(CAPTURES_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "capture not found"}, status=404)
            os.remove(full_path)
            return self._send_json({"ok": True, "message": f"Deleted {safe_name}"})

        if parsed.path == "/api/recon/history/clear":
            clear_recon_history()
            return self._send_json({"ok": True, "message": "Seen-before history cleared."})

        if parsed.path == "/api/auth/change_password":
            old_password = body.get("old_password", "")
            new_password = body.get("new_password", "")
            if not _check_credentials(_AUTH["user"], old_password):
                return self._send_json({"ok": False, "message": "current password is wrong"}, status=403)
            if len(new_password) < 8:
                return self._send_json({
                    "ok": False,
                    "message": "new password must be at least 8 characters",
                }, status=400)
            _set_password(new_password)
            return self._send_json({"ok": True, "message": "password changed"})

        self._send_json({"ok": False, "message": "unknown endpoint"}, status=404)

    # Quiets the default per-request console logging so the terminal
    # you launched this from isn't flooded. Comment out to debug.
    def log_message(self, format, *args):
        pass
