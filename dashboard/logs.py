"""
Clearing captures/logs/exports from the Logs tab, and the
session stats (sizes, counts) that tab shows before you clear anything.
"""
import os
import time
from config import CAPTURES_DIR, DASHBOARD_START, LOGS_DIR, MANA_ACCEPT_FILE, MANA_DENY_FILE, MANA_FILTERS_FILE, MANA_SSID_POOL_FILE, RECON_HISTORY_FILE
from recon import find_latest_recon_csv, parse_recon_aps, parse_recon_clients, reset_recon_history, save_known_networks
from utils import tail_lines

_dns_seen_cleared_at = 0.0

_ALL_LOG_FILES = ["recon.log", "capture.log", "deauth.log", "kto.log", "wps.log",
                  "mana.log", "mana_dns.log", "wids.log", "locate.log", "csa.log"]

def _truncate_file(path):
    try:
        open(path, "w").close()
        return True
    except OSError:
        return False

def _delete_prefixed(directory, prefix):
    """Delete every file in `directory` whose name starts with `prefix`.
    Returns how many were removed."""
    n = 0
    try:
        for f in os.listdir(directory):
            if f.startswith(prefix):
                try:
                    os.remove(os.path.join(directory, f))
                    n += 1
                except OSError:
                    pass
    except OSError:
        pass
    return n

def _remove_file(path):
    try:
        os.remove(path)
    except OSError:
        pass

def _clear_all_logs():
    for name in _ALL_LOG_FILES:
        _truncate_file(os.path.join(LOGS_DIR, name))

def do_clear(target, mana_dns_conf_path=None):
    """
    Perform one allow-listed clear action. Returns (ok, message).

    mana_dns_conf_path is passed in by the caller (handler.py always
    has the CURRENT value in scope) rather than imported directly --
    the active dnsmasq-mana conf path can change at runtime (see
    handler.py's /api/mana_dns/start), and importing a plain string
    value from another module only ever captures a one-time snapshot,
    not live updates to it.
    """
    global _dns_seen_cleared_at

    def _log(name):
        return _truncate_file(os.path.join(LOGS_DIR, name))

    def _clear_recon_history():
        reset_recon_history()

    if target == "recon":
        # Discovered APs / Clients / Evil-twin all come from the recon
        # scan files; drop them and the recon log.
        _delete_prefixed(CAPTURES_DIR, "recon-")
        _log("recon.log")
    elif target == "recon_history":
        _clear_recon_history()
    elif target == "captures":
        _delete_prefixed(CAPTURES_DIR, "capture-")
        _log("capture.log")
    elif target == "deauth":
        _log("deauth.log")
    elif target == "kto":
        _log("kto.log")
    elif target == "wps":
        _log("wps.log")
    elif target == "mana":
        _log("mana.log")
    elif target == "dns_log":
        _log("mana_dns.log")
    elif target == "wids":
        # One shared log feeds Alerts + PMF posture + Client PMF, so
        # clearing it clears all three together.
        _log("wids.log")
    elif target == "locate":
        _log("locate.log")
    elif target == "csa":
        _log("csa.log")
    elif target == "dns_seen":
        _dns_seen_cleared_at = time.time()
    elif target == "known_networks":
        save_known_networks([])
    elif target == "ssid_pool":
        _truncate_file(MANA_SSID_POOL_FILE)
    elif target == "client_filters":
        _truncate_file(MANA_ACCEPT_FILE)
        _truncate_file(MANA_DENY_FILE)
        _remove_file(MANA_FILTERS_FILE)   # missing -> loader uses defaults
    elif target == "spoof_rules":
        # Strip the address=/domain/ip override lines from the mana
        # dnsmasq conf, keeping everything else. Takes effect on the
        # next DNS (re)start.
        try:
            with open(mana_dns_conf_path) as f:
                kept = [ln for ln in f if not ln.lstrip().startswith("address=/")]
            with open(mana_dns_conf_path, "w") as f:
                f.writelines(kept)
        except OSError:
            pass
    elif target == "all_logs":
        _clear_all_logs()
    elif target == "everything":
        # All transient DATA + logs, but NOT config lists.
        _delete_prefixed(CAPTURES_DIR, "recon-")
        _delete_prefixed(CAPTURES_DIR, "capture-")
        _clear_recon_history()
        _clear_all_logs()
        _dns_seen_cleared_at = time.time()
    else:
        return False, f"unknown clear target '{target}'"
    return True, f"cleared: {target}"

def get_session_stats():
    """
    A fun 'scoreboard' of what this box has done this session. Everything
    is COUNTED from files/logs already on disk -- nothing new is recorded
    or captured just to show these numbers.
    """
    # pcap captures sitting on disk
    captures = 0
    if os.path.isdir(CAPTURES_DIR):
        captures = len([f for f in os.listdir(CAPTURES_DIR) if f.endswith(".pcap")])

    # WPA handshakes the deauth job has logged
    handshakes = 0
    deauth_log = os.path.join(LOGS_DIR, "deauth.log")
    if os.path.exists(deauth_log):
        handshakes = sum(
            1 for line in tail_lines(deauth_log, n=5000) if "HANDSHAKE CAPTURED" in line
        )

    # APs + client stations seen in the most recent recon scan
    aps_seen = 0
    clients_seen = 0
    csv_path = find_latest_recon_csv()
    if csv_path:
        aps_seen = len(parse_recon_aps(csv_path))
        clients_seen = len(parse_recon_clients(csv_path))

    # How long the dashboard process has been up.
    uptime_secs = int(time.time() - DASHBOARD_START)

    return {
        "captures": captures,
        "handshakes": handshakes,
        "aps_seen": aps_seen,
        "clients_seen": clients_seen,
        "uptime_secs": uptime_secs,
    }
