"""
The dashboard-side half of Wireless Intrusion Detection: CSA
(Channel Switch Announcement) mode/send/parse, parsing
wids_monitor.py's own alert log, and the Locate tab's live RSSI meter.
The actual packet sniffing lives in the separate wids_monitor.py
script -- this module only manages and reads what that script writes.
"""
import json
import os
import subprocess
import time
from config import CSA_LOG, CSA_MODE_FILE, FLOOD_TOOL_SCRIPT
from jobs import run_quiet
from radios import ensure_monitor_iface
from utils import tail_lines

def get_csa_mode():
    """Current CSA detection mode ('simple' or 'corroborated')."""
    try:
        with open(CSA_MODE_FILE) as f:
            mode = f.read().strip()
        return mode if mode in ("simple", "corroborated") else "simple"
    except OSError:
        return "simple"

def set_csa_mode(mode):
    """Write the CSA mode file; the monitor re-reads it each window."""
    if mode not in ("simple", "corroborated"):
        return False, "mode must be 'simple' or 'corroborated'"
    try:
        os.makedirs(os.path.dirname(CSA_MODE_FILE), exist_ok=True)
        with open(CSA_MODE_FILE, "w") as f:
            f.write(mode)
        return True, mode
    except OSError as e:
        return False, str(e)

def csa_send(bssid, cur_channel, new_channel, count=40, ssid="", csa_count=3):
    """
    Inject a short burst of SPOOFED CSA beacons (via flood_tool.py) so you
    can watch the CSA detector catch them live. Runs on the Alfa's mon0 --
    the SAME interface the WIDS monitor listens on, so a TX burst here and
    the monitor's RX coexist (one socket sends, one receives). Finite burst
    (not a job): it returns when done.
    """
    mon = ensure_monitor_iface()
    if not mon:
        return {"ok": False, "message": "Alfa not available (off or unplugged). "
                "Turn it on from the Uplink tab."}
    # Put mon0 on the current channel so the frames go out there (and the
    # WIDS monitor, sharing mon0, hears them). This also moves the monitor
    # to that channel -- which is what you want for the demo anyway.
    if cur_channel:
        run_quiet(["iw", "dev", mon, "set", "channel", str(cur_channel)])
    cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", mon, "--mode", "csa",
           "--bssid", bssid, "--new-channel", str(new_channel),
           "--csa-count", str(csa_count), "--count", str(count), "--pps", "50"]
    if cur_channel:
        cmd += ["--channel", str(cur_channel)]
    if ssid:
        cmd += ["--ssid", ssid]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=count / 50.0 + 15)
    except Exception as e:
        return {"ok": False, "message": f"CSA send failed: {e}"}
    if r.returncode != 0:
        reason = (r.stderr or "injection failed").strip().splitlines()[-1:]
        return {"ok": False, "message": reason[0] if reason else "injection failed"}
    where = f" on ch {cur_channel}" if cur_channel else ""
    return {"ok": True, "message": f"Sent {count} CSA frames spoofing {bssid} → "
            f"announce move to ch {new_channel}{where}."}

def parse_csa_log(limit=100):
    """
    Read the CSA event log (one JSON object per line, written by
    wids_monitor.py) and split it into:
      flagged  -- confirmed detections (newest first), the main table
      pending  -- BSSIDs currently being watched in corroborated mode
                  (announced a move, not yet confirmed/denied)
    'pending' is derived from each BSSID's most recent event: it's only
    pending if its latest event still says so (a later cleared/flagged/
    unverified event takes it out of the pending list).
    """
    flagged = []
    latest = {}   # bssid -> its most recent event
    if not os.path.exists(CSA_LOG):
        return {"flagged": [], "pending": []}
    try:
        with open(CSA_LOG) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("type") != "csa_event":
                    continue
                b = obj.get("bssid")
                if b:
                    latest[b] = obj
                if obj.get("status") == "flagged":
                    flagged.append(obj)
    except OSError:
        return {"flagged": [], "pending": []}
    flagged.reverse()   # newest first, like every other activity list
    pending = [o for o in latest.values() if o.get("status") == "pending"]
    return {"flagged": flagged[:limit], "pending": pending}

def parse_wids_log(logfile, max_alerts=200):
    """
    Reads wids_monitor.py's log (one JSON object per line) and turns
    it into what the dashboard actually wants to show:
      - "alerts": the most recent `max_alerts` alert lines, newest
        first -- this list IS the alert history (no separate
        database; the job's own log file is the record, which is
        also why it gets folded into the session-export report).
      - "pmf": the LATEST PMF status seen for each BSSID (a dict, so
        the dashboard just shows one row per AP, not one row per
        beacon it happened to catch).
      - "last_heartbeat": the most recent timestamp seen of ANY kind
        -- lets the UI show "still watching" / "no data yet" instead
        of guessing from job_status() alone.
    tail_lines() already exists for the plain-text logs (recon,
    mana, ...); wids.log is JSON-lines instead, so it gets its own
    small parser rather than reusing that one.
    """
    alerts = []
    pmf = {}
    client_pmf = {}
    last_ts = None

    if not os.path.exists(logfile):
        return {"alerts": alerts, "pmf": pmf, "client_pmf": client_pmf,
                "last_heartbeat": last_ts}

    # Read the whole file -- alerts are sparse (only written when
    # something's actually wrong, plus one heartbeat per window), so
    # even a long-running job's log stays small. Malformed lines (a
    # partial write caught mid-flush) are skipped rather than
    # crashing the whole parse.
    with open(logfile, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue

            last_ts = obj.get("ts", last_ts)
            if obj.get("type") == "alert":
                alerts.append(obj)
            elif obj.get("type") == "pmf":
                pmf[obj["bssid"]] = obj  # later lines overwrite earlier -- "latest wins"
            elif obj.get("type") == "client_pmf":
                client_pmf[obj["client"]] = obj  # latest (re)assoc wins per client

    alerts.reverse()  # newest first, matching every other "recent activity" list in this app
    return {"alerts": alerts[:max_alerts], "pmf": pmf, "client_pmf": client_pmf,
            "last_heartbeat": last_ts}

def parse_locate_log(logfile):
    """
    Reads the "locate" job's log and returns just the latest "rssi"
    reading (plus how long ago it was), which is all the live meter
    on the dashboard needs -- the whole point is the CURRENT number,
    not a history of past ones. Only reads the tail of the file (same
    tail_lines() helper the plain-text job logs use) since this job
    can run for a while during an active walk-around and we don't
    want to re-read a growing file from the start every poll.
    """
    if not os.path.exists(logfile):
        return {"mac": None, "dbm": None, "avg_dbm": None, "age_sec": None}

    lines = tail_lines(logfile, 50)
    latest_rssi = None
    mac = None
    for line in reversed(lines):  # walk backwards -- we only want the newest "rssi" line
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("type") == "rssi":
            latest_rssi = obj
            break
        if mac is None and "mac" in obj:
            mac = obj["mac"]  # fall back to the startup/heartbeat line's mac if no reading yet

    if latest_rssi is None:
        return {"mac": mac, "dbm": None, "avg_dbm": None, "age_sec": None}

    return {
        "mac": latest_rssi["mac"],
        "dbm": latest_rssi["dbm"],
        "avg_dbm": latest_rssi["avg_dbm"],
        "age_sec": round(time.time() - latest_rssi["ts"], 1),
    }
