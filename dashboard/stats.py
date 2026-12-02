"""
Read-only status/summary endpoints: the Status tab's system
snapshot, the daily-stats/"mood" scoreboard, and the full
session-export report builder.
"""
from datetime import datetime
import os
import time
import zipfile
from config import CAPTURES_DIR, CONFIG, EXPORTS_DIR, LOGS_DIR
from jobs import job_status, run_quiet
from radios import get_cached_interfaces
from recon import find_latest_recon_csv, parse_recon_aps, parse_recon_clients
from wids import parse_wids_log

def get_system_status():
    """Snapshot of radio/storage state for the dashboard's home page."""
    return {
        "time": datetime.now().isoformat(),
        "uptime": run_quiet(["uptime"]),
        "interfaces": get_cached_interfaces(),
        "overlay_space": run_quiet(["df", "-h", "/overlay"]),
        "data_space": run_quiet(["df", "-h", CONFIG["DATA_MOUNT"]]),  # mSATA
        "monitor_iface": CONFIG["MONITOR_IFACE"],
        "jobs": {name: job_status(name) for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")},
    }

def get_daily_stats():
    """
    Aggregates "today" numbers across every recon CSV written today
    (today meaning the router's own clock, same clock the CSV
    filenames are timestamped from). Dedupes by BSSID/MAC/ESSID so
    running recon five times today doesn't count the same AP five
    times.

    Also throws in captures_total -- a count of EVERY capture file
    ever saved, not just today's -- since "today" resets to zero each
    morning and a running total is more satisfying to watch climb
    during a multi-day conference than a number that keeps restarting.
    """
    today = datetime.now().date()
    seen_bssids = set()
    seen_clients = set()
    seen_ssids = set()
    captures_today = 0
    captures_total = 0

    if os.path.isdir(CAPTURES_DIR):
        for fname in os.listdir(CAPTURES_DIR):
            full = os.path.join(CAPTURES_DIR, fname)
            try:
                mtime_date = datetime.fromtimestamp(os.path.getmtime(full)).date()
            except OSError:
                continue  # file vanished between listdir() and getmtime() -- skip it

            is_capture_file = fname.endswith(".pcap") or fname.endswith(".cap")
            if is_capture_file:
                captures_total += 1  # counted regardless of date

            if mtime_date != today:
                continue  # everything below this line is "today only"

            if is_capture_file:
                captures_today += 1

            if (
                fname.endswith(".csv")
                and not fname.endswith(".kismet.csv")
                and not fname.endswith(".log.csv")
            ):
                for ap in parse_recon_aps(full):
                    if ap["bssid"]:
                        seen_bssids.add(ap["bssid"])
                    if ap["essid"]:
                        seen_ssids.add(ap["essid"])
                for client in parse_recon_clients(full):
                    if client["mac"]:
                        seen_clients.add(client["mac"])

    return {
        "aps_seen_today": len(seen_bssids),
        "ssids_seen_today": len(seen_ssids),
        "clients_probed_today": len(seen_clients),
        "captures_today": captures_today,
        "captures_total": captures_total,
    }

_MOOD_THRESHOLDS = {
    "excited_seconds": 20,   # a file changed THIS recently -> something just happened
    "curious_seconds": 120,  # changed a couple minutes ago -> still "recently active"
    "sleepy_seconds": 300,   # nothing for 5+ minutes -> bored
}

def _latest_activity_ts():
    """Newest modification time across every file in CAPTURES_DIR, or
    None if that folder is empty (nothing has run yet)."""
    latest = None
    if os.path.isdir(CAPTURES_DIR):
        for fname in os.listdir(CAPTURES_DIR):
            full = os.path.join(CAPTURES_DIR, fname)
            try:
                mtime = os.path.getmtime(full)
            except OSError:
                continue
            if latest is None or mtime > latest:
                latest = mtime
    return latest

def get_mood():
    """
    Picks one mood word based on two cheap signals: is ANY job
    currently running, and how long ago did a file in CAPTURES_DIR
    last actually change. The frontend maps each word to a little fox
    face/animation -- this function only ever returns the word, never
    anything about how to draw it, so the look can change later
    without touching this logic.
    """
    running_jobs = [
        name for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")
        if job_status(name)["running"]
    ]
    latest = _latest_activity_ts()
    age = (time.time() - latest) if latest is not None else None

    if age is not None and age <= _MOOD_THRESHOLDS["excited_seconds"] and running_jobs:
        mood = "excited"       # a job's running AND just wrote something -- peak excitement
    elif running_jobs:
        mood = "alert"         # working, but nothing new in the last few seconds
    elif age is not None and age <= _MOOD_THRESHOLDS["curious_seconds"]:
        mood = "curious"       # nothing running, but something happened recently
    elif age is None or age > _MOOD_THRESHOLDS["sleepy_seconds"]:
        mood = "sleepy"        # quiet for a while (or forever, if age is None)
    else:
        mood = "idle"          # the in-between: not sleepy yet, not curious anymore

    return {
        "mood": mood,
        "jobs_running": running_jobs,
        "seconds_since_activity": round(age) if age is not None else None,
    }

def build_session_report():
    """
    Builds the zip and returns its path. Contents:
      - report.md     a human-readable Markdown summary (AP table,
                       client/probed-ESSID table, capture file list)
      - captures/      every capture file currently on disk
      - logs/          the recon/capture/wps/mana/mana_dns logs

    Uses the LATEST recon CSV only (not every CSV from today, unlike
    get_daily_stats() above) -- an export is "here's what THIS run
    found", not a running daily tally.
    """
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    zip_path = os.path.join(EXPORTS_DIR, f"session-{ts}.zip")

    csv_path = find_latest_recon_csv()
    aps = parse_recon_aps(csv_path) if csv_path else []
    clients = parse_recon_clients(csv_path) if csv_path else []

    capture_files = sorted(os.listdir(CAPTURES_DIR)) if os.path.isdir(CAPTURES_DIR) else []

    # Build the human-readable report as Markdown tables -- this is
    # the part someone can actually read without re-opening every file
    # in Wireshark/aircrack-ng themselves.
    lines = [
        "# Kitsune session report",
        "",
        f"Generated: {datetime.now().isoformat()}",
        "",
        f"## Access points seen ({len(aps)})",
        "",
        "| BSSID | Channel | Privacy | Power | ESSID |",
        "|---|---|---|---|---|",
    ]
    for ap in aps:
        lines.append(f"| {ap['bssid']} | {ap['channel']} | {ap['privacy']} | {ap['power']} | {ap['essid']} |")

    lines += [
        "",
        f"## Clients probed ({len(clients)})",
        "",
        "| MAC | Associated BSSID | Power | Packets | Probed ESSIDs |",
        "|---|---|---|---|---|",
    ]
    for c in clients:
        lines.append(f"| {c['mac']} | {c['bssid']} | {c['power']} | {c['packets']} | {c['probed_essids']} |")

    lines += [
        "",
        f"## Capture files included ({len(capture_files)})",
        "",
    ]
    for fname in capture_files:
        size_kb = round(os.path.getsize(os.path.join(CAPTURES_DIR, fname)) / 1024, 1)
        lines.append(f"- {fname} ({size_kb} KB)")

    # WIDS alert history -- the raw wids.log is also included below
    # (same as every other job's log), but this table is the readable
    # version: what the passive monitor actually flagged during this
    # run, oldest first so it reads as a timeline.
    wids_data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"), max_alerts=10000)
    wids_alerts = list(reversed(wids_data["alerts"]))  # parse_wids_log returns newest-first; a report reads better oldest-first
    lines += [
        "",
        f"## WIDS alerts ({len(wids_alerts)})",
        "",
        "| Time | Kind | Details |",
        "|---|---|---|",
    ]
    for a in wids_alerts:
        when = datetime.fromtimestamp(a["ts"]).strftime("%H:%M:%S") if a.get("ts") else "?"
        kind = a.get("kind", "?")
        if kind == "rogue_ap":
            details = f"SSID '{a['ssid']}' seen from {a['bssid']} (known: {', '.join(a['known_bssids'])})"
        elif kind == "privacy_downgrade":
            details = f"'{a['ssid']}' ({a['bssid']}) now {a['seen_privacy']}, expected {a['expected_privacy']}"
        elif kind == "deauth_flood":
            details = f"{a['count']} deauth/disassoc frames in {a['window_sec']}s between {a['addr1']} and {a['addr2']}"
        else:
            details = str(a)
        lines.append(f"| {when} | {kind} | {details} |")

    report_markdown = "\n".join(lines)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.md", report_markdown)
        for fname in capture_files:
            zf.write(os.path.join(CAPTURES_DIR, fname), arcname=f"captures/{fname}")
        for job in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate"):
            logfile = os.path.join(LOGS_DIR, f"{job}.log")
            if os.path.exists(logfile):
                zf.write(logfile, arcname=f"logs/{job}.log")

    return zip_path
