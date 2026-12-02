"""
The background-process "job" manager: start_job()/stop_job()/
job_status() track every long-running external tool (airodump-ng,
tcpdump, reaver, ...) we launch, plus run_quiet()/run_checked(), the
two small helpers everything else uses for short one-off commands.
"""
from datetime import datetime
import os
import signal
import subprocess
import threading
import time

jobs = {}

jobs_lock = threading.Lock()

def start_job(name, cmd, logfile_path):
    """
    Launch `cmd` (an argv list, e.g. ["tcpdump", "-i", "wlan2"]) as a
    background subprocess tagged under `name` ("recon"/"capture"/"wps").
    stdout+stderr go into logfile_path so the dashboard can show what the
    tool is actually doing.

    Returns (True, message) on success, (False, message) if that job is
    already running — we don't want two airodump-ng processes stepping
    on the same radio at once.
    """
    with jobs_lock:
        existing = jobs.get(name)
        # poll() returns None while still running, an exit code once
        # finished — so this checks "genuinely still alive right now".
        if existing and existing["proc"].poll() is None:
            return False, f"{name} is already running (pid {existing['proc'].pid})"

        logfile = open(logfile_path, "wb")  # truncate -- fresh log per job run, not appended forever
        logfile.write(
            f"\n--- started {datetime.now().isoformat()} ---\ncmd: {' '.join(cmd)}\n".encode()
        )
        logfile.flush()

        # start_new_session=True puts the child in its own process
        # group, so when we stop it later we can signal the whole group
        # (the tool plus any helper processes it spawns) instead of
        # just the one PID we got back.
        proc = subprocess.Popen(
            cmd,
            stdout=logfile,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        jobs[name] = {
            "proc": proc,
            "started": time.time(),
            "logfile": logfile_path,
            "cmd": cmd,
        }
        return True, f"{name} started (pid {proc.pid})"

def stop_job(name):
    """
    Stop a running job by name. Sends SIGTERM to the whole process group
    (so airodump-ng's child helpers, if any, die too), waits briefly for
    a clean exit, and escalates to SIGKILL if it's still alive after
    that.
    """
    with jobs_lock:
        existing = jobs.get(name)
        if not existing or existing["proc"].poll() is not None:
            return False, f"{name} is not running"

        pid = existing["proc"].pid
        try:
            os.killpg(pid, signal.SIGTERM)  # negative-implied: whole group
        except ProcessLookupError:
            pass  # already dead somehow — nothing to do

        try:
            existing["proc"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        return True, f"{name} stopped"

def job_status(name):
    """Small dict describing whether `name` is running and since when."""
    with jobs_lock:
        existing = jobs.get(name)
        if not existing:
            return {"running": False}
        running = existing["proc"].poll() is None
        return {
            "running": running,
            "pid": existing["proc"].pid if running else None,
            "started": existing["started"],
            "cmd": existing["cmd"],
        }

def run_quiet(cmd):
    """
    Run a short-lived command and return its stdout as text (or an error
    string). For quick status checks (iw dev, df -h, uptime) — NOT for
    the long-running jobs above, which go through start_job() instead.
    """
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return result.stdout.strip()
    except Exception as e:
        return f"error: {e}"

def run_checked(cmd, timeout=20):
    """
    Like run_quiet() above, but for a command where it actually matters
    whether it worked -- "uci commit", "wifi reload", "ifup" -- not just
    a quick status read. run_quiet() swallows a failure or a timeout
    into a plain string that nothing ever checks, which is exactly how
    a radio-role or AP-settings change can silently do nothing on the
    real hardware while still telling the dashboard "done".

    Returns (True, stdout) if the command ran and exited with code 0.
    Returns (False, <reason>) if it errored, timed out, or wasn't found,
    so the caller can hand that reason straight back to the dashboard
    instead of reporting success it never confirmed.

    The longer default timeout (vs. run_quiet()'s 5 seconds) matters
    specifically for "wifi reload" on this router: `uci show wireless`
    lists NINE physical radio sections (radio0 through radio8) -- most
    of them stale duplicate entries OpenWrt's auto-detection left
    behind from the Alfa adapter being unplugged/replugged over time.
    `wifi reload` walks every one of those sections on every call,
    which can genuinely take longer than 5 seconds to finish.
    """
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"'{' '.join(cmd)}' took longer than {timeout}s and was killed"
    except Exception as e:
        return False, f"'{' '.join(cmd)}' failed to run: {e}"
    if result.returncode != 0:
        return False, (result.stderr.strip() or f"'{' '.join(cmd)}' exited with code {result.returncode}")
    return True, result.stdout.strip()
