"""
Front-panel LED control, driven directly over sysfs. Purely
cosmetic -- every call here is wrapped so a missing/renamed LED or any
sysfs hiccup does nothing instead of crashing a request.
"""
import os
import threading
import time
from config import CONFIG
from jobs import job_status

def set_led(name, on):
    """
    Forces one LED to a steady on/off state. Writes "none" to its
    trigger file first -- an LED still assigned a kernel trigger
    (netdev, timer, etc.) ignores manual brightness writes, since the
    trigger is the thing actually driving it, so we have to disown
    that first for our own write to actually stick.
    """
    base = f"/sys/class/leds/{name}"
    if not os.path.isdir(base):
        return
    try:
        with open(os.path.join(base, "trigger"), "w") as f:
            f.write("none")
    except OSError:
        pass
    try:
        with open(os.path.join(base, "brightness"), "w") as f:
            f.write("1" if on else "0")
    except OSError:
        pass

def flash_led(name, seconds=2):
    """
    Turns an LED on, then schedules it back off after `seconds` on its
    own background thread -- for a momentary "something just happened"
    blink (see /api/capture/stop) rather than a steady state. Runs on
    a thread so the HTTP response isn't held open waiting on a sleep().
    """
    set_led(name, True)

    def _off_after():
        time.sleep(seconds)
        set_led(name, False)

    threading.Thread(target=_off_after, daemon=True).start()

def sync_leds():
    """
    Recomputes every steady-state LED from CURRENT reality (job
    statuses) and writes all of them -- rather than toggling an LED at
    each individual start/stop call site, which could leave one stuck
    on forever if a job ever dies some other way (crash, OOM-kill, a
    dropped SSH session) without going through stop_job(). Same
    recompute-don't-track philosophy as ensure_monitor_iface()/
    ensure_mana_iface() above: always derived fresh, never just
    incremented. Called on a loop from a background thread started in
    __main__ below.
    """
    set_led(CONFIG["LEDS"]["wps_running"], job_status("wps")["running"])
    set_led(CONFIG["LEDS"]["mana_running"], job_status("mana")["running"])
    set_led(
        CONFIG["LEDS"]["activity"],
        job_status("recon")["running"]
        or job_status("capture")["running"]
        or job_status("deauth")["running"]
        or job_status("wids")["running"]
        or job_status("locate")["running"],
    )

def _led_sync_loop():
    while True:
        try:
            sync_leds()
        except Exception:
            pass  # cosmetic -- never let a sysfs hiccup kill this loop
        time.sleep(3)
