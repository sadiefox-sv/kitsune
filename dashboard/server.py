import http.server
import threading
from config import CONFIG, WWW_DIR
from handler import DashboardHandler
from leds import _led_sync_loop
from radios import ensure_monitor_iface

if __name__ == "__main__":
    # ThreadingHTTPServer (vs plain HTTPServer) handles each request on
    # its own thread, which matters because /api/status might come in
    # while a start/stop for a long job is being processed elsewhere.
    server = http.server.ThreadingHTTPServer(("0.0.0.0", CONFIG["PORT"]), DashboardHandler)
    print(f"Kitsune dashboard running on http://0.0.0.0:{CONFIG['PORT']}/")
    print(f"serving frontend from {WWW_DIR}")
    print(f"monitor interface configured as: {CONFIG['MONITOR_IFACE']}  (change in CONFIG if wrong)")

    # Try to get the Alfa's monitor interface ready immediately at
    # startup, in case it's already plugged in by the time the
    # dashboard starts -- this means opening the dashboard after a
    # reboot can show mon0 already there, no need to click "Enable
    # monitor mode" or start a job first. If the Alfa isn't plugged
    # in yet, this just quietly returns None; every relevant request
    # still retries this on its own (see do_POST / ensure_monitor_iface).
    startup_iface = ensure_monitor_iface()
    print(f"monitor interface at startup: {startup_iface or 'not found (Alfa not detected yet)'}")

    # Background LED sync -- keeps the front-panel wps/mana/activity
    # lights honest even if a job dies some way other than the Stop
    # button (see sync_leds()'s docstring). daemon=True so this thread
    # never blocks the process from exiting.
    threading.Thread(target=_led_sync_loop, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down.")
        server.shutdown()
