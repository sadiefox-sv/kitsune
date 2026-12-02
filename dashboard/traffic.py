"""
Passive network visibility: DNS query logging, the channel
survey, and the tcpdump-based traffic/protocol/discovery capture and
analysis the Traffic tab uses (replaces tshark, which isn't packaged
for this target).
"""
import os
import re
import subprocess
import time
from jobs import run_checked, run_quiet
from logs import _dns_seen_cleared_at

_DNS_QUERY_RE = re.compile(r"query\[([A-Z0-9]+)\]\s+(\S+)\s+from\s+(\S+)")

def get_dns_logging():
    """True if dnsmasq query logging (logqueries) is currently enabled."""
    return run_quiet(["uci", "get", "dhcp.@dnsmasq[0].logqueries"]).strip() == "1"

def set_dns_logging(on):
    """
    Turn dnsmasq query logging on or off (uci logqueries) and restart
    dnsmasq so it takes effect. On = queries start showing up in logread
    for get_dns_seen() to parse; off = dnsmasq goes quiet again.
    """
    ok, msg = run_checked(["uci", "set", f"dhcp.@dnsmasq[0].logqueries={'1' if on else '0'}"])
    if not ok:
        return False, f"uci set failed: {msg}"
    ok, msg = run_checked(["uci", "commit", "dhcp"])
    if not ok:
        return False, f"uci commit failed: {msg}"
    ok, msg = run_checked(["/etc/init.d/dnsmasq", "restart"], timeout=20)
    if not ok:
        return False, f"dnsmasq restart failed: {msg}"
    return True, f"DNS query logging {'enabled' if on else 'disabled'}."

def get_dns_seen(limit=120):
    """
    Parse recent dnsmasq query lines out of the system log into a list of
    {domain, qtype, client, count} -- aggregated so a domain queried 30
    times shows once with count 30, most-recent-first. Only meaningful
    while logging is enabled (otherwise there are no query lines to find).
    """
    out = run_quiet(["logread"])
    if not out or out.startswith("error:"):
        return []
    # Walk newest-to-oldest so the first time we see a domain is its most
    # recent hit; keep insertion order for "most recent first".
    seen = {}
    for line in reversed(out.splitlines()):
        m = _DNS_QUERY_RE.search(line)
        if not m:
            continue
        # Honour a "Clear" on the DNS-seen panel: we can't truncate the
        # system log, so hide any lookup older than the clear time. The
        # logread line begins with e.g. "Thu Nov 12 00:09:19 2026".
        if _dns_seen_cleared_at:
            try:
                ts = time.mktime(time.strptime(line[:24], "%a %b %d %H:%M:%S %Y"))
                if ts < _dns_seen_cleared_at:
                    continue
            except (ValueError, OverflowError):
                pass  # unparseable timestamp -> don't hide it
        qtype, domain, client = m.group(1), m.group(2), m.group(3)
        # Skip the router's own lookups (127.0.0.1 / ::1) -- those aren't a
        # client on the network, just the box resolving things for itself,
        # and they'd otherwise clutter the demo table.
        if client in ("127.0.0.1", "::1"):
            continue
        key = (domain, client)
        if key in seen:
            seen[key]["count"] += 1
        else:
            seen[key] = {"domain": domain, "qtype": qtype, "client": client, "count": 1}
            if len(seen) >= limit:
                break
    return list(seen.values())

def get_channel_survey():
    """
    Return per-channel airtime stats from `iw dev <iface> survey dump`,
    as a list of {freq, busy_pct, noise, in_use}. Uses the monitor
    interface if it's up (it hops channels, so it collects several),
    otherwise the AP interface (just its own channel).

    busy_pct = channel busy time / channel active time. Channels the
    radio never visited report no active time and are skipped.
    """
    iface = "mon0" if os.path.isdir("/sys/class/net/mon0") else "phy0-ap0"
    out = run_quiet(["iw", "dev", iface, "survey", "dump"])
    if not out or out.startswith("error:"):
        return []

    channels = []
    cur = None
    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("frequency:"):
            # Start of a new channel block. Flush the previous one.
            if cur and cur.get("active"):
                cur["busy_pct"] = round(100.0 * cur["busy"] / cur["active"], 1) if cur["active"] else 0.0
                channels.append(cur)
            freq = line.split(":")[1].strip().split()[0]
            cur = {"freq": freq, "active": 0, "busy": 0, "noise": None,
                   "in_use": "[in use]" in line}
        elif cur is not None:
            if line.startswith("noise:"):
                cur["noise"] = line.split(":")[1].strip().split()[0]
            elif line.startswith("channel active time:"):
                cur["active"] = int(line.split(":")[1].strip().split()[0])
            elif line.startswith("channel busy time:"):
                cur["busy"] = int(line.split(":")[1].strip().split()[0])
    # Flush the last block.
    if cur and cur.get("active"):
        cur["busy_pct"] = round(100.0 * cur["busy"] / cur["active"], 1) if cur["active"] else 0.0
        channels.append(cur)

    # Trim the internal running totals before returning; keep the summary.
    out_rows = []
    for c in channels:
        out_rows.append({
            "freq": c["freq"],
            "busy_pct": c.get("busy_pct", 0.0),
            "noise": c["noise"],
            "in_use": c["in_use"],
        })
    # Busiest first.
    out_rows.sort(key=lambda c: c["busy_pct"], reverse=True)
    return out_rows

def _iface_is_up(ifname):
    """
    True if `ip link show <ifname>` reports the UP flag set. Checked as
    an exact flag match (not a substring) because the flags list can
    also contain "LOWER_UP", which would false-positive on a naive
    "UP" in state check.
    """
    state = run_quiet(["ip", "link", "show", ifname])
    if "<" not in state or ">" not in state:
        return False
    flags = state.split("<", 1)[1].split(">", 1)[0].split(",")
    return "UP" in flags

_PORT_NAMES = {
    443: "HTTPS / QUIC", 80: "HTTP", 53: "DNS", 5353: "mDNS",
    1900: "SSDP", 123: "NTP", 22: "SSH", 25: "SMTP", 465: "SMTPS",
    587: "SMTP (submission)", 143: "IMAP", 993: "IMAPS", 110: "POP3",
    995: "POP3S", 67: "DHCP", 68: "DHCP", 3478: "STUN", 5223: "APNs push",
    853: "DNS-over-TLS", 8080: "HTTP-alt", 8443: "HTTPS-alt",
}

_PKT_RE = re.compile(r"^IP6?\s+(\S+?)\.(\d+)\s+>\s+(\S+?)\.(\d+):\s+(.*)$")

_MDNS_SERVICE_RE = re.compile(r"_[\w-]+\._(?:tcp|udp)\.local")

_MDNS_HOST_RE = re.compile(r"\b([\w-]+\.local)\b")

def _is_private_ip(ip):
    """
    True for an RFC1918 / link-local address -- i.e. a device on OUR
    LAN rather than something out on the internet. Used to decide which
    end of a packet is "the client" for the top-talkers tally.
    """
    if ip.startswith(("192.168.", "10.", "169.254.")):
        return True
    # 172.16.0.0 - 172.31.255.255
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False

def get_client_iface():
    """
    The interface carrying client IP traffic -- what we point tcpdump
    at. Prefer a LAN bridge, then the AP netdev (phy0-ap0, the one
    opennds also uses), then any up interface holding a private address.
    """
    for cand in ("br-lan", "phy0-ap0"):
        if os.path.isdir(f"/sys/class/net/{cand}") and _iface_is_up(cand):
            return cand
    out = run_quiet(["ip", "-o", "-4", "addr", "show"])
    for line in out.splitlines():
        parts = line.split()
        # `ip -o -4 addr` columns: "<idx>: <ifname> inet <addr>/<cidr> ..."
        if len(parts) >= 4 and parts[1] != "lo":
            addr = parts[3].split("/")[0]
            if _is_private_ip(addr):
                return parts[1]
    return "phy0-ap0"

def _tcpdump_read(args, timeout=25):
    """
    Run `tcpdump <args>` against an already-captured pcap and return its
    stdout text. Separate from run_quiet() because reading a few thousand
    packets back can take longer than run_quiet()'s 5-second ceiling.
    """
    try:
        r = subprocess.run(["tcpdump"] + args, capture_output=True,
                           text=True, timeout=timeout)
        # Packets print on stdout; the "N packets read" note goes to
        # stderr, which we don't need.
        return r.stdout
    except Exception as e:
        return f"error: {e}"

def _parse_protocols_talkers(pcap):
    """
    One pass over the capture: tally packets+bytes per protocol, and
    bytes per client device. Returns (protocols, talkers) -- each a
    list of dicts, sorted biggest-first.
    """
    out = _tcpdump_read(["-nn", "-q", "-t", "-r", pcap])
    protos = {}    # label    -> [packets, bytes]
    talkers = {}   # clientIP -> [packets, bytes]
    for raw in out.splitlines():
        m = _PKT_RE.match(raw.strip())
        if not m:
            continue
        src, sport, dst, dport, tail = (
            m.group(1), int(m.group(2)), m.group(3), int(m.group(4)), m.group(5))
        # Length: UDP tail is "UDP, length 44"; TCP tail is "tcp 517".
        mlen = re.search(r"length (\d+)", tail)
        if mlen:
            length = int(mlen.group(1))
        else:
            mtail = re.search(r"(\d+)\s*$", tail)
            length = int(mtail.group(1)) if mtail else 0
        # Protocol bucket keyed on the lower (service) port.
        svc = min(sport, dport)
        label = _PORT_NAMES.get(svc, f"Other :{svc}")
        p = protos.setdefault(label, [0, 0])
        p[0] += 1
        p[1] += length
        # Credit the LAN end of the flow as the "talker".
        client = src if _is_private_ip(src) else (dst if _is_private_ip(dst) else src)
        t = talkers.setdefault(client, [0, 0])
        t[0] += 1
        t[1] += length
    proto_rows = [{"proto": k, "packets": v[0], "bytes": v[1]}
                  for k, v in protos.items()]
    proto_rows.sort(key=lambda r: r["bytes"], reverse=True)
    talker_rows = [{"client": k, "packets": v[0], "bytes": v[1]}
                   for k, v in talkers.items()]
    talker_rows.sort(key=lambda r: r["bytes"], reverse=True)
    return proto_rows, talker_rows[:12]

def _parse_discovery(pcap):
    """
    Pull device/service names out of mDNS (5353) and SSDP (1900)
    multicast chatter -- how phones, TVs, printers and speakers
    announce themselves. All passive; we only read what they shout.
    Returns a list of {client, detail, kind} dicts.
    """
    found = {}   # (client, detail) -> kind  (dict preserves first-seen order)

    # --- SSDP: HTTP-like text payload, readable with -A. The device
    # name/type lives in the SERVER:/ST:/NT:/USN: payload lines, not the
    # header line, so we track the sender from each header line and then
    # scan the payload lines under it. ---
    ssdp = _tcpdump_read(["-nn", "-t", "-A", "-s", "600", "-r", pcap, "udp port 1900"])
    cur_ip = None
    for raw in ssdp.splitlines():
        h = _PKT_RE.match(raw.strip())
        if h:
            cur_ip = h.group(1)
            continue
        s = raw.strip()
        s_up = s.upper()
        if cur_ip and s_up.startswith(("SERVER:", "ST:", "NT:", "USN:")):
            detail = s.split(":", 1)[1].strip()[:90]
            if detail:
                found.setdefault((cur_ip, detail), "SSDP")

    # --- mDNS: the default decode prints the queried/answered names
    # inline on the same line as the sender, so one pass does it. ---
    mdns = _tcpdump_read(["-nn", "-t", "-s", "600", "-r", pcap, "udp port 5353"])
    for raw in mdns.splitlines():
        line = raw.strip()
        h = _PKT_RE.match(line)
        if not h:
            continue
        ip = h.group(1)
        for svc in _MDNS_SERVICE_RE.findall(line):
            found.setdefault((ip, svc), "mDNS")
        for host in _MDNS_HOST_RE.findall(line):
            # Skip the trailing ".local" labels of a service name
            # (e.g. "tcp.local") -- those aren't real hostnames.
            if host.lower() in ("tcp.local", "udp.local"):
                continue
            found.setdefault((ip, host), "mDNS")

    return [{"client": k[0], "detail": k[1], "kind": v}
            for k, v in found.items()][:40]

def capture_and_analyze(seconds=8, iface=None, max_pkts=None):
    """
    Capture `seconds` of traffic on the client-facing interface to a
    throwaway pcap in /tmp, then analyse it three ways. Returns a dict
    the dashboard renders directly.
    """
    if iface is None:
        iface = get_client_iface()
    # Scale the packet ceiling to the capture length so a longer window
    # isn't cut short on a busy network -- but keep a hard cap so /tmp
    # (RAM) can't balloon. At ~600 bytes/pkt, 60000 pkts ~= 36 MB.
    if max_pkts is None:
        max_pkts = min(60000, max(5000, seconds * 2000))
    # Unique temp file per call (in /tmp -> RAM) so two captures running
    # at once can't clobber each other's pcap. Cleaned up at the end.
    pcap = f"/tmp/foxcap-{os.getpid()}-{int(time.time())}.pcap"
    # Start tcpdump directly and stop it from Python after `seconds`.
    # (We deliberately do NOT shell out to the `timeout` command -- this
    # busybox build doesn't ship the timeout applet, so that route fails
    # with "No such file or directory: 'timeout'".)
    #   -c caps packets so a busy network can't balloon RAM;
    #   -U writes each packet straight to disk so nothing's lost when we
    #      stop it; SIGTERM makes tcpdump flush and close the pcap cleanly.
    cap_cmd = ["tcpdump", "-i", iface, "-nn", "-s", "600", "-U",
               "-c", str(max_pkts), "-w", pcap]
    try:
        proc = subprocess.Popen(cap_cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True)
    except Exception as e:
        return {"ok": False, "iface": iface, "message": f"capture failed: {e}",
                "protocols": [], "talkers": [], "discovered": []}
    try:
        # If tcpdump exits on its own first (hit -c, or errored), wait()
        # returns early; otherwise we let it run the full window.
        _, err = proc.communicate(timeout=seconds)
        if proc.returncode not in (0, None) and (not os.path.exists(pcap) or os.path.getsize(pcap) < 40):
            # tcpdump bailed immediately (bad iface, no permission, etc.)
            reason = (err or "").strip().splitlines()[-1] if err else f"exit {proc.returncode}"
            return {"ok": False, "iface": iface,
                    "message": f"tcpdump couldn't capture on {iface}: {reason}",
                    "protocols": [], "talkers": [], "discovered": []}
    except subprocess.TimeoutExpired:
        # The normal path: the window elapsed, so stop the capture.
        proc.terminate()                 # SIGTERM -> flush + close pcap
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()                  # last resort if it won't stop
    if not os.path.exists(pcap) or os.path.getsize(pcap) < 40:
        return {"ok": False, "iface": iface,
                "message": "No packets captured -- is a client connected and browsing?",
                "protocols": [], "talkers": [], "discovered": []}
    try:
        protocols, talkers = _parse_protocols_talkers(pcap)
        discovered = _parse_discovery(pcap)
    finally:
        # Don't leave capture files piling up in RAM.
        try:
            os.remove(pcap)
        except OSError:
            pass
    return {"ok": True, "iface": iface, "seconds": seconds,
            "protocols": protocols, "talkers": talkers, "discovered": discovered}
