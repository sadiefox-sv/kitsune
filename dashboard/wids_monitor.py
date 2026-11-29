#!/usr/bin/env python3
"""
wids_monitor.py -- a small, standalone Wireless Intrusion Detection
"sensor" for the dashboard's Mana/Recon monitor interface.

WHY THIS IS A SEPARATE FILE, NOT PART OF server.py:
server.py starts this as its own background process (the same
start_job()/stop_job() pattern it already uses for recon, capture,
deauth, wps, and mana). Keeping it a standalone script means it can
be started, stopped, and killed independently of the dashboard
process itself, and it doesn't need to import anything from
server.py -- it reads the same recon CSV and writes its own log file,
nothing more.

WHAT THIS ACTUALLY DOES (all of it PASSIVE -- this script never
transmits a single frame, it only listens):
  1. Opens a raw socket on the monitor-mode interface (the same mon0
     Recon/Capture/WPS already use) and reads every 802.11 frame that
     happens to pass by on whatever channel that interface is
     currently tuned to.
  2. Counts Deauthentication and Disassociation management frames.
     A burst of these between the same two MAC addresses is exactly
     the signature a deauth ATTACK leaves behind -- so a sudden spike
     is worth flagging, whether it's someone else's attack or (during
     testing) your own.
  3. Reads the "RSN Capabilities" bits out of Beacon/Probe-Response
     frames to report whether each nearby AP has 802.11w (Management
     Frame Protection / PMF) required, capable-but-optional, or not
     advertised at all -- i.e. whether that AP is actually hardened
     against the deauth attack in (2).
  4. Cross-checks the SSID/BSSID/encryption of every AP in the latest
     Recon scan against a small "known networks" list you maintain on
     the dashboard. A BSSID you've never seen before claiming a SSID
     you HAVE seen before -- or a known network suddenly broadcasting
     weaker encryption than it used to -- is the classic evil-twin /
     rogue-AP signature.
  5. OPTIONAL "locate" mode (--locate MAC): instead of the detection
     loop above, reads the per-frame signal-strength (RSSI, in dBm)
     that the wireless driver already stamps on every frame it hands
     us, filtered down to just the one MAC you're hunting for. This
     is the same "walk around and watch the number" technique ham
     radio fox-hunting uses -- no multi-antenna triangulation hardware
     needed, just a live meter you walk toward the strongest reading.

Everything gets written out as one JSON object per line to stdout
(which server.py redirects into logs/wids.log, same as every other
job). server.py's own code parses these lines back out for the
dashboard's WIDS tab -- see parse_wids_log() in server.py.
"""

import argparse
import csv
import io
import json
import os
import socket
import struct
import sys
import time

# The "whose device is this" lookup (MAC-prefix -> manufacturer name)
# lives in its own tiny file so server.py can use the exact same
# logic for its tables, without wids_monitor.py having to import
# server.py itself (this script stays a fully independent process).
from oui_vendors import is_locally_administered, lookup_vendor


# ============================================================
# Low-level 802.11 frame parsing
# ============================================================
# Everything in this section is pure byte-munging of the raw frame --
# no external libraries (no scapy, no pyshark) because this has to
# run on a minimal OpenWrt box with nothing but Python's own standard
# library installed.

ETH_P_ALL = 0x0003  # "give me every frame", not just IP traffic

# 802.11 management-frame SUBTYPE numbers we care about (the TYPE
# field is always 0 for all of these -- "management frame").
SUBTYPE_BEACON = 0x8
SUBTYPE_PROBE_RESPONSE = 0x5
SUBTYPE_DISASSOCIATION = 0xA
SUBTYPE_DEAUTHENTICATION = 0xC
# Frames a CLIENT sends to join/rejoin an AP -- these carry the client's
# own RSN capabilities, which is how we learn whether a client has PMF.
SUBTYPE_ASSOCIATION_REQUEST = 0x0
SUBTYPE_REASSOCIATION_REQUEST = 0x2
# Management "Action" frames carry, among other things, Channel Switch
# Announcements -- which an attacker can spoof to herd clients onto
# another channel (a DoS that works even against PMF-protected nets).
SUBTYPE_ACTION = 0xD
# Authentication frames -- a flood of these (from many fake source MACs to
# one AP) is the "auth DoS" that exhausts an AP's client table.
SUBTYPE_AUTHENTICATION = 0xB


def format_mac(raw6):
    """6 raw bytes -> the familiar 'AA:BB:CC:DD:EE:FF' string."""
    return ":".join(f"{b:02X}" for b in raw6)


# Radiotap fields, IN BIT ORDER (this matters -- see below), as
# (bit_number, size_in_bytes, alignment_in_bytes). Only listing the
# fields that can appear BEFORE "Antenna signal" (bit 5) plus Antenna
# signal itself -- that's all --locate mode needs, so fields after it
# (lock quality, TX power, MCS, etc.) aren't in this table at all.
# Confirmed against the kernel's own radiotap-headers documentation
# and a worked byte-for-byte example from it, not guessed:
#   https://docs.kernel.org/networking/radiotap-headers.html
RADIOTAP_FIELDS_BEFORE_SIGNAL = [
    (0, 8, 8),  # TSFT (64-bit timestamp)
    (1, 1, 1),  # Flags
    (2, 1, 1),  # Rate
    (3, 4, 2),  # Channel (freq + flags, two u16s)
    (4, 2, 2),  # FHSS (legacy frequency-hopping radios -- essentially never seen today)
]
RADIOTAP_BIT_ANTENNA_SIGNAL = 5


def parse_radiotap_signal(raw_frame):
    """
    Pulls the "Antenna signal" field (RSSI, in dBm, SIGNED -- e.g. -42
    means -42 dBm, a decent signal; -90 is barely audible) out of a
    frame's radiotap header, or None if this particular frame's
    driver didn't stamp one on (rare, but not every frame has it).

    Radiotap fields are packed TIGHTLY -- a field only takes up space
    in the header if its bit is actually set in the "present" bitmap,
    and each field is aligned to its own natural size relative to the
    START of the radiotap header. So to find where "Antenna signal"
    lives, we have to walk every field that comes before it in bit
    order, adding up space only for the ones that are actually
    present -- there's no fixed offset to just jump to.
    """
    if len(raw_frame) < 8:
        return None

    radiotap_len = struct.unpack_from("<H", raw_frame, 2)[0]
    present = struct.unpack_from("<I", raw_frame, 4)[0]
    pos = 8

    # "Extended presence" words: if the top bit of a present bitmap is
    # set, another 4-byte bitmap word immediately follows, covering
    # fields 32-63, 64-95, etc. Every radio this project targets stays
    # well under field 32, so we just skip over any extension words
    # without reading them -- they're for field numbers that exist,
    # just not FHSS or anything before Antenna signal.
    while present & (1 << 31):
        if pos + 4 > radiotap_len or pos + 4 > len(raw_frame):
            return None
        present = struct.unpack_from("<I", raw_frame, pos)[0]
        pos += 4

    for bit, size, align in RADIOTAP_FIELDS_BEFORE_SIGNAL:
        if not (present & (1 << bit)):
            continue  # field absent -- contributes NO space, skip entirely
        if pos % align != 0:
            pos += align - (pos % align)
        pos += size

    if not (present & (1 << RADIOTAP_BIT_ANTENNA_SIGNAL)):
        return None  # this frame's radiotap header doesn't include signal strength at all

    # Antenna signal itself is a single byte, 1-byte aligned -- no
    # further alignment padding needed before it.
    if pos >= radiotap_len or pos >= len(raw_frame):
        return None
    raw_byte = raw_frame[pos]
    # Signed 8-bit two's complement (dBm values are negative).
    return raw_byte - 256 if raw_byte > 127 else raw_byte


def parse_80211_frame(raw_frame):
    """
    Takes one raw frame exactly as read off the monitor interface
    (radiotap header + 802.11 header + body) and returns a dict with
    the bits this script actually needs, or None if the frame is too
    short/malformed to safely parse (truncated capture, non-80211
    link type, etc -- just skip it rather than guess).
    """
    if len(raw_frame) < 4:
        return None

    # Radiotap header: bytes 2-3 are its own total length (including
    # itself), little-endian. The real 802.11 header starts right
    # after it -- this is why we can't use a fixed offset.
    radiotap_len = struct.unpack_from("<H", raw_frame, 2)[0]

    # Need at least a full 24-byte 802.11 header (2 Frame Control +
    # 2 Duration + 6 Addr1 + 6 Addr2 + 6 Addr3 + 2 Seq Control) after
    # the radiotap header, or there's nothing useful to read.
    header_start = radiotap_len
    if len(raw_frame) < header_start + 24:
        return None

    frame_control_byte0 = raw_frame[header_start]
    # Frame Control byte 0 layout: bits 0-1 version, bits 2-3 type,
    # bits 4-7 subtype.
    frame_type = (frame_control_byte0 >> 2) & 0x3
    frame_subtype = (frame_control_byte0 >> 4) & 0xF

    addr1 = raw_frame[header_start + 4: header_start + 10]   # receiver
    addr2 = raw_frame[header_start + 10: header_start + 16]  # transmitter / BSSID

    # Frame body starts right after the 24-byte header for management
    # frames (no QoS field, no 4th address -- those only apply to data
    # frames).
    body = raw_frame[header_start + 24:]

    return {
        "type": frame_type,
        "subtype": frame_subtype,
        "addr1": format_mac(addr1),
        "addr2": format_mac(addr2),
        "body": body,
    }


def parse_pmf_status(body, ie_offset=12):
    """
    Walks a management frame body's Information Elements looking for the
    RSN element (tag 48) and pulls out the two PMF bits from its "RSN
    Capabilities" field:
      bit 6 = MFPR (Management Frame Protection REQUIRED)
      bit 7 = MFPC (Management Frame Protection CAPABLE/optional)
    (Confirmed against Cisco's and the IEEE 802.11 working group's own
    documentation of the RSN Capabilities field -- not guessed.)

    `ie_offset` is how many fixed-field bytes sit before the IEs start,
    which differs by frame type:
      12 = Beacon / Probe-Response (timestamp 8 + interval 2 + cap 2)
       4 = Association Request      (cap 2 + listen interval 2)
      10 = Reassociation Request    (cap 2 + listen 2 + current AP 6)
    Same RSN-walking logic for all of them; only the start point moves.

    Returns one of:
      "required" -- MFPR=1 (PMF mandatory, fully protected)
      "capable"   -- MFPC=1 only (PMF optional/negotiated)
      "disabled"  -- RSN element present, but neither bit set
      "n/a"       -- no RSN element at all (open network or WEP --
                     PMF doesn't apply to those at all)
    """
    pos = ie_offset
    while pos + 2 <= len(body):
        tag = body[pos]
        tag_len = body[pos + 1]
        value = body[pos + 2: pos + 2 + tag_len]
        if tag == 48 and len(value) >= 6:  # 48 = RSN Information Element
            # Walk past the RSN element's own variable-length fields
            # to reach the (optional) RSN Capabilities field:
            #   Version (2 bytes) + Group Cipher Suite (4 bytes)
            #   + Pairwise Cipher Suite Count (2) + that many x4 bytes
            #   + AKM Suite Count (2) + that many x4 bytes
            #   + RSN Capabilities (2 bytes, if present)
            p = 6  # version(2) + group cipher(4)
            if p + 2 > len(value):
                return "disabled"
            pairwise_count = struct.unpack_from("<H", value, p)[0]
            p += 2 + 4 * pairwise_count
            if p + 2 > len(value):
                return "disabled"
            akm_count = struct.unpack_from("<H", value, p)[0]
            p += 2 + 4 * akm_count
            if p + 2 > len(value):
                return "disabled"  # RSN IE present but no capabilities field written
            rsn_capabilities = struct.unpack_from("<H", value, p)[0]
            mfpr = bool(rsn_capabilities & 0x40)  # bit 6
            mfpc = bool(rsn_capabilities & 0x80)  # bit 7
            if mfpr:
                return "required"
            if mfpc:
                return "capable"
            return "disabled"
        pos += 2 + tag_len
    return "n/a"  # no RSN element found at all


def parse_csa_ie(body, ie_offset=12):
    """
    Walk a management frame body's Information Elements looking for a
    Channel Switch Announcement, used to warn clients an AP is about to
    move channels. Two element forms exist:
      tag 37 (CSA):          mode(1), new channel(1), count(1)
      tag 60 (Extended CSA): mode(1), new op class(1), new channel(1), count(1)
    `count` is how many beacons until the switch happens.
    Returns {"new_channel", "count", "ext"} or None if no CSA element.
    (Same IE-walking approach as parse_pmf_status; only the tags differ.)
    """
    pos = ie_offset
    while pos + 2 <= len(body):
        tag = body[pos]
        tag_len = body[pos + 1]
        val = body[pos + 2:pos + 2 + tag_len]
        if tag == 37 and len(val) >= 3:
            return {"new_channel": val[1], "count": val[2], "ext": False}
        if tag == 60 and len(val) >= 4:
            return {"new_channel": val[2], "count": val[3], "ext": True}
        pos += 2 + tag_len
    return None


def parse_csa_action(body):
    """
    A CSA delivered in an Action frame (rather than a beacon) -- the form
    attack tools like mdk4 inject. Two cases we care about:
      Category 0 (Spectrum Mgmt) / Action 4 (Channel Switch Announcement):
        a tag-37 CSA element follows the 2-byte category+action header.
      Category 4 (Public) / Action 4 (Extended Channel Switch Announcement):
        the fields are INLINE (not a TLV): new op class, new channel, count.
    Returns {"new_channel", "count", "ext"} or None.
    """
    if len(body) < 2:
        return None
    category, action = body[0], body[1]
    if category == 0 and action == 4:
        info = parse_csa_ie(body, ie_offset=2)   # tag-37 element follows
        return info or {"new_channel": None, "count": None, "ext": False}
    if category == 4 and action == 4:
        if len(body) >= 5:
            return {"new_channel": body[3], "count": body[4], "ext": True}
        return {"new_channel": None, "count": None, "ext": True}
    return None


def parse_ds_channel(body, ie_offset=12):
    """
    Pull the operating channel out of a beacon's DS Parameter Set element
    (tag 3, a single byte = the channel the AP is currently on). This is
    how corroborated CSA mode checks whether an AP that *announced* a move
    actually ended up on the channel it promised. Returns an int channel
    or None if the element isn't present.
    """
    pos = ie_offset
    while pos + 2 <= len(body):
        tag = body[pos]
        tag_len = body[pos + 1]
        if tag == 3 and tag_len >= 1:
            return body[pos + 2]
        pos += 2 + tag_len
    return None


# ============================================================
# One sampling window: listen for `window_seconds`, tally everything
# ============================================================

def sniff_one_window(iface, window_seconds):
    """
    Opens a fresh raw socket, listens for `window_seconds`, and
    returns (deauth_disassoc_counts, pmf_by_bssid):
      deauth_disassoc_counts: {(addr1, addr2): count} for every
        Deauth/Disassoc frame seen this window.
      pmf_by_bssid: {bssid: pmf_status} -- the LATEST Beacon/Probe-
        Response seen this window for each BSSID (a network's PMF
        setting doesn't change frame-to-frame, so "latest wins" is
        fine).

    Opening/closing the socket every window (rather than one
    long-lived socket) is deliberate -- it's a clean, simple way to
    guarantee we never accumulate counts across window boundaries,
    and the cost of re-opening a raw socket every few seconds is
    negligible.
    """
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.5)  # short timeout so the deadline check below actually runs

    deadline = time.time() + window_seconds
    counts = {}
    pmf_by_bssid = {}
    client_pmf = {}   # client MAC -> {"status", "ap"} from its (re)assoc request
    csa_by_src = {}   # transmitter MAC -> CSA details seen this window
    ap_channel = {}   # BSSID -> operating channel we heard it on this window
    beacon_laa = set()  # distinct locally-administered (random) BSSIDs beaconing
    auth_by_ap = {}   # target AP -> {"count", "sources": set} of auth frames

    try:
        while time.time() < deadline:
            try:
                raw_frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                continue  # interface hiccup (channel hop, etc) -- just keep going

            parsed = parse_80211_frame(raw_frame)
            if parsed is None or parsed["type"] != 0:  # 0 = management frame
                continue

            if parsed["subtype"] in (SUBTYPE_DEAUTHENTICATION, SUBTYPE_DISASSOCIATION):
                key = (parsed["addr1"], parsed["addr2"])
                counts[key] = counts.get(key, 0) + 1

            elif parsed["subtype"] in (SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE):
                pmf_by_bssid[parsed["addr2"]] = parse_pmf_status(parsed["body"])
                # Beacon-flood tell: a flood spins up a brand-new random
                # (locally-administered) BSSID for almost every frame, so a
                # pile of distinct LAA BSSIDs beaconing at once is the signal.
                # Real APs overwhelmingly use real vendor OUIs, not LAA.
                if is_locally_administered(parsed["addr2"]):
                    beacon_laa.add(parsed["addr2"])
                # Note the channel this AP says it's on (DS Parameter Set) --
                # corroborated CSA mode needs it to tell whether an AP that
                # announced a move actually went there.
                ch = parse_ds_channel(parsed["body"])
                if ch is not None:
                    ap_channel[parsed["addr2"]] = ch
                # A CSA riding in a beacon = this AP (or someone spoofing it)
                # is announcing a channel move. addr2 = the (claimed) AP.
                csa = parse_csa_ie(parsed["body"])
                if csa:
                    csa["source"] = "beacon"
                    csa_by_src[parsed["addr2"]] = csa

            elif parsed["subtype"] == SUBTYPE_ACTION:
                # CSA delivered as an Action frame -- the injected-attack form.
                csa = parse_csa_action(parsed["body"])
                if csa:
                    csa["source"] = "action"
                    csa_by_src[parsed["addr2"]] = csa

            elif parsed["subtype"] in (SUBTYPE_ASSOCIATION_REQUEST,
                                       SUBTYPE_REASSOCIATION_REQUEST):
                # A client joining/rejoining an AP. addr2 = the client,
                # addr1 = the AP it's associating to. The client's own RSN
                # IE here is what tells us whether IT has PMF on -- i.e.
                # whether a deauth against it would actually work.
                ie_off = 4 if parsed["subtype"] == SUBTYPE_ASSOCIATION_REQUEST else 10
                client_pmf[parsed["addr2"]] = {
                    "status": parse_pmf_status(parsed["body"], ie_offset=ie_off),
                    "ap": parsed["addr1"],
                }

            elif parsed["subtype"] == SUBTYPE_AUTHENTICATION:
                # Auth flood: one AP (addr1) hit by many auth frames from many
                # (usually random) source MACs (addr2). Track both the raw
                # count and how many distinct senders.
                ap = parsed["addr1"]
                rec = auth_by_ap.setdefault(ap, {"count": 0, "sources": set()})
                rec["count"] += 1
                rec["sources"].add(parsed["addr2"])
    finally:
        sock.close()

    return (counts, pmf_by_bssid, client_pmf, csa_by_src, ap_channel,
            beacon_laa, auth_by_ap)


# ============================================================
# "Locate" mode -- a live RSSI meter for one specific MAC
# ============================================================
# This is the ham-radio "fox hunt" technique, not real triangulation:
# there's no second antenna or bearing to compute a fix from, just a
# single number that gets bigger as you walk toward the transmitter
# and smaller as you walk away. Point a directional antenna (even
# just your body blocking the signal from one side) at the Alfa and
# rotate/walk to watch which way the number moves.

RSSI_SMOOTHING_WINDOW = 5     # how many recent readings the moving average covers
RSSI_MIN_EMIT_INTERVAL = 0.2  # seconds -- caps how often we write a line, so a fast
                              # deauth flood doesn't turn locate.log into a firehose


def locate_loop(iface, target_mac, filter_mode):
    """
    Runs forever (until killed by stop_job(), same as every other job
    on this dashboard). For every frame seen on `iface` where EITHER
    802.11 address matches `target_mac`, reads its signal strength and
    emits a {"type": "rssi", ...} line.

    `filter_mode`:
      "any"    -- match ANY frame type/subtype from this MAC. Right
                  for locating an AP/BSSID itself (e.g. a rogue-AP
                  alert) -- beacons alone give a steady stream of
                  readings.
      "deauth" -- match ONLY Deauth/Disassoc frames. This matters
                  because a deauth attacker very often SPOOFS the
                  real AP's BSSID in the frames they send -- so if we
                  located "any" frame from that BSSID, we'd be mixing
                  readings from the real AP (wherever it actually is)
                  with readings from the attacker's radio (wherever
                  THEY actually are). Restricting to just the
                  deauth/disassoc frames themselves means every
                  reading really is coming from whoever's sending the
                  attack, not the legitimate AP they're impersonating.
    """
    target_mac = target_mac.upper()
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.5)

    recent_readings = []  # rolling window for the smoothed average
    last_emit = 0.0
    last_heartbeat = 0.0

    emit({"type": "locate_startup", "ts": time.time(), "mac": target_mac, "filter": filter_mode})

    try:
        while True:
            now = time.time()
            try:
                raw_frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                # No frame in the last 0.5s -- still worth a periodic
                # heartbeat so the UI can distinguish "target's gone
                # quiet" from "the job died".
                if now - last_heartbeat >= 2.0:
                    emit({"type": "locate_heartbeat", "ts": now, "mac": target_mac})
                    last_heartbeat = now
                continue
            except OSError:
                continue

            parsed = parse_80211_frame(raw_frame)
            if parsed is None:
                continue
            if target_mac not in (parsed["addr1"], parsed["addr2"]):
                continue
            if filter_mode == "deauth" and parsed["subtype"] not in (SUBTYPE_DEAUTHENTICATION, SUBTYPE_DISASSOCIATION):
                continue

            dbm = parse_radiotap_signal(raw_frame)
            if dbm is None:
                continue  # this particular frame's driver didn't stamp a signal value on it

            recent_readings.append(dbm)
            del recent_readings[:-RSSI_SMOOTHING_WINDOW]  # keep only the newest N
            avg_dbm = round(sum(recent_readings) / len(recent_readings), 1)

            if now - last_emit >= RSSI_MIN_EMIT_INTERVAL:
                emit({"type": "rssi", "ts": now, "mac": target_mac, "dbm": dbm, "avg_dbm": avg_dbm})
                last_emit = now
                last_heartbeat = now
    finally:
        sock.close()


# ============================================================
# Rogue-AP / evil-twin check against the saved "known networks" list
# ============================================================

def load_known_networks(path):
    """known-networks.json -> list of {"ssid", "bssid", "privacy"}.
    Missing/corrupt file just means "nothing known yet" -- never crash
    the monitor loop over it."""
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def read_latest_recon_aps(recon_dir):
    """
    Same parsing logic as server.py's parse_recon_aps(), deliberately
    duplicated here (rather than imported) so this script stays a
    fully standalone process -- it never has to import server.py or
    depend on it being importable.
    """
    candidates = [
        f for f in os.listdir(recon_dir)
        if f.endswith(".csv") and not f.endswith(".kismet.csv") and not f.endswith(".log.csv")
    ]
    if not candidates:
        return []
    candidates.sort(key=lambda f: os.path.getmtime(os.path.join(recon_dir, f)), reverse=True)
    csv_path = os.path.join(recon_dir, candidates[0])

    with open(csv_path, "r", errors="replace", newline="") as f:
        content = f.read()
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in content:
            content = content.split(sep)[0]
            break

    aps = []
    for row in csv.reader(io.StringIO(content)):
        if not row or row[0].strip() == "BSSID" or len(row) < 14:
            continue
        aps.append({
            "bssid": row[0].strip(),
            "privacy": row[5].strip(),
            "essid": row[13].strip(),
        })
    return aps


def check_rogue_aps(recon_dir, known_networks, emit):
    """
    Compares the latest Recon scan against the known-networks list.
    Two kinds of alert:
      - rogue_ap: an SSID we know, coming from a BSSID we don't.
      - privacy_downgrade: a known (ssid, bssid) pair we ALSO saved an
        expected privacy/encryption type for, now broadcasting
        something weaker.
    A network with no ESSID (hidden) is skipped -- nothing to compare.
    """
    aps = read_latest_recon_aps(recon_dir)
    if not aps:
        return

    # Index the known list by SSID for quick lookup.
    known_by_ssid = {}
    for entry in known_networks:
        known_by_ssid.setdefault(entry["ssid"], []).append(entry)

    for ap in aps:
        if not ap["essid"]:
            continue
        matches = known_by_ssid.get(ap["essid"])
        if not matches:
            continue  # we don't track this SSID at all -- nothing to compare against

        known_bssids = [m["bssid"].upper() for m in matches]
        if ap["bssid"].upper() not in known_bssids:
            emit({
                "type": "alert", "kind": "rogue_ap", "ts": time.time(),
                "ssid": ap["essid"], "bssid": ap["bssid"],
                "known_bssids": known_bssids,
            })
            continue  # don't also run a downgrade check against an unrecognized BSSID

        # Found a known (ssid, bssid) pair -- check for a privacy downgrade
        # if we saved an expected privacy value for it.
        for m in matches:
            if m["bssid"].upper() == ap["bssid"].upper() and m.get("privacy"):
                if ap["privacy"] and ap["privacy"] != m["privacy"]:
                    emit({
                        "type": "alert", "kind": "privacy_downgrade", "ts": time.time(),
                        "ssid": ap["essid"], "bssid": ap["bssid"],
                        "expected_privacy": m["privacy"], "seen_privacy": ap["privacy"],
                    })


# ============================================================
# Main loop
# ============================================================

def emit(obj):
    """Write one JSON object as a line of output. flush=True because
    this matters just as much here as it did for server.py's own
    startup password print -- a buffered line sitting unflushed in a
    pipe is a line the dashboard will never see until the process
    exits."""
    print(json.dumps(obj), flush=True)


def emit_csa(obj, csa_file):
    """
    Write one CSA event. CSA has its own dedicated tab, so its events go
    to their OWN file (csa.log) rather than mixing into the shared WIDS
    log -- that keeps the CSA tab's data and its Clear button independent.
    Falls back to stdout if no csa_file was given.
    """
    line = json.dumps(obj)
    if not csa_file:
        print(line, flush=True)
        return
    try:
        with open(csa_file, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def read_csa_mode(path):
    """
    Read the current CSA detection mode ('simple' or 'corroborated') from
    its file, re-read every window so flipping the toggle in the UI takes
    effect live. Defaults to 'simple' if the file is missing/garbage.
    """
    try:
        with open(path) as f:
            mode = f.read().strip()
        return mode if mode in ("simple", "corroborated") else "simple"
    except OSError:
        return "simple"


def main():
    parser = argparse.ArgumentParser(description="Passive WIDS sensor for the dashboard.")
    parser.add_argument("--iface", required=True, help="monitor-mode interface, e.g. mon0")
    parser.add_argument("--recon-dir", required=True, help="directory holding Recon's airodump-ng CSVs")
    parser.add_argument("--known-file", required=True, help="path to known-networks.json")
    parser.add_argument("--window", type=float, default=5.0, help="seconds per sampling window")
    parser.add_argument("--csa-file", default=None,
                        help="path to write CSA events to (its own log, separate from WIDS)")
    parser.add_argument("--csa-mode-file", default=None,
                        help="path to a file holding the CSA mode: 'simple' or 'corroborated'")
    parser.add_argument("--deauth-threshold", type=int, default=20,
                         help="deauth+disassoc frames in one window that counts as a flood")
    parser.add_argument("--beacon-threshold", type=int, default=20,
                         help="distinct random-BSSID beacons in one window that counts as a beacon flood")
    parser.add_argument("--auth-threshold", type=int, default=20,
                         help="auth frames to one AP in one window that counts as an auth flood")
    parser.add_argument("--locate", default=None, metavar="MAC",
                         help="switch to live RSSI-meter mode for this one MAC instead of running detection")
    parser.add_argument("--locate-filter", choices=("any", "deauth"), default="any",
                         help="'any' frame from this MAC, or only its deauth/disassoc frames (see locate_loop() docstring)")
    args = parser.parse_args()

    if args.locate:
        # Detection mode and locate mode are mutually exclusive --
        # locate_loop() runs forever on its own and never returns.
        locate_loop(args.iface, args.locate, args.locate_filter)
        return

    emit({"type": "startup", "ts": time.time(), "iface": args.iface, "window_sec": args.window,
          "deauth_threshold": args.deauth_threshold})

    # Cross-window state for corroborated CSA mode: BSSID -> what move it
    # announced and by when we expect to have confirmed/denied it.
    pending_csa = {}
    # How many windows a known AP has to actually show up on its announced
    # channel before we call the CSA a spoof.
    CORROBORATE_WINDOWS = 2

    while True:
        (counts, pmf_by_bssid, client_pmf, csa_by_src, ap_channel,
         beacon_laa, auth_by_ap) = sniff_one_window(args.iface, args.window)
        now = time.time()

        # 1. Deauth/disassoc flood check.
        for (addr1, addr2), n in counts.items():
            if n >= args.deauth_threshold:
                emit({
                    "type": "alert", "kind": "deauth_flood", "ts": now,
                    "count": n, "window_sec": args.window,
                    "addr1": addr1, "addr2": addr2,
                })

        # 1b. Beacon-flood check -- lots of distinct random-BSSID beacons
        # at once (the KTO beacon flood, or any mdk4-style beacon spam).
        if len(beacon_laa) >= args.beacon_threshold:
            emit({
                "type": "alert", "kind": "beacon_flood", "ts": now,
                "count": len(beacon_laa), "window_sec": args.window,
            })

        # 1c. Auth-flood check -- one AP hit by a burst of auth frames from
        # many (usually fake) senders (the KTO auth flood / mdk4 auth DoS).
        for ap, rec in auth_by_ap.items():
            if rec["count"] >= args.auth_threshold:
                emit({
                    "type": "alert", "kind": "auth_flood", "ts": now,
                    "count": rec["count"], "sources": len(rec["sources"]),
                    "window_sec": args.window, "addr1": ap,
                })

        # 2. PMF posture -- one line per BSSID actually seen this window.
        for bssid, status in pmf_by_bssid.items():
            emit({
                "type": "pmf", "ts": now, "bssid": bssid, "status": status,
                "random_mac": is_locally_administered(bssid),
                "vendor": lookup_vendor(bssid),
            })

        # 2b. Client PMF -- one line per client that (re)associated this
        # window, from its own RSN capabilities. "required" = can't be
        # deauthed; "disabled"/"n/a" = deauth will work.
        for client, info in client_pmf.items():
            emit({
                "type": "client_pmf", "ts": now, "client": client,
                "status": info["status"], "ap": info["ap"],
                "random_mac": is_locally_administered(client),
                "vendor": lookup_vendor(client),
            })

        # 2c. Channel Switch Announcement detection -- two modes, chosen
        # live from the CSA tab's toggle (re-read every window).
        #
        #   simple       -- flag any CSA whose BSSID isn't in known_networks.
        #                   Instant, great for a demo, but noisy (legit APs
        #                   you haven't baselined will trip it).
        #   corroborated -- only for KNOWN BSSIDs: remember the announced
        #                   move, then in the next window(s) check whether
        #                   the AP actually turned up on the promised
        #                   channel. If it's still beaconing on the WRONG
        #                   channel past the deadline, the real AP never
        #                   moved -> that's the spoof signature. Far fewer
        #                   false positives, but needs two windows of state.
        csa_mode = read_csa_mode(args.csa_mode_file)
        known_networks = load_known_networks(args.known_file)  # re-read every cycle so UI edits apply live
        known_bssids = {n["bssid"].upper() for n in known_networks if n.get("bssid")}

        if csa_mode != "corroborated":
            pending_csa.clear()   # mode isn't corroborated -> drop any waiting state

        for src, csa in csa_by_src.items():
            src_u = src.upper()
            base = {
                "ts": now, "bssid": src,
                "new_channel": csa.get("new_channel"),
                "count": csa.get("count"),
                "source": csa.get("source"),
                "ext": csa.get("ext", False),
                "random_mac": is_locally_administered(src),
                "vendor": lookup_vendor(src),
            }
            if csa_mode == "simple":
                # Flag immediately unless the AP is on our baseline.
                if src_u not in known_bssids:
                    emit_csa({**base, "type": "csa_event", "status": "flagged",
                              "mode": "simple",
                              "reason": "CSA from a BSSID not in your Known Networks"},
                             args.csa_file)
            else:  # corroborated
                # Only known APs are candidates; start watching for the move.
                if src_u in known_bssids and src_u not in pending_csa:
                    pending_csa[src_u] = {
                        "bssid": src, "target": csa.get("new_channel"),
                        "deadline": now + CORROBORATE_WINDOWS * args.window,
                        "vendor": base["vendor"],
                    }
                    emit_csa({**base, "type": "csa_event", "status": "pending",
                              "mode": "corroborated",
                              "reason": "Known AP announced a channel move; verifying it actually happens"},
                             args.csa_file)

        # Corroboration resolution: walk everything we're waiting on.
        for bssid_u in list(pending_csa.keys()):
            p = pending_csa[bssid_u]
            obs = ap_channel.get(bssid_u)   # channel we heard it on this window (or None)
            target = p["target"]
            if obs is not None and target is not None and obs == target:
                # It moved exactly where it said it would -> legit.
                emit_csa({"type": "csa_event", "status": "cleared", "ts": now,
                          "bssid": p["bssid"], "target": target, "mode": "corroborated",
                          "reason": f"AP moved to channel {target} as announced (legit)"},
                         args.csa_file)
                del pending_csa[bssid_u]
            elif now >= p["deadline"]:
                if obs is not None and obs != target:
                    # Still beaconing, but NOT on the promised channel -> the
                    # real AP never moved. This is the spoofed-CSA signature.
                    emit_csa({"type": "csa_event", "status": "flagged", "ts": now,
                              "bssid": p["bssid"], "new_channel": target,
                              "observed_channel": obs, "mode": "corroborated",
                              "vendor": p["vendor"],
                              "reason": f"Announced move to ch {target} never happened -- AP still on ch {obs} (spoofed CSA)"},
                             args.csa_file)
                else:
                    # We lost sight of it -- can't confirm either way, so we
                    # DON'T cry wolf; just close it out as unverified.
                    emit_csa({"type": "csa_event", "status": "unverified", "ts": now,
                              "bssid": p["bssid"], "target": target, "mode": "corroborated",
                              "reason": "AP left our view before the move could be confirmed"},
                             args.csa_file)
                del pending_csa[bssid_u]

        # 3. Rogue-AP / evil-twin / downgrade check against Recon's latest scan.
        check_rogue_aps(args.recon_dir, known_networks, emit)

        # Heartbeat -- so the dashboard can tell this job is alive even
        # during a totally quiet window with nothing to report.
        emit({"type": "heartbeat", "ts": now})


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
