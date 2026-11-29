"""
oui_vendors.py -- a small, offline MAC-address-to-manufacturer lookup.

WHY ITS OWN FILE: server.py (the main dashboard) and wids_monitor.py
(the standalone WIDS/Locate process) both want to show "whose device
is this" next to a MAC address, but the two scripts deliberately
don't import each other -- wids_monitor.py has to keep running as its
own independent process. Rather than duplicate this lookup in both
files (and have them silently drift out of sync over time), it lives
here once and BOTH scripts import it. This file has no side effects
of its own -- just a dictionary and two small functions -- so
importing it doesn't create any real coupling between the two.

WHY NOT THE FULL IEEE REGISTRY: the real IEEE OUI assignment list
(http://standards-oui.ieee.org/oui/oui.txt) has tens of thousands of
entries and would be a multi-megabyte download -- overkill for a
battery-of-one OpenWrt box, and this project avoids a network
dependency for exactly this kind of thing anyway (same reason the
WIDS features are all offline). This is a hand-picked list of the
manufacturer prefixes you're actually likely to see at a conference
or at home: phones, laptops, common IoT/smart-home brands, and the
networking gear vendors themselves. It's not exhaustive -- an unknown
prefix just means "not in this list," not "suspicious."
"""

# Keys are the first 3 octets of a MAC address ("OUI", for
# "Organizationally Unique Identifier"), uppercase, colon-separated --
# e.g. "AA:BB:CC". This covers common phone/laptop/IoT/networking
# vendors; add more pairs here any time you want to recognize another
# brand.
OUI_VENDORS = {
    # ---- Apple ----
    "00:1B:63": "Apple", "00:1E:C2": "Apple", "00:25:00": "Apple",
    "00:26:08": "Apple", "04:0C:CE": "Apple", "14:7D:DA": "Apple",
    "1C:AB:A7": "Apple", "28:6A:BA": "Apple", "3C:15:C2": "Apple",
    "40:A6:D9": "Apple", "4C:8D:79": "Apple", "58:55:CA": "Apple",
    "60:33:4B": "Apple", "64:B9:E8": "Apple", "68:96:7B": "Apple",
    "6C:40:08": "Apple", "70:56:81": "Apple", "78:7E:61": "Apple",
    "7C:D1:C3": "Apple", "80:BE:05": "Apple", "88:66:5A": "Apple",
    "90:72:40": "Apple", "98:01:A7": "Apple", "A4:5E:60": "Apple",
    "AC:BC:32": "Apple", "B8:17:C2": "Apple", "C8:2A:14": "Apple",
    "D0:03:4B": "Apple", "DC:A9:04": "Apple", "E0:AC:CB": "Apple",
    "F0:18:98": "Apple", "F4:37:B7": "Apple", "F8:1E:DF": "Apple",

    # ---- Samsung ----
    "00:12:FB": "Samsung", "00:26:5F": "Samsung", "08:D4:2B": "Samsung",
    "18:1E:B0": "Samsung", "24:4B:81": "Samsung", "2C:AE:2B": "Samsung",
    "34:BE:00": "Samsung", "40:0E:85": "Samsung", "48:44:F7": "Samsung",
    "50:A4:C8": "Samsung", "5C:0A:5B": "Samsung", "60:6B:BD": "Samsung",
    "70:2A:D5": "Samsung", "78:1F:DB": "Samsung", "8C:77:12": "Samsung",
    "A0:21:95": "Samsung", "B4:3A:28": "Samsung", "C8:19:F7": "Samsung",
    "D0:59:E4": "Samsung", "E8:50:8B": "Samsung", "F4:7B:5E": "Samsung",

    # ---- Google ----
    "3C:5A:B4": "Google", "54:60:09": "Google", "94:EB:2C": "Google",
    "A4:77:33": "Google", "F4:F5:D8": "Google", "F4:F5:E8": "Google",

    # ---- Other phones/laptops ----
    "00:1A:11": "Huawei", "00:E0:FC": "Huawei", "34:6B:D3": "Huawei",
    "48:A4:93": "Xiaomi", "64:09:80": "Xiaomi", "F0:B4:29": "Xiaomi",
    "A0:28:ED": "OnePlus", "E8:9F:80": "OnePlus",
    "28:16:A8": "Dell", "54:BF:64": "Dell", "B8:2A:72": "Dell",
    "00:21:9B": "HP", "3C:D9:2B": "HP", "AC:16:2D": "HP",
    "00:16:6F": "Lenovo", "54:EE:75": "Lenovo", "A4:17:31": "Lenovo",
    "00:1F:F3": "Microsoft", "60:45:BD": "Microsoft", "C8:3F:26": "Microsoft",

    # ---- Networking / infrastructure vendors (handy for spotting an
    #      AP, not a phone, where one shouldn't be) ----
    "00:0C:43": "Ralink", "00:14:6C": "Netgear", "00:1F:33": "Netgear",
    "20:4E:7F": "Netgear", "A0:40:A0": "Netgear", "C0:3F:0E": "Netgear",
    "00:1D:7E": "Cisco", "00:26:99": "Cisco", "58:97:1E": "Cisco-Linksys",
    "00:25:9C": "Cisco", "48:F8:B3": "Cisco-Linksys",
    "00:14:BF": "Linksys", "00:1C:10": "Linksys", "C0:56:27": "Linksys",
    "04:18:D6": "Ubiquiti", "24:A4:3C": "Ubiquiti", "74:83:C2": "Ubiquiti",
    "DC:9F:DB": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
    "14:CC:20": "TP-Link", "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link",
    "C0:4A:00": "TP-Link", "EC:08:6B": "TP-Link",
    "00:23:69": "D-Link", "14:D6:4D": "D-Link", "90:94:E4": "D-Link",
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue",
    "3C:71:BF": "ASUS", "AC:22:0B": "ASUS", "D0:17:C2": "ASUS",

    # ---- Common hardware-hacking/maker boards (relevant on THIS kind
    #      of workbench -- an ESP32 or Pi showing up in a scan is a
    #      very different thing than a random phone) ----
    "24:62:AB": "Espressif (ESP32/ESP8266)", "24:6F:28": "Espressif (ESP32/ESP8266)",
    "30:AE:A4": "Espressif (ESP32/ESP8266)", "3C:71:BF": "Espressif (ESP32/ESP8266)",
    "7C:9E:BD": "Espressif (ESP32/ESP8266)", "AC:0B:FB": "Espressif (ESP32/ESP8266)",
    "B4:E6:2D": "Raspberry Pi Foundation", "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation", "28:CD:C1": "Raspberry Pi Foundation",
}


def is_locally_administered(mac_str):
    """
    True if this MAC's "locally administered" bit is set -- the
    standard heuristic phones/laptops use for randomized MACs (e.g.
    privacy-mode probe requests). A locally-administered MAC was never
    assigned to a real manufacturer, so it will NEVER show up in
    OUI_VENDORS -- that's expected, not a lookup failure.

    The bit lives in the SECOND-LEAST-SIGNIFICANT bit of the very
    first byte of the address (bit value 0x02).
    """
    try:
        first_octet = int(mac_str.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first_octet & 0x02)


def lookup_vendor(mac_str):
    """
    Best-effort "whose device is this" for a MAC address. Returns one
    of:
      "Randomized/Private" -- locally-administered bit is set, so this
                               was never a real assigned address at all
      a manufacturer name   -- found in OUI_VENDORS
      "Unknown"              -- a real (non-randomized) address, just
                               not one of the prefixes in this list
    """
    if is_locally_administered(mac_str):
        return "Randomized/Private"
    prefix = mac_str.upper().replace("-", ":")[:8]
    return OUI_VENDORS.get(prefix, "Unknown")
