# R8000 — internal 5 GHz + WiFi repeater: build & deploy plan

Goal: get the internal Broadcom radios' 5 GHz working so you have a dedicated
**AP radio + STA radio + Alfa (attack)**, then set up a `relayd` repeater
(rogue-AP + uplink passthrough).

Strategy: **additive and cheapest-first.** We do NOT reflash unless we have to.
Your box has a lot of hard-won setup (opennds, dashboard, hostapd-mana, configs)
and a reflash wipes NAND. So we build only the patched driver, slot it into the
live system, and escalate one cheap step at a time. Full reflash is the last
resort, not the first move.

Build target: **OpenWrt 25.12.6** (what the router runs). The SDK builds modules
against that exact release kernel, so they load live — no reflash needed, and we
avoid the local-kernel-ABI trap 88plug hit with full buildroot compiles.

Reference repo (clone on your build box): `github.com/88plug/netgear-r8000-plus`

---

## Phase 0 — Back up first (on the router)

Two reasons: a revert point if the new driver misbehaves, and (if we ever escalate
to a full image) the material to reproduce your exact setup.

Config + package list:
```
sysupgrade -b /tmp/r8000-backup-$(date +%F).tar.gz
apk list --installed > /tmp/r8000-apk-installed.txt
nvram show > /tmp/r8000-nvram-$(date +%F).txt
```
Pull all three off the router to your laptop (dropbear has no sftp, so use cat):
```
ssh root@<router-ip> 'cat /tmp/r8000-backup-*.tar.gz'   > r8000-backup.tar.gz
ssh root@<router-ip> 'cat /tmp/r8000-apk-installed.txt' > r8000-apk-installed.txt
ssh root@<router-ip> 'cat /tmp/r8000-nvram-*.txt'       > r8000-nvram.txt
```
Save the current (stock) kernel modules so you can hand-revert without a reflash:
```
KV=$(uname -r)
cp /lib/modules/$KV/brcmfmac.ko /root/brcmfmac.ko.stock
cp /lib/modules/$KV/brcmutil.ko /root/brcmutil.ko.stock
```
You already have the deeper nets: full mtd dumps on the USB stick + `nmrpflash`.
And `/mnt/data` (mSATA: dashboard captures, hostapd-mana) survives a reflash
regardless — it's external storage, never at risk here.

---

## Phase 1a — Build & install the patched driver (the foundational test)

This is the uncertain step: does the patched driver + the nvram init we already
applied actually bind the internal 5 GHz? Cheap to try, fully reversible.

**On your build box** (the hostapd-mana one), clone the repo and run the build
script I wrote (`build-brcmfmac-patched.sh`, sent alongside this plan). It does
only the SDK module stage — not the full image:
```
git clone https://github.com/88plug/netgear-r8000-plus
./build-brcmfmac-patched.sh 25.12.6 ./netgear-r8000-plus
```
Output: `BRCMFMAC_OUT/kmod-brcmfmac-*.apk` and `kmod-brcmutil-*.apk`.

**⚠️ Matched pair — install BOTH or all radios die.** The build enables brcmfmac's
debug infra, which makes brcmfmac depend on a debug-built brcmutil. Installing the
new brcmfmac against the old brcmutil gives `Unknown symbol brcmu_dbg_hex_dump`
and every radio fails to load. Always deploy the two together.

**Transfer both to the router** (ssh+cat, since no sftp):
```
ssh root@<router-ip> 'cat > /tmp/kmod-brcmfmac.apk' < BRCMFMAC_OUT/kmod-brcmfmac-*.apk
ssh root@<router-ip> 'cat > /tmp/kmod-brcmutil.apk' < BRCMFMAC_OUT/kmod-brcmutil-*.apk
```
**Install both in one command, then reboot:**
```
ssh root@<router-ip> 'apk add --allow-untrusted /tmp/kmod-brcmutil.apk /tmp/kmod-brcmfmac.apk && reboot'
```
(`--allow-untrusted` because these are your own locally-built packages, not signed
by the OpenWrt feed. brcmutil is listed first since brcmfmac depends on it.)

**Verify after ~90 s:**
```
ssh root@<router-ip> 'dmesg | grep -iE "brcmfmac|Unknown symbol"; echo ---; iw phy | grep -E "Wiphy|Band 2|5[0-9]{3} MHz" '
```
- If you see `Unknown symbol` → the pair didn't both install; redo the install step.
- **Success = a `Band 2` with 5 GHz frequencies on an internal phy** (phy0 or phy1,
  not phy3 which is the Alfa). Then jump to Phase 2.
- If the internal radios are still 2.4-only → go to Phase 1b.

**Revert (if WiFi breaks):** the stock modules are saved; restore and reboot:
```
ssh root@<router-ip> 'KV=$(uname -r); cp /root/brcmfmac.ko.stock /lib/modules/$KV/brcmfmac.ko; cp /root/brcmutil.ko.stock /lib/modules/$KV/brcmutil.ko; reboot'
```

---

## Phase 1b — Add the 2021 firmware (only if 1a didn't unlock 5 GHz)

Still additive, still no reflash. 88plug's working build shipped a newer (2021)
brcmfmac firmware blob extracted from the stock `dhd.ko`. Worth trying before the
nuclear option.

On your build box, extract the stock firmware's `dhd.ko` (from the stock
`R8000-V1.0.4.88_10.1.88.chk` squashfs — binwalk/unsquashfs it, or reuse the
rootfs you extracted during rooting), then:
```
DHD=<path-to>/dhd.ko
SEC_OFF=$(readelf -S "$DHD" | awk '/\.init\.data/{print "0x"$5; exit}')
SYM=$(readelf -s "$DHD" | awk '/dlarray_43602a1/{print $2, $3; exit}')
ABS_OFF=$(( SEC_OFF + $(printf '%d' "0x$(echo "$SYM" | awk '{print $1}')") ))
SYM_SIZE=$(printf '%d' "0x$(echo "$SYM" | awk '{print $2}')")
dd if="$DHD" of=brcmfmac43602-pcie.bin bs=1 skip=$ABS_OFF count=$SYM_SIZE
# sanity: should mention version 7.10.274.3 ... 2021-06-02
strings brcmfmac43602-pcie.bin | grep -i "43602a1-roml.*Version:"
```
Deploy it and reboot:
```
ssh root@<router-ip> 'cat > /lib/firmware/brcm/brcmfmac43602-pcie.bin' < brcmfmac43602-pcie.bin
ssh root@<router-ip> reboot
```
Re-run the Phase 1a verify. Still nothing on the internal radios → Phase 3.

---

## Phase 2 — Set up the repeater (once an internal 5 GHz radio is up)

Clean, standard-OpenWrt approach — **separate radios, no custom script needed:**
one radio is the rogue AP, a second is the STA uplink, `relayd` bridges them.

Install relayd (no reflash):
```
ssh root@<router-ip> 'apk add relayd'
```
Then we configure (I'll give you the exact uci once we see your final radio
layout — which phy is which band). The shape:
- **STA uplink** wifi-iface (mode `sta`) on one radio → its own network iface
  (`proto dhcp`), bound to the upstream SSID.
- **Rogue AP** wifi-iface (mode `ap`) on a *different* radio → your rogue AP's SSID.
- **relayd** stitches the AP's clients onto the STA's network (pseudobridge), so
  victims get real internet through the uplink while you sit in the middle.
- **Alfa** stays free for deauth/monitor.

**Two gotchas from 88plug's notes, baked in up front:**
1. The STA-side network iface **must** set `option defaultroute '0'` and
   `option peerdns '0'` — otherwise the upstream's DHCP can hijack the router's
   own default route (~50% packet loss to real internet, silent, survives a
   gateway ping). 
2. The firewall zone **must** cover the AP interface by `list device` (the raw
   AP netdev), not just `list network` — relayd is subject to netfilter, not a
   firewall bypass.

Once Phase 1 lands, send me `iw phy` + your current `/etc/config/wireless` and
I'll write the exact repeater config with your SSIDs.

---

## Phase 3 — Full custom image (last resort, only if 1a+1b both fail)

If the live driver + firmware still won't bind the internal 5 GHz, the remaining
difference vs. 88plug's working box is their full image overlay. Then:
- On the build box: provide the two gitignored prereqs — `v2-files/etc/config/wireless`
  (copy from `wireless.example`, fill in SSIDs/passphrases) and the firmware `.bin`
  from Phase 1b — then run their full `.github/scripts/build-image.sh 25.12.6`.
- Output is a `.chk`. Flash via LuCI (Attended Sysupgrade / firmware page) or
  `nmrpflash`. This **wipes NAND** — afterward restore `/etc` from the Phase 0
  `sysupgrade` backup, reinstall your apk packages from `r8000-apk-installed.txt`,
  and re-deploy the dashboard/opennds/hostapd-mana bits. `/mnt/data` is untouched.
- This is the heavy path precisely because it rebuilds your setup — which is why
  we try everything additive first.

---

## Quick status map
- [ ] Phase 0 — backups pulled off the box
- [ ] Phase 1a — patched driver built + installed; checked `iw phy`
- [ ] Phase 1b — (if needed) 2021 firmware added; re-checked
- [ ] Phase 2 — relayd repeater configured (AP radio + STA radio + Alfa)
- [ ] Phase 3 — (only if forced) full image build + reflash + restore
