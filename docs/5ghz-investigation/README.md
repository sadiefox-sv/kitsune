# 5 GHz on the onboard radios -- status: unresolved, parked

The R8000 has three onboard BCM43602 radios (one 2.4 GHz, two 5 GHz).
Under stock OpenWrt, only the 2.4 GHz side comes up -- the 5 GHz
dropdowns show no channels at all. This is not a missing-calibration
problem: `nvram show` on the router has intact, valid per-radio
calibration data. The modern `brcmfmac` driver wants that data as
separate `clm_blob`/`txcap_blob` files loaded via `request_firmware()`,
and does not translate the legacy NVRAM format for this board. This
matches a long-standing upstream OpenWrt issue (search the OpenWrt
bug tracker for "5GHz radios not working properly on Netgear R8000"),
never cleanly resolved as of this writing.

This does not block the dashboard in any way. All 5 GHz coverage and
all packet injection/monitor-mode capability on this build comes from
the Alfa AWUS036ACH over USB, which is a hard requirement either way
(the onboard BCM43602 radios do not support monitor mode at all, 5 GHz
or not).

Files in this folder are working notes from one attempt at getting the
internal radios' 5 GHz working without a full reflash, for anyone who
wants to pick the investigation back up:

- `R8000-5ghz-repeater-PLAN.md` -- the staged plan (patched driver ->
  firmware blobs -> relayd repeater -> full reflash as last resort).
- `build-brcmfmac-patched.sh` -- builds just the patched `kmod-brcmfmac`
  kernel module against a matching OpenWrt SDK release, without a full
  image rebuild.
- `nvram-init-r8000-5ghz.reference` -- a reference copy of OpenWrt's
  own `bcm53xx` NVRAM-quirks init script, included here because it
  already contains R8000-specific `devpath` bindings worth reading
  before assuming none exist.

None of this is required to build or run the dashboard.
