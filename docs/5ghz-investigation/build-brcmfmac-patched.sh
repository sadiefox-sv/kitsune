#!/usr/bin/env bash
#
# build-brcmfmac-patched.sh
# -------------------------------------------------------------------------
# Builds ONLY the patched kmod-brcmfmac (+ its matched kmod-brcmutil) for the
# Netgear R8000, against a specific OpenWrt point release, using the OpenWrt
# SDK. This is "Stage 1" of 88plug's full build-image.sh -- we deliberately
# STOP before the ImageBuilder step, because we are NOT reflashing. We just
# want the two .apk kernel-module packages to slot into the live router.
#
# Why this works without a reflash: your router runs the STOCK 25.12.6 release
# kernel, and the 25.12.6 SDK compiles modules against that exact same kernel.
# So the modules we build here have the correct "vermagic" and load on the
# live box. (A module built against any other kernel version would refuse to
# load.) ALWAYS pass the version your router is actually running.
#
# Usage:   ./build-brcmfmac-patched.sh 25.12.6  /path/to/netgear-r8000-plus
# Output:  ./BRCMFMAC_OUT/kmod-brcmfmac-*.apk  and  kmod-brcmutil-*.apk
#
# Run this on your Linux build box (the one you used for hostapd-mana), NOT on
# the router and NOT as root. It needs: bash, git, curl, tar, and the usual
# build tools (build-essential, which you already have from the mana build).
# -------------------------------------------------------------------------

# 'set -e' = stop on the first command that fails (don't blunder onward).
# 'set -u' = treat use of an unset variable as an error (catches typos).
# 'set -o pipefail' = if any command in a pipe fails, the whole pipe fails.
set -euo pipefail

# --- Arguments ------------------------------------------------------------
# $1 is the OpenWrt version (must match the router). The ':?...' syntax prints
# the message and exits if $1 was not supplied.
VERSION="${1:?usage: build-brcmfmac-patched.sh <openwrt-version> <path-to-88plug-repo>}"
# $2 is where you cloned 88plug/netgear-r8000-plus (it holds the patches/).
REPO_ROOT="${2:?usage: build-brcmfmac-patched.sh <openwrt-version> <path-to-88plug-repo>}"
REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"   # make it an absolute path

# WORK = scratch dir for this build. OUT = where the finished .apks land.
WORK="$(pwd)/brcmfmac-build-${VERSION}"
OUT="$(pwd)/BRCMFMAC_OUT"
# Where OpenWrt publishes the SDK for our router's target (bcm53xx/generic).
BASE_URL="https://downloads.openwrt.org/releases/${VERSION}/targets/bcm53xx/generic"

mkdir -p "$WORK" "$OUT"
cd "$WORK"

# --- Download the SDK -----------------------------------------------------
# The exact SDK filename contains the gcc version, which changes between
# releases, so we don't hardcode it -- we read the directory listing and grep
# out whatever SDK tarball is actually there.
echo "==> Finding the SDK filename for ${VERSION}"
LISTING="$(curl -fsSL "${BASE_URL}/")"
SDK_TARBALL="$(grep -oE 'openwrt-sdk-[^"]+\.tar\.(zst|xz)' <<<"$LISTING" | head -1)"
[ -n "$SDK_TARBALL" ] || { echo "FATAL: no SDK tarball found at ${BASE_URL}/ -- is ${VERSION} a real release?"; exit 1; }
echo "    SDK: $SDK_TARBALL"

echo "==> Downloading the SDK and verifying its checksum"
curl -fsSL -O "${BASE_URL}/${SDK_TARBALL}"
curl -fsSL -O "${BASE_URL}/sha256sums"
# '--ignore-missing' = only check the file we actually downloaded, not every
# line in the upstream sha256sums list.
sha256sum --ignore-missing -c sha256sums

SDK_DIR="${SDK_TARBALL%.tar.*}"   # strip the .tar.zst/.tar.xz suffix
tar xf "$SDK_TARBALL"
cd "$WORK/$SDK_DIR"

# --- Get the mac80211 package source --------------------------------------
# kmod-brcmfmac is built by the "mac80211" package. A stock SDK tarball does
# NOT ship mac80211's source (it's a "base feed" package), so we fetch just
# that one package directly from OpenWrt's git -- sparse (only the files we
# need) and shallow (only one commit) -- at the EXACT commit this SDK pins.
echo "==> Fetching the mac80211 package source at this SDK's pinned commit"
# Read the pinned commit hash out of the SDK's feed config.
BASE_FEED_COMMIT="$(awk '/^src-git --root=package base /{print $NF}' feeds.conf.default | sed 's/.*\^//')"
[ -n "$BASE_FEED_COMMIT" ] || { echo "FATAL: couldn't find the base feed commit in feeds.conf.default"; exit 1; }
echo "    base feed pinned at: $BASE_FEED_COMMIT"

MAC80211_SRC="$(mktemp -d)"
(
  cd "$MAC80211_SRC"
  git init -q
  git remote add origin https://git.openwrt.org/openwrt/openwrt.git
  git config core.sparseCheckout true
  echo "package/kernel/mac80211/*" > .git/info/sparse-checkout
  git fetch --depth 1 origin "$BASE_FEED_COMMIT"
  git checkout FETCH_HEAD -- package/kernel/mac80211
)
rm -rf package/kernel/mac80211
cp -r "$MAC80211_SRC/package/kernel/mac80211" package/kernel/
rm -rf "$MAC80211_SRC"

# --- Bump the package version ---------------------------------------------
# Not strictly required for a live install, but harmless and keeps us
# consistent with 88plug's recipe: bumping PKG_RELEASE by 1 makes our built
# packages a strictly-higher version than the stock ones, so nothing ever
# silently prefers the stock module over ours.
MAC80211_MK="package/kernel/mac80211/Makefile"
CUR_RELEASE="$(awk -F':=' '/^PKG_RELEASE:=/{print $2; exit}' "$MAC80211_MK")"
NEW_RELEASE=$((CUR_RELEASE + 1))
sed -i "s/^PKG_RELEASE:=${CUR_RELEASE}\$/PKG_RELEASE:=${NEW_RELEASE}/" "$MAC80211_MK"
echo "    bumped mac80211 PKG_RELEASE ${CUR_RELEASE} -> ${NEW_RELEASE}"

# --- Apply the R8000 brcmfmac patches -------------------------------------
# Copy in 88plug's driver patches, EXCEPT the three known-bad ones:
#   862, 863 = force concurrent AP+STA; proven to KILL beaconing on the R8000
#              (AP looks healthy but transmits zero beacons -- invisible).
#   864      = a known-malformed/never-shipped patch.
# The good set that remains: 861 (multi-BSS), 865 (dwds-repeater),
#   866 (antenna get/set), 867/868 (debugfs introspection).
echo "==> Applying the good brcmfmac patches (excluding 862/863/864)"
MAC80211_PATCH_DIR="package/kernel/mac80211/patches/brcm"
mkdir -p "$MAC80211_PATCH_DIR"
for PATCH in "$REPO_ROOT"/patches/86*.patch; do
  case "$(basename "$PATCH")" in
    862-*|863-*|864-*) echo "    skipping $(basename "$PATCH")"; continue ;;
  esac
  echo "    applying $(basename "$PATCH")"
  cp "$PATCH" "$MAC80211_PATCH_DIR/"
done

# --- Configure the build --------------------------------------------------
# 'make defconfig' generates the .config. It must run AFTER mac80211 is in
# place, or the brcmfmac Kconfig symbols won't exist yet.
echo "==> Configuring"
make defconfig >/dev/null

# Turn on brcmfmac's debug infrastructure (needed by patches 867/868, and it
# gives you useful /sys/kernel/debug introspection). This also builds
# kmod-brcmutil as a DEBUG variant -- which is exactly why we MUST install
# both modules together later (see the plan doc's "matched pair" warning).
sed -i 's/^# CONFIG_PACKAGE_BRCM80211_DEBUG is not set/CONFIG_PACKAGE_BRCM80211_DEBUG=y/' .config
make defconfig >/dev/null
grep -q '^CONFIG_PACKAGE_BRCM80211_DEBUG=y' .config || { echo "FATAL: debug config did not stick"; exit 1; }
grep -q '^CONFIG_PACKAGE_kmod-brcmfmac=' .config || { echo "FATAL: mac80211/brcmfmac not in .config -- package didn't get picked up"; exit 1; }

# --- Compile just the mac80211 package ------------------------------------
# clean/download/prepare/compile, parallelised across all CPU cores.
# This builds the kernel MODULE only -- never the whole kernel. V=s = verbose,
# so if a patch fails to apply you'll see exactly where.
echo "==> Compiling mac80211 (this is the long part -- a few minutes)"
make package/kernel/mac80211/{clean,download,prepare,compile} -j"$(nproc)" V=s

# --- Collect the two .apk packages ----------------------------------------
# Both are required as a matched pair. Installing brcmfmac without the matching
# debug-built brcmutil causes "Unknown symbol brcmu_dbg_hex_dump" and ALL
# radios fail to load.
APK="$(find bin -iname 'kmod-brcmfmac-*.apk' | head -1)"
UTIL_APK="$(find bin -iname 'kmod-brcmutil-*.apk' | head -1)"
[ -n "$APK" ]      || { echo "FATAL: kmod-brcmfmac apk not produced -- a patch may have failed; scroll up in the V=s log"; exit 1; }
[ -n "$UTIL_APK" ] || { echo "FATAL: kmod-brcmutil apk not produced -- the debug config may not have applied"; exit 1; }

cp "$APK" "$UTIL_APK" "$OUT/"
echo
echo "==> DONE. Two packages are in: $OUT"
ls -1 "$OUT"/kmod-brcmfmac-*.apk "$OUT"/kmod-brcmutil-*.apk
echo
echo "Install BOTH together on the router (see the plan doc, Phase 1 install)."
