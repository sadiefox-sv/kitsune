#!/bin/sh
# kitsune: one-time setup for WiFi-uplink support.
# Run once over SSH on the router: sh uplink-setup.sh
# Safe to run more than once (every uci command here is idempotent).

set -e

# Both radios now get a flip-able AP/STA role, controlled from the
# dashboard's new "Radio roles" toggles -- not a fixed split anymore.
# Each radio gets a second wifi-iface (its STA/client role) alongside
# whichever AP it already had, and its OWN logical network interface,
# so the two radios' STA roles can never collide with each other.
#
# radio1 already has this from before: default_radio1 is its AP
# ("test_net_5g", currently disabled -- it's in STA role right now)
# and uplink_sta is its STA role, on network 'wwan'. Untouched here.
#
# radio0 gets the same treatment added now: default_radio0 is its
# AP ("test_net"), radio0_sta is the new STA role, on a new network
# 'wwan0'.
#
# set_default_disabled only sets a section's "disabled" value if it
# doesn't have one yet -- re-running this script later (e.g. after
# you've toggled a role from the dashboard) will NOT reset anything
# back. It's only here to pick a sane starting point the FIRST time a
# section is created.
set_default_disabled() {
    section="$1"
    default_value="$2"
    if [ -z "$(uci get wireless.$section.disabled 2>/dev/null)" ]; then
        uci set wireless.$section.disabled="$default_value"
    fi
}

uci set network.wwan0='interface'
uci set network.wwan0.proto='dhcp'
uci set network.wwan0.auto='0'

uci set wireless.radio0_sta='wifi-iface'
uci set wireless.radio0_sta.device='radio0'
uci set wireless.radio0_sta.network='wwan0'
uci set wireless.radio0_sta.mode='sta'
uci set wireless.radio0_sta.ssid=''
uci set wireless.radio0_sta.encryption='none'
set_default_disabled default_radio0 0   # starting point: AP role active
set_default_disabled radio0_sta 1       # starting point: STA role off

uci set network.wwan='interface'
uci set network.wwan.proto='dhcp'
uci set network.wwan.auto='0'

uci set wireless.uplink_sta='wifi-iface'
uci set wireless.uplink_sta.device='radio1'
uci set wireless.uplink_sta.network='wwan'
uci set wireless.uplink_sta.mode='sta'
uci set wireless.uplink_sta.ssid=''
uci set wireless.uplink_sta.encryption='none'
set_default_disabled default_radio1 1   # starting point: AP role off
set_default_disabled uplink_sta 0       # starting point: STA role active

WAN_ZONE=""
i=0
while uci get firewall.@zone[$i] >/dev/null 2>&1; do
    if [ "$(uci get firewall.@zone[$i].name 2>/dev/null)" = "wan" ]; then
        WAN_ZONE="@zone[$i]"
        break
    fi
    i=$((i + 1))
done

# add_list would happily add the same network twice on a second run of
# this script -- check first so re-running doesn't pile up duplicates.
zone_has_network() {
    net="$1"
    for existing in $(uci -q get firewall.$WAN_ZONE.network); do
        [ "$existing" = "$net" ] && return 0
    done
    return 1
}

if [ -z "$WAN_ZONE" ]; then
    echo "Couldn't find a firewall zone named 'wan' -- not touching firewall config."
    echo "Add 'wwan0' and 'wwan' to your WAN zone's network list by hand, then: uci commit firewall"
else
    zone_has_network wwan0 || uci add_list firewall.$WAN_ZONE.network='wwan0'
    zone_has_network wwan  || uci add_list firewall.$WAN_ZONE.network='wwan'
fi

uci commit wireless
uci commit network
uci commit firewall

wifi reload
/etc/init.d/network reload
/etc/init.d/firewall reload

echo "Done."
echo "radio0: AP ('test_net') + STA role (radio0_sta, network wwan0) -- flip-able from the dashboard."
echo "radio1: AP ('test_net_5g') + STA role (uplink_sta, network wwan) -- flip-able from the dashboard."
echo "First run only: radio0 starts as AP, radio1 starts as STA. Re-running this script won't reset"
echo "whatever role you've since toggled either radio to."
