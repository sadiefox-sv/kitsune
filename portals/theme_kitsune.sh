#!/bin/sh
# ============================================================
# theme_kitsune.sh
#
# Custom openNDS "ThemeSpec" script for the kitsune demo
# build. Adapted from the stock theme_click-to-continue-basic.sh
# that ships with openNDS -- same page flow (click to continue ->
# thank you -> landing), just re-skinned and with the legal
# boilerplate trimmed down since this isn't a commercial hotspot.
#
# How this gets used: openNDS calls generate_splash_sequence()
# when a client's browser hits the captive portal. Each function
# below just echoes HTML -- openNDS captures that output and
# serves it as the page. header()/footer() wrap every page so we
# don't repeat the <html> boilerplate everywhere.
# ============================================================

title="theme_kitsune"

# Entry point openNDS calls -- same flow as the stock theme.
generate_splash_sequence() {
click_to_continue
}

header() {
# $gatewayurl/$gatewayname are filled in by openNDS at runtime.
gatewayurl=$(printf "${gatewayurl//%/\\x}")
echo "<!DOCTYPE html>
<html>
<head>
<meta http-equiv=\"Cache-Control\" content=\"no-cache, no-store, must-revalidate\">
<meta http-equiv=\"Pragma\" content=\"no-cache\">
<meta http-equiv=\"Expires\" content=\"0\">
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">
<title>$gatewayname</title>
<style>
/* Same palette as the dashboard's style.css, just
   inlined here since this page is served standalone
   and doesn't share that stylesheet. */
body {
background: #121417;
color: #e6e6e6;
font-family: 'Segoe UI', system-ui, sans-serif;
margin: 0;
padding: 24px;
}
.offset { max-width: 480px; margin: 0 auto; }
.panel {
background: #1b1e23;
border: 1px solid #2a2d33;
border-radius: 6px;
padding: 20px 24px;
margin-top: 16px;
}
big-red {
/* kept the tag name from the stock theme so the
   rest of the logic below didn't need touching --
   it's just styled green now instead of red. */
display: block;
font-size: 1.3rem;
font-weight: 600;
color: #4caf50;
margin-bottom: 8px;
}
med-blue {
display: block;
color: #8a8f98;
font-size: 0.95rem;
}
italic-black {
display: block;
color: #c7cad1;
font-style: italic;
font-size: 0.9rem;
}
hr { border: none; border-top: 1px solid #2a2d33; margin: 16px 0; }
form { margin: 12px 0; }
input[type=submit], input[type=button] {
background: #2e7d32;
color: #fff;
border: none;
padding: 10px 18px;
border-radius: 4px;
font-size: 0.95rem;
cursor: pointer;
}
input[type=submit]:hover, input[type=button]:hover { background: #4caf50; }
b { color: #e6e6e6; }
</style>
</head>
<body>
<div class=\"offset\">
<h2 style=\"color:#4caf50; margin-bottom:4px;\">Kitsune</h2>
<med-blue>$gatewayname</med-blue>
<div class=\"panel\">
"
}

footer() {
# Trimmed way down from the stock footer -- no BlueWave
# copyright, no ad logo image (we don't have one to point at
# yet; drop one into /etc/opennds/htdocs/images/ and add an
# <img> tag here later if you want a logo).
echo "
<hr>
<div style=\"font-size:0.75em; color:#5a5f68;\">
Kitsune test network &mdash; portal $version
</div>
</div>
</div>
</body>
</html>
"
exit 0
}

click_to_continue() {
# Simple click-to-continue, no username/email required.
if [ "$continue" = "clicked" ]; then
thankyou_page
footer
fi

continue_form
footer
}

continue_form() {
echo "
<big-red>Welcome.</big-red>
<med-blue>Connected to $client_zone</med-blue>
<italic-black>
Tap Continue to accept the terms below and get access.
</italic-black>
<hr>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"continue\" value=\"clicked\">
<input type=\"submit\" value=\"Continue\">
</form>
"
read_terms
footer
}

thankyou_page() {
echo "
<big-red>You're in.</big-red>
<med-blue>Connected to $client_zone</med-blue>
<italic-black>
This network is part of a live security demonstration.
</italic-black>
"

if [ -z "$custom" ]; then
customhtml=""
else
customhtml="<input type=\"hidden\" name=\"custom\" value=\"$custom\">"
fi

echo "
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
$customhtml
<input type=\"hidden\" name=\"landing\" value=\"yes\">
<input type=\"submit\" value=\"Continue\">
</form>
"
read_terms
footer
}

landing_page() {
originurl=$(printf "${originurl//%/\\x}")
gatewayurl=$(printf "${gatewayurl//%/\\x}")

configure_log_location
. $mountpoint/ndscids/ndsinfo

auth_log

auth_success="
<big-red>Logged in.</big-red>
<italic-black>You have been granted access to the Internet.</italic-black>
<hr>
(Your device originally requested $originurl)
<form>
<input type=\"button\" VALUE=\"Continue\" onClick=\"location.href='$gatewayurl'\">
</form>
"
auth_fail="
<big-red>Something went wrong.</big-red>
<italic-black>Your login attempt probably timed out. Tap Continue to try again.</italic-black>
<form>
<input type=\"button\" VALUE=\"Continue\" onClick=\"location.href='http://$gatewayfqdn'\">
</form>
"

if [ "$ndsstatus" = "authenticated" ]; then
echo "$auth_success"
else
echo "$auth_fail"
fi

read_terms
footer
}

read_terms() {
echo "
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"terms\" value=\"yes\">
<input type=\"submit\" value=\"Terms\">
</form>
"
}

display_terms() {
# Trimmed to the essentials -- this is a demo/lab network, not
# a commercial hotspot, so there's no need for the full
# multi-page legal wall from the stock theme. Expand this if
# you ever run it somewhere that actually needs full ToS.
echo "
<b>Terms.</b>
<p>
This is a test/demo wireless network. By continuing you
acknowledge that your traffic on this network may be
observed as part of a security demonstration, and you
agree not to misuse the connection.
</p>
<form>
<input type=\"button\" VALUE=\"Continue\" onClick=\"history.go(-1);return true;\">
</form>
"
footer
}

# ---- Session / quota defaults (unchanged from stock theme) ----
session_length="0"
upload_rate="0"
download_rate="0"
upload_quota="0"
download_quota="0"
quotas="$session_length $upload_rate $download_rate $upload_quota $download_quota"

ndscustomparams=""
ndscustomimages=""
ndscustomfiles=""
ndsparamlist="$ndsparamlist $ndscustomparams $ndscustomimages $ndscustomfiles"

additionalthemevars=""
fasvarlist="$fasvarlist $additionalthemevars"

userinfo="$title"
