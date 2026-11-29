#!/bin/sh
# ============================================================
# theme_securitydemo.sh
#
# An openly educational captive portal for talks/demos. It does
# NOT pretend to be anything -- it tells the visitor straight up
# that they've connected to a rogue access point and walks them
# through what that means and why open WiFi is risky. This is the
# "teach the lesson without harvesting anything" portal.
#
# Same ThemeSpec structure as the other kitsune themes.
# ============================================================

title="theme_securitydemo"

generate_splash_sequence() {
click_to_continue
}

header() {
gatewayurl=$(printf "${gatewayurl//%/\\x}")
echo "<!DOCTYPE html>
<html>
<head>
<meta http-equiv=\"Cache-Control\" content=\"no-cache, no-store, must-revalidate\">
<meta http-equiv=\"Pragma\" content=\"no-cache\">
<meta http-equiv=\"Expires\" content=\"0\">
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">
<title>Security Demo</title>
<style>
/* Amber/charcoal 'warning' look to signal this is a caution
   page, not a normal hotspot. */
body { background:#1a1613; color:#f0e9e0; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }
.offset { max-width:520px; margin:0 auto; }
.panel { background:#241e18; border:1px solid #4a3a22; border-radius:8px; padding:22px 24px; margin-top:16px; }
h2 { margin:0 0 4px; color:#ffb300; }
big-red { display:block; font-size:1.3rem; font-weight:700; color:#ffb300; margin-bottom:8px; }
med-blue { display:block; color:#b7a98f; font-size:0.95rem; }
italic-black { display:block; color:#d8cdbb; font-size:0.92rem; margin-top:8px; }
ul { margin:10px 0 4px; padding-left:20px; color:#d8cdbb; font-size:0.9rem; line-height:1.5; }
li { margin-bottom:4px; }
hr { border:none; border-top:1px solid #4a3a22; margin:16px 0; }
input[type=submit], input[type=button] { background:#b36b00; color:#fff; border:none; padding:11px 20px; border-radius:5px; font-size:0.95rem; cursor:pointer; }
input[type=submit]:hover, input[type=button]:hover { background:#ffb300; color:#1a1613; }
b { color:#f0e9e0; }
.flag { color:#ff8a65; }
</style>
</head>
<body>
<div class=\"offset\">
<h2>&#9888; Security Demonstration</h2>
<med-blue>$gatewayname &mdash; $client_zone</med-blue>
<div class=\"panel\">
"
}

footer() {
echo "
<hr>
<div style=\"font-size:0.75em; color:#7a6a52;\">
This is a controlled security demo. Nothing you did here was logged or captured.
</div>
</div>
</div>
</body>
</html>
"
exit 0
}

click_to_continue() {
if [ "$continue" = "clicked" ]; then
thankyou_page
footer
fi
continue_form
footer
}

continue_form() {
echo "
<big-red>You just joined a rogue access point.</big-red>
<italic-black>
You connected to an open WiFi network you didn't verify. In a real attack,
the person running this access point sits between you and the internet. From
here they could:
</italic-black>
<ul>
<li>See every unencrypted site and app request you make</li>
<li>Try to downgrade or strip HTTPS to read 'secure' traffic</li>
<li>Serve fake login pages for sites you visit, to steal passwords</li>
<li>Redirect you to malware or capture session cookies</li>
</ul>
<italic-black>
<b>How to protect yourself:</b> avoid open networks for anything sensitive,
check for a valid HTTPS padlock, use a VPN on untrusted WiFi, and never enter
credentials because a 'free WiFi' page asked you to.
</italic-black>
<hr>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"continue\" value=\"clicked\">
<input type=\"submit\" value=\"I understand &mdash; continue\">
</form>
"
footer
}

thankyou_page() {
echo "
<big-red>Lesson delivered.</big-red>
<italic-black>
Thanks for being a good sport. This network captured nothing about you &mdash;
it only exists to make the risk tangible. Stay sharp on open WiFi.
</italic-black>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"landing\" value=\"yes\">
<input type=\"submit\" value=\"Continue\">
</form>
"
footer
}

landing_page() {
originurl=$(printf "${originurl//%/\\x}")
gatewayurl=$(printf "${gatewayurl//%/\\x}")
configure_log_location
. $mountpoint/ndscids/ndsinfo
auth_log
if [ "$ndsstatus" = "authenticated" ]; then
echo "<big-red>Access granted</big-red><italic-black>You're online. Remember what you saw here.</italic-black>
<form><input type=\"button\" value=\"Continue\" onClick=\"location.href='$gatewayurl'\"></form>"
else
echo "<big-red>Request timed out</big-red><italic-black>Tap Continue to try again.</italic-black>
<form><input type=\"button\" value=\"Continue\" onClick=\"location.href='http://$gatewayfqdn'\"></form>"
fi
footer
}

session_length="0"; upload_rate="0"; download_rate="0"; upload_quota="0"; download_quota="0"
quotas="$session_length $upload_rate $download_rate $upload_quota $download_quota"
ndscustomparams=""; ndscustomimages=""; ndscustomfiles=""
ndsparamlist="$ndsparamlist $ndscustomparams $ndscustomimages $ndscustomfiles"
additionalthemevars=""; fasvarlist="$fasvarlist $additionalthemevars"
userinfo="$title"
