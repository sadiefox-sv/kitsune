#!/bin/sh
# ============================================================
# theme_welcome.sh
#
# A neutral "guest WiFi" captive portal for the kitsune
# demo build -- looks like an ordinary coffee-shop / hotel guest
# splash (welcome + terms + click to connect). No branding that
# hints at a security demo, so it's the one to use when you want
# the portal to look unremarkable.
#
# Same openNDS ThemeSpec structure as theme_kitsune.sh:
# openNDS calls generate_splash_sequence(); each function just
# echoes HTML which openNDS serves. The continue flow GETs back
# to /opennds_preauth/ with the fas token to grant access.
# ============================================================

title="theme_welcome"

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
<title>$gatewayname</title>
<style>
/* Light, friendly 'public hotspot' look -- deliberately
   different from the dark dashboard theme so it reads as an
   ordinary guest network. */
body { background:#f4f6f8; color:#1d2733; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }
.offset { max-width:460px; margin:0 auto; }
.panel { background:#fff; border:1px solid #dfe4ea; border-radius:10px; padding:24px; margin-top:16px; box-shadow:0 1px 3px rgba(0,0,0,0.06); }
h2 { margin:0 0 4px; color:#2563eb; }
big-red { display:block; font-size:1.25rem; font-weight:600; color:#1d2733; margin-bottom:8px; }
med-blue { display:block; color:#5b6472; font-size:0.95rem; }
italic-black { display:block; color:#3a4452; font-size:0.9rem; margin-top:6px; }
hr { border:none; border-top:1px solid #e3e7ec; margin:16px 0; }
input[type=submit], input[type=button] { background:#2563eb; color:#fff; border:none; padding:11px 20px; border-radius:6px; font-size:0.95rem; cursor:pointer; }
input[type=submit]:hover, input[type=button]:hover { background:#1d4ed8; }
b { color:#1d2733; }
</style>
</head>
<body>
<div class=\"offset\">
<h2>Guest WiFi</h2>
<med-blue>$gatewayname</med-blue>
<div class=\"panel\">
"
}

footer() {
echo "
<hr>
<div style=\"font-size:0.75em; color:#9aa3af;\">Guest access portal</div>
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
<big-red>Welcome</big-red>
<med-blue>You're connected to $client_zone</med-blue>
<italic-black>Tap Connect to accept the terms of use and get online.</italic-black>
<hr>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"continue\" value=\"clicked\">
<input type=\"submit\" value=\"Connect\">
</form>
"
read_terms
footer
}

thankyou_page() {
echo "
<big-red>You're online</big-red>
<italic-black>Enjoy your connection.</italic-black>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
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
if [ "$ndsstatus" = "authenticated" ]; then
echo "<big-red>Connected</big-red><italic-black>You have internet access.</italic-black>
<form><input type=\"button\" value=\"Continue\" onClick=\"location.href='$gatewayurl'\"></form>"
else
echo "<big-red>Hmm, that didn't work</big-red><italic-black>The request may have timed out. Tap Continue to retry.</italic-black>
<form><input type=\"button\" value=\"Continue\" onClick=\"location.href='http://$gatewayfqdn'\"></form>"
fi
read_terms
footer
}

read_terms() {
echo "
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"terms\" value=\"yes\">
<input type=\"submit\" value=\"Terms of use\">
</form>
"
}

display_terms() {
echo "
<b>Terms of use</b>
<p>This is a guest wireless network provided as-is. By connecting you agree to
use it lawfully and acknowledge the connection is not guaranteed to be private
or always available.</p>
<form><input type=\"button\" value=\"Back\" onClick=\"history.go(-1);return true;\"></form>
"
footer
}

session_length="0"; upload_rate="0"; download_rate="0"; upload_quota="0"; download_quota="0"
quotas="$session_length $upload_rate $download_rate $upload_quota $download_quota"
ndscustomparams=""; ndscustomimages=""; ndscustomfiles=""
ndsparamlist="$ndsparamlist $ndscustomparams $ndscustomimages $ndscustomfiles"
additionalthemevars=""; fasvarlist="$fasvarlist $additionalthemevars"
userinfo="$title"
