#!/bin/sh
# ============================================================
# theme_fakelogin.sh
#
# A phishing-AWARENESS demo portal. It LOOKS like a "sign in to
# use the WiFi" login so the teaching point lands -- but it is
# deliberately, provably harmless:
#
#   * It impersonates NO real company. Generic "Public WiFi"
#     branding only. No real logos, names, or look-alike domains.
#   * It CAPTURES NOTHING. The username/password box does not
#     submit to openNDS, to this box, or anywhere. There is no
#     server endpoint that receives it. See the <script> below:
#     the "Sign in" button is handled entirely in the visitor's
#     own browser -- it just reveals an educational message and
#     then offers a normal click-to-continue. What they typed is
#     never read, stored, transmitted, or logged.
#   * The openNDS "continue" that actually grants access carries
#     only the fas token + continue=clicked -- NO credential
#     fields -- exactly like the plain click-to-continue themes.
#
# So the page shows people what a credential-phishing portal
# looks like, then immediately disarms it. Same ThemeSpec
# structure as the other kitsune themes.
# ============================================================

title="theme_fakelogin"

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
<title>WiFi Sign In</title>
<style>
/* Plain, officialish 'sign in for WiFi' look -- intentionally
   generic so it feels familiar without copying any real brand. */
body { background:#eef1f5; color:#222; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:24px; }
.offset { max-width:400px; margin:0 auto; }
.panel { background:#fff; border:1px solid #d6dbe1; border-radius:10px; padding:26px 26px 22px; margin-top:24px; box-shadow:0 2px 8px rgba(0,0,0,0.08); }
h2 { margin:0 0 2px; color:#111; font-size:1.3rem; text-align:center; }
.sub { text-align:center; color:#6b7280; font-size:0.9rem; margin-bottom:18px; }
label { display:block; font-size:0.85rem; color:#374151; margin:10px 0 4px; }
input[type=text], input[type=password] { width:100%; box-sizing:border-box; padding:10px; border:1px solid #cbd2da; border-radius:6px; font-size:0.95rem; }
.btn { width:100%; background:#1a73e8; color:#fff; border:none; padding:12px; border-radius:6px; font-size:1rem; cursor:pointer; margin-top:16px; }
.btn:hover { background:#1558b0; }
.reveal { display:none; }
.reveal.show { display:block; }
.reveal h3 { color:#c62828; margin:0 0 8px; }
.reveal ul { padding-left:20px; color:#374151; font-size:0.9rem; line-height:1.5; }
.flag { color:#c62828; font-weight:600; }
.insecure { text-align:center; font-size:0.75rem; color:#9aa3af; margin-top:14px; }
</style>
</head>
<body>
<div class=\"offset\">
<div class=\"panel\">
"
}

footer() {
echo "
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
login_look
footer
}

login_look() {
# The visible "login" (theater) AND the hidden reveal panel are
# both emitted here. The real openNDS continue form lives INSIDE
# the reveal, so access is only granted after the lesson is shown.
#
# Note the login <form> has onsubmit="return revealDemo()" and no
# action/method -- it never navigates anywhere. revealDemo() reads
# nothing from the fields; it just swaps which panel is visible.
echo "
<h2>Public WiFi</h2>
<div class=\"sub\">Sign in to connect</div>

<form id=\"loginform\" onsubmit=\"return revealDemo();\">
<label>Email or username</label>
<input type=\"text\" id=\"u\" autocomplete=\"off\" placeholder=\"you@example.com\">
<label>Password</label>
<input type=\"password\" id=\"p\" autocomplete=\"off\" placeholder=\"Password\">
<button type=\"submit\" class=\"btn\">Sign in</button>
</form>
<div class=\"insecure\">Not secured &middot; http://</div>

<div id=\"reveal\" class=\"reveal\">
<h3>&#9888; This was a phishing demo.</h3>
<p style=\"font-size:0.92rem;\">
If this were a real attack, the email and password you just typed would now be
in an attacker's hands. This page <b>captured nothing</b> &mdash; what you typed
never left your device.
</p>
<p style=\"font-size:0.9rem;\"><b>Red flags that gave it away:</b></p>
<ul>
<li><span class=\"flag\">\"Free\" WiFi asking you to log in</span> &mdash; legit hotspots rarely need your email + password</li>
<li><span class=\"flag\">Not secured / http://</span> &mdash; no HTTPS padlock on a login page</li>
<li><span class=\"flag\">Generic branding</span> &mdash; no real, verifiable organization behind it</li>
</ul>
<form action=\"/opennds_preauth/\" method=\"get\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"continue\" value=\"clicked\">
<button type=\"submit\" class=\"btn\">Continue to the network</button>
</form>
</div>

<script>
// Handles the fake 'Sign in' click entirely in the browser.
// It intentionally does NOT read the username/password fields --
// it swaps the login panel for the educational reveal and returns
// false so the form never submits anywhere. Nothing is sent.
function revealDemo() {
  document.getElementById('loginform').style.display = 'none';
  document.querySelector('.insecure').style.display = 'none';
  document.getElementById('reveal').classList.add('show');
  return false;
}
</script>
"
}

thankyou_page() {
echo "
<h2>You're online</h2>
<p style=\"text-align:center; color:#374151; font-size:0.92rem;\">
Access granted. Remember: a WiFi page asking for your password is a red flag.
</p>
<form action=\"/opennds_preauth/\" method=\"get\" style=\"text-align:center;\">
<input type=\"hidden\" name=\"fas\" value=\"$fas\">
<input type=\"hidden\" name=\"landing\" value=\"yes\">
<button type=\"submit\" class=\"btn\">Continue</button>
</form>
"
}

landing_page() {
originurl=$(printf "${originurl//%/\\x}")
gatewayurl=$(printf "${gatewayurl//%/\\x}")
configure_log_location
. $mountpoint/ndscids/ndsinfo
auth_log
if [ "$ndsstatus" = "authenticated" ]; then
echo "<h2>Connected</h2><p style=\"text-align:center;color:#374151;\">You have internet access.</p>
<form style=\"text-align:center;\"><button type=\"button\" class=\"btn\" onClick=\"location.href='$gatewayurl'\">Continue</button></form>"
else
echo "<h2>Timed out</h2><p style=\"text-align:center;color:#374151;\">Tap Continue to retry.</p>
<form style=\"text-align:center;\"><button type=\"button\" class=\"btn\" onClick=\"location.href='http://$gatewayfqdn'\">Continue</button></form>"
fi
footer
}

session_length="0"; upload_rate="0"; download_rate="0"; upload_quota="0"; download_quota="0"
quotas="$session_length $upload_rate $download_rate $upload_quota $download_quota"
ndscustomparams=""; ndscustomimages=""; ndscustomfiles=""
ndsparamlist="$ndsparamlist $ndscustomparams $ndscustomimages $ndscustomfiles"
additionalthemevars=""; fasvarlist="$fasvarlist $additionalthemevars"
userinfo="$title"
