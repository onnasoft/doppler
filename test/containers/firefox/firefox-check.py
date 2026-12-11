# Drives the Veilgate Firefox extension through Marionette, inside the test
# container. Same checks as extension-check.mjs (Chrome).
#
# Environment: PAC, USER, PASS, BADPASS, GOOD, OTHER, MARKER, CA_B64 (the proxy
# CA, DER base64), ONLYBAD ("1" runs only the wrong-password check).
import os, sys, time
sys.path.insert(0, "/tmp/ff")
from mt import Marionette

E = os.environ
fails = 0

def report(ok, name, detail=""):
    global fails
    if not ok:
        fails += 1
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if (detail and not ok) else ""), flush=True)

ID = "extension@veilgate.onnasoft.us"
m = Marionette()
# A wrong password makes Firefox ask the user for credentials (a dialog). The
# test dismisses that dialog and checks that the page did not load.
m.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"unhandledPromptBehavior": "dismiss"}}})
m.cmd("Addon:Install", {"path": "/tmp/ff/ext.xpi", "temporary": True})
m.cmd("Marionette:SetContext", {"value": "chrome"})

def async_js(script):
    return m.cmd("WebDriver:ExecuteAsyncScript", {"script": "const d=arguments[arguments.length-1]; " + script, "args": []}).get("value")

# Firefox only lets an extension change the proxy when the user allows it to run
# in private windows (about:addons). The test does what that click does, then
# reloads the extension so the permission applies.
WARN = E.get("WARN") == "1"
if not WARN:
    report(async_js(f"ChromeUtils.importESModule('resource://gre/modules/ExtensionPermissions.sys.mjs')"
                    f".ExtensionPermissions.add('{ID}', {{permissions: ['internal:privateBrowsingAllowed'], origins: []}})"
                    f".then(()=>d('granted')).catch(e=>d('err '+e));") == "granted", "firefox: private-window permission granted")
    async_js(f"ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs').AddonManager"
             f".getAddonByID('{ID}').then(a=>a.reload()).then(()=>d('ok')).catch(e=>d('err '+e));")
    time.sleep(2)
uuid = m.js(f"return WebExtensionPolicy.getByID('{ID}').mozExtensionHostname;")
POPUP = f"moz-extension://{uuid}/popup.html"

if E.get("CA_B64"):
    m.js("Cc['@mozilla.org/security/x509certdb;1'].getService(Ci.nsIX509CertDB)"
         ".addCertFromBase64(arguments[0], 'C,,'); return true;", [E["CA_B64"]])

def open_tab(url):
    m.cmd("Marionette:SetContext", {"value": "chrome"})
    m.js("const w = Services.wm.getMostRecentWindow('navigator:browser');"
         "const t = w.gBrowser.addTab(arguments[0], {triggeringPrincipal:"
         " Services.scriptSecurityManager.getSystemPrincipal()});"
         "w.gBrowser.selectedTab = t; return true;", [url])
    m.cmd("Marionette:SetContext", {"value": "content"})
    handles = m.cmd("WebDriver:GetWindowHandles")
    handle = handles[-1]
    m.cmd("WebDriver:SwitchToWindow", {"handle": handle, "focus": True})
    return handle

popup = open_tab(POPUP)

def set_settings(user, pw, enabled=True):
    m.cmd("WebDriver:SwitchToWindow", {"handle": popup, "focus": True})
    m.js("document.getElementById('pacUrl').value = arguments[0];"
         "document.getElementById('username').value = arguments[1];"
         "document.getElementById('password').value = arguments[2];"
         "document.getElementById('connect').click(); return true;"
         if enabled else
         "document.getElementById('disconnect').click(); return true;",
         [E["PAC"], user, pw] if enabled else [])
    time.sleep(3)

def page_text(url, wait=20):
    handle = open_tab(url)
    try:
        m.cmd("WebDriver:Navigate", {"url": url})
    except Exception:
        pass
    end = time.time() + wait
    text = ""
    while time.time() < end:
        try:
            text = m.js("return document.body ? document.body.innerText : '';") or ""
        except Exception:
            text = ""
        if E["MARKER"] in text:
            break
        time.sleep(0.5)
    return text

if WARN:
    # Without the private-window permission, Connect must show the steps.
    set_settings(E["USER"], E["PASS"])
    m.cmd("WebDriver:SwitchToWindow", {"handle": popup, "focus": True})
    shown = m.js("const p = document.getElementById('permission'); return !p.hidden && p.innerText.includes('Run in Private Windows');")
    report(bool(shown), "firefox: without the permission, the settings page shows the steps")
    print("All firefox checks passed." if fails == 0 else f"{fails} firefox check(s) failed.")
    sys.exit(0 if fails == 0 else 1)

if E.get("ONLYBAD") == "1":
    set_settings(E["USER"], E["BADPASS"])
    try:
        bad = page_text(E["GOOD"], 15)
    except RuntimeError as e:
        # Firefox asked for credentials (promptUserAndPass) and the dialog was
        # dismissed: the proxy refused the password, so the page did not load.
        bad = ""
        print("note: credentials dialog appeared:", str(e)[:100], flush=True)
    report(E["MARKER"] not in bad, "firefox, fresh browser: a wrong password does not load the target", bad[:80])
else:
    set_settings(E["USER"], E["PASS"])
    good = page_text(E["GOOD"])
    report(E["MARKER"] in good, "firefox: the target loads with the saved login", good[:80])
    other = page_text(E["OTHER"], 8)
    report(E["MARKER"] not in other, "firefox: a host outside the ACL does not load")
    set_settings(E["USER"], E["PASS"], enabled=False)
    m.cmd("WebDriver:SwitchToWindow", {"handle": popup, "focus": True})
    mode = m.cmd("WebDriver:ExecuteAsyncScript", {"script":
        "const done = arguments[arguments.length - 1];"
        "browser.proxy.settings.get({}).then(r => done(r.value.proxyType || r.value.mode))"
        ".catch(e => done('error: ' + e));", "args": []}).get("value")
    report(mode in ("none", "direct"), "firefox: disconnected, the proxy is off", f"proxy type {mode}")

print("All firefox checks passed." if fails == 0 else f"{fails} firefox check(s) failed.")
sys.exit(0 if fails == 0 else 1)
