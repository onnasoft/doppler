// Drives the Doppler Proxy extension in the test Chromium through the DevTools
// protocol. It stores the settings in the extension, then checks what loads.
//
// Environment:
//   CDP      DevTools address, for example http://127.0.0.1:9222
//   PAC      PAC URL, https://<replica>:5443/proxy.pac
//   USER     proxy user
//   PASS     the correct password
//   BADPASS  a wrong password (used only with ONLYBAD=1)
//   ONLYBAD  run only the wrong-password check, in a fresh browser
//   GOOD     page that should load through the proxy
//   OTHER    page outside the ACL, which must not load
//   MARKER   text that GOOD contains
//
// Prints one line per check: "PASS name" or "FAIL name (detail)".
// Exit code 0 when every check passes.
const env = process.env;
const base = env.CDP;
const ver = await (await fetch(`${base}/json/version`)).json();
const ws = new WebSocket(ver.webSocketDebuggerUrl);
await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });

let nextId = 1;
const waiters = new Map();
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && waiters.has(msg.id)) {
    const { ok, bad } = waiters.get(msg.id);
    waiters.delete(msg.id);
    msg.error ? bad(new Error(msg.error.message)) : ok(msg.result);
  }
};
const send = (method, params = {}, sessionId) =>
  new Promise((ok, bad) => {
    const id = nextId++;
    waiters.set(id, { ok, bad });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let fails = 0;
const report = (ok, name, detail = "") => {
  if (!ok) fails++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` (${detail})` : ""}`);
};

// Find the extension's service worker, waiting for it to start.
async function extensionSession() {
  for (let i = 0; i < 30; i++) {
    const { targetInfos } = await send("Target.getTargets");
    const sw = targetInfos.find((t) => t.type === "service_worker" && t.url.endsWith("/background.js"));
    if (sw) {
      const { sessionId } = await send("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
      return sessionId;
    }
    await sleep(1000);
  }
  throw new Error("extension service worker not found");
}

async function evalIn(sessionId, expression) {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || "evaluate failed");
  return r.result.value;
}

// setSettings stores the extension's settings; the proxy is applied on change.
async function setSettings(ext, { user, pass, enabled = true }) {
  await evalIn(ext, `chrome.storage.local.set(${JSON.stringify({
    pacUrl: env.PAC, username: user, password: pass, enabled,
  })})`);
  await sleep(2000);
}

// fetchText opens a page in a new tab and returns its text, or "" on failure.
async function fetchText(url, wait = 15000) {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Page.navigate", { url }, sessionId);
  const end = Date.now() + wait;
  let text = "";
  while (Date.now() < end) {
    await sleep(500);
    try {
      text = await evalIn(sessionId, "document.body ? document.body.innerText : ''");
    } catch { text = ""; }
    if (text.includes(env.MARKER) || /ERR_|refused|blocked|Forbidden/i.test(text)) break;
  }
  await send("Target.closeTarget", { targetId });
  return text || "";
}

const ext = await extensionSession();

// ONLYBAD: a fresh browser with only the wrong password. A browser that has
// already used the right password keeps it cached, so this must run first.
if (env.ONLYBAD) {
  await setSettings(ext, { user: env.USER, pass: env.BADPASS });
  const bad = await fetchText(env.GOOD, 15000);
  report(!bad.includes(env.MARKER), "extension, fresh browser: a wrong password does not load the target", bad.slice(0, 80));
  ws.close();
  process.exit(fails === 0 ? 0 : 1);
}

await setSettings(ext, { user: env.USER, pass: env.PASS });
const good = await fetchText(env.GOOD);
report(good.includes(env.MARKER), "extension: the target loads with the saved login", good.slice(0, 80));

const other = await fetchText(env.OTHER, 8000);
report(!other.includes(env.MARKER), "extension: a host outside the ACL does not load");

// Disconnected, the extension must set the proxy mode back to direct. The
// container can reach the target directly, so check the setting, not the page.
await setSettings(ext, { user: env.USER, pass: env.PASS, enabled: false });
const mode = await evalIn(ext, "chrome.proxy.settings.get({}).then(r => r.value.mode)");
report(mode === "direct", "extension: disconnected, Chrome's proxy mode is direct", `mode ${mode}`);

ws.close();
console.log(fails === 0 ? "All extension checks passed." : `${fails} extension check(s) failed.`);
process.exit(fails === 0 ? 0 : 1);
