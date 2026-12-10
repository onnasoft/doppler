const $ = (id) => document.getElementById(id);
const status = (text) => { $("status").textContent = text; };

// Firefox refuses proxy changes until the user allows the extension in private
// windows. The background stores that error as proxyError; show the steps then.
function showProxyError(message) {
  const needsPermission = /private browsing/i.test(message || "");
  $("permission").hidden = !needsPermission;
}

async function init() {
  const s = await browser.storage.local.get(["pacUrl", "username", "password", "enabled", "proxyError"]);
  $("pacUrl").value = s.pacUrl || "";
  $("username").value = s.username || "";
  $("password").value = s.password || "";
  status(s.enabled ? "Connected" : "Not connected");
  showProxyError(s.proxyError);
}

$("connect").addEventListener("click", async () => {
  const pacUrl = $("pacUrl").value.trim();
  if (!/^https:\/\/[^\s]+\.pac(\?[^\s]*)?$/.test(pacUrl)) {
    status("The PAC URL must be an https:// address ending in .pac");
    return;
  }
  await browser.storage.local.set({
    pacUrl,
    username: $("username").value,
    password: $("password").value,
    enabled: true,
    proxyError: "",
  });
  status("Connected");
});

$("disconnect").addEventListener("click", async () => {
  await browser.storage.local.set({ enabled: false });
  status("Not connected");
});

$("openAddons").addEventListener("click", () => {
  browser.tabs.create({ url: "about:addons" });
});

// The background writes proxyError after each change; show or hide the steps.
browser.storage.onChanged.addListener((changes) => {
  if (changes.proxyError) showProxyError(changes.proxyError.newValue);
});

init();
