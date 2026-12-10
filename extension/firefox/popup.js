const $ = (id) => document.getElementById(id);
const status = (text) => { $("status").textContent = text; };

async function init() {
  const s = await chrome.storage.local.get(["pacUrl", "username", "password", "enabled"]);
  $("pacUrl").value = s.pacUrl || "";
  $("username").value = s.username || "";
  $("password").value = s.password || "";
  status(s.enabled ? "Connected" : "Not connected");
}

$("connect").addEventListener("click", async () => {
  const pacUrl = $("pacUrl").value.trim();
  if (!/^https:\/\/[^\s]+\.pac(\?[^\s]*)?$/.test(pacUrl)) {
    status("The PAC URL must be an https:// address ending in .pac");
    return;
  }
  await chrome.storage.local.set({
    pacUrl,
    username: $("username").value,
    password: $("password").value,
    enabled: true,
  });
  status("Connected");
});

$("disconnect").addEventListener("click", async () => {
  await chrome.storage.local.set({ enabled: false });
  status("Not connected");
});

init();
