// Same behavior as the Chrome extension: applies the PAC file from the saved
// settings, and answers the proxy's login challenge with the saved credentials.
// Firefox uses the "browser" namespace and a blocking webRequest listener.

const DIRECT = { value: { proxyType: "none" } };

// Counts challenges per request, so a wrong password stops instead of looping.
const attempts = new Map();
const MAX_ATTEMPTS = 2;

async function loadSettings() {
  const { pacUrl = "", username = "", password = "", enabled = false } =
    await browser.storage.local.get(["pacUrl", "username", "password", "enabled"]);
  return { pacUrl, username, password, enabled };
}

// Applies the proxy setting and records the result, so the settings page can
// explain a failure. Firefox refuses the change until the user allows the
// extension to run in private windows; that error is stored as proxyError.
async function applyProxy() {
  const { pacUrl, enabled } = await loadSettings();
  try {
    if (!enabled || !pacUrl) {
      await browser.proxy.settings.set(DIRECT);
    } else {
      await browser.proxy.settings.set({
        value: { proxyType: "autoConfig", autoConfigUrl: pacUrl },
      });
    }
    await browser.storage.local.set({ proxyError: "" });
  } catch (e) {
    await browser.storage.local.set({ proxyError: String((e && e.message) || e) });
  }
}

// The toolbar icon opens the settings in a tab, so they stay open while the
// user copies from another application.
browser.action.onClicked.addListener(() => browser.runtime.openOptionsPage());

browser.runtime.onInstalled.addListener(applyProxy);
browser.runtime.onStartup.addListener(applyProxy);
browser.storage.onChanged.addListener((changes) => {
  if (changes.pacUrl || changes.enabled) applyProxy();
});

// "blocking" makes the answer wait for the storage read. Firefox accepts a
// promise returned from the listener.
browser.webRequest.onAuthRequired.addListener(
  async (details) => {
    if (!details.isProxy) return {};
    const n = (attempts.get(details.requestId) || 0) + 1;
    attempts.set(details.requestId, n);
    if (n > MAX_ATTEMPTS) return { cancel: true };
    const { username, password } = await loadSettings();
    if (!username) return { cancel: true };
    return { authCredentials: { username, password } };
  },
  { urls: ["<all_urls>"] },
  ["blocking"]
);

browser.webRequest.onCompleted.addListener(
  (details) => attempts.delete(details.requestId),
  { urls: ["<all_urls>"] }
);
browser.webRequest.onErrorOccurred.addListener(
  (details) => attempts.delete(details.requestId),
  { urls: ["<all_urls>"] }
);
