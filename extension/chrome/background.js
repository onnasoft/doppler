// Applies the PAC file from the saved settings and answers the proxy's login
// challenge with the saved username and password.

const DIRECT = { value: { mode: "direct" }, scope: "regular" };

// Counts challenges per request, so a wrong password stops instead of looping.
const attempts = new Map();
const MAX_ATTEMPTS = 2;

async function loadSettings() {
  const { pacUrl = "", username = "", password = "", enabled = false } =
    await chrome.storage.local.get(["pacUrl", "username", "password", "enabled"]);
  return { pacUrl, username, password, enabled };
}

async function applyProxy() {
  const { pacUrl, enabled } = await loadSettings();
  if (!enabled || !pacUrl) {
    await chrome.proxy.settings.set(DIRECT);
    return;
  }
  await chrome.proxy.settings.set({
    value: { mode: "pac_script", pacScript: { url: pacUrl, mandatory: true } },
    scope: "regular",
  });
}

// The toolbar icon opens the settings in a tab. A popup would close as soon as
// the user clicked elsewhere, for example to copy a password from a text editor.
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());

chrome.runtime.onInstalled.addListener(applyProxy);
chrome.runtime.onStartup.addListener(applyProxy);
chrome.storage.onChanged.addListener((changes) => {
  if (changes.pacUrl || changes.enabled) applyProxy();
});

// asyncBlocking lets the answer come after the storage read. The listener is
// registered at the top level, so it is in place when the service worker wakes.
chrome.webRequest.onAuthRequired.addListener(
  (details, callback) => {
    if (!details.isProxy) {
      callback({});
      return;
    }
    const n = (attempts.get(details.requestId) || 0) + 1;
    attempts.set(details.requestId, n);
    if (n > MAX_ATTEMPTS) {
      callback({ cancel: true });
      return;
    }
    loadSettings().then(({ username, password }) => {
      if (!username) {
        callback({ cancel: true });
      } else {
        callback({ authCredentials: { username, password } });
      }
    });
  },
  { urls: ["<all_urls>"] },
  ["asyncBlocking"]
);

chrome.webRequest.onCompleted.addListener(
  (details) => attempts.delete(details.requestId),
  { urls: ["<all_urls>"] }
);
chrome.webRequest.onErrorOccurred.addListener(
  (details) => attempts.delete(details.requestId),
  { urls: ["<all_urls>"] }
);
