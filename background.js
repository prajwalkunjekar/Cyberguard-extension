/* CyberGuard service worker (Manifest V3).
   Permissions, and why each is genuinely needed:
   - activeTab: read the current tab's URL so the popup can scan it.
   - storage: save settings, custom blocklist/whitelist and stats.
   - declarativeNetRequest: block tracker domains listed in rules.json.
   - webNavigation: re-scan when a page finishes loading / tab changes.
   - cookies: list and delete third-party cookies for the current site.
   - downloads: pause/cancel dangerous or double-extension downloads.
   - alarms: once-a-day tidy-up of per-tab counters (no user data leaves).
   Host permissions (http/https) are needed for the security-headers fetch:
   with host permission, the worker can read response headers. That fetch
   only ever requests the page the user is already visiting.
   All scanning runs locally. The ONLY network calls are:
   (1) Google Safe Browsing, only if the user pasted a key in Options, and
   (2) Have I Been Pwned, with only the first 5 chars of a SHA-1 hash.
*/
importScripts("scanner.js", "blocklist.js", "common-passwords.js");

// ---- CLEARLY MARKED PLACEHOLDER: paste a Google Safe Browsing API key in
// Options instead of editing code. Empty = local heuristics only, which
// still work fully offline. ----
const SAFE_BROWSING_API_KEY_PLACEHOLDER = ""; // <-- optional, set in Options

const DEFAULT_SETTINGS = {
  trackerBlocking: true,
  phishingWarnings: true,
  passwordMeter: true,
  downloadProtection: true,
  safeBrowsingKey: "",
  customBlocklist: [],
  whitelist: []
};
const DEFAULT_STATS = { sitesScanned: 0, threatsBlocked: 0, trackersBlocked: 0 };

async function getSettings() {
  const data = await chrome.storage.local.get(["settings", "stats"]);
  return {
    settings: Object.assign({}, DEFAULT_SETTINGS, data.settings || {}),
    stats: Object.assign({}, DEFAULT_STATS, data.stats || {})
  };
}
async function bumpStat(key, by) {
  const { stats } = await getSettings();
  stats[key] = (stats[key] || 0) + (by || 1);
  await chrome.storage.local.set({ stats });
  return stats;
}
function isWhitelisted(host, settings) {
  return (settings.whitelist || []).some(function (w) {
    w = (w || "").toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    return host === w || host.endsWith("." + w);
  });
}
function badgeFor(verdict) {
  if (verdict === "Dangerous") return { text: "!", color: "#ff2b2b" };
  if (verdict === "Suspicious") return { text: "?", color: "#ffb000" };
  return { text: "✓", color: "#00ff41" };
}

async function scanTab(tabId, url) {
  if (!url || !/^https?:/.test(url)) return null;
  const { settings } = await getSettings();
  let host = "";
  try { host = new URL(url).hostname.toLowerCase(); } catch (e) { return null; }
  if (isWhitelisted(host, settings)) {
    const safe = { verdict: "Safe", score: 0, reasons: ["Site is on your trusted whitelist."], host: host, isHttps: url.startsWith("https:") };
    await chrome.storage.local.set({ ["scan:" + tabId]: safe });
    await chrome.action.setBadgeText({ tabId: tabId, text: "✓" });
    await chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: "#00ff41" });
    return safe;
  }
  const allBlock = (settings.customBlocklist || []).concat(CYBERGUARD_BLOCKLIST);
  const result = cgScanUrl(url, allBlock);
  // Optional Safe Browsing check — only if a key is set, never otherwise.
  const key = settings.safeBrowsingKey || SAFE_BROWSING_API_KEY_PLACEHOLDER;
  if (key && result.verdict !== "Dangerous") {
    try {
      const sb = await checkSafeBrowsing(url, key);
      if (sb && sb.match) {
        result.verdict = "Dangerous";
        result.score = 100;
        result.reasons.unshift("Google Safe Browsing flags this URL as " + sb.threatType + ".");
      }
    } catch (e) { /* offline / key error: local verdict stands */ }
  }
  await chrome.storage.local.set({ ["scan:" + tabId]: result });
  await bumpStat("sitesScanned", 1);
  if (result.verdict === "Dangerous") await bumpStat("threatsBlocked", 1);
  const badge = badgeFor(result.verdict);
  try {
    await chrome.action.setBadgeText({ tabId: tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: badge.color });
  } catch (e) {}
  return result;
}

async function checkSafeBrowsing(url, key) {
  const res = await fetch("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + encodeURIComponent(key), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client: { clientId: "cyberguard", clientVersion: "1.0.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url: url }]
      }
    })
  });
  if (!res.ok) throw new Error("Safe Browsing HTTP " + res.status);
  const data = await res.json();
  if (data.matches && data.matches.length) return { match: true, threatType: data.matches[0].threatType };
  return { match: false };
}

async function checkHeaders(url) {
  // Returns { present: {csp, xfo, hsts, xcto}, headersAvailable, error? }
  // Uses a HEAD request from the worker (host permission allows reading
  // headers); falls back to a ranged GET if HEAD is refused.
  const names = { csp: "content-security-policy", xfo: "x-frame-options", hsts: "strict-transport-security", xcto: "x-content-type-options" };
  try {
    let res;
    try {
      res = await fetch(url, { method: "HEAD", redirect: "follow", credentials: "omit" });
      if (!res.ok && res.status !== 405) throw new Error("HEAD " + res.status);
    } catch (e) {
      res = await fetch(url, { method: "GET", redirect: "follow", credentials: "omit", headers: { Range: "bytes=0-0" } });
    }
    const present = {};
    Object.keys(names).forEach(function (k) { present[k] = !!res.headers.get(names[k]); });
    return { present: present, headersAvailable: true };
  } catch (e) {
    return { present: { csp: false, xfo: false, hsts: false, xcto: false }, headersAvailable: false, error: String(e && e.message || e) };
  }
}

async function sha1Hex(text) {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("").toUpperCase();
}

async function hibpCount(password) {
  // k-anonymity: only the first 5 SHA-1 chars leave the device.
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetch("https://api.pwnedpasswords.com/range/" + prefix, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error("HIBP HTTP " + res.status);
  const lines = (await res.text()).split("\n");
  for (const line of lines) {
    const parts = line.trim().split(":");
    if (parts[0] && parts[0].toUpperCase() === suffix) return parseInt(parts[1], 10) || 0;
  }
  return 0;
}

// Toggle tracker blocking on/off in real time.
async function applyTrackerRules(settings) {
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: settings.trackerBlocking ? ["tracker_rules"] : [],
      disableRulesetIds: settings.trackerBlocking ? [] : ["tracker_rules"]
    });
  } catch (e) {}
}

chrome.runtime.onInstalled.addListener(async function () {
  const { settings } = await getSettings();
  await chrome.storage.local.set({ settings: settings });
  await applyTrackerRules(settings);
  chrome.alarms.create("cyberguard-cleanup", { periodInMinutes: 1440 });
});
chrome.alarms.onAlarm.addListener(async function (alarm) {
  if (alarm.name !== "cyberguard-cleanup") return;
  const all = await chrome.storage.local.get(null);
  const remove = Object.keys(all).filter(function (k) { return k.indexOf("trackers:") === 0 || k.indexOf("scan:") === 0; });
  if (remove.length) await chrome.storage.local.remove(remove);
});

chrome.webNavigation.onCompleted.addListener(function (details) {
  if (details.frameId === 0) scanTab(details.tabId, details.url);
});
chrome.tabs.onActivated.addListener(async function (info) {
  try { const tab = await chrome.tabs.get(info.tabId); if (tab.url) scanTab(info.tabId, tab.url); } catch (e) {}
});
chrome.tabs.onRemoved.addListener(async function (tabId) {
  await chrome.storage.local.remove(["scan:" + tabId, "trackers:" + tabId]);
});

// Messages from popup / content / options
chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  (async function () {
    try {
      if (msg.type === "cg-scan-current") {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tabId = (msg.tabId !== undefined ? msg.tabId : (tabs[0] && tabs[0].id));
        const url = msg.tabUrl || (tabs[0] && tabs[0].url);
        if (!tabId || !url) return sendResponse({ error: "No active page to scan." });
        const result = await scanTab(tabId, url);
        return sendResponse({ result: result });
      }
      if (msg.type === "cg-get-state") {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs[0] || {};
        const tabId = (msg.tabId !== undefined ? msg.tabId : tab.id);
        const tabUrl = msg.tabUrl || tab.url || "";
        const { settings, stats } = await getSettings();
        const stored = tabId !== undefined ? await chrome.storage.local.get(["scan:" + tabId, "trackers:" + tabId, "pendingDownload", "lastBlockedDownload"]) : {};
        const scan = stored["scan:" + tabId] || (tabUrl && /^https?:/.test(tabUrl) ? cgScanUrl(tabUrl, (settings.customBlocklist || []).concat(CYBERGUARD_BLOCKLIST)) : null);
        const headers = tabUrl && /^https?:/.test(tabUrl) ? await checkHeaders(tabUrl) : { present: {}, headersAvailable: false };
        const trackers = stored["trackers:" + tabId] || { count: 0, domains: [] };
        return sendResponse({ scan: scan, settings: settings, stats: stats, headers: headers, trackers: trackers, pendingDownload: stored.pendingDownload || null, lastBlockedDownload: stored.lastBlockedDownload || null, tabUrl: tabUrl });
      }
      if (msg.type === "cg-trackers") {
        if (sender.tab && sender.tab.id !== undefined) {
          const prev = await chrome.storage.local.get("trackers:" + sender.tab.id);
          const old = prev["trackers:" + sender.tab.id] || { count: 0, domains: [] };
          const merged = Array.from(new Set(old.domains.concat(msg.domains || [])));
          await chrome.storage.local.set({ ["trackers:" + sender.tab.id]: { count: merged.length, domains: merged } });
          if (merged.length > old.domains.length) await bumpStat("trackersBlocked", merged.length - old.domains.length);
        }
        return sendResponse({ ok: true });
      }
      if (msg.type === "cg-check-headers") {
        return sendResponse(await checkHeaders(msg.url));
      }
      if (msg.type === "cg-hibp") {
        try { const count = await hibpCount(msg.password); return sendResponse({ count: count }); }
        catch (e) { return sendResponse({ error: "check unavailable" }); }
      }
      if (msg.type === "cg-generate") {
        return sendResponse({ password: cgGeneratePassword(msg.length || 18) });
      }
      if (msg.type === "cg-clear-third-party-cookies") {
        return sendResponse(await clearThirdPartyCookies(msg.url));
      }
      if (msg.type === "cg-list-third-party-cookies") {
        return sendResponse(await listThirdPartyCookies(msg.url));
      }
      if (msg.type === "cg-resume-download") {
        await chrome.downloads.resume(msg.downloadId);
        await chrome.storage.local.remove("pendingDownload");
        return sendResponse({ ok: true });
      }
      if (msg.type === "cg-cancel-download") {
        await chrome.downloads.cancel(msg.downloadId);
        await chrome.storage.local.remove("pendingDownload");
        return sendResponse({ ok: true });
      }
      if (msg.type === "cg-settings-changed") {
        await applyTrackerRules(msg.settings);
        return sendResponse({ ok: true });
      }
    } catch (e) {
      sendResponse({ error: String(e && e.message || e) });
    }
  })();
  return true; // keep channel open for async work
});

function registrableOf(url) {
  try { return cgRegistrable(new URL(url).hostname.toLowerCase()); } catch (e) { return ""; }
}
async function listThirdPartyCookies(pageUrl) {
  if (!pageUrl) return { cookies: [] };
  const siteReg = registrableOf(pageUrl);
  const all = await chrome.cookies.getAll({});
  const third = all.filter(function (c) {
    const dom = c.domain.replace(/^\./, "").toLowerCase();
    return dom !== siteReg && !dom.endsWith("." + siteReg) && siteReg !== dom;
  }).map(function (c) { return { name: c.name, domain: c.domain, path: c.path, secure: c.secure, session: c.session }; });
  return { cookies: third };
}
async function clearThirdPartyCookies(pageUrl) {
  const listed = await listThirdPartyCookies(pageUrl);
  let removed = 0;
  for (const c of listed.cookies) {
    const scheme = c.secure ? "https://" : "http://";
    const url = scheme + c.domain.replace(/^\./, "") + c.path;
    try { const r = await chrome.cookies.remove({ url: url, name: c.name }); if (r) removed++; } catch (e) {}
  }
  return { removed: removed, total: listed.cookies.length };
}

// Download protection: double-extension tricks are cancelled outright;
// dangerous types from non-whitelisted sites are paused for the popup
// to confirm (Resume / Cancel there are real downloads API calls).
chrome.downloads.onCreated.addListener(async function (item) {
  const { settings } = await getSettings();
  if (!settings.downloadProtection) return;
  const filename = (item.filename || "").split(/[\\/]/).pop();
  const ext = filename.split(".").pop().toLowerCase();
  let host = "";
  try { host = new URL(item.url).hostname.toLowerCase(); } catch (e) {}
  if (isWhitelisted(host, settings)) return;
  if (cgIsDoubleExtension(filename)) {
    try { await chrome.downloads.cancel(item.id); } catch (e) {}
    await bumpStat("threatsBlocked", 1);
    await chrome.storage.local.set({ lastBlockedDownload: { filename: filename, reason: "Double-extension trick (" + filename + ") — blocked.", at: Date.now() } });
    return;
  }
  if (CYBERGUARD_DANGEROUS_EXTENSIONS.indexOf(ext) !== -1) {
    try { await chrome.downloads.pause(item.id); } catch (e) {}
    await chrome.storage.local.set({ pendingDownload: { id: item.id, filename: filename, url: item.url, host: host } });
  }
});
