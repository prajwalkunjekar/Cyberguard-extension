/* CyberGuard options — every control reads/writes real chrome.storage. */
(function () {
  const $ = function (id) { return document.getElementById(id); };
  const DEFAULTS = { trackerBlocking: true, phishingWarnings: true, passwordMeter: true, downloadProtection: true, safeBrowsingKey: "", customBlocklist: [], whitelist: [] };
  let settings = Object.assign({}, DEFAULTS);

  function parseList(text) {
    return text.split(/\n/).map(function (s) { return s.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""); }).filter(Boolean);
  }
  function save() {
    return new Promise(function (res) { chrome.storage.local.set({ settings: settings }, res); }).then(function () {
      chrome.runtime.sendMessage({ type: "cg-settings-changed", settings: settings });
    });
  }
  function render() {
    $("optTrackers").checked = !!settings.trackerBlocking;
    $("optPhishing").checked = !!settings.phishingWarnings;
    $("optMeter").checked = !!settings.passwordMeter;
    $("optDownloads").checked = !!settings.downloadProtection;
    $("sbKey").value = settings.safeBrowsingKey || "";
    $("blocklistInput").value = (settings.customBlocklist || []).join("\n");
    $("whitelistInput").value = (settings.whitelist || []).join("\n");
    $("blocklistView").innerHTML = (settings.customBlocklist || []).map(function (d) { return "<li>" + d + "</li>"; }).join("") || "<li>(none — built-in blocklist still applies)</li>";
    $("whitelistView").innerHTML = (settings.whitelist || []).map(function (d) { return "<li>" + d + "</li>"; }).join("") || "<li>(none)</li>";
  }

  chrome.storage.local.get(["settings", "stats"], function (data) {
    settings = Object.assign({}, DEFAULTS, data.settings || {});
    const stats = Object.assign({ sitesScanned: 0, threatsBlocked: 0, trackersBlocked: 0 }, data.stats || {});
    $("statScanned").textContent = stats.sitesScanned;
    $("statThreats").textContent = stats.threatsBlocked;
    $("statTrackers").textContent = stats.trackersBlocked;
    render();
  });

  $("saveKey").addEventListener("click", async function () {
    settings.safeBrowsingKey = $("sbKey").value.trim();
    await save();
    $("keyResult").textContent = settings.safeBrowsingKey ? "API key saved on this device. Safe Browsing checks are now active." : "Key cleared — local heuristics only.";
  });
  $("clearKey").addEventListener("click", async function () {
    settings.safeBrowsingKey = ""; $("sbKey").value = ""; await save();
    $("keyResult").textContent = "Key removed — local heuristics only.";
  });
  $("saveBlocklist").addEventListener("click", async function () {
    settings.customBlocklist = parseList($("blocklistInput").value);
    await save(); render();
    $("blocklistResult").textContent = "Blocklist saved: " + settings.customBlocklist.length + " custom domain(s).";
  });
  $("saveWhitelist").addEventListener("click", async function () {
    settings.whitelist = parseList($("whitelistInput").value);
    await save(); render();
    $("whitelistResult").textContent = "Whitelist saved: " + settings.whitelist.length + " trusted domain(s).";
  });
  $("saveToggles").addEventListener("click", async function () {
    settings.trackerBlocking = $("optTrackers").checked;
    settings.phishingWarnings = $("optPhishing").checked;
    settings.passwordMeter = $("optMeter").checked;
    settings.downloadProtection = $("optDownloads").checked;
    await save();
    $("toggleResult").textContent = "Protections saved and applied immediately.";
  });
  $("resetStats").addEventListener("click", function () {
    const zero = { sitesScanned: 0, threatsBlocked: 0, trackersBlocked: 0 };
    chrome.storage.local.set({ stats: zero }, function () {
      $("statScanned").textContent = "0"; $("statThreats").textContent = "0"; $("statTrackers").textContent = "0";
      $("statsResult").textContent = "Stats reset to zero.";
    });
  });
})();
