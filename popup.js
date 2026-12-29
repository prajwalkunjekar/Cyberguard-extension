/* CyberGuard popup — every button does a real thing. No placeholders. */
(function () {
  const $ = function (id) { return document.getElementById(id); };
  let currentTab = null, currentState = null, currentCookies = [];

  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function send(msg) { return new Promise(function (res) { chrome.runtime.sendMessage(msg, function (r) { res(r || {}); }); }); }

  function typeLines(lines, done) {
    const box = $("scanLines");
    box.textContent = "";
    let i = 0;
    (function next() {
      if (i >= lines.length) { if (done) done(); return; }
      box.textContent += lines[i] + "\n";
      i++;
      setTimeout(next, 180);
    })();
  }

  function renderScan(scan) {
    const v = $("verdict");
    v.textContent = scan.verdict === "Safe" ? "✓ SAFE" : scan.verdict === "Suspicious" ? "? SUSPICIOUS" : "⚠ DANGEROUS";
    v.className = "verdict " + scan.verdict.toLowerCase();
    $("siteUrl").textContent = currentState && currentState.tabUrl ? currentState.tabUrl : "";
    $("reasons").innerHTML = scan.reasons.map(function (r) { return "<li>" + esc(r) + "</li>"; }).join("");
  }

  function headerInfo() {
    return {
      csp: ["Content-Security-Policy", "Stops injected scripts from running unless the site allows them. Missing = XSS attacks are easier."],
      xfo: ["X-Frame-Options", "Stops other sites framing this page (clickjacking). Missing = the page can be hidden inside a fake page."],
      hsts: ["Strict-Transport-Security", "Forces the browser to always use HTTPS for this site. Missing = a downgrade to HTTP is possible."],
      xcto: ["X-Content-Type-Options", "Stops the browser guessing file types. Missing = a file could be run as code instead of being shown safely."]
    };
  }

  async function loadState(animate) {
    const tabs = await new Promise(function (res) { chrome.tabs.query({ active: true, currentWindow: true }, res); });
    currentTab = tabs[0] || null;
    const state = await send({ type: "cg-get-state", tabId: currentTab && currentTab.id, tabUrl: currentTab && currentTab.url });
    currentState = state;
    if (state.error) { $("verdict").textContent = "Scan unavailable for this page."; return; }
    if (state.settings) {
      $("toggleTrackers").checked = !!state.settings.trackerBlocking;
      $("togglePhishing").checked = !!state.settings.phishingWarnings;
      $("toggleMeter").checked = !!state.settings.passwordMeter;
      $("toggleDownloads").checked = !!state.settings.downloadProtection;
    }
    if (!state.tabUrl || !/^https?:/.test(state.tabUrl)) {
      $("verdict").textContent = "Scan unavailable for this page (internal / local page).";
      $("scanLines").textContent = "[!] Not an http(s) page — local checks do not apply here.\n";
      $("reasons").innerHTML = "<li>Open a normal website, then re-open this popup.</li>";
      return;
    }
    if (animate) {
      typeLines(["[+] Checking SSL...", "[+] Scanning trackers...", "[+] Checking headers & cookies...", "[+] Verdict ready."], function () { if (state.scan) renderScan(state.scan); });
    } else if (state.scan) {
      $("scanLines").textContent = "[+] Checking SSL...\n[+] Scanning trackers...\n[+] Checking headers & cookies...\n[+] Verdict ready.\n";
      renderScan(state.scan);
    }
    // Toggles
    if (state.settings) {
      $("toggleTrackers").checked = !!state.settings.trackerBlocking;
      $("togglePhishing").checked = !!state.settings.phishingWarnings;
      $("toggleMeter").checked = !!state.settings.passwordMeter;
      $("toggleDownloads").checked = !!state.settings.downloadProtection;
    }
    // Trackers + cookies + privacy score
    const trackers = state.trackers || { count: 0, domains: [] };
    $("trackerCount").textContent = trackers.count;
    $("trackerList").textContent = trackers.domains.length ? "Found: " + trackers.domains.join(", ") : "No known tracker domains detected in this page's resources.";
    const cookieRes = await send({ type: "cg-list-third-party-cookies", url: state.tabUrl });
    currentCookies = (cookieRes && cookieRes.cookies) || [];
    $("cookieCount").textContent = currentCookies.length;
    $("cookiesList").textContent = currentCookies.length
      ? "Third-party: " + currentCookies.slice(0, 12).map(function (c) { return c.name + " (" + c.domain + ")"; }).join(", ") + (currentCookies.length > 12 ? " … and " + (currentCookies.length - 12) + " more" : "")
      : "No third-party cookies found for this site.";
    // Headers
    const h = state.headers || {};
    const info = headerInfo();
    const presentCount = h.present ? Object.keys(h.present).filter(function (k) { return h.present[k]; }).length : 0;
    if (!h.headersAvailable) {
      $("headersList").innerHTML = "<li>Header check unavailable for this page (network blocked, local file, or site refused the request). Local URL checks above still apply.</li>";
      $("headersNote").textContent = "";
    } else {
      $("headersList").innerHTML = Object.keys(info).map(function (k) {
        return "<li>" + (h.present[k] ? "✓ " : "✕ MISSING: ") + info[k][0] + " — " + info[k][1] + "</li>";
      }).join("");
      $("headersNote").textContent = presentCount + " of 4 key headers present.";
    }
    const privacy = cgPrivacyScore({ isHttps: state.scan ? state.scan.isHttps : false, headersPresent: h.headersAvailable ? presentCount : 0, trackers: trackers.count, thirdPartyCookies: currentCookies.length });
    $("privacyScore").textContent = privacy + "/100";
    // Downloads
    if (state.pendingDownload) {
      const d = state.pendingDownload;
      const box = $("downloadWarn");
      box.classList.remove("hidden");
      box.innerHTML = "⏸ Download paused for your approval: <b>" + esc(d.filename) + "</b> from " + esc(d.host || "") +
        " — this file type can run code. <button id='dlResume'>Resume download</button> <button id='dlCancel'>Cancel download</button>";
      $("dlResume").addEventListener("click", async function () { await send({ type: "cg-resume-download", downloadId: d.id }); box.classList.add("hidden"); });
      $("dlCancel").addEventListener("click", async function () { await send({ type: "cg-cancel-download", downloadId: d.id }); box.classList.add("hidden"); });
    }
    if (state.lastBlockedDownload) {
      $("blockedDownload").textContent = "Last blocked: " + state.lastBlockedDownload.filename + " — " + state.lastBlockedDownload.reason;
    }
  }

  async function saveToggles() {
    const settings = Object.assign({}, currentState.settings, {
      trackerBlocking: $("toggleTrackers").checked,
      phishingWarnings: $("togglePhishing").checked,
      passwordMeter: $("toggleMeter").checked,
      downloadProtection: $("toggleDownloads").checked
    });
    await new Promise(function (res) { chrome.storage.local.set({ settings: settings }, res); });
    await send({ type: "cg-settings-changed", settings: settings });
    currentState.settings = settings;
  }
  ["toggleTrackers", "togglePhishing", "toggleMeter", "toggleDownloads"].forEach(function (id) {
    $(id).addEventListener("change", saveToggles);
  });

  $("scanBtn").addEventListener("click", async function () {
    const r = await send({ type: "cg-scan-current", tabId: currentTab && currentTab.id, tabUrl: currentTab && currentTab.url });
    if (r.result) { currentState.scan = r.result; typeLines(["[+] Checking SSL...", "[+] Scanning trackers...", "[+] Checking headers & cookies...", "[+] Verdict ready."], function () { renderScan(r.result); }); }
    else { $("verdict").textContent = r.error || "Scan failed — try reloading the page."; }
  });

  $("clearCookies").addEventListener("click", async function () {
    if (!currentState || !currentState.tabUrl) return;
    const r = await send({ type: "cg-clear-third-party-cookies", url: currentState.tabUrl });
    $("cookieResult").textContent = "Removed " + (r.removed || 0) + " of " + (r.total || 0) + " third-party cookies.";
    $("cookieCount").textContent = Math.max(0, currentCookies.length - (r.removed || 0));
    currentCookies = [];
    $("cookiesList").textContent = "Cleared — re-open the popup to re-scan cookies for this site.";
  });

  $("pwInput").addEventListener("input", function () {
    const v = $("pwInput").value;
    if (!v) { $("pwBar").style.width = "0%"; $("pwResult").textContent = ""; return; }
    const r = cgPasswordStrength(v);
    $("pwBar").style.width = r.score + "%";
    $("pwBar").style.background = r.score >= 80 ? "#00ff41" : r.score >= 60 ? "#aaff00" : r.score >= 40 ? "#ffb000" : "#ff2b2b";
    $("pwResult").textContent = r.score + "/100 — " + r.label + ". " + r.feedback.join(" ");
  });

  $("checkBreach").addEventListener("click", async function () {
    const v = $("pwInput").value;
    if (!v) { $("breachResult").textContent = "Type a password first."; return; }
    $("breachResult").textContent = "Checking HIBP (only the first 5 characters of the SHA-1 hash leave this device)…";
    const r = await send({ type: "cg-hibp", password: v });
    if (r.error) $("breachResult").textContent = "Breach check unavailable (network or HIBP unreachable). Your local strength score above still applies.";
    else if (r.count > 0) $("breachResult").textContent = "⚠ Found " + r.count.toLocaleString() + " time(s) in known breaches. Do not reuse this password.";
    else $("breachResult").textContent = "✓ Not found in the HIBP breach corpus for this hash prefix.";
  });

  $("genPw").addEventListener("click", async function () {
    const r = await send({ type: "cg-generate", length: 18 });
    $("generatedPw").value = r.password || cgGeneratePassword(18);
    $("genResult").textContent = "Generated: 18 characters, letters + numbers + symbols, using crypto randomness.";
  });
  $("copyPw").addEventListener("click", async function () {
    const v = $("generatedPw").value;
    if (!v) { $("genResult").textContent = "Generate a password first."; return; }
    try { await navigator.clipboard.writeText(v); $("genResult").textContent = "Copied to clipboard."; }
    catch (e) { $("generatedPw").select(); document.execCommand("copy"); $("genResult").textContent = "Copied to clipboard."; }
  });

  $("optionsBtn").addEventListener("click", function () { chrome.runtime.openOptionsPage(); });

  loadState(false);
})();
