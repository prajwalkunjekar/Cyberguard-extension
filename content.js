/* CyberGuard content script — runs on every http/https page.
   Does: (1) phishing overlay for Dangerous verdicts, (2) HTTP password
   banner, (3) tracker resource counting, (4) password strength meters.
   All verdicts use the same local cgScanUrl() as the popup. */
(function () {
  if (window.top !== window.self) return; // top frame only
  const host = location.hostname.toLowerCase();
  const isHttps = location.protocol === "https:";

  chrome.storage.local.get(["settings"], function (data) {
    const settings = Object.assign({ trackerBlocking: true, phishingWarnings: true, passwordMeter: true }, data.settings || {});
    run(settings);
  });

  function run(settings) {
    // --- Tracker counting: scan already-loaded resources + performance entries
    try {
      const found = new Set();
      document.querySelectorAll("script[src], img[src], iframe[src], link[href]").forEach(function (el) {
        const u = el.src || el.href;
        const t = cgTrackerDomainForUrl(u);
        if (t) found.add(t);
      });
      if (performance && performance.getEntriesByType) {
        performance.getEntriesByType("resource").forEach(function (r) {
          const t = cgTrackerDomainForUrl(r.name);
          if (t) found.add(t);
        });
      }
      if (found.size) chrome.runtime.sendMessage({ type: "cg-trackers", domains: Array.from(found) });
    } catch (e) {}

    // --- Phishing overlay for Dangerous sites (local heuristics / blocklist)
    if (settings.phishingWarnings) {
      const scan = cgScanUrl(location.href, []);
      if (scan.verdict === "Dangerous" && !sessionStorage.getItem("cg-proceed-" + host)) {
        showOverlay(scan);
        return; // don't also clutter a blocked-feeling page with meters
      }
    }

    // --- HTTP + password field banner
    if (!isHttps) {
      const hasPw = !!document.querySelector('input[type="password"]');
      if (hasPw) showBanner("WARNING: This page is NOT using HTTPS and asks for a password. Anything you type here can be intercepted. Do not enter a real password.");
    }

    if (settings.passwordMeter) attachMeters();
  }

  function showOverlay(scan) {
    const wrap = document.createElement("div");
    wrap.id = "cg-phishing-overlay";
    wrap.innerHTML =
      '<div class="cg-box">' +
      '<div class="cg-glitch">⚠ DANGER — POSSIBLE PHISHING SITE</div>' +
      '<p>Hello, friend. CyberGuard blocked this page because local checks flagged it:</p>' +
      '<ul>' + scan.reasons.map(function (r) { return "<li>[!] " + escapeHtml(r) + "</li>"; }).join("") + "</ul>" +
      '<p class="cg-url">' + escapeHtml(location.href) + '</p>' +
      '<button class="cg-back">◀ Go back to safety</button> ' +
      '<button class="cg-proceed">Proceed anyway (not recommended)</button>' +
      '<p class="cg-foot">For Cipher.Prajwal — CyberGuard local scan. No data was sent anywhere for this verdict.</p>' +
      "</div>";
    document.documentElement.appendChild(wrap);
    wrap.querySelector(".cg-back").addEventListener("click", function () { history.back(); setTimeout(function () { location.href = "https://www.google.com/"; }, 300); });
    wrap.querySelector(".cg-proceed").addEventListener("click", function () {
      sessionStorage.setItem("cg-proceed-" + host, "1");
      wrap.remove();
    });
  }

  function showBanner(text) {
    if (document.getElementById("cg-http-banner")) return;
    const b = document.createElement("div");
    b.id = "cg-http-banner";
    b.textContent = text;
    const close = document.createElement("button");
    close.textContent = "✕";
    close.addEventListener("click", function () { b.remove(); });
    b.appendChild(close);
    document.body ? document.body.prepend(b) : document.documentElement.appendChild(b);
  }

  function attachMeters() {
    function meterFor(input) {
      if (input.dataset.cgMeter) return;
      input.dataset.cgMeter = "1";
      const box = document.createElement("div");
      box.className = "cg-meter";
      const bar = document.createElement("div");
      bar.className = "cg-meter-bar";
      const label = document.createElement("div");
      label.className = "cg-meter-label";
      label.textContent = "CyberGuard: type a password to check its strength";
      box.appendChild(bar); box.appendChild(label);
      input.insertAdjacentElement("afterend", box);
      function update() {
        const v = input.value;
        if (!v) { bar.style.width = "0%"; label.textContent = "CyberGuard: type a password to check its strength"; return; }
        const r = cgPasswordStrength(v);
        bar.style.width = r.score + "%";
        bar.style.background = r.score >= 80 ? "#00ff41" : r.score >= 60 ? "#aaff00" : r.score >= 40 ? "#ffb000" : "#ff2b2b";
        label.textContent = "CyberGuard strength: " + r.score + "/100 — " + r.label + " · " + r.feedback.join(" ");
      }
      input.addEventListener("input", update);
    }
    document.querySelectorAll('input[type="password"]').forEach(meterFor);
    // Watch for login forms added later (SPAs)
    try {
      const obs = new MutationObserver(function () {
        document.querySelectorAll('input[type="password"]').forEach(meterFor);
      });
      obs.observe(document.documentElement, { childList: true, subtree: true });
    } catch (e) {}
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; });
  }
})();
