/* CyberGuard scanner — pure, dependency-free logic.
   Used by the service worker, the popup and the content script, so every
   surface shows the same verdict for the same URL. No network calls here. */

function cgLevenshtein(a, b) {
  var m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  var prev = [], cur = [];
  for (var j = 0; j <= n; j++) prev[j] = j;
  for (var i = 1; i <= m; i++) {
    cur[0] = i;
    for (var k = 1; k <= n; k++) {
      cur[k] = Math.min(prev[k] + 1, cur[k - 1] + 1, prev[k - 1] + (a[i - 1] === b[k - 1] ? 0 : 1));
    }
    var tmp = prev; prev = cur; cur = tmp;
  }
  return prev[n];
}

function cgRegistrable(host) {
  var parts = host.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return host.toLowerCase();
  // crude public-suffix handling for common two-part suffixes
  var lastTwo = parts.slice(-2).join(".");
  if (["co.uk", "com.au", "co.in", "co.nz", "org.uk"].indexOf(lastTwo) !== -1 && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function cgBaseLabel(host) {
  var reg = cgRegistrable(host);
  return reg.split(".")[0];
}

function cgIsIP(host) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[[0-9a-fA-F:]+\]$/.test(host) || /^[0-9a-fA-F:]{2,}$/.test(host) && host.indexOf(":") !== -1;
}

// Returns { verdict: 'Safe'|'Suspicious'|'Dangerous', score, reasons[], host, isHttps }
function cgScanUrl(rawUrl, extraBlocklist) {
  var reasons = [];
  var score = 0;
  function add(weight, text) { score += weight; reasons.push(text); }
  var url;
  try { url = new URL(rawUrl); } catch (e) {
    return { verdict: "Dangerous", score: 100, reasons: ["URL could not be parsed — treated as unsafe."], host: rawUrl, isHttps: false };
  }
  var host = url.hostname.toLowerCase();
  var isHttps = url.protocol === "https:";
  var blocklist = (extraBlocklist || []).concat(typeof CYBERGUARD_BLOCKLIST !== "undefined" ? CYBERGUARD_BLOCKLIST : []);

  if (blocklist.indexOf(host) !== -1 || blocklist.indexOf(cgRegistrable(host)) !== -1) {
    add(100, "Host is on the local phishing / malicious blocklist.");
  }
  if (!isHttps) {
    add(25, url.protocol === "http:" ? "Site uses HTTP, not HTTPS — traffic is not encrypted." : "Site does not use HTTPS.");
  }
  if (cgIsIP(host)) {
    add(35, "Address is a raw IP address (" + host + ") instead of a domain name — a common phishing trick.");
  }
  if (host.indexOf("xn--") !== -1) {
    add(30, "Hostname uses punycode (xn--) — it may be hiding lookalike characters.");
  }
  if (/[^\x00-\x7F]/.test(host)) {
    add(25, "Hostname contains non-ASCII / lookalike characters that can impersonate a real brand.");
  }
  if (rawUrl.indexOf("@") !== -1) {
    add(30, "URL contains an '@' trick — everything before '@' can be a fake destination.");
  }
  var labels = host.split(".").filter(Boolean);
  var subdomains = Math.max(0, labels.length - 2);
  if (subdomains >= 4) add(25, "Too many subdomains (" + subdomains + ") — often used to bury a fake brand name.");
  else if (subdomains >= 3) add(15, "Unusually many subdomains (" + subdomains + ").");
  var tld = labels[labels.length - 1] || "";
  if ((typeof CYBERGUARD_SUSPICIOUS_TLDS !== "undefined" ? CYBERGUARD_SUSPICIOUS_TLDS : []).indexOf(tld) !== -1) {
    add(20, "Suspicious top-level domain ." + tld + " — heavily abused by phishing sites.");
  }
  var reg = cgRegistrable(host);
  if ((typeof CYBERGUARD_SHORTENERS !== "undefined" ? CYBERGUARD_SHORTENERS : []).indexOf(reg) !== -1 ||
      (typeof CYBERGUARD_SHORTENERS !== "undefined" ? CYBERGUARD_SHORTENERS : []).indexOf(host) !== -1) {
    add(25, "URL shortener — the real destination is hidden until you click.");
  }
  // Typosquatting / impersonation
  if (typeof CYBERGUARD_BRANDS !== "undefined") {
    var label = cgBaseLabel(host);
    for (var i = 0; i < CYBERGUARD_BRANDS.length; i++) {
      var brand = CYBERGUARD_BRANDS[i];
      var realDomains = [brand + ".com", brand + ".co.uk", brand + ".in"];
      if (realDomains.indexOf(reg) !== -1) break;
      if (label.indexOf(brand) !== -1 && label !== brand) {
        add(40, "Possible brand impersonation: '" + label + "' embeds '" + brand + "' but is not " + brand + ".com.");
        break;
      }
      if (label.length >= 4 && cgLevenshtein(label, brand) <= 2) {
        add(40, "Possible typosquat: '" + label + "' is only " + cgLevenshtein(label, brand) + " character(s) away from '" + brand + "'.");
        break;
      }
    }
  }
  if (host.length > 60) add(10, "Hostname is unusually long.");
  if (/\d{5,}/.test(host)) add(10, "Hostname contains a long run of digits.");

  var verdict = "Safe";
  if (score >= 60) verdict = "Dangerous";
  else if (score >= 20) verdict = "Suspicious";
  if (reasons.length === 0) reasons.push("No local risk signals found: HTTPS (or a trusted local page), normal domain shape, no impersonation pattern.");
  return { verdict: verdict, score: Math.min(100, score), reasons: reasons, host: host, isHttps: isHttps };
}

function cgPrivacyScore(opts) {
  // opts: { isHttps, headersPresent (0-4), trackers, thirdPartyCookies }
  var s = 0;
  s += opts.isHttps ? 30 : 0;
  s += Math.min(40, (opts.headersPresent || 0) * 10);
  s += Math.max(0, 15 - Math.min(15, (opts.trackers || 0) * 2));
  s += Math.max(0, 15 - Math.min(15, (opts.thirdPartyCookies || 0) * 3));
  return Math.max(0, Math.min(100, s));
}

function cgPasswordStrength(pw) {
  var feedback = [];
  if (typeof COMMON_PASSWORDS !== "undefined" && COMMON_PASSWORDS.has(pw.toLowerCase())) {
    return { score: 5, label: "Very weak", feedback: ["This password is on the common-password list — it will be guessed first."] };
  }
  var score = 0;
  if (pw.length >= 16) score += 40;
  else if (pw.length >= 12) score += 30;
  else if (pw.length >= 8) score += 20;
  else feedback.push("Too short — use at least 12 characters, ideally 16+.");
  if (/[a-z]/.test(pw)) score += 10; else feedback.push("Add lowercase letters.");
  if (/[A-Z]/.test(pw)) score += 10; else feedback.push("Add uppercase letters.");
  if (/[0-9]/.test(pw)) score += 10; else feedback.push("Add numbers.");
  if (/[^A-Za-z0-9]/.test(pw)) score += 10; else feedback.push("Add symbols (!@#$%…).");
  if (pw.length >= 12 && !/(123|abc|qwerty|password|111|000)/i.test(pw)) score += 20;
  else if (/(123|abc|qwerty|111|000)/i.test(pw)) feedback.push("Avoid sequences and repeated characters.");
  if (/(.)\1{2,}/.test(pw)) { score -= 10; feedback.push("Avoid repeated characters."); }
  score = Math.max(0, Math.min(100, score));
  var label = score >= 80 ? "Strong" : score >= 60 ? "Good" : score >= 40 ? "Fair" : "Weak";
  if (!feedback.length) feedback.push("Good mix of length and character types.");
  return { score: score, label: label, feedback: feedback };
}

function cgGeneratePassword(length) {
  length = length || 18;
  var lower = "abcdefghijklmnopqrstuvwxyz", upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      digits = "0123456789", symbols = "!@#$%^&*()-_=+[]{};:,.<>?";
  var all = lower + upper + digits + symbols;
  var out = [];
  var cryptoObj = (typeof crypto !== "undefined" && crypto.getRandomValues) ? crypto : null;
  function rnd(n) {
    if (cryptoObj) { var a = new Uint32Array(1); cryptoObj.getRandomValues(a); return a[0] % n; }
    return Math.floor(Math.random() * n);
  }
  // guarantee one of each class, then fill, then shuffle
  out.push(lower[rnd(lower.length)], upper[rnd(upper.length)], digits[rnd(digits.length)], symbols[rnd(symbols.length)]);
  for (var i = out.length; i < length; i++) out.push(all[rnd(all.length)]);
  for (var j = out.length - 1; j > 0; j--) { var k = rnd(j + 1); var t = out[j]; out[j] = out[k]; out[k] = t; }
  return out.join("");
}

function cgIsDoubleExtension(filename) {
  var base = filename.split(/[\\/]/).pop().toLowerCase();
  var parts = base.split(".");
  if (parts.length < 3) return false;
  var last = parts[parts.length - 1];
  var secondLast = parts[parts.length - 2];
  var dangerous = typeof CYBERGUARD_DANGEROUS_EXTENSIONS !== "undefined" ? CYBERGUARD_DANGEROUS_EXTENSIONS : ["exe"];
  var innocent = ["pdf", "doc", "docx", "jpg", "jpeg", "png", "txt", "mp3", "mp4"];
  return dangerous.indexOf(last) !== -1 && innocent.indexOf(secondLast) !== -1;
}

function cgTrackerDomainForUrl(u) {
  try {
    var h = new URL(u).hostname.toLowerCase();
    var trackers = typeof CYBERGUARD_TRACKERS !== "undefined" ? CYBERGUARD_TRACKERS : [];
    for (var i = 0; i < trackers.length; i++) {
      if (h === trackers[i] || h.endsWith("." + trackers[i])) return trackers[i];
    }
  } catch (e) {}
  return null;
}
