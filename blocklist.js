/* CyberGuard shared lists — all checks run locally on the device.
   No list here is sent anywhere. Only the Safe Browsing / HIBP calls
   described in background.js ever leave the device, and HIBP sends only
   a 5-character hash prefix. */

// Domains that are locally blocked outright (phishing patterns / examples
// of impersonation-style hosts). Users can add their own in Options.
var CYBERGUARD_BLOCKLIST = [
  "paypal-secure-login.xyz",
  "paypal-secure-login.top",
  "apple-id-verify.xyz",
  "apple-support-login.top",
  "google-secure-login.xyz",
  "facebook-login-verify.top",
  "amazon-account-verify.xyz",
  "netflix-billing-update.top",
  "microsoft-account-verify.xyz",
  "bank-secure-login.xyz",
  "secure-paypal-login.click",
  "verify-your-account.xyz"
];

// Well-known brands used for typosquat / impersonation detection.
// A host that is close to one of these, or that embeds one in a longer
// hyphenated label (paypal-secure-login), is NOT the real brand.
var CYBERGUARD_BRANDS = [
  "google", "facebook", "paypal", "amazon", "apple", "microsoft",
  "netflix", "instagram", "twitter", "linkedin", "youtube", "whatsapp",
  "chase", "bankofamerica", "hsbc", "wellsfargo", "citibank", "barclays",
  "steam", "spotify", "adobe", "dropbox", "binance", "coinbase"
];

var CYBERGUARD_SUSPICIOUS_TLDS = [
  "xyz", "top", "click", "buzz", "fun", "live", "online", "site",
  "work", "icu", "cc", "tk", "ml", "ga", "cf", "gq", "pw", "monster"
];

var CYBERGUARD_SHORTENERS = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "adf.ly", "bit.do", "mcaf.ee", "su.pr", "tiny.cc", "rebrand.ly", "cutt.ly"
];

// Tracker / ad domains blocked by declarativeNetRequest (rules.json)
// and also counted by the content script's resource scan.
var CYBERGUARD_TRACKERS = [
  "google-analytics.com", "googletagmanager.com", "doubleclick.net",
  "googleadservices.com", "googlesyndication.com", "analytics.google.com",
  "connect.facebook.net", "facebook.net", "facebook.com",
  "analytics.twitter.com", "ads-twitter.com", "platform.twitter.com",
  "hotjar.com", "static.hotjar.com", "mixpanel.com", "cdn.mxpnl.com",
  "segment.io", "cdn.segment.com", "amplitude.com", "cdn.amplitude.com",
  "fullstory.com", "rs.fullstory.com", "crazyegg.com", "scorecardresearch.com",
  "quantserve.com", "ads.yahoo.com", "advertising.com", "outbrain.com",
  "taboola.com", "criteo.com", "adsrvr.org", "matomo.cloud", "clarity.ms",
  "mouseflow.com", "luckyorange.com", "smartlook.com", "yandex.ru"
];

var CYBERGUARD_DANGEROUS_EXTENSIONS = ["exe", "msi", "bat", "cmd", "scr", "com", "pif", "vbs", "js", "jar", "ps1"];
