<div align="center">

# 🛡️ CYBERGUARD

### All-in-One Browser Security
![Cyberguard](assets/Cyberguard-extension.jpg)

```text
$ ./cyberguard --shield browser
[+] site scanner      : armed
[+] phishing overlay  : armed
[+] tracker blocking  : 37 rules loaded
[+] download guard    : armed
[+] status            : Hello, friend.
```

**Manifest V3 Chrome extension. Terminal theme. Zero fake data.**
Every button wired. Every check local. Every verdict explained.

</div>

---

## `> threat_surface`

The browser is the front door, and it is attacked first:

- **Phishing pages** — lookalike domains, punycode tricks, brand impersonation
- **Credential traps** — password fields served over plain HTTP
- **Trackers** — silent third-party domains profiling every page
- **Malicious downloads** — `invoice.pdf.exe` and friends
- **Weak passwords** — common, breached, reused

CyberGuard stands at that door.

## `> capabilities`

| Module | Function |
|---|---|
| **Site scanner** | HTTPS, raw IP, punycode, `@` tricks, subdomain abuse, suspicious TLDs, shorteners, typosquat / brand impersonation — with exact reasons + toolbar badge |
| **Phishing shield** | Full-page red overlay on dangerous sites, HTTP password-field banner, local blocklist |
| **Password tools** | Strength meter on any password field, 1,000+ common-password check, 18-char crypto generator, HIBP breach check (k-anonymity) |
| **Tracker blocking** | 37 `declarativeNetRequest` rules, per-site tracker count, third-party cookie clear |
| **Privacy score** | 0–100 from HTTPS + headers + trackers + cookies |
| **Headers check** | CSP · X-Frame-Options · HSTS · X-Content-Type-Options |
| **Download guard** | Double-extension tricks cancelled, dangerous types paused with Resume / Cancel |
| **Dashboard** | Verdict, score, toggles, stats — terminal style |

## `> verdicts`

```text
[ ✓ SAFE       ]  clean signals
[ ? SUSPICIOUS ]  weak signals, proceed with eyes open
[ ! DANGEROUS  ]  phishing pattern matched, overlay deployed
```

## `> privacy`

```text
scanning        : 100% local
password breach : only first 5 SHA-1 chars leave the device (HIBP k-anonymity)
safe browsing   : optional, only with your own key in Options
telemetry       : none
```

## `> install_in_chrome`

CyberGuard is not on the Chrome Web Store yet, so install it manually.
Takes one minute:

```text
[1] download this repo   : green [ Code ] button -> Download ZIP
[2] unzip it             : keep the folder anywhere on your PC
[3] open Chrome          : go to  chrome://extensions
[4] Developer mode       : turn ON (top-right switch)
[5] Load unpacked        : click it, select the unzipped folder
                           (the folder containing manifest.json)
[6] pin it               : puzzle-piece icon -> pin CyberGuard
```

Done. The shield icon sits in your toolbar and the badge shows the
verdict for every page you open: `✓` safe, `?` suspicious, `!` dangerous.

> Chrome may show a "Disable developer mode extensions" popup on restart.
> That is normal for unpacked extensions — just close it, keep CyberGuard.

## `> how_to_use`

```text
browse normally        : every page is scanned automatically
check a site           : click the CyberGuard icon -> verdict, reasons,
                         privacy score, trackers, headers
scan again             : [ Scan this page ] in the popup
phishing page          : red overlay -> [ Go back to safety ]
password field         : strength meter appears under the field
generate a password    : popup -> [ Generate ] -> [ Copy ]
check a breach         : popup -> enter password -> [ Check ]
clear trackers' cookies: popup -> [ Clear third-party cookies ]
risky download         : paused -> popup shows [ Resume ] / [ Cancel ]
settings + stats       : popup -> [ Open Options & Stats ]
```

Optional: paste your own Google Safe Browsing API key in Options to add
Google's threat database on top of the local scanner. Without a key,
CyberGuard runs fully local and offline.

## `> stack`

```text
platform   : Chrome Manifest V3
worker     : background service worker
injection  : content scripts (overlay, banners, meters)
blocking   : declarativeNetRequest (37 rules)
storage    : chrome.storage (settings + stats)
theme      : pure black / neon green terminal
```

## `> validation`

```text
[+] google.com                    : SAFE (0)
[+] http://example.com            : SUSPICIOUS (25)
[+] fake PayPal login (.xyz)      : DANGEROUS (100)
[+] raw-IP host                   : DANGEROUS (60)
[+] typosquat domain              : SUSPICIOUS
[+] "123456" password score       : 5/100 very weak
[+] strong 18-char password       : 100/100
[+] invoice.pdf.exe               : detected + blocked
```

Scanner logic validated with automated tests. Live desktop-Chrome acceptance
test: HTTP site, password-field page, tracker-heavy site, fake PayPal URL.

## `> structure`

```text
manifest.json        Manifest V3, permissions justified in background.js
background.js        service worker: scan, badge, headers, HIBP, downloads
content.js/.css      phishing overlay, HTTP banner, tracker count, meters
scanner.js           shared scan / password / privacy-score logic
blocklist.js         blocklist, brands, suspicious TLDs, shorteners, trackers
common-passwords.js  1,000+ common passwords, local only
rules.json           tracker-blocking rules (37 domains)
popup.html/.css/.js  terminal dashboard
options.html/.js     API key, blocklist, whitelist, stats
icons/               original hooded-hacker icons
```

## `> scope`

```text
mode : DEFENSIVE ONLY
```

Built to protect the browser, not to attack it.

---

<div align="center">

```text
CYBERGUARD :: trust nothing. verify everything.
```

</div>


> Repo: github.com/prajwalkunjekar/Cyberguard-extension
