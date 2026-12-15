# Secure Vault (v1.4)

An Android app that creates a locked **vault** (an Android work profile), puts apps inside it, and guards
them: rules, a VPN with encrypted DNS and ad/malware blocking, a scanner for apps from unknown sources, and
a break-in alarm, and a device check judged by your own small server ([server/](server/README.md)).
v1.4 adds Safe Opener (open shared files in a sealed viewer), a UPI QR guard, a screen-share scam
alarm, a safety score with "Test my protection", a Quick Settings tile, a home-screen widget and Hindi
for the danger warnings.
Built from the "Android secure vault app guide".

Screenshots: [docs/screenshots](docs/screenshots). Test plan: [TESTING.md](TESTING.md).

## What it does

| Area | What you get |
|---|---|
| **Safety score and live proof** (both sides) | The top of the home screen: a 0-100 score from things you can see and fix (vault, Shield, screen lock, spy apps, unchecked apps, security update, root, traps, quarantine, UPI link check), each with a **Fix** button. A real danger (spy app, root, an app in quarantine) keeps the score under 50. Shows what was blocked today, by name ("Just blocked: ... 2 min ago"), harmful files stopped, scam QRs caught and apps caught by traps. **It moves only when something real is happening:** while the Shield runs, a spark circles the score ring and waves go out from it; a "watching" line cycles through the protections that are on right now (and only those); counters count up; a newly blocked site slides in with a red flash. Safe Opener shows the file being scanned and ticks off each real stage; Test my protection has a progress bar, each tick draws itself in, and the phone gives a short buzz when it ends. Across the app: screens build up card by card, pages slide in, cards resize smoothly, list rows move into place, the Shield screen has a live header (waves, LIVE dot, counters), scans and the device check show a spinning shield, and a red verdict (scam QR, dangerous link, stopped file) shakes with a buzz. All of it stops when Android's "Remove animations" is on. |
| **Test my protection** | Runs real checks now and shows each one pass or fail: the Shield runs; a test scam site (`shield-selftest.securevault.invalid`, blocked by every Shield) is answered "nowhere"; normal sites still work; the sealed file viewer tries to reach the internet, the app's own files, contacts and storage and is refused each time; stored files are encrypted with a hardware-backed key; screen lock; no root signs. |
| **Safe Opener** (both sides) | "Open with" / Share / the **Open a file safely** button for photos, PDFs, videos, sounds, text and email attachments. Reads the file's first bytes to see what it **really** is: an app (APK, DEX, Linux or Windows program, script) posing as a PDF or photo, or a name like `bill.pdf.apk`, is **stopped** and never opened or kept. Photos and PDFs are opened only in a **sealed viewer**: an Android isolated process with no internet, no storage, no contacts and no access to the app's files. It sends back only pixels; the app keeps a **clean copy** (pictures of the pages: no links, scripts, forms or hidden data, no photo location) and the original is not kept. Videos and sounds are kept encrypted and played from there. Web pages and SVGs are shown as plain text. Everything is stored **encrypted** (AES-GCM, a per-file key locked by a key in Android's hardware-backed Keystore) with no "open with" to other apps; screenshots of the viewer are blocked. **Share clean copy** makes a new PDF/JPEG from the page pictures. **Check online** opens VirusTotal with the file's SHA-256 fingerprint (never the file), only when the user taps it. On the personal side, with a vault, you can send it to the vault's own viewer instead. Word, Excel, ZIP: explained, and offered to a vault app. |
| **On-device AI** (both sides) | Two kinds, both on the phone, nothing uploaded. **Our scam-site model** (machine learning, trained on 160,000 known phishing sites and 100,000 normal ones) reads a link's site name and shows a score bar: "Name looks like a scam site · 99%". It flags at 95%: in testing that caught 58% of scam sites it had never seen, with 0.24% false alarms, so it is one signal next to the lists and rules, and it skips the 20,000 best-known sites. **Gemini Nano** (Google's on-device AI, on Pixel 9+, Galaxy S25+ and other recent phones) explains a link or UPI check in 2-3 plain sentences, in English or Hindi, written live. It never changes the verdict; **Report answer** hides a wrong answer. Test my protection checks that the model runs. Details and data sources: [ml/README.md](ml/README.md). |
| **UPI QR guard** (both sides) | **Scan QR** (Google's scanner; no camera permission for this app) or **QR from a photo** (a screenshot from WhatsApp; the picture is decoded in the sealed viewer). Says in plain words: "Paying this SENDS ₹4,999 from your account to ...". Flags "scan to receive" scams (refund, prize, cashback, KYC, job... in the note, also in Hindi), mandates (automatic payments), missing or fake UPI IDs, very large amounts, a person's phone-number ID posing as a shop. **Don't pay** is the big button; **Pay with my UPI app** hands over to your UPI app. Optional: **Check UPI payment links first** (off by default): pick Secure Vault when a `upi://` link opens, and it checks before your UPI app opens. |
| **Screen-share scam alarm** (both sides, needs the Shield) | The "bank/courier/police" caller asks you to install AnyDesk or TeamViewer, then watches you type your PIN. From the Shield's lookups (no extra permission): a remote-control app talked to its servers, then a bank or UPI app opens, within 30 minutes; or you are on a call while a remote-control app is installed and a bank opens. A loud alert says to hang up, with a **Call <family member>** button. **Family helper**: pick one person (only that number is read; stays on the phone). Android 15+: a red banner while this app's screen is being recorded or shared. |
| **Quick Settings tile and widget** | Tile: Phone Shield on/off with today's block count. Widget: Shield status, blocked today, stopped files and scam QRs, and a **Scan QR** button. |
| **Hindi** (partly) | Danger warnings (scam QR, stopped file, scam alarm, screen recording), the protection card and the menu names are in Hindi when the phone (or, on Android 13+, the app's own language setting) is Hindi. The rest is still English. |
| **Vault** | Created with Android's own setup screens, after a pre-flight check (another work profile, OEM clone-app features). The app is the vault's Profile Owner. |
| **Add any app** | From the personal app list, from Play Store inside the vault, or by switching on preinstalled apps. **Full build only:** copy an app's APK from the personal side into the vault. Android always asks you to confirm an install; nothing installs silently. Apps that came from an app store go through Play Store instead, so the store keeps updating them. |
| **Unknown-app scanner** (personal side) | Checks every 15 minutes and when you open the app. Flags apps that were not installed by an app store (sideloaded, installed with a computer, or from an unknown store), with a risk score: accessibility, notification access, device admin or SMS access = high risk. Notifies you about new ones. For each: **Move to vault**, **Remove**, or **I trust it**. After a move it offers to remove the personal copy. |
| **Vault Shield** (VPN) | For vault apps only. Encrypted DNS over HTTPS (Quad9 by default; Cloudflare security, Cloudflare family or AdGuard). Block lists: HaGeZi Multi PRO mini (ads and trackers, full build only) and HaGeZi Threat Intelligence mini (malware, phishing, scams); StevenBlack as an option. DNS sent to any address (for example 8.8.8.8) is caught and filtered. IPv6 is blocked so nothing goes around it. **Strict mode** also blocks DNS-over-TLS/QUIC and known DNS-over-HTTPS servers. Always on, with lockdown: if the Shield stops, vault apps get no internet. The VPN can't be turned off in the vault's Settings. Your own block/allow rules and a list of recent blocks. A health check warns you when Android cuts the Shield off (see limits). |
| **Per-app controls** | Pause, hide, block permission groups (camera, mic, location, contacts, ...). **Deny new permission requests**: vault apps get "Deny" without a prompt; turning it off lets apps ask again. |
| **Apps from unknown sources** (vault) | Apps that didn't come from Play Store, another trusted store or the phone itself get **stricter rules** (switch, on by default): camera, microphone, location, contacts, phone, SMS, calendar, files and body sensors start blocked (you can unblock each on the app's page), and the app **stays paused while Vault Shield is off**, so it never uses the internet unfiltered. Checked when the vault opens, when the Shield turns on or off, after an install, at boot and every 15 minutes. **Installing APK files inside the vault is off** by default (switch, with a warning); the full build's "copy into the vault" still works. |
| **Storage limit** | Per app. Checked every 10 seconds to 3 minutes, faster as the app gets close to its limit or grows fast. The app is paused when it goes over and you get a notification. |
| **Vault rules** | Separate vault PIN (MEDIUM strength), no copy-paste out, no sharing in, screenshots blocked (switch), only system accessibility services and keyboards, personal-side notification readers other than the phone's own can't see vault notifications, Android 15+ content protection (warns about deceptive apps), no Bluetooth sharing or contact sharing, no installing certificates, no contact or caller-ID lookups across the vault wall, no apps allowed to talk across profiles. Re-applied after every restart and app update. |
| **Break-in alarm** | A trap file in the vault. If something with root or computer (ADB) access opens it, the vault locks and its encryption key leaves memory (needs a vault PIN). When you unlock again, an alert and a card on the vault screen say what happened and when. |
| **Rooted-phone warning** | Shown on the vault screen when root apps, `su`, test keys, a debug build or an unlocked bootloader are found. |
| **Per-app firewall** (vault, inside Vault Shield) | Each vault app's page has an **Internet** choice: **Normal**, **No home network** (the app can reach the internet but not your router, printer, TV, NAS or other devices at home or work) or **No internet** (nothing goes out, not even DNS). Applied at once; connections the app already had are cut. Works only while Vault Shield is on, and not for apps you set to skip the Shield. Android tells the Shield which app owns each connection; if it can't say, the connection is allowed. |
| **Network activity** (vault, Android 12+) | Switch **Record network activity** (off by default, with an explanation first). Android's own network log notes which servers each vault app looks up and connects to, also while Vault Shield is off and for apps that skip it. Each app's page lists the servers (last 7 days), ports, when, which ones Vault Shield blocks, and addresses reached **without a name lookup** (a malware habit). Kept only on the phone; turning it off deletes it. Android shows a notice while it is on, and new activity can take up to 90 minutes to appear. |
| **Spy check** (personal side) | Lists apps that can watch you **right now**: screen access (accessibility) turned on, notification access, device admin, and, for apps no store checked, location (all the time), camera, microphone and SMS. Remote-control apps (AnyDesk, TeamViewer, RustDesk...) are flagged. "Can spy on you" or "Check this", with one-tap buttons to the Android screen that takes each power away, and Remove. An emergency card ("Someone may be watching my phone") with steps, including India's 1930 helpline. The 15-minute background check warns about new dangers. |
| **Phone Shield** (personal side) | The same Shield for the personal side of the phone, with Android's normal VPN consent: scam, phishing and malware sites blocked for every personal app. Guide to Android's own "Always-on VPN". Vault apps keep their own Vault Shield. Both builds. |
| **Panic button** (both sides) | Personal: Phone Shield drops all internet of personal apps and shows the emergency steps. Vault: every app paused and cut off, vault locked. One tap to undo. |
| **Trap data** (vault) | Fake secrets planted in the vault: a "screenshot" of a crypto recovery phrase (Pictures/Screenshots, for OCR photo stealers), a passwords note (Documents) and a "Bank Support" contact. Each carries a unique link under `vault-backup.internal` (never resolves on the internet; the Shield answers it itself). If a vault app looks it up, the Shield (by UID) or the network log (by package) names the app: it is quarantined at once and the user is alerted. Limit: only catches use on this phone. |
| **Auto-protect** (vault, on by default) | Quarantines an app by itself and alerts the user when it contacts a server on the malware and scam list (HaGeZi TIF; seen by the Shield per UID, or by the network log per package), is built like spy or banking malware (declares accessibility, device admin, notification access or SMS; checked once per app version, at install), or trips the upload alarm. Apps from unknown sources: first sign. Store apps: only after 3 different bad servers in 24 h, otherwise a warning once a day; upload and powers alone never stop a store app. Browsers are never blamed for links the user opened. Release = no more automatic quarantine for that app, warnings only. Personal side: warnings only (Phone Shield). |
| **Quarantine** (vault) | One tap: no internet (not even DNS) and paused, data kept. Used by trap data, try mode and the user. Release restores the old internet setting. |
| **Report card** (vault) | Safe / Watch / Risky per app, from origin, permissions, screen/notification/admin powers, trackers and nameless servers it contacted (network log), upload alarms and trap data. Shown in the app list and on each app page. |
| **Try mode** (vault) | Delete an app after 1 or 7 days, or make every new app start on a 7-day trial. When the time is up it is quarantined, then removed (silently for the profile owner on most phones). |
| **Fake contacts** (vault) | 25 made-up people in the vault's own address book for apps that demand contacts. Every number is invalid (+91 0...), so nobody real can be harassed. |
| **Big upload alarm** (vault) | Android's per-app data counters (readable by the profile owner): alert above 200 MB in 24 h, or 30 MB for apps from unknown sources. "Normal for this app" mutes it. |
| **Sleep hours** (vault) | Night / Work / Study presets: vault apps paused in those hours, within 15 minutes. |
| **Weekly safety report** | One notification a week from each side: blocked, caught, quarantined, risky, spy apps, harmful files stopped, scam QRs caught, scam alarms. |
| **Check with Secure Vault** (share menu) | Share a link: checked on the phone against the Shield's lists and scam signs (fake bank names, APK downloads, short links, look-alike letters, risky endings). "Dangerous", "Suspicious" or "No known problems", never "safe". Share a link: open it in the vault, where its apps can't see personal data. Share a file: Safe Opener. |
| **Old security update warning** | A card on the vault screen when the phone's last security update is 90+ days old (stronger wording at 180+). Old phones have known holes that let malware break out of any sandbox. |
| **Device check** (needs the server) | The phone's secure hardware signs what it sees (bootloader locked? verified boot? which app? security patch), bound to a one-time challenge; Google Play Integrity adds its verdict. The [vault verifier](server/README.md) checks it all against Google's roots and revocation list and returns a signed verdict: Passed, Warning or Failed, with reasons in plain words. Root hiders that fool on-phone checks can't fake this. Runs when the vault opens (once a day) or on demand. Hidden in builds without a server. |
| **Lock vault now / Delete vault** | Panic lock (key out of memory) and full removal of the vault. |

## What Android does not allow (honest limits)

- **No hard storage cap.** Android has no per-app quota API. The limit is soft: measure, then pause. A very fast writer can go past it between checks.
- **Root beats everything.** Root can read every app's data, including the vault's. The alarm and the root warning catch some cases; silence does not prove the phone is clean.
- **Ads from the same servers as the content** (YouTube, Instagram, Facebook) can't be blocked by any DNS filter. The Shield blocks ad and tracker SDKs, not those.
- **Your IP address is not hidden.** The Shield is a filter, not a privacy VPN with remote servers.
- **The device check informs; it can't protect a rooted phone.** Root can read vault data and patch the app. The check tells you the truth about your phone; it can't stop someone who owns it.
- **The device check needs your server.** Deploy it with `server/deploy/cloud-run.sh` (Cloud Run's free tier covers a small app).
- **Android bug (seen on Android 16):** after an in-place update of this app while lockdown is on, vault apps can stay offline until the phone restarts (a stale kernel rule). The app detects this within about a minute and shows "Vault apps are offline: restart your phone".
- **Alarm alert timing:** Android deletes a locked vault's notifications and blocks background screens, so the break-in alert appears when you unlock the vault, not at the moment it locks.
- **APK copies don't update themselves.** Apps from a store go through Play Store in the vault for that reason.
- **Safe Opener is not magic.** The sealed viewer keeps a booby-trapped photo or PDF away from your data and the internet, but a flaw in Android's kernel itself could still escape any app sandbox: keep the phone updated. Videos and sounds are decoded by Android's own locked-down media process, not by our sealed viewer. Word, Excel and ZIP files are not shown (yet). A clean copy has no clickable links and no selectable text. Password-protected PDFs can't be opened. Only the first 300 pages are kept.
- **The scam alarm sees website lookups only.** It needs the Shield on. A remote-control app that hides its lookups (its own encrypted DNS) is caught only in strict mode. It warns; it can't stop a call.
- **The AI is a helper, not a judge.** The scam-site model reads only the name: it misses about 4 in 10 new scam sites, and a small real shop with a scam-like name can be flagged. Gemini Nano is only on some newer phones and can be wrong; the app says so under every answer. We tried an AI for scam SMS too, but it wasn't good enough on Indian messages, so it isn't in the app.
- **The UPI guard can't see inside other apps.** It checks a QR you scan with it, a picture you pick, or a `upi://` link you choose to open with it. A QR scanned inside your UPI app goes straight to that app. The camera scanner needs Google Play services.
- **Pinned connection:** the device check only trusts Google's certificate authorities for a `*.run.app` server. If you put the server behind your own domain, set `-PverifierPins=sha256/...` (see `VerifierPins.kt`).

## Builds

| Flavor | Package | For | Differences |
|---|---|---|---|
| `play` | `com.securevault.app` | Google Play | No APK copying (no `REQUEST_INSTALL_PACKAGES`), no ad lists: malware and phishing lists only |
| `full` | `com.securevault.app.full` | Your website | APK copy into the vault, ad and tracker lists on by default |

Change `applicationId` in `app/build.gradle.kts` to your own package name before publishing.

```bash
./gradlew testPlayDebugUnitTest testFullDebugUnitTest   # 208 unit tests per flavor
./gradlew lintPlayRelease lintFullRelease               # 0 errors expected
./gradlew assemblePlayDebug assembleFullDebug assemblePlayRelease assembleFullRelease
```

APKs: `app/build/outputs/apk/<flavor>/<debug|release>/`.

**Publishing:** [docs/RELEASE.md](docs/RELEASE.md) (release key, signing, building the Play bundle) and
[docs/PLAY_CONSOLE.md](docs/PLAY_CONSOLE.md) (draft answers for Play Console's VPN, permission, foreground
service and Data safety forms).

## Test it

On a **test** emulator or test phone (it installs a test app, sets a vault PIN and trips the alarm):

```bash
scripts/smoke-test.sh               # full build: 127 checks (7 more with VERIFIER=1, the device check)
FLAVOR=play scripts/smoke-test.sh   # Play build: 124 checks (7 more with VERIFIER=1)
```

It creates a vault with adb, then checks the vault rules, hostile input, the scanner, the Shield end to end
(lists, filtering, 8.8.8.8 bypass, IPv6, strict mode) and the alarm with and without a vault PIN.
Last result (Android 16 emulator, 9 December 2026): all checks passed for both builds.
Every feature, step by step, plus the senior-developer test strategy: [TESTING.md](TESTING.md).

### Make a vault without the setup screens (emulator only)

On Google Play emulator images Android first downloads a Google setup component and shows its own
consent screen. On a test emulator, `scripts/smoke-test.sh --keep` makes a vault in about a minute and
keeps it. By hand:

```bash
adb shell pm create-user --profileOf 0 --managed Vault        # prints the new user id, e.g. 10
adb shell pm install-existing --user 10 com.securevault.app.full
adb shell dpm set-profile-owner --user 10 com.securevault.app.full/com.securevault.app.vault.VaultAdminReceiver
adb shell am start-user 10
adb shell appops set --user 10 com.securevault.app.full GET_USAGE_STATS allow   # usage access for limits
```

Notes: Android protects a Profile Owner app from `am force-stop`; reinstall the APK to restart it.
Android 15+ cuts the network of apps in the background, so keep a test app on screen while testing
the Shield from it.
