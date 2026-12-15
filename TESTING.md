# Testing Secure Vault

This guide has two parts:

1. **How to test every feature** — step by step, with the expected result and an adb command that proves it.
2. **The senior developer way** — how to organise testing so bugs are caught automatically, before users see them.

---

## Part 0: Quick start

Run these from the `SecureVault` folder.

```bash
./gradlew testPlayDebugUnitTest testFullDebugUnitTest   # 208 unit tests per flavor, under a minute
./gradlew testFullDebugUnitTest --tests '*ScreenshotTest*' -PrecordScreenshots   # renders the device check and animation screens to app/build/outputs/roborazzi (first run downloads ~300 MB)
./gradlew lintPlayRelease lintFullRelease               # static checks (0 errors expected)
./gradlew assemblePlayDebug assembleFullDebug assemblePlayRelease assembleFullRelease
scripts/smoke-test.sh                  # TEST emulator: full build, 127 checks, about 20 minutes
FLAVOR=play scripts/smoke-test.sh      # Play build, 124 checks
# add VERIFIER=1 VERIFIER_LOG=<server log> for the device check: 7 more checks
```

Package names: the Play build is `com.securevault.app`, the full build `com.securevault.app.full`. The
commands below use the Play name; add `.full` when you test the full build.

`adb` lives in `~/Library/Android/sdk/platform-tools/`. Add it to your PATH or use the full path.

---

## Part 1: How to test every feature

### Setup before you start

| Topic | What to know |
|---|---|
| Which device | An emulator with a **Google APIs** image is fastest. A **Google Play** image works too, but Android first downloads a Google setup component and shows its own consent screen. Always finish on real phones (see the device matrix in Part 2). |
| Two ways to make a vault | **Real flow**: tap *Create vault* in the app. Do this at least once on every phone model. **adb flow**: `scripts/smoke-test.sh --keep` makes a vault in about a minute without setup screens. Use it for fast daily testing. An adb vault has more preinstalled apps than a real one. |
| Screenshots | The vault blocks screenshots by default (that is a feature). To capture vault screens, turn off **Block screenshots** in the vault first, and turn it back on after. |
| Usage access | Storage limits need *Usage access* inside the vault. Real users grant it in Settings. For testing: `adb shell appops set --user <vault> com.securevault.app GET_USAGE_STATS allow` |
| Find the vault user id | `adb shell pm list users` → the line with `Vault`, for example `UserInfo{10:Vault:...}` means user **10**. Below, `<vault>` means that number. |
| Gotchas | Android ignores `am force-stop` for the vault owner app: reinstall the APK to restart it. Never install right after an emulator boots (wait for `sys.boot_completed` = 1), or the app's data folder can be missing. **Android 15+ cuts the network of apps in the background** (`dumpsys netpolicy` shows `blocked=APP_BACKGROUND`): keep the app you test the Shield from on screen. **After `adb install -r` with the Shield on, restart the phone** before testing the Shield (Android bug, see F15). Don't run `gradlew lint` and an emulator at the same time on an 8 GB Mac: the emulator's system server crashed twice. **Give the emulator 4 cores** (`emulator -avd <name> -cores 4 -memory 2560`): with the default 1 core, Android kills the launcher once the vault doubles the work, and screen checks fail at random (13 failures in one run, 0 with 4 cores). The script now waits for the phone to settle after boot, and again after the new vault starts its copies of Google's apps (that wave pushed the load past 40 and made Android restart its UI: 9 failures in one run, 0 after the wait). **On Android 14+ some policies (keyboards, content protection) only show in the policy-engine part of `dumpsys device_policy`** (`DefaultPolicyKey ...`), not in the old per-admin lines. **This Mac (8 GB) runs out of memory with the emulator, Chrome and Claude open** (swap 9+ GB): the emulator then stalls, Android shows "not responding" dialogs and screen checks fail at random. Close other apps first. **Right after a data wipe the emulator stays busy for 15+ minutes** (Play Store updates): two runs then failed 18–21 checks because the Shield tap was missed; the same code then passed everything. Wait until `/proc/loadavg` is under about 3.5. **Remove the vault before you stop the emulator**: a half-removed work profile once left Android crash-looping at boot ("No PermissionController package for user 12") and only a wipe fixed it. **`adb install` without `--user 0` installs for every user, the vault included**: the scanner then rightly says "It's in your vault now". **Google's apps update themselves on the emulator, and Android then compiles them (`dex2oat`)**: in one run that took 100% CPU for minutes and froze Android's own system process for 210 s (watchdog report in `adb shell dumpsys dropbox --print system_server_watchdog`). Every app showed "not responding", and 28 screen checks failed. The script now runs `cmd package bg-dexopt-job` on emulators before it starts, which takes seconds once the compiling is done. To check whether a freeze was the phone's fault or ours, `adb shell dumpsys dropbox --print data_app_anr` shows the app's main thread. **If Android kills the app (for example, someone taps "Close app" on a not-responding dialog), it does not restart an always-on VPN by itself.** It only shows "VPN disconnected". So the app turns the Shield back on whenever its process starts again (`VaultApp`). It also starts and stops the tunnel off the main thread, so a slow Android can't freeze the app. **Android 11-14 differ from 15-16 in ways the device test must allow for** (found by the first CI runs on API 30, 33 and 34): their `nc` has no `-z`, so every "is it blocked?" check built on `nc -z` passed without testing anything (the script now uses its own connect check, `tcp`); VPN lines carry no `VPN:<package>` owner name (the script reads which apps a VPN covers instead); Android 11 calls the front screen `mResumedActivity`; Android 13 and older record no initiator for adb installs ("Android doesn't say where it came from"); Android 14 shows the screenshot rule only in its policy cache and doesn't show the keyboard rule at all. **CI saves what Android reported at each failure** (`SV_DIAG_DIR`, uploaded as `smoke-diag-*`), and can be run by hand on chosen Android versions (Actions, "Run workflow", `targets`). |

### F1. Create the vault (real flow)

| Step | Expected |
|---|---|
| 1. Open Secure Vault on the personal side | "Create your vault" card. On Xiaomi, Oppo, Vivo, OnePlus or Samsung, an extra "Before you start" tip |
| 2. Tap **Create vault** | Android's own screens: maybe "Downloading…", then "Let's separate your work apps" |
| 3. Tap **Accept & continue**, wait | Back in the app: "Vault created. Open it and set your vault PIN." |
| 3b. Instead, press Back and choose **Yes** (stop) | "The vault was not created. If you stopped the setup, tap Create vault to try again…" |

Verify: `adb shell pm list users` shows a `Vault` user, and `adb shell dpm list-owners` shows `com.securevault.app` as Profile Owner of it.

### F2. Open the vault and set the vault PIN

| Step | Expected |
|---|---|
| 1. Tap **Open vault** | Vault screen opens (the app icon has a briefcase badge) |
| 2. Card "Set your vault PIN" → **Set vault PIN** | Android asks for a separate PIN. Simple PINs like 1111 are refused (MEDIUM strength) |
| 3. Lock the phone, unlock, open a vault app | Android asks for the **vault** PIN |

Verify: `adb shell dumpsys lock_settings` → under `User <vault>`, `SeparateChallenge: true`.

### F3. Isolation — the core promise (test this on every phone)

| Test | How | Expected |
|---|---|---|
| Files | Put a photo in personal *Downloads*. Open *Files* inside the vault | The photo is **not** there |
| Contacts | Add a contact on the personal side. Open *Contacts* in the vault | Not there |
| Copy/paste | Copy text in a vault app, paste in a personal app (and the other way) | Paste is empty or blocked |
| Share | Share a photo from a personal app | The vault apps are **not** in the share sheet |
| Screenshot | Open a vault app, take a screenshot | Black image or "can't take screenshot" |
| Bluetooth | Share a file over Bluetooth from the vault | Not allowed |

Verify the rules: `adb shell dumpsys user` → under the vault user, *Effective restrictions* lists
`no_cross_profile_copy_paste`, `no_sharing_into_profile`, `no_unified_password`, `no_bluetooth_sharing`.

### F4. Add an app from the personal side

| Step | Expected |
|---|---|
| 1. Personal app → **Add apps to vault** → pick an app | The vault opens a dialog: *Add to vault? "App" will be added… as a separate copy* |
| 2. Tap **Add** | One of: "is already in your vault" / "is now in your vault" (preinstalled app) / Play Store opens inside the vault at that app |
| 3. In Play Store (vault), tap Install | The app appears in the vault list |

Verify: `adb shell cmd package resolve-activity --user 0 -a com.securevault.app.action.ADD_TO_VAULT -c android.intent.category.DEFAULT` prints `ForwardIntentToManagedProfile`.

### F5. Preinstalled apps and Play Store

Vault → **Preinstalled apps** → tick *Camera*, *Files*… → **Add**. They appear in the vault list.
Vault → **Open Play Store**: Play Store opens inside the vault (the first time it may ask you to sign in).

### F6. Pause an app

| Step | Expected |
|---|---|
| Vault → tap an app → turn on **Paused** | List shows "Paused". Opening the app shows Android's "app not available" dialog instead. Its notifications are hidden |
| Turn **Paused** off | The app opens again |

Verify: `adb shell dumpsys package <pkg> | grep "User <vault>:"` → `suspended=true`. The personal copy (`User 0`) stays `suspended=false`.

### F7. Hide an app

Turn on **Hidden**: the icon disappears from the vault launcher, but the app stays in our list as "Hidden".
Add the same app again from the personal side (F4): it comes back with its data.
Verify: `... | grep "User <vault>:"` → `hidden=true`, then `hidden=false`.

### F8. Block permissions

| Step | Expected |
|---|---|
| App page → **Block Camera** | Row says "Blocked. The app can't get it, and it can't be turned on in Settings." |
| Open the app and use its camera | Permission denied. In Settings > Apps > that app > Permissions, Camera is greyed out |

Verify: `adb shell dumpsys package <pkg>` → in the `User <vault>` part, `android.permission.CAMERA: granted=false, flags=[ ... POLICY_FIXED ...]`.

### F9. Storage limit

| Step | Expected |
|---|---|
| 1. App page → the *Usage access* card → grant it | The page shows "Uses N MB now." |
| 2. Pick a limit **below** the current size (for example 250 MB for Chrome at 254 MB) | Within about 10 seconds: notification "Paused: Chrome — It went over its 250 MB storage limit. Tap to clean up." The app is paused |
| 3. Tap the notification | Opens that app's page in Secure Vault |
| 4. Pick **No limit**, turn **Paused** off | App works again. The "storage guard is on" notification goes away when no app has a limit |
| 5. Pick a limit so the app is between 90% and 100% of it | One notification "*App* is at N% of its storage limit", only once (it warns again only after dropping below 80%) |

How often it checks: every 3 minutes when far from the limit, every 60 seconds above 75%, every 30 seconds
above 90%, and sooner when the app grows fast (half the time it would need to reach the limit, at least 10 seconds).
Verify the guard service: `adb shell dumpsys activity services com.securevault.app` → `VaultGuardService`, `isForeground=true`, `types=0x00000400` (systemExempted).
Battery saver test: `adb shell dumpsys deviceidle force-idle`, wait, then `adb shell dumpsys deviceidle unforce`. The 15-minute backup job must still run (`adb shell dumpsys jobscheduler | grep -A3 securevault`).

### F10. Block screenshots

Vault → **Block screenshots** off → screenshots of vault apps work. On again → black.
Verify: `adb shell dumpsys device_policy | grep screenCaptureDisabled`.

### F11. Lock vault now

| Case | Expected |
|---|---|
| No vault PIN yet | Message: "Set a separate vault PIN first. Without it, this would lock the whole phone." |
| With a vault PIN | Vault apps ask for the vault PIN again; personal apps stay unlocked |

Verify: `adb shell dumpsys user` shows the vault user as `RUNNING_LOCKED` (its encryption key left memory).
For tests, unlock it without the screen: `adb shell locksettings verify --old <PIN> --user <vault>`.

### F12. Delete vault

Vault → **Delete vault** → dialog "Delete the whole vault?" → **Delete vault**.
Expected: the vault and all its apps are gone; the personal app shows "Create your vault" again; personal data is untouched.
Verify: `adb shell pm list users` shows only user 0.

### F13. Survives restart and app update

| Test | Expected |
|---|---|
| `adb reboot`, unlock, open the vault | Rules, blocked permissions and limits are still on; the guard notification comes back if limits exist |
| `adb install -r app-play-debug.apk` (an update) | Same as above (the app re-applies its rules on `MY_PACKAGE_REPLACED`). With the Shield on: see the Android bug in F15 |

### F14. Hostile input (security)

Any personal-side app can send our add request, so we test bad input on purpose:

```bash
# valid: the vault shows the confirm dialog (nothing happens without the user's tap)
adb shell am start --user 0 -a com.securevault.app.action.ADD_TO_VAULT --es com.securevault.app.extra.PKG com.android.chrome
# hostile: the vault must close the request at once, with no dialog
adb shell am start --user 0 -a com.securevault.app.action.ADD_TO_VAULT --es com.securevault.app.extra.PKG "com.app/../../data"
```

### F15. Vault Shield (VPN, encrypted DNS, block lists)

| Step | Expected |
|---|---|
| 1. Vault → **Vault Shield (VPN)** → switch on | Our disclosure dialog → **Agree and turn on**. No Android VPN dialog (the vault owner sets it). Key icon in the status bar, "Vault Shield is on" notification |
| 2. Full build: wait up to a minute | Block lists show "N domains, updated ..." (about 120,000 + 130,000) |
| 3. In a vault app, open a normal site | Works |
| 4. Open an ad or tracker domain, for example `googleads.g.doubleclick.net` | Blocked (answer 0.0.0.0); the counter "N blocked today" goes up and the domain shows under recent blocks |
| 5. **Block internet when the Shield is off** stays on; turn the Shield off from Settings | Not possible: the VPN settings are locked in the vault |
| 6. **Strict mode** on | DNS-over-TLS (port 853) and known DNS-over-HTTPS servers are blocked; normal browsing still works |
| 7. Pick another DNS server (for example AdGuard) | Still works; AdGuard's own blocks are counted too |

Verify with adb from a test app inside the vault (the smoke test does all of this; `$R` = `run-as <test app> --user <vault>`, app on screen):

```bash
adb shell dumpsys connectivity | grep "VPN CONNECTED"            # extra: VPN:com.securevault.app[.full]
adb shell settings --user <vault> get secure always_on_vpn_lockdown   # 1
adb shell "$R ping -c1 -W2 googleads.g.doubleclick.net"          # PING ... (0.0.0.0 or 127.0.0.1): blocked
adb shell "$R nc -6 -z -w3 2606:4700:4700::1111 443; echo \$?"   # not 0: IPv6 can't go around the Shield
```

Asking 8.8.8.8 directly (skipping Android's resolver) is caught too: see `sv-dns.sh` in the smoke test.

**Known Android bug (Android 16):** after `adb install -r` (or a Play update) while lockdown is on, the
Shield's replies can be dropped by a stale kernel rule, so vault apps are offline until the phone restarts.
Restarting the Shield does not help. Within about a minute the app shows "Vault apps are offline: restart
your phone" (screenshot 12). Test it on every Android version: does it happen on 14, 15 and 17?

### F16. Unknown-app scanner (personal side)

| Step | Expected |
|---|---|
| 1. Install any APK with adb (`adb install some.apk`), open Secure Vault on the personal side | Card under "Apps from unknown sources": "Installed from a computer (ADB)", risk level and reasons |
| 2. Install an app that asks for accessibility, notification access or SMS | Marked high risk (red) |
| 3. Wait up to 15 minutes without opening the app | A notification lists the new app(s) |
| 4. **I trust it** | It disappears and is not reported again, also after updates (trust is per app) |
| 5. Apps from Play Store or preinstalled apps | Never listed |

Verify the installer Android recorded: `adb shell dumpsys package <pkg> | grep -E "installerPackageName|initiatingPackageName"`.

### F17. Move an unknown app into the vault

| Step | Expected |
|---|---|
| 1. On a flagged app, tap **Move to vault** | The vault opens a dialog. Full build: "Copy into vault", with the size, and a note that the copy won't update by itself |
| 2. First time only | Android asks to allow installs from Secure Vault inside the vault ("Install unknown apps"). Allow it, come back |
| 3. **Copy into vault** → Android's install screen → Install | "is now in your vault" |
| 4. Back on the personal side | "It's in your vault now. Remove personal copy" |
| Play build, or an app from a store | Play Store opens inside the vault instead (store apps are never copied, so their store keeps updating them) |

### F18. Break-in alarm

```bash
adb shell run-as com.securevault.app --user <vault> cat files/backup_keys.db     # debug builds only
```

| Case | Expected |
|---|---|
| No vault PIN | Notification "Possible break-in in your vault"; the vault is **not** locked (that would lock the whole phone) |
| With a vault PIN | The vault locks at once (`RUNNING_LOCKED`). After you unlock it: "Possible break-in: vault was locked" with the time, and a card at the top of the vault screen until you tap **I understand** |
| Two trips within a minute | Only one alarm |
| Switch **Break-in alarm** off | Opening the file does nothing |

### F19. Deny new permission requests

| Step | Expected |
|---|---|
| 1. Vault → turn on **Deny new permission requests** | |
| 2. Open the vault's Camera (or any app that asks for a permission it doesn't have) | No permission dialog: Android answers "Deny" itself (screenshot 11) |
| 3. Turn the switch off, open the app again | It can ask again. Your own per-app **Block** switches stay blocked |

Verify: `adb shell dumpsys package <pkg>` → `android.permission.CAMERA: granted=false, flags=[ POLICY_FIXED ...]`
while on, and no `POLICY_FIXED` after turning it off. (On Android 14+ `getPermissionGrantState` only reports
what the admin set itself, so the app can't read which ones auto-deny locked; it clears them all except your blocks.)

### F20. Rooted-phone warning

On a rooted test phone (Magisk) or a `userdebug` build, the vault screen shows "This phone may be rooted" with
the reasons. A normal emulator or phone shows nothing. The detection rules are unit-tested (`RootCheckTest`).

### F21. Device check (key attestation + Play Integrity, needs the server)

Start the verifier on your computer and build the app against it (details: [server/README.md](server/README.md)):

```bash
cd server && ./gradlew installDist && build/install/vault-verifier/bin/vault-verifier keygen > dev.env
set -a; . ./dev.env; set +a; build/install/vault-verifier/bin/vault-verifier > server.log &
cd .. && ./gradlew assembleFullDebug assemblePlayDebug -PverifierUrl=http://10.0.2.2:8080 -PverifierPublicKey=$SIGNING_PUBLIC_KEY
```

| Do this | Expect |
|---|---|
| 1. Open the vault | Within seconds the check runs by itself. On an **emulator**: a card "This phone failed the device check", reason "not certified by Google's hardware attestation root". That is correct: emulators have no certified hardware |
| 2. Protection → **Device check** | A dialog with every finding and the facts (key kept in, bootloader, verified boot, security update) |
| 3. **Check again** | A new verdict with a new time; the server log shows a second `verdict` line |
| 4. Stop the server, Check again | "Could not reach the check server"; the last verdict stays |
| 5. On a real phone with a locked bootloader (server reachable over HTTPS) | "This phone passed", or warnings such as an old security patch |
| 6. A phone with an unlocked bootloader | Failed: "The bootloader is unlocked" (the hardware reports it; Magisk can't hide it from the server) |
| 7. Build without `-PverifierUrl` | No device check row and no card |
| 8. Logcat tag `DeviceCheck` | One line per step: challenge received, attestation chain ready (and how long it took), Play Integrity, the verdict |

Automated: `VERIFIER=1 VERIFIER_LOG=server.log scripts/smoke-test.sh` (7 checks: the automatic check, the card's
"Details", the row, the verdict, the reason, "Check again" and that the server judged it). The 45-second limit for a
keystore that never answers is proven by `BlockingWithinTest` (it fails on the old code that waited forever); an
emulator answers in 1–2 seconds, so the message itself can't be shown there. The server's own 52 tests include
real attestation chains from Pixel 3 to Pixel 10 and a Sony phone (Google's test data).

### F22. Apps from unknown sources in the vault

| Step | Expected |
|---|---|
| 1. Vault screen, Protection | "Stricter rules for unknown apps" is on, "Allow installing APK files" is off |
| 2. In the vault, open a browser, download any APK and try to install it | Android says installs from unknown apps are blocked by your admin |
| 3. Full build: copy a sideloaded personal app into the vault (**Move to vault**) | It installs (the block is lifted just for that install). Its page shows camera, location, SMS and similar as **Blocked** |
| 4. With Vault Shield off, look at that app in the vault list | "Paused until Vault Shield is on". Tapping it shows Android's "paused" dialog. Turning **Paused** off on its page explains it needs the Shield |
| 5. Turn Vault Shield on | The app runs again within a few seconds |
| 6. Turn the Shield off again | The app is paused again |
| 7. Turn "Stricter rules for unknown apps" off | The app runs without the Shield. Its permission blocks stay until you change them |
| 8. Turn "Allow installing APK files" on | A warning first; after "Allow", a browser in the vault can install APKs. The new app gets the stricter rules within seconds (Shield on) or at the next check (vault opened, or within 15 minutes) |
| 9. Apps from Play Store and preinstalled apps | Never paused or blocked by this rule |
| 10. A phone whose security update is 90+ days old | The vault screen shows "This phone's security update is old" with the date |
| 11. Install a third-party keyboard in the vault | It can't be turned on there; only the phone's own keyboards work |

Check with adb: `adb shell dumpsys package <pkg> | grep "User <vault id>:"` shows `suspended=true` while paused.

### F23. Per-app firewall (Internet choice on each app's page)

Needs Vault Shield on. Use a vault browser as the test app.

| Step | Expected |
|---|---|
| 1. Open the browser's page in the vault (tap it in the vault list) | An **Internet** section with Normal (chosen), No home network, No internet |
| 2. Choose **No internet**, open the browser, load any site | The page doesn't load. Other vault apps still load pages. The vault list shows "No internet" under the app |
| 3. Choose **No home network**, load a site, then your router's address (for example `http://192.168.1.1`) | The site loads; the router page doesn't |
| 4. Choose **Normal** | The router page loads again |
| 5. Turn Vault Shield off while a rule is set | The app's page says the rule works while Vault Shield is on |
| 6. Set the app to skip the Shield (Vault Shield, "Apps that skip the Shield") | The app's page says the rule can't apply |
| 7. Uninstall the app and install it again | It starts at Normal |

Android names the app itself as the owner of its DNS questions (checked on Android 16), so No internet also stops DNS. Check with adb: `adb logcat -s AppFirewall` shows `Firewall rules for N app(s)` and `Blocked uid … -> address:port`.


### F24. Network activity (Android 12+)

| Step | Expected |
|---|---|
| 1. Vault screen, Protection: turn on **Record network activity** | An explanation first; after "Turn on", Android shows a notice that the work profile's network activity is monitored |
| 2. Use a vault browser, wait up to 90 minutes (or run `adb shell dpm force-network-logs`) | The browser's page, **Network activity**, lists the sites it used, with ports and times; ad and tracker servers say "Blocked by Vault Shield" |
| 3. Turn the switch off | "Stopped. The recorded activity was deleted." The app pages say to turn it on again |

Check with adb: `adb logcat -s NetActivity` shows `Network logging on`, `Saved N network records` and `Network logging off`.

### F25. Deleting the vault leaves the phone bootable

Android 14-16 remove a deleted vault's policies only about 25 seconds later. If the phone shuts down in that window, the vault's per-app permission rules stay in Android's policy file and a later boot crashes before the phone starts ("No PermissionController package ... for user N"). It happened twice on the test emulator. **Delete vault** therefore removes every permission rule first, then deletes the vault.

| Step | Expected |
|---|---|
| 1. Block a permission for a vault app, then **Delete vault** | A confirm dialog; then "Deleting the vault…" and the vault disappears within seconds |
| 2. Right after, `adb shell dumpsys device_policy` | No `PackagePermissionPolicyKey` lines for the vault's user |
| 3. Restart the phone at once, twice | It boots normally both times |

Still a risk: removing the work profile from Android Settings (not our button) and restarting within ~25 seconds. That is an Android bug our app can't reach.

### F26. Trap data and quarantine

| Step | Expected |
|---|---|
| 1. Vault screen, **Traps and fake data**: **Set traps** | "3 trap(s) set." The list shows the photo, the note and the contact. A Screenshot_… photo is in the vault's gallery, passwords.txt in Documents (or Download), "Bank Support" in the vault's contacts. Nothing appears on the personal side |
| 2. Open the trap link in a vault browser (only to test) | Within seconds: alert "Caught: … touched your trap data"; the browser is in **In quarantine** at the top of the vault screen and can't open |
| 3. **It was a mistake: release** | It opens and has internet again |

adb: `adb logcat -s TrapStore TrapAlarm Quarantine`. The smoke test makes the test app look up `support-smoketest.vault-backup.internal`.

### F27. Auto-protect

| Step | Expected |
|---|---|
| 1. An app from an unknown source contacts a server on the malware list (smoke test: a domain from HaGeZi TIF mini) | Quarantined at once, alert "Auto-protect stopped …", listed under **Auto-protect > What it did** |
| 2. Release it, let it contact another bad server | Not quarantined again; at most one warning a day |
| 3. A vault browser opens a bad site | The Shield blocks the site; the browser is never quarantined |
| 4. Install an APK (full build) that declares an accessibility service or reads SMS | Quarantined within seconds (Shield on) or 15 minutes |

### F28. Panic, sleep hours, try mode

| Step | Expected |
|---|---|
| 1. Vault: **Panic: stop every vault app now** | All vault apps paused and offline; vault locked if it has its own PIN (never without one) |
| 2. **Turn off panic mode** | Apps run again, except quarantined ones and apps over their storage limit |
| 3. **Sleep hours** on, preset that includes now | Within 15 minutes vault apps are paused; outside the hours they wake up |
| 4. App page, **Delete after 1 day** (or set the phone clock forward) | After the time: quarantined, then removed; alert "Trial of … ended" |

### F29. Fake contacts, report card, upload alarm

| Step | Expected |
|---|---|
| 1. **Add 25 fake contacts** | 25 made-up people in the vault's contacts, every number starts with +91 0; personal contacts unchanged |
| 2. Open any vault app's page | **Report card: Safe / Watch / Risky** with ✗ and ✓ reasons; the app list shows the grade above each name |
| 3. A vault app sends over 200 MB in a day (30 MB for unknown apps) | Alert "… sent N MB"; "Big uploads are normal for this app" mutes it |

### F30. Personal side: Spy check, Phone Shield, panic, link check

| Step | Expected |
|---|---|
| 1. Turn on an accessibility service of an app installed from an APK | **Spy check** lists it as "Can spy on you", with "Turn off screen access" first; a notification within 15 minutes |
| 2. **Turn on Phone Shield**, agree, accept Android's VPN dialog | Two VPNs run (vault and personal); a known scam site doesn't open in the personal browser |
| 3. **Panic: cut internet for all apps** | No personal app has internet; the emergency steps open. **Turn off panic mode** brings it back |
| 4. In WhatsApp, share a message with a link to Secure Vault ("Check with Secure Vault") | "Dangerous", "Suspicious" or "No known problems" with reasons; **Open in vault** opens it in a vault browser after a confirm dialog |
| 5. Share a PDF the same way | Safe Opener opens: with a vault it asks **Open in the vault (best)** or **Open here, sealed off**; an APK gets "Stopped" and no open button |

### F31. Safe Opener

| Step | Expected |
|---|---|
| 1. Rename an APK to `invoice.pdf`, send it to yourself in WhatsApp, tap it, **Open with > Secure Vault** | Red "Stopped: this is not a normal file", "It says it is a PDF, but it is really a program". Nothing is kept |
| 2. Open a real PDF the same way | A short "Making a clean copy: page 1 of N", then the viewer with "Clean copy: only the pictures of the pages". Pinch to zoom. A screenshot gives a black picture |
| 3. A photo with location (EXIF) > **Share clean copy** > send it to yourself, check its details | No location, no camera data: it is a new JPEG |
| 4. **Test my protection** | "The file viewer is sealed off: no internet, no app files, no contacts, no photos" |
| 5. `adb shell run-as <pkg> ls files/safe/*/` | Only `.sve` files (encrypted; they start with `SVE1`) |
| 6. A video from the gallery | Plays; shows "Kept encrypted" |

### F32. UPI QR guard

| Step | Expected |
|---|---|
| 1. **Scan QR** on a shop's QR | "Paying this SENDS ... to <shop name>"; green or amber; **Pay with my UPI app** opens your UPI app |
| 2. Make a QR of `upi://pay?pa=9876543210@ybl&pn=Refund&am=4999&tn=receive refund`, screenshot it, **QR from a photo** | Red "STOP: likely a scam", "A payment QR never gives you money" |
| 3. Turn on **Check UPI payment links first**, tap a `upi://pay` link in a chat, choose Secure Vault | The same check before any UPI app opens |
| 4. Phone language Hindi | The two key lines (who gets how much; "only for sending money") are in Hindi |

### F33. Safety score, live blocks, Test my protection

| Step | Expected |
|---|---|
| 1. Fresh install, no vault | Low score, "Create your vault" and "Turn on the Shield" with **Fix** buttons |
| 2. Turn on the Shield, open a few sites | "Just blocked: <name> ... seconds ago" appears and updates; "N blocked today" grows |
| 3. **Test my protection** with the Shield on | Every line turns green one by one; "A test scam site is blocked" |
| 4. Turn the Shield off, test again | The Shield lines fail or say "Needs the Shield"; the viewer and encryption lines still pass |
| 5. Shield on, look at the score ring | A spark circles it and waves go out; the green line under the score changes every few seconds. Shield off: the ring stands still and the line shows only what still runs (personal side: spy apps, new apps) |
| 6. Settings > Accessibility > **Remove animations**, open the app | Nothing moves; the numbers are shown at once |

### F34. Screen-share scam alarm and family helper

| Step | Expected |
|---|---|
| 1. **Choose a person** in the scam card | Android's contact picker; the card shows the name and number |
| 2. With the Shield on, install AnyDesk, start it, then open a bank or UPI app within 30 minutes | Alert "Stop: someone may be watching your screen" with **Call <name>** |
| 3. Repeat at once | No second alert for 10 minutes |
| 4. Android 15+: start screen recording, open Secure Vault | Red banner "Your screen is being recorded or shared" |

### F35. Quick Settings tile and widget

| Step | Expected |
|---|---|
| 1. Add the **Shield** tile, tap it | Phone Shield turns on (first time: the app opens for Android's VPN question); subtitle "N blocked today" |
| 2. Add the widget | Shield status and counts; **Scan QR** opens the scanner |

### F36. On-device AI

| Step | Expected |
|---|---|
| 1. Share the text `https://indiapost-delivery-fee.com/pay` to SecureVault (*Is this link safe?*) | Purple **On-device AI** pill, red bar: "Name looks like a scam site · 99%"; a reason "Our on-device AI says this site name looks like a scam site" |
| 2. Share `https://www.amazon.in/` | "Well-known site: the AI skips it"; *No known problems* |
| 3. Test my protection | "On-device AI spots a fake bank site" passes |
| 4. On a Pixel 9+ / Galaxy S25+ (Gemini Nano): repeat step 1 | An **AI explains** card; "The AI is reading it...", then the answer appears word by word; "AI can be wrong" and **Report answer** below it. On first use the phone may offer **Get the on-device AI** (a one-time download by Android) |
| 5. Tap **Report answer** | The answer is hidden: "Reported, thank you" |
| 6. Same on a phone without Gemini Nano (or the emulator) | No AI explains card at all; the score bar still shows |

`SiteAiTest` checks that the app scores site names exactly like the Python trainer (`ml/`). Gemini Nano
can't run on the emulator, so steps 4 and 5 need a real supported phone.

---

## Part 2: The senior developer way

The goal: **most bugs are caught by machines, in minutes, on every change.** People then spend their
time on what machines can't judge (does it feel right, does it work on a Xiaomi).

### 2.1 The test pyramid for this app

```
            ┌──────────────────────┐
            │ Manual + real phones │  few, slow: OEM matrix, exploratory, release checks
            ├──────────────────────┤
            │ Device smoke test    │  scripts/smoke-test.sh: real vault, real Android rules
            ├──────────────────────┤
            │ Instrumented tests   │  Compose UI tests with a fake policy layer (next step)
            ├──────────────────────┤
            │ Unit tests (JVM)     │  many, fast: the app's own logic, no device
            └──────────────────────┘
```

| Layer | What it checks here | Status |
|---|---|---|
| Unit | Storage-limit rules and check timing (`QuotaPolicy`), hostile package names (`PackageNames`), permission groups, packet building and checksums, DNS parsing and blocking, the binary block-list format, the TCP/UDP relay against real local sockets (including a UDP-flood starvation test), install-source classification (`AppOrigin`), risk score, root signs, the unknown-app rules (`UntrustedRules`: who gets paused, resumed, blocked), security-update age (`PatchAge`), the per-app firewall (`Firewall`: home-network address ranges, the three modes, DNS; and inside the relay: refused connections, blocked DNS and UDP, cutting open connections after a change), the network-activity summary (`NetActivity`: names for connections, direct addresses, pruning, the saved file, hostile host names) | **Done: 131 tests** in `app/src/test`, run for both flavors |
| Instrumented | Each screen shows the right state for a fake vault (paused app, blocked permission, no usage access) | Next step (needs the refactor below) |
| Device smoke | The vault really gets every Android rule; the personal side forwards requests; hostile input is refused; the scanner flags an adb install; the Shield connects, filters, catches 8.8.8.8, blocks IPv6 and (strict) port 853; the alarm locks a vault with a PIN; keyboards, notification readers, unknown sources and content protection are locked down; an app from an unknown source is paused while the Shield is off and runs again when it is on; the per-app firewall cuts a No-internet app off (web, direct IP and DNS), keeps the internet but not the local network for No home network, and goes back to Normal; the release manifest is right for each flavor; traps catch and quarantine the app that uses them; Auto-protect stops an app built like spy malware and only warns after Release; panic, fake contacts, report card, link check, Spy check and Phone Shield work | **Done**: `scripts/smoke-test.sh`, 125 checks (full) / 122 (Play; the 17 Safe Opener, self-test and UPI checks are new in v1.4), 7 more with the device check; all green on Android 16 (13 Dec 2026), and the phone restarted cleanly twice after Delete vault. **GitHub CI, 14 Dec 2026: all green on API 30, 33, 34, 35 and 36 (full) and 36 (Play)**: 101 / 107 / 106 / 108 / 108 / 122 checks (older versions skip what they don't have, such as network activity before Android 12) |
| Manual | Real setup flow, isolation on each OEM, reboot, battery saver | Checklist in Part 1 |

**Rule of thumb:** when you fix a bug, first write the test that fails because of it, and check that it fails
on the old code. Bugs found this way in this project: the backwards cross-profile flag (smoke test), the
storage thresholds (unit tests), a UDP flood starving DNS in the relay (`aUdpFloodDoesNotStarveDns`, proven
to fail on the old loop), the alarm alert vanishing when the vault locked, auto-deny leaving
permissions locked after it was turned off (both now smoke-tested or in F18/F19), and the device-check
dialog living inside a lazily drawn list row, so "Details" on the top card did nothing and scrolling could
cancel a running check (found by the smoke test's device-check section), and the device check hanging
forever while Android's keystore waited for Remote Key Provisioning (now stops after 45 seconds with
"try again in a few minutes"; seen in logcat as `Timed out waiting on service connection to rkpd`).

### 2.2 The next refactor: one seam for Android's policy calls

Today screens call `DevicePolicyManager` directly, so they can only be tested on a device with a real vault.
Put every policy call behind one interface:

```kotlin
interface VaultPolicy {
    fun isSuspended(pkg: String): Boolean
    fun setSuspended(pkgs: List<String>, on: Boolean): List<String>   // returns the ones that failed
    fun setPermissionDenied(pkg: String, perm: String, denied: Boolean)
    fun usedBytes(pkg: String): Long?
    // ...one method per thing the app asks Android to do
}
class AndroidVaultPolicy(ctx: Context) : VaultPolicy { /* the real calls */ }
class FakeVaultPolicy : VaultPolicy { /* in-memory maps, for tests */ }
```

Then `QuotaChecker`, the screens and `VaultApps` take a `VaultPolicy`. Unit tests and Compose UI tests use
the fake; only the smoke test touches the real thing. This is the single change that makes most of the app testable.

### 2.3 Automation (CI)

`.github/workflows/android-ci.yml` (included, **not run yet**: it needs the project in a GitHub repo) runs on every push:

1. Unit tests and lint → fail fast, in about 3 minutes.
2. Build debug + release APKs, upload the lint report and APKs.
3. Start emulators for **API 30, 33, 34, 35 and 36** and run `scripts/smoke-test.sh` (full build) on each,
   plus the Play build on API 36. Only API 36 has been run so far (locally).

A pull request can only be merged when all of it is green.

### 2.4 Device matrix (real phones before every release)

| Phone | Why it matters |
|---|---|
| Pixel, newest Android | Reference behaviour; Android betas break things here first |
| Samsung (One UI) | Secure Folder is also a work profile; Knox adds its own rules |
| Xiaomi / Redmi / POCO (HyperOS) | Often blocks or hides work profiles; aggressive battery killing |
| Oppo / Realme / OnePlus (ColorOS) | App cloning conflicts; battery killing |
| Vivo / iQOO | Same family of problems |
| One phone on Android 11 (API 30) | Our minSdk: oldest APIs, no Android 12+ setup screens |

For each phone run Part 1 F1–F20 once. Write results in a table (pass / fail / note) and keep it with the release.
Cloud device farms (Firebase Test Lab, BrowserStack) cover many models, but check that they allow work profiles.

### 2.5 Security test plan (think like the attacker)

| Threat | Test | Where |
|---|---|---|
| A personal app sends fake add requests | F14, plus the unit tests for `PackageNames` | smoke + unit |
| A vault app reads personal data | F3 on every OEM | manual |
| A vault app escapes the storage limit | Fill storage fast (`adb shell run-as` + `dd`) and measure how far it gets past the limit in 90 s; document the number | manual, per release |
| Debug code ships | Release is not debuggable; Play release has no `REQUEST_INSTALL_PACKAGES` | smoke |
| A vault app skips the DNS filter | DNS to 8.8.8.8, IPv6, DNS-over-TLS (strict), hard-coded DoH (strict list) | smoke + F15 |
| Root/ADB reads vault files | Break-in alarm (F18); note a root attacker can kill the app first | smoke + manual |
| Exported components abused | `aapt2 dump xmltree --file AndroidManifest.xml app-play-release.apk` and review every `exported=true` | per release |
| Lockdown leak | Shield off or crashed: vault apps must get no internet; repeat on each Android version | smoke + manual |

### 2.6 Definition of done for any change

- [ ] Unit test added or updated (or a written reason why not)
- [ ] `./gradlew testPlayDebugUnitTest testFullDebugUnitTest lintPlayRelease lintFullRelease` green
- [ ] `scripts/smoke-test.sh` and `FLAVOR=play scripts/smoke-test.sh` green on at least one emulator
- [ ] Manual check of the feature you touched (Part 1), on a real phone if it touches setup, isolation or limits
- [ ] README or this guide updated if behaviour changed

### 2.7 Release checklist

- [ ] Version code bumped; release built with the real signing key
- [ ] Full device matrix (2.4) done, results saved
- [ ] Release APK checks pass (smoke test "Release build" section)
- [ ] Play Console: internal test track first, then the pre-launch report, then a staged rollout (5% → 20% → 100%)
- [ ] Watch Android vitals (crashes, ANRs) in Play Console; it works without a crash SDK
- [ ] Play declarations filed: VpnService, `QUERY_ALL_PACKAGES` (device security), Data safety, privacy policy

### 2.8 Writing a good bug report

Title · phone model and Android version · real or adb vault · steps · expected · actual ·
screenshot (turn off *Block screenshots*) · `adb logcat -d > log.txt` · `adb shell dumpsys device_policy > dpm.txt`.
