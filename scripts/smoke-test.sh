#!/usr/bin/env bash
# Secure Vault smoke test. Creates a vault with adb (no setup screens), then checks on the device:
# the vault rules, hostile input, the unknown-app scanner, Vault Shield (VPN + encrypted DNS + block
# lists), Test my protection, Safe Opener, the UPI guard and the break-in alarm. Run on a TEST emulator or test phone, never on your main phone:
# it installs a test app, sets a vault PIN and trips the alarm.
#
#   scripts/smoke-test.sh                 # tests the "full" build (the sideload version)
#   FLAVOR=play scripts/smoke-test.sh     # tests the Google Play build
#   scripts/smoke-test.sh --keep          # keep the vault afterwards (to test the UI by hand)
#   VERIFIER=1 VERIFIER_LOG=server.log scripts/smoke-test.sh   # also test the device check (needs a build
#                                         # with -PverifierUrl/-PverifierPublicKey and a running server)
#
# Build first:  ./gradlew assembleFullDebug assemblePlayDebug
#   (the other flavor is the test app that runs inside the vault: its traffic is what the Shield filters)
# Optional:     ./gradlew assembleFullRelease assemblePlayRelease   (checks the release manifest)
#
# Needs: adb (on PATH or in ~/Library/Android/sdk), python3, one device with internet.
# Exit code 0 = all checks passed.
set -u
cd "$(dirname "$0")/.."

ADB="$(command -v adb || echo "$HOME/Library/Android/sdk/platform-tools/adb")"
SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
FLAVOR="${FLAVOR:-full}"
case "$FLAVOR" in
  full) PKG=com.securevault.app.full; CLIENT=com.securevault.app;      OTHER=play ;;
  play) PKG=com.securevault.app;      CLIENT=com.securevault.app.full; OTHER=full ;;
  *) echo "FLAVOR must be full or play"; exit 2 ;;
esac
cap() { printf '%s%s' "$(printf '%s' "${1:0:1}" | tr '[:lower:]' '[:upper:]')" "${1:1}"; } # bash 3.2 has no ${x^}
APK=app/build/outputs/apk/$FLAVOR/debug/app-$FLAVOR-debug.apk
CLIENT_APK=app/build/outputs/apk/$OTHER/debug/app-$OTHER-debug.apk
RELEASE_APK=app/build/outputs/apk/$FLAVOR/release/app-$FLAVOR-release-unsigned.apk
TEST_PIN=472918 # throwaway; must pass the vault's MEDIUM rule (no 1234-style sequences)
KEEP=0; [ "${1:-}" = "--keep" ] && KEEP=1
PASS=0; FAIL=0; VAULT=""; CLIENT_WAS_THERE=1
TMP="$(mktemp -d)"

ok()   { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; diag "$1"; }
# With SV_DIAG_DIR set (CI does), each failure saves what Android reported at that moment, so a failure
# on an Android version we can't run here can be fixed from real output instead of guesses.
diag() {
  [ -n "${SV_DIAG_DIR:-}" ] || return 0
  local d="$SV_DIAG_DIR/$(printf '%02d' "$FAIL")-$(printf '%s' "$1" | tr -c '[:alnum:]' '_' | cut -c1-60)"
  mkdir -p "$d"
  sh_ dumpsys device_policy > "$d/device_policy.txt"
  sh_ dumpsys connectivity > "$d/connectivity.txt"
  sh_ dumpsys package "$CLIENT" > "$d/package-client.txt"
  sh_ logcat -d -t 600 > "$d/logcat.txt"
  # The tail above is often all uiautomator noise; keep the lines that explain a failure.
  sh_ logcat -d | grep -E "ActivityTaskManager: START|AndroidRuntime: (FATAL|Process|Caused|	at com\.securevault)|ActivityManager: (Killing|Force stopping|Process .* has died)|SafeOpen|SafeRender|UpiCheck|SelfTest" \
    | tail -150 > "$d/important.txt"
  sh_ uiautomator dump /sdcard/sv-ui.xml >/dev/null; "$ADB" exec-out cat /sdcard/sv-ui.xml > "$d/screen.xml" 2>/dev/null
  sh_ dumpsys window windows | grep -E "Window #|mCurrentFocus|mFrame=|mInsetsSourceProvider|navigationBars" > "$d/windows.txt"
}
check(){ if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1" "${3:-}"; fi; }
# stdin from /dev/null: a device command that reads input (by a quoting slip) ends at once instead of
# waiting forever and running the job into its time limit.
sh_()  { "$ADB" shell "$@" </dev/null 2>/dev/null | tr -d '\r'; }
wait_for() { # wait_for <seconds> <command>
  local t=0; while [ $t -lt "$1" ]; do eval "$2" >/dev/null 2>&1 && return 0; sleep 2; t=$((t+2)); done; return 1; }
# Exit code of a command run on the device (sh_ alone only sees tr's exit code).
rc() { sh_ "$* >/dev/null 2>&1; echo rc=\$?" | sed -n 's/^rc=//p' | tail -1; }
user_state() { sh_ dumpsys user | awk -v u="UserInfo{$VAULT:" 'index($0,u){f=1} f&&/State:/{print $2; exit}'; }
restrictions() { sh_ dumpsys user | awk -v u="UserInfo{$VAULT:" 'index($0,u){f=1} f&&/Effective restrictions:/{r=1;next} r&&/^ *no_/{print $1} r&&!/^ *no_/{if(r)exit}'; }
# A VPN's line lists the apps it covers ("Uids: <{1000000-1099999}>" = all of user 10): the same on
# Android 11-16. (Owner names like "VPN:<package>" only appear from Android 15.)
# The vault's own Shield (both copies have the same package name, so look at whose apps the VPN covers).
vault_vpn() { sh_ dumpsys connectivity | grep NetworkAgentInfo | grep -qF "Uids: <{${VAULT}00000-${VAULT}99999}>"; }
# Phone Shield: our VPN for the personal side covers user 0 and is owned by our app's personal copy.
personal_vpn() {
  local uid; uid="$(sh_ pm list packages -U --user 0 "$PKG" | grep "package:$PKG " | grep -oE 'uid:[0-9]+' | cut -d: -f2)"
  sh_ dumpsys connectivity | grep NetworkAgentInfo | grep -F "Uids: <{0-99999}>" \
    | grep -qE "OwnerUid: ${uid:-none}([^0-9]|\$)|VPN:${PKG}([^.[:alnum:]_]|\$)"
}
# tcp <host> <port> <seconds> [-6]: prints 0 if the test app in the vault can open a TCP connection,
# else 1. Android 11-14's nc has no -z, so it connects with stdin closed: a refused or blocked
# connection fails within <seconds>; an open one stays up until timeout stops it (exit 124).
tcp() { sh_ "$R sh /data/local/tmp/sv-tcp.sh $1 $2 $3 ${4:-}" | grep -q '^open' && echo 0 || echo 1; }
vault_home() { sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3; }
release_from_home() { vault_home; tap_text "It was a mistake: release" exact; }
notified() { sh_ dumpsys notification --noredact | grep -qF "$1"; }
# paused_in_vault <pkg>: is the app paused (suspended) for the vault user?
paused_in_vault() { sh_ dumpsys package "$1" | grep -E "^ *User $VAULT:" | grep -q "suspended=true"; }
# policy_value <key>: the value Android 14+'s policy engine settled on for a policy (some policies, like
# keyboards, only show up there, not in the old per-admin lines).
policy_value() { printf '%s\n' "$DPM" | awk -v k="DefaultPolicyKey $1" 'index($0,k){f=1} f&&/Resolved Policy/{getline; print; exit}'; }

# find_text "<text>" [exact]: scrolls down (up to 40 times; the vault screen is long) until an element whose text contains it
# (any case) is on screen, and prints its centre. With "exact", the text must match exactly: use it
# for buttons and rows whose words also appear in longer text ("Device check" is also in "This
# phone failed the device check"). tap_text taps it.
find_text() {
  local i xy h
  h="$(sh_ wm size | grep -oE '[0-9]+$' | tail -1)"; h="${h:-2400}"
  for i in $(seq 0 40); do
    sh_ uiautomator dump /sdcard/sv-ui.xml >/dev/null
    "$ADB" exec-out cat /sdcard/sv-ui.xml > "$TMP/ui.xml" 2>/dev/null
    xy="$(python3 -I - "$1" "$TMP/ui.xml" "${2:-}" <<'PY'
import html, re, sys
want, xml, exact = sys.argv[1], open(sys.argv[2], encoding="utf-8", errors="replace").read(), sys.argv[3] == "exact"
# Android writes text='...' (single quotes) when the text itself has double quotes in it.
for n in re.findall(r"<node (?:[^>\"']|\"[^\"]*\"|'[^']*')*>", xml):
    t = re.search(r""" text=(?:\"([^\"]*)\"|'([^']*)')""", n)
    b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', n)
    text = html.unescape(t.group(1) if t and t.group(1) is not None else (t.group(2) if t else ""))
    if t and b and (text == want if exact else want.lower() in text.lower()):
        x1, y1, x2, y2 = map(int, b.groups())
        print((x1 + x2) // 2, (y1 + y2) // 2)
        break
PY
)"
    if [ -n "$xy" ]; then echo "$xy"; return 0; fi
    # A slow phone shows "<app> isn't responding": wait for it instead of failing the rest of the run.
    if grep -qE "isn(&apos;|')t responding" "$TMP/ui.xml"; then
      w="$(python3 -I -c 'import re,sys;m=re.search(r"text=\"Wait\"[^>]*bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]",open(sys.argv[1]).read());print((int(m[1])+int(m[3]))//2,(int(m[2])+int(m[4]))//2) if m else None' "$TMP/ui.xml")"
      [ -n "$w" ] && [ "$w" != None ] && { echo "  (tapped Wait on a not-responding dialog)" >&2; sh_ input tap $w; sleep 5; continue; }
    fi
    # Slow swipes: on a busy phone a fast one can arrive as a tap and open whatever is under it.
    sh_ input swipe 300 $((h * 3 / 4)) 300 $((h * 3 / 10)) 900; sleep 1
  done
  return 1
}
tap_text() { local xy; xy="$(find_text "$1" "${2:-}")" || return 1; sh_ input tap $xy; }
# on_screen "<text>": is it on screen right now? (no scrolling: swipes would close an open dialog)
on_screen() { sh_ uiautomator dump /sdcard/sv-ui.xml >/dev/null; "$ADB" exec-out cat /sdcard/sv-ui.xml 2>/dev/null | grep -qF "$1"; }

# grant_rules <user>: how many per-app permission rules Android's policy engine holds for that user.
grant_rules() {
  sh_ dumpsys device_policy | awk -v u="    User $1:" '
    $0 == u { on = 1; next }
    on && (/^    User [0-9]+:/ || /^  Global Policies/) { on = 0 }
    on && /PackagePermissionPolicyKey/ { n++ }
    END { print n + 0 }'
}
# Android removes a deleted profile's policies ~25 s later; a reboot before that can leave rules behind
# that crash every later boot ("No PermissionController package ... for user N"). Wait for it.
wait_policies_gone() { local i; for i in $(seq 1 30); do sh_ dumpsys device_policy | grep -q "^    User $1:" || return 0; sleep 3; done; return 1; }

cleanup() {
  if [ $KEEP -eq 0 ]; then
    if [ -n "$VAULT" ]; then
      echo "Cleaning up: removing test vault (user $VAULT)"; sh_ pm remove-user "$VAULT" >/dev/null
      wait_policies_gone "$VAULT" || echo "  warning: Android still holds policies for user $VAULT; don't reboot the device for a minute"
    fi
    [ $CLIENT_WAS_THERE -eq 0 ] && sh_ pm uninstall "$CLIENT" >/dev/null
  fi
  sh_ rm -f /data/local/tmp/sv-http.sh /data/local/tmp/sv-dns.sh /data/local/tmp/sv-tcp.sh /sdcard/sv-ui.xml >/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "== Device"
# With more than one device connected, pick one with ANDROID_SERIAL=<serial> (adb reads it too).
if [ -n "${ANDROID_SERIAL:-}" ]; then
  "$ADB" devices | grep -q "^$ANDROID_SERIAL[[:space:]]*device$" || { echo "Device $ANDROID_SERIAL is not connected."; exit 2; }
else
  [ "$("$ADB" devices | grep -c 'device$')" -eq 1 ] || { echo "Connect exactly one device, or set ANDROID_SERIAL."; exit 2; }
fi
wait_for 300 '[ "$(sh_ getprop sys.boot_completed)" = 1 ] && sh_ service check package | grep -q found' \
  || { echo "Device did not finish booting."; exit 2; }
echo "  Android $(sh_ getprop ro.build.version.release) (API $(sh_ getprop ro.build.version.sdk)), $(sh_ getprop ro.product.manufacturer) $(sh_ getprop ro.product.model), flavor $FLAVOR"
# For minutes after a boot, Google's own apps start up. On a small emulator that starves everything
# else (Android kills the launcher, apps stop answering) and the screen checks fail for no reason.
CORES="$(sh_ grep -c ^processor /proc/cpuinfo)"; CORES="${CORES:-1}"
[ "$CORES" -lt 2 ] && echo "  NOTE: this emulator has 1 CPU core and may be too slow; start it with: emulator -avd <name> -cores 4"
# Calm = up for 2+ minutes (the load average lags behind) and 1-minute load under 1.5 per core.
calm() { sh_ cat /proc/loadavg /proc/uptime | awk -v c="$CORES" 'NR==1{load=$1} NR==2{up=$1}
  END { l = c * 1.5; if (l < 3) l = 3; exit !(load < l && up >= 120) }'; }
if [ "$(sh_ getprop ro.kernel.qemu)$(sh_ getprop ro.boot.qemu)" != "" ]; then
  # On an emulator, Google's apps update themselves and Android then compiles them (dex2oat): minutes
  # of 100% CPU that froze even Android itself in our runs (every app "not responding"). Finish any
  # waiting compile first; Android keeps the result, so this is quick after the first time.
  echo "  emulator: compiling waiting apps first (can take minutes the first time)"
  sh_ cmd package bg-dexopt-job >/dev/null 2>&1
fi
if ! calm; then
  echo "  waiting for the phone to settle after boot (load $(sh_ cat /proc/loadavg | cut -d' ' -f1) on $CORES cores)"
  wait_for 600 calm || echo "  still busy after 10 minutes; screen checks may fail"
fi
sh_ input keyevent KEYCODE_WAKEUP >/dev/null; sh_ wm dismiss-keyguard >/dev/null
sh_ settings put system screen_off_timeout 1800000 >/dev/null

echo "== Install"
[ -f "$APK" ] || { echo "Build first: ./gradlew assemble$(cap "$FLAVOR")Debug"; exit 2; }
check "debug APK installs" "'$ADB' install -r '$APK' | grep -q Success"
check "app data folder exists (catches installs during boot)" "sh_ run-as $PKG ls | grep -q cache"

echo "== Create vault with adb"
if [ -n "$(sh_ pm list users | grep -i 'Vault')" ]; then
  echo "  A user named Vault already exists. Remove it first: adb shell pm remove-user <id>"; exit 2
fi
VAULT="$(sh_ pm create-user --profileOf 0 --managed Vault | grep -oE '[0-9]+$')"
[ -n "$VAULT" ] && ok "work profile created (user $VAULT)" || { bad "work profile created"; exit 1; }
check "app installed in vault" "sh_ pm install-existing --user $VAULT $PKG | grep -q installed"
check "app is Profile Owner" "sh_ dpm set-profile-owner --user $VAULT $PKG/com.securevault.app.vault.VaultAdminReceiver | grep -q Success"
check "vault user starts" "sh_ am start-user -w $VAULT | grep -q Success"
# A new vault starts its own copies of Google's apps. On an emulator that can push the load past 40 and
# make Android restart its UI, so screen taps go nowhere. Wait for that wave to pass.
if ! calm; then
  echo "  waiting for the new vault's apps to start (load $(sh_ cat /proc/loadavg | cut -d' ' -f1))"
  wait_for 420 calm || echo "  still busy; screen checks may fail"
fi

echo "== Open vault (runs the app's own setup step)"
sh_ am start --user "$VAULT" -n "$PKG/com.securevault.app.MainActivity" >/dev/null
wait_for 60 "sh_ cmd package resolve-activity --user 0 -a $PKG.action.ADD_TO_VAULT -c android.intent.category.DEFAULT | grep -q ForwardIntentToManagedProfile"
RESTR="$(restrictions)"
for r in no_cross_profile_copy_paste no_sharing_into_profile no_unified_password no_bluetooth_sharing no_config_credentials \
         no_install_unknown_sources; do
  check "restriction $r" "printf '%s' \"\$RESTR\" | grep -qx $r" "effective: $(echo $RESTR)"
done
DPM="$(sh_ dumpsys device_policy)"
SDK_INT="$(sh_ getprop ro.build.version.sdk)"
if [ "${SDK_INT:-0}" -ge 31 ]; then
  check "vault PIN must be MEDIUM or stronger" "printf '%s' \"\$DPM\" | grep -q 'mPasswordComplexity=196608'"
else # Android 11: the old quality rule (NUMERIC_COMPLEX, 0x30000)
  check "vault PIN must be MEDIUM or stronger" "printf '%s' \"\$DPM\" | grep -q 'passwordQuality=0x30000'"
fi
check "no accessibility services allowed" "printf '%s' \"\$DPM\" | grep -q 'permittedAccessibilityServices=\[\]'"
if [ "${SDK_INT:-0}" -eq 34 ]; then
  echo "  note: Android 14 doesn't show the keyboard rule in dumpsys (it moved to a store dumpsys doesn't print); not checked"
elif [ "${SDK_INT:-0}" -ge 35 ]; then
  check "only the phone's own keyboards allowed" "policy_value permittedInputMethods | grep -qF '{ [] }'" "policy: $(policy_value permittedInputMethods)"
else
  check "only the phone's own keyboards allowed" "printf '%s' \"\$DPM\" | grep -q 'permittedInputMethods=\[\]'"
fi
if [ "${SDK_INT:-0}" -ge 35 ]; then
  check "content protection on (warns about deceptive apps)" "policy_value contentProtection | grep -q 'mValue= 2'" "policy: $(policy_value contentProtection)"
fi
check "downloaded notification readers can't see vault notifications" \
  "printf '%s' \"\$DPM\" | grep -q 'permittedNotificationListeners=\[\]'"
# Android 15+ policy engine: "screenCaptureDisabled"; older per-admin lines: "disableScreenCapture=true".
check "screenshots blocked" "printf '%s' \"\$DPM\" | grep -qE 'screenCaptureDisabled|disableScreenCapture=true|Screen capture disallowed users: \[([0-9]+, )*$VAULT[],]'"
check "no Bluetooth contact sharing" "printf '%s' \"\$DPM\" | grep -q 'disableBluetoothContactSharing=true'"
check "no apps may talk across profiles" "printf '%s' \"\$DPM\" | grep -q 'mCrossProfilePackages=\[\]'"
check "add-to-vault screen enabled only in vault" \
  "sh_ cmd package resolve-activity --user $VAULT -a $PKG.action.ADD_TO_VAULT -c android.intent.category.DEFAULT | grep -q AddToVaultActivity"
check "personal side forwards add requests into the vault" \
  "sh_ cmd package resolve-activity --user 0 -a $PKG.action.ADD_TO_VAULT -c android.intent.category.DEFAULT | grep -q ForwardIntentToManagedProfile"

echo "== Hostile input"
# Positive control first: a valid name must open the confirm dialog, or the next check proves nothing.
sh_ am start --user 0 -a "$PKG.action.ADD_TO_VAULT" --es com.securevault.app.extra.PKG com.android.settings >/dev/null
check "valid request opens the confirm dialog in the vault" \
  "wait_for 20 \"sh_ dumpsys activity activities | grep -E '(top|m)?ResumedActivity' | grep -qE 'u$VAULT $PKG/(com\\.securevault\\.app)?\\.vault\\.AddToVaultActivity'\""
add_dialog_gone() { ! sh_ dumpsys activity activities | grep -E '(top|m)?ResumedActivity' | grep -q AddToVaultActivity; }
# Wait for the first dialog to really close, or a slow phone makes the next check see it.
sh_ input keyevent KEYCODE_BACK >/dev/null; wait_for 15 add_dialog_gone
sh_ am start --user 0 -a "$PKG.action.ADD_TO_VAULT" --es com.securevault.app.extra.PKG "com.app/../../data" >/dev/null
sleep 2
check "bad package name is refused (dialog closes at once)" "wait_for 8 add_dialog_gone"

echo "== Unknown-app scanner (personal side)"
if [ ! -f "$CLIENT_APK" ]; then
  echo "  (skipped, and so is Vault Shield: build ./gradlew assemble$(cap "$OTHER")Debug, the test app)"
else
  sh_ pm list packages "$CLIENT" | grep -qx "package:$CLIENT" || CLIENT_WAS_THERE=0
  # Installed with adb, so to the scanner it is an app from outside an app store.
  # --user 0: without it adb installs for every user, the vault included, and the card then says
  # "It's in your vault now" instead of offering "Move to vault".
  check "test app installs on the personal side (with adb)" "'$ADB' install -r --user 0 '$CLIENT_APK' | grep -q Success"
  sh_ am start --user 0 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 5
  if [ "${SDK_INT:-0}" -ge 34 ]; then
    check "it is flagged as installed from a computer" "find_text 'Installed from a computer (ADB)'"
  else # Android 13 and older record no initiator for adb installs, so the app can't name the source
    check "it is flagged as from an unknown source" "find_text 'say where it came from'"
  fi
  check "with a Move to vault button" "find_text 'Move to vault' exact"
  sh_ input keyevent KEYCODE_HOME >/dev/null

  echo "== Vault Shield"
  check "test app added to the vault" "sh_ pm install-existing --user $VAULT $CLIENT | grep -q installed"
  # It came from adb, so in the vault it is an app from an unknown source: paused while the Shield is off.
  sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null
  check "app from an unknown source is paused while the Shield is off" "wait_for 30 'paused_in_vault $CLIENT'"
  check "the vault says why" "find_text 'Paused until Vault Shield is on'"
  cat > "$TMP/sv-http.sh" <<'EOF'
(printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'; sleep 6) | nc -w 8 example.com 80 | head -1
EOF
  cat > "$TMP/sv-dns.sh" <<'EOF'
# usage: sh sv-dns.sh <server> <name>: asks <server> directly (skipping Android's resolver) for the
# A record of <name> and prints the answer as hex. A blocked name ends in 00 00 00 00 (0.0.0.0).
cd cache 2>/dev/null
q=""
for l in $(echo "$2" | tr '.' ' '); do q="$q$(printf '\\%03o' ${#l})$l"; done
printf "\022\064\001\000\000\001\000\000\000\000\000\000$q\000\000\001\000\001" > q.bin
timeout 5 nc -u "$1" 53 < q.bin > a.bin
od -An -tx1 a.bin | tr -s ' \n' ' '
EOF
  cat > "$TMP/sv-tcp.sh" <<'EOF'
timeout $(($3 + 3)) nc $4 -w "$3" "$1" "$2" </dev/null >/dev/null 2>&1
r=$?
if [ $r = 0 ] || [ $r = 124 ] || [ $r = 143 ]; then echo open; else echo closed; fi
EOF
  "$ADB" push "$TMP/sv-http.sh" "$TMP/sv-dns.sh" "$TMP/sv-tcp.sh" /data/local/tmp/ >/dev/null 2>&1
  sh_ logcat -c >/dev/null
  sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --ez com.securevault.app.extra.OPEN_SHIELD true >/dev/null
  sleep 5
  if tap_text "Off. Vault apps use the internet directly." && sleep 2 && tap_text "Agree and turn on"; then
    ok "Shield turned on in the app (after its disclosure)"
  else
    bad "Shield turned on in the app (after its disclosure)" "could not find the switch or the dialog"
  fi
  check "VPN connects" "wait_for 60 vault_vpn"
  # Auto-protect checks the vault's apps as soon as the Shield starts. The test app is this app from an
  # unknown source with a device-admin part: built like spy and banking malware, so it is stopped at once.
  check "auto-protect: an unknown app built like spy malware is quarantined when the Shield starts" \
    "wait_for 90 \"sh_ logcat -d -s AutoProtect | grep -q 'Quarantined $CLIENT'\""
  if release_from_home; then ok "auto-protect: released (from then on it only warns about this app)"
  else bad "auto-protect: released (from then on it only warns about this app)"; fi
  sh_ input keyevent KEYCODE_HOME >/dev/null
  check "the paused app runs again once the Shield is on" "wait_for 30 '! paused_in_vault $CLIENT'"
  check "always-on VPN set for the vault" "[ \"\$(sh_ settings --user $VAULT get secure always_on_vpn_app)\" = $PKG ]"
  check "lockdown on: vault apps get no internet without the Shield" \
    "[ \"\$(sh_ settings --user $VAULT get secure always_on_vpn_lockdown)\" = 1 ]"
  RESTR="$(restrictions)"
  check "the VPN can't be turned off in the vault's settings" "printf '%s' \"\$RESTR\" | grep -qx no_config_vpn"
  if [ "$FLAVOR" = full ]; then
    check "block lists downloaded and loaded" "wait_for 240 \"sh_ logcat -d -s VaultShield | grep -q 'Loaded [1-9]'\""
  fi
  # Android 15+ cuts the network of apps in the background, so the test app must be on screen.
  sh_ am start --user "$VAULT" -n "$CLIENT/com.securevault.app.MainActivity" >/dev/null; sleep 4
  R="run-as $CLIENT --user $VAULT"
  check "web traffic flows through the Shield" "wait_for 20 \"sh_ '$R sh /data/local/tmp/sv-http.sh' | grep -q 'HTTP/1'\""
  check "normal sites resolve" "sh_ '$R ping -c1 -W3 example.org' | grep -q 'PING example.org ([0-9]'"
  check "asking 8.8.8.8 directly still gets a real answer" \
    "sh_ '$R sh /data/local/tmp/sv-dns.sh 8.8.8.8 example.org' | grep -E '[0-9a-f]' | grep -qvE '00 00 00 00 ?\$'"
  if [ "$FLAVOR" = full ]; then
    check "ad domains are blocked" \
      "sh_ '$R ping -c1 -W2 googleads.g.doubleclick.net' | grep -qE '\\((0\\.0\\.0\\.0|127\\.0\\.0\\.1)\\)|unknown host'"
    check "apps can't skip the filter by asking 8.8.8.8" \
      "sh_ '$R sh /data/local/tmp/sv-dns.sh 8.8.8.8 googleads.g.doubleclick.net' | grep -qE '00 00 00 00 ?\$'"
  fi
  check "IPv6 can't go around the Shield" "[ \"\$(tcp 2606:4700:4700::1111 443 3 -6)\" != 0 ]"
  check "strict mode off (default): DNS-over-TLS still works for apps that need it" "[ \"\$(tcp 1.1.1.1 853 5)\" = 0 ]"
  # Strict mode, turned on with the app's own switch.
  sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --ez com.securevault.app.extra.OPEN_SHIELD true >/dev/null
  sleep 4
  if tap_text "Also blocks other encrypted-DNS services"; then ok "strict mode turned on in the app"; else bad "strict mode turned on in the app"; fi
  sleep 3
  sh_ am start --user "$VAULT" -n "$CLIENT/com.securevault.app.MainActivity" >/dev/null; sleep 3
  check "strict mode: DNS-over-TLS (port 853) is blocked, so apps can't skip the filter" "[ \"\$(tcp 1.1.1.1 853 5)\" != 0 ]"
  check "strict mode: normal web traffic still flows" "sh_ '$R sh /data/local/tmp/sv-http.sh' | grep -q 'HTTP/1'"

  # Per-app firewall, chosen on the test app's page in the vault.
  # 10.0.2.2 is the computer running the emulator (a private, "home network" address); adb listens on 5037 there.
  LAN_RC="$(tcp 10.0.2.2 5037 3)"
  firewall() { # firewall "<choice on the app page>"
    sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --es com.securevault.app.extra.OPEN_PKG "$CLIENT" >/dev/null
    sleep 3; tap_text "$1" exact && sleep 2 && sh_ am start --user "$VAULT" -n "$CLIENT/com.securevault.app.MainActivity" >/dev/null && sleep 3
  }
  if firewall "No internet"; then ok "firewall: test app set to No internet on its page"; else bad "firewall: test app set to No internet on its page"; fi
  check "firewall: that app gets no web traffic" "! sh_ '$R sh /data/local/tmp/sv-http.sh' | grep -q 'HTTP/1'"
  check "firewall: nor DNS-free connections (1.1.1.1:443)" "[ \"\$(tcp 1.1.1.1 443 3)\" != 0 ]"
  check "firewall: the Shield logged the block" "sh_ logcat -d -s AppFirewall | grep -q 'Blocked uid'"
  if firewall "No home network"; then ok "firewall: test app set to No home network"; else bad "firewall: test app set to No home network"; fi
  check "firewall (no home network): the internet still works" "wait_for 10 \"sh_ '$R sh /data/local/tmp/sv-http.sh' | grep -q 'HTTP/1'\""
  if [ "$LAN_RC" = 0 ]; then
    check "firewall (no home network): the computer on the local network is unreachable" "[ \"\$(tcp 10.0.2.2 5037 3)\" != 0 ]"
  else
    echo "  (skipped the local-network check: 10.0.2.2:5037 was not reachable even without a rule)"
  fi
  if firewall "Normal"; then ok "firewall: back to Normal"; else bad "firewall: back to Normal"; fi
  check "firewall (normal): local network reachable again" "[ \"$LAN_RC\" != 0 ] || [ \"\$(tcp 10.0.2.2 5037 3)\" = 0 ]"
  # Open question U2 in the research report: which app does Android name for a DNS question?
  DNS_OWNERS="$(sh_ logcat -d -s AppFirewall | grep -o 'DNS question owner: uid -*[0-9]*' | sort -u | sed 's/.*uid //' | tr '\n' ' ')"
  echo "  note: Android named these UIDs as owners of DNS questions: ${DNS_OWNERS:-none seen} (test app in the vault: uid $(sh_ pm list packages -U --user "$VAULT" "$CLIENT" | grep "package:$CLIENT " | grep -oE 'uid:[0-9]+' | cut -d: -f2))"

  # "Record network activity": Android's network logging for the vault (Android 12+).
  if [ "${SDK_INT:-0}" -ge 31 ]; then
    sh_ logcat -c >/dev/null
    sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
    if tap_text "Record network activity" exact && sleep 2 && tap_text "Turn on" exact; then
      ok "network activity: turned on in the app (after its explanation)"
    else
      bad "network activity: turned on in the app (after its explanation)"
    fi
    check "network activity: Android turned logging on" "wait_for 10 \"sh_ logcat -d -s NetActivity | grep -q 'Network logging on'\""
    sh_ "$R sh /data/local/tmp/sv-http.sh" >/dev/null 2>&1  # a DNS lookup and a connection for the log
    sleep 2
    # Android sends a batch every ~90 minutes; adb can ask for it now.
    sh_ dpm force-network-logs >/dev/null 2>&1
    check "network activity: the batch arrives and is saved" "wait_for 30 \"sh_ logcat -d -s NetActivity | grep -q 'Saved [1-9][0-9]* network records'\""
    sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --es com.securevault.app.extra.OPEN_PKG "$CLIENT" >/dev/null; sleep 3
    check "network activity: the test app's page lists example.com" "find_text 'example.com' exact"
    sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
    if tap_text "Record network activity" exact; then ok "network activity: turned off"; else bad "network activity: turned off"; fi
    sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --es com.securevault.app.extra.OPEN_PKG "$CLIENT" >/dev/null; sleep 3
    check "network activity: turning it off deletes what was recorded" "find_text 'on the vault screen to see which servers'"
  fi

  echo "== Traps, Auto-protect, panic, fake contacts"
  app_page() { sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" --es com.securevault.app.extra.OPEN_PKG "$CLIENT" >/dev/null; sleep 3; }
  web_ok() { sh_ "$R sh /data/local/tmp/sv-http.sh" | grep -q 'HTTP/1'; }
  sh_ logcat -c >/dev/null
  FAIL_BEFORE_TRAPS=$FAIL
  vault_home
  if tap_text "Set traps" exact; then ok "traps: set from the vault screen"; else bad "traps: set from the vault screen"; fi
  check "traps: photo, note and contact planted" "wait_for 30 \"sh_ logcat -d -s TrapStore | grep -q 'Planted 3 trap'\""
  check "traps: the photo is in the vault's own Pictures, not the personal side" \
    "sh_ 'content query --user $VAULT --uri content://media/external/images/media --projection _display_name:relative_path' | grep Screenshot_ | grep -q 'relative_path=Pictures/Screenshots'"
  # The test app "uses" stolen trap data: it looks up a trap link.
  sh_ am start --user "$VAULT" -n "$CLIENT/com.securevault.app.MainActivity" >/dev/null; sleep 3
  sh_ "$R ping -c1 -W2 support-smoketest.vault-backup.internal" >/dev/null 2>&1
  check "traps: the Shield names the app that used the trap" "wait_for 60 \"sh_ logcat -d -s TrapAlarm | grep -q 'Trap used by $CLIENT'\""
  check "traps: that app is quarantined (paused)" "wait_for 10 'paused_in_vault $CLIENT'"
  check "traps: and cut off" "! web_ok"
  check "traps: the user is alerted" "notified 'touched your trap data'"
  if [ "$FAIL" -gt "${FAIL_BEFORE_TRAPS:-0}" ]; then
    echo "  details: $(sh_ logcat -d -s TrapStore TrapAlarm Quarantine AppFirewall AutoProtect | grep -E 'Trap|Contained|Watch|Planted|failed|Quarantined' | tail -8 | tr '\n' '|')"
  fi
  if release_from_home; then ok "quarantine: released from the vault screen"; else bad "quarantine: released from the vault screen"; fi
  check "quarantine: released app runs and has internet again" "wait_for 15 '! paused_in_vault $CLIENT' && sh_ am start --user $VAULT -n $CLIENT/com.securevault.app.MainActivity >/dev/null && sleep 3 && web_ok"

  # Auto-protect: a real domain from the malware and scam list the Shield downloaded.
  THREAT="$(curl -fsS --max-time 20 https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt 2>/dev/null | grep -v '^#' | grep -m1 '\.')"
  # (Not the "Loaded" log line: logcat was cleared above.)
  if [ -n "$THREAT" ] && wait_for 240 "sh_ run-as $PKG --user $VAULT ls -R files | grep -q hagezi-tif-mini.bin"; then
    sh_ am start --user "$VAULT" -n "$CLIENT/com.securevault.app.MainActivity" >/dev/null; sleep 3
    sh_ "$R ping -c1 -W2 $THREAT" >/dev/null 2>&1
    # The user released this app before, so Auto-protect warns instead of stopping it again.
    check "auto-protect: a released app that contacts a malware server gets a warning" \
      "wait_for 60 \"sh_ logcat -d -s AutoProtect | grep -q 'Warned about $CLIENT'\""
    check "auto-protect: the warning is shown" "notified 'Warning: '"
    check "auto-protect: it was not stopped again" "! paused_in_vault $CLIENT"
  else
    echo "  (skipped Auto-protect: no malware list on the device or no internet on this computer)"
  fi

  # Panic button (vault). The vault has no PIN of its own yet, so it must NOT lock (that would lock the phone).
  vault_home
  if tap_text "Panic: stop every vault app now" exact; then ok "panic: pressed"; else bad "panic: pressed"; fi
  check "panic: vault apps are paused" "wait_for 15 'paused_in_vault $CLIENT'"
  check "panic: the Shield blocks everything" "wait_for 10 \"sh_ logcat -d -s AppFirewall | grep -q PANIC\""
  check "panic: without a vault PIN the phone is not locked" "[ \"\$(user_state)\" = RUNNING_UNLOCKED ]"
  vault_home
  if tap_text "Turn off panic mode" exact; then ok "panic: turned off"; else bad "panic: turned off"; fi
  check "panic: apps run again" "wait_for 15 '! paused_in_vault $CLIENT'"

  # Fake contacts: only in the vault's address book.
  vault_home
  if tap_text "Add 25 fake contacts" exact; then ok "fake contacts: added"; else bad "fake contacts: added"; fi
  # (No --where: adb would split its quotes. Columns come out in the order asked for.)
  fakes() { sh_ "content query --user $1 --uri content://com.android.contacts/raw_contacts --projection sourceid:deleted" | grep -c 'sourceid=securevault:fake, deleted=0'; }
  check "fake contacts: 25 in the vault" "wait_for 15 '[ \"\$(fakes $VAULT)\" = 25 ]'"
  check "fake contacts: none on the personal side" "[ \"\$(fakes 0)\" = 0 ]"
  check "fake contacts: every number is invalid (+91 0...)" \
    "! sh_ content query --user $VAULT --uri content://com.android.contacts/data/phones --projection data1 | grep 'data1=' | grep -v 'data1=+91 0'"

  app_page
  check "report card shown on the app page" "find_text 'Report card:'"

  # Test my protection (vault side, Vault Shield on): real checks, reported in the log line by line.
  sh_ logcat -c >/dev/null
  vault_home
  if tap_text "Test my protection" exact; then ok "self-test: starts from the vault screen"; else bad "self-test: starts from the vault screen"; fi
  check "self-test: finishes" "wait_for 120 \"sh_ logcat -d -s SelfTest | grep -q Finished\""
  for t in "Vault Shield is running" "A test scam site is blocked" "The file viewer is sealed off" "Stored files are encrypted" "On-device AI spots a fake bank site"; do
    check "self-test (vault): $t" "sh_ logcat -d -s SelfTest | grep -qF 'PASS $t'" "$(sh_ logcat -d -s SelfTest | grep -F "$t" | tail -1)"
  done
  on_screen "Done" && tap_text Done exact >/dev/null

  # Share menu: link check, and the vault side receives "open in vault".
  # One word only: adb splits extras at spaces.
  sh_ am start --user 0 -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "https://sbi-kyc-update.xyz/login" \
    -n "$PKG/com.securevault.app.ui.ShareCheckActivity" >/dev/null; sleep 3
  check "link check: a fake bank link is called dangerous" "find_text 'Dangerous'"
  check "link check: the on-device AI rates the site" "find_text 'Name looks like a scam site'"
  sh_ input keyevent KEYCODE_BACK >/dev/null
  check "open in vault: the personal side forwards it into the vault" \
    "sh_ cmd package resolve-activity --user 0 -a $PKG.action.OPEN_IN_VAULT -c android.intent.category.DEFAULT | grep -q ForwardIntentToManagedProfile"
  check "open in vault: only the vault copy handles it" \
    "sh_ cmd package resolve-activity --user $VAULT -a $PKG.action.OPEN_IN_VAULT -c android.intent.category.DEFAULT | grep -q OpenInVaultActivity"

  # Personal side: Spy check and Phone Shield (VPN consent given with appops: the system dialog can't be tapped by script).
  sh_ am start --user 0 -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
  check "spy check shown on the personal screen" "find_text 'Spy check' exact"
  sh_ cmd appops set --user 0 "$PKG" ACTIVATE_VPN allow >/dev/null
  phone_shield_off() { # opens its screen from the personal screen and flips the switch ("On · N blocked today")
    sh_ am start --user 0 -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
    tap_text "Phone Shield settings" exact && sleep 3 && { tap_text "On ·" || tap_text "Starting..." exact; }
  }
  if find_text "Phone Shield settings" exact >/dev/null; then
    echo "  (Phone Shield was still on from an earlier run: turning it off first)"; phone_shield_off >/dev/null; sleep 5
  fi
  # Open the screen again at the top: the search above scrolled to the bottom, past the button, and
  # find_text only scrolls down.
  sh_ am start --user 0 -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
  if ! tap_text "Turn on Phone Shield" exact; then bad "phone shield: button on the personal screen"
  elif ! { sleep 3; tap_text "Off. Apps on this phone"; }; then bad "phone shield: its switch" "$(sh_ uiautomator dump /sdcard/sv-ui.xml >/dev/null; "$ADB" exec-out cat /sdcard/sv-ui.xml | grep -oE 'text="[^"]+"' | head -12 | tr '\n' ' ')"
  elif ! { sleep 2; tap_text "Agree and turn on" exact; }; then bad "phone shield: its disclosure"
  else ok "phone shield: turned on (after its disclosure)"; fi
  check "phone shield: a second VPN runs, for the personal side" "wait_for 30 personal_vpn"
  check "phone shield: the vault's Shield is still on" "vault_vpn"
  if phone_shield_off; then
    check "phone shield: turned off again" "wait_for 20 '! personal_vpn'"
  else
    bad "phone shield: turned off again" "switch not found"
  fi
  sh_ input keyevent KEYCODE_BACK >/dev/null
  sh_ input keyevent KEYCODE_HOME >/dev/null
fi

echo "== Safe tools (personal side)"
# Two test files: a real one-page PDF, and an app (APK) named like a PDF, the classic WhatsApp trick.
python3 -I - "$TMP" <<'PY2'
import sys, zipfile, io
d = sys.argv[1]
text = b"BT /F1 24 Tf 40 100 Td (Electricity bill) Tj ET"
objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
out = bytearray(b"%PDF-1.4\n"); offs = []
for i, o in enumerate(objs, 1):
    offs.append(len(out)); out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
x = len(out)
out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
open(d + "/sv-bill.pdf", "wb").write(out)
z = io.BytesIO()
with zipfile.ZipFile(z, "w") as f:
    f.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00"); f.writestr("classes.dex", b"dex\n035\x00")
open(d + "/sv-invoice.pdf", "wb").write(z.getvalue())
PY2
# Handed over as content:// links, like a chat or mail app does. They come from the app's own file
# provider (debug build: run-as can write its cache); the media index is slow or blind to adb copies.
# (adb shell with the whole command as one string: exec-in drops the quotes and the copy waits forever.
# A time limit too, so one stuck copy can't hang the whole run.)
TIMEOUT="$(command -v timeout || command -v gtimeout || true)"
for f in sv-bill.pdf sv-invoice.pdf; do
  ${TIMEOUT:+$TIMEOUT 30} "$ADB" shell "run-as $PKG sh -c 'mkdir -p cache/clean && cat > cache/clean/$f'" < "$TMP/$f" \
    || echo "  (copying $f to the app timed out or failed)"
done
sv_file() { sh_ run-as "$PKG" ls cache/clean 2>/dev/null | grep -qx "$1" && echo "$1"; }
wait_for 15 '[ -n "$(sv_file sv-bill.pdf)" ] && [ -n "$(sv_file sv-invoice.pdf)" ]' # the copy can land a moment later
BILL="$(sv_file sv-bill.pdf)"; FAKE="$(sv_file sv-invoice.pdf)"
safe_open() {
  sh_ am start --user 0 -a android.intent.action.VIEW -t application/pdf \
    -d "content://$PKG.files/clean/$1" -n "$PKG/com.securevault.app.safe.SafeOpenActivity" >/dev/null; sleep 4
}
if [ -z "$BILL" ] || [ -z "$FAKE" ]; then
  bad "safe opener: test files copied to the app" "$(sh_ run-as "$PKG" ls -l cache/clean 2>&1 | tail -3)"
else
  sh_ logcat -c >/dev/null
  safe_open "$FAKE"
  check "safe opener: an app disguised as a PDF is stopped" "wait_for 20 \"on_screen 'Stopped: this is not a normal file'\""
  check "safe opener: it explains the trick" "on_screen 'really a program'"
  sh_ input keyevent KEYCODE_BACK >/dev/null
  safe_open "$BILL"
  # With a vault, it first asks where to open it.
  wait_for 15 "on_screen 'Open here, sealed off' || on_screen 'Clean copy'"
  on_screen "Open here, sealed off" && tap_text "Open here, sealed off" exact
  check "safe opener: a real PDF opens as a clean copy" "wait_for 60 \"on_screen 'Clean copy'\""
  check "safe opener: it was drawn in an isolated process" "sh_ logcat -d -s SafeRender | grep -q 'isolated=true'"
  check "safe opener: only page pictures were kept" "sh_ logcat -d -s SafeOpen | grep -q 'Opened PDF safely (1 page'"
  check "safe opener: the kept copy is encrypted" "sh_ \"run-as $PKG sh -c 'cat files/safe/*/page-0.sve'\" | head -c 4 | grep -q SVE1"
  check "safe opener: the viewer blocks screenshots" "sh_ dumpsys window windows | grep -A15 'SafeViewerActivity}' | grep -m1 ' fl=' | grep -q SECURE"
  sh_ input keyevent KEYCODE_BACK >/dev/null
fi

# UPI guard: a "scan to receive your refund" payment link. The link check is off until the user turns
# it on with the switch on the personal screen (the app's own switch, as a user would).
upi_links_on() { sh_ pm query-activities --user 0 -a android.intent.action.VIEW -d upi://pay | grep -q UpiLinkGuard; }
upi_switch() {
  sh_ am start --user 0 -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
  tap_text "Check UPI payment links first" exact
}
if upi_switch && wait_for 10 upi_links_on; then ok "UPI guard: its switch makes it a choice for payment links"
else bad "UPI guard: its switch makes it a choice for payment links" "$(sh_ pm query-activities --user 0 -a android.intent.action.VIEW -d upi://pay | grep -m1 -E 'name=|No activities')"; fi
sh_ logcat -c >/dev/null
UPI_START="$(sh_ "am start -W --user 0 -a android.intent.action.VIEW -d 'upi://pay?pa=9876543210@ybl&pn=Refund&am=4999&tn=receive%20refund'" | tr '\n' ' ')"; sleep 4
check "UPI guard: a 'receive money' payment link is called a scam" "wait_for 20 \"on_screen 'STOP: likely a scam'\"" "am start: $UPI_START; alias: $(sh_ pm query-activities --user 0 -a android.intent.action.VIEW -d upi://pay | grep -m1 -E 'name=|No activities')"
check "UPI guard: it says the money goes OUT" "sh_ logcat -d -s UpiCheck | grep -q 'DANGER: Paying this SENDS'"
sh_ input keyevent KEYCODE_BACK >/dev/null
upi_switch >/dev/null
check "UPI guard: the switch turns it off again" "wait_for 10 '! upi_links_on'"

echo "== Device check (key attestation, judged by the vault server)"
# Only for builds made with -PverifierUrl=... -PverifierPublicKey=... and a server running (see server/README.md).
# Emulators never pass (no Google-certified secure hardware): expect "failed" unless EXPECT_DEVICE_CHECK=passed.
if [ -z "${VERIFIER:-}" ]; then
  echo "  skipped (set VERIFIER=1 for a build with the device check and a running verifier)"
else
  EXPECT="${EXPECT_DEVICE_CHECK:-failed}"
  verdicts() { grep -c "verdict .* for $PKG" "$VERIFIER_LOG" 2>/dev/null || echo 0; }
  [ -n "${VERIFIER_LOG:-}" ] && V0="$(verdicts)"
  # Fresh task (NEW_TASK | CLEAR_TASK) so the vault home screen shows, not the Shield screen left open above.
  sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
  # Opening the vault starts a check by itself when there is no verdict yet.
  # The verdict dialog is the only place with a "Check again" button; its title is exactly "This phone
  # <result>". (The red card at the top also contains "This phone failed", so match whole texts.)
  dialog_open() { on_screen 'text="Check again"' || on_screen 'text="Check now"'; }
  if [ "$EXPECT" = failed ]; then
    check "automatic check: failed verdict shown at the top" "wait_for 90 'find_text \"This phone failed the device check\"'"
    check "Details on that card opens the verdict" "tap_text Details exact && wait_for 10 dialog_open"
    tap_text Close exact >/dev/null; sleep 1
  fi
  check "device check row opens the verdict" "tap_text 'Device check' exact && wait_for 10 dialog_open"
  check "verdict dialog: this phone $EXPECT" "wait_for 30 'on_screen \"text=\\\"This phone $EXPECT\\\"\"'"
  if [ "$EXPECT" = failed ]; then
    check "reason: not certified by Google's root" "on_screen \"Google's hardware attestation root\""
  fi
  # Key generation alone takes several seconds on an emulator.
  check "check again (new challenge, signed answer)" \
    "tap_text 'Check again' exact && sleep 2 && wait_for 60 'on_screen \"text=\\\"This phone $EXPECT\\\"\"' && ! on_screen 'wrong signature' && ! on_screen 'Last try:'"
  if [ -n "${VERIFIER_LOG:-}" ]; then
    check "the server judged that second check" "[ \$(verdicts) -gt $V0 ]" "server verdicts before: $V0, now: $(verdicts)"
  fi
  tap_text Close exact >/dev/null
fi

echo "== Break-in alarm"
check "trap file is in place" "wait_for 20 \"sh_ run-as $PKG --user $VAULT ls files | grep -q backup_keys.db\""
sh_ run-as "$PKG" --user "$VAULT" cat files/backup_keys.db >/dev/null
check "opening it with adb raises the alarm" "wait_for 45 \"notified 'Possible break-in in your vault'\""
check "without its own PIN the vault is not locked (that would lock the whole phone)" "[ \"\$(user_state)\" = RUNNING_UNLOCKED ]"
if sh_ locksettings set-pin --user "$VAULT" "$TEST_PIN" | grep -qi "set"; then
  ok "test vault PIN set"
  echo "  (waiting 60 s: the alarm goes off at most once a minute)"; sleep 61
  sh_ run-as "$PKG" --user "$VAULT" cat files/backup_keys.db >/dev/null
  check "with a vault PIN, the alarm locks the vault and evicts its key" "wait_for 45 '[ \"\$(user_state)\" = RUNNING_LOCKED ]'"
  sh_ locksettings verify --old "$TEST_PIN" --user "$VAULT" >/dev/null
  check "after unlocking, the alert explains why it was locked" "wait_for 90 \"notified 'Possible break-in: vault was locked'\""
else
  bad "test vault PIN set" "locksettings set-pin failed"
fi

echo "== Release build"
if [ -f "$RELEASE_APK" ]; then
  AAPT="$(ls -d "$SDK"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -1)"
  PERMS="$("$AAPT" dump permissions "$RELEASE_APK" 2>/dev/null)"
  check "release asks for the internet (Vault Shield needs it)" "printf '%s' \"\$PERMS\" | grep -q 'android.permission.INTERNET'"
  if [ "$FLAVOR" = full ]; then
    check "full release can install APKs into the vault" "printf '%s' \"\$PERMS\" | grep -q REQUEST_INSTALL_PACKAGES"
  else
    check "Play release can't install APKs (Play policy)" "! printf '%s' \"\$PERMS\" | grep -q REQUEST_INSTALL_PACKAGES"
  fi
  check "release is not debuggable" "! '$AAPT' dump badging '$RELEASE_APK' | grep -q application-debuggable"
else
  echo "  (skipped: build it with ./gradlew assemble$(cap "$FLAVOR")Release)"
fi

if [ $KEEP -eq 0 ] && [ -n "$VAULT" ]; then
  echo "== Delete vault (the app's own button)"
  echo "  the vault holds $(grant_rules "$VAULT") per-app permission rule(s) now"
  sh_ logcat -c >/dev/null
  sh_ am start --user "$VAULT" -f 0x10008000 -n "$PKG/com.securevault.app.MainActivity" >/dev/null; sleep 3
  # Two tries: the vault screen is long, and a tap while it is still scrolling can miss the button.
  asked=0
  for try in 1 2; do
    xy="$(find_text "Delete vault" exact)" && sh_ input tap $xy && sleep 2 && on_screen "Delete the whole vault?" && { asked=1; break; }
    echo "  (try $try: tapped '${xy:-not found}' on a $(sh_ wm size | grep -oE '[0-9]+x[0-9]+' | tail -1) screen; focus: $(sh_ dumpsys window | grep -m1 mCurrentFocus | grep -oE '[^ ]+}$'))"
    sleep 2
  done
  if [ $asked -eq 1 ] && tap_text "Delete vault" exact; then
    ok "Delete vault asks first, then deletes"
  else
    bad "Delete vault asks first, then deletes"
  fi
  check "the vault is gone" "wait_for 120 \"! sh_ pm list users | grep -q '{$VAULT:'\""
  # Checked at once, before Android's own cleanup ~25 s later: the app must have removed them itself.
  check "its permission rules were removed first (keeps the phone bootable)" "[ \"\$(grant_rules $VAULT)\" = 0 ]"
  check "the app logged it" "sh_ logcat -d -s Vault | grep -q 'permission rule(s) before deleting the vault'"
  # Only if it is really gone; otherwise cleanup removes it.
  if ! sh_ pm list users | grep -q "{$VAULT:"; then
    wait_policies_gone "$VAULT" || echo "  warning: Android still holds policies for user $VAULT; don't reboot the device for a minute"
    VAULT=""
  fi
fi

echo
echo "Result: $PASS passed, $FAIL failed"
[ $KEEP -eq 1 ] && [ -n "$VAULT" ] && echo "Vault kept as user $VAULT (PIN $TEST_PIN). Remove later: adb shell pm remove-user $VAULT"
[ $FAIL -eq 0 ]
