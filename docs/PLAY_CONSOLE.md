# Play Console: draft answers for the Play build

These are **drafts** for the forms Play Console asks you to fill in for the `play` build
(`com.securevault.app`). They describe what the code does today (Dec 2026). Before you submit:

- **Read each form's current wording in Play Console.** Google changes these policies often, and the
  forms decide the exact categories. Where this file says **Check**, the right answer depends on wording
  or a decision only you can make.
- **Answer truthfully.** If the app changes, update these answers. A wrong declaration can get the
  app removed even if the feature itself is allowed.
- Google often asks for a **short video** (YouTube, unlisted) showing the feature and its in-app
  explanation. Record one per feature on a real phone.

The website build (`full`) is not on Play, so these forms don't apply to it.

---

## 1. App category and description

- **Category:** Tools. (**Check:** Play may suggest "Security" wording in the description; keep claims
  modest: "helps", not "guarantees".)
- **Short description (draft):** "Keep risky apps in a separate vault, with a filter that blocks
  malware and phishing sites."
- Say clearly in the full description that the app **creates a work profile** (the vault), that it
  **filters the vault's internet with an on-phone VPN**, and that **it does not hide your IP address**.

## 2. VpnService declaration

Play requires apps that use `VpnService` to declare it, and allows it for a short list of core uses.

- **Core use:** device security: an on-phone DNS filter that blocks known malware, phishing and
  scam domains for apps in the vault (Vault Shield), and optionally for the personal side
  (Phone Shield).
- **Does traffic leave the phone through your servers?** No. There is no remote VPN server. DNS
  questions are sent, encrypted (DNS-over-HTTPS), to the DNS provider the user picks: Quad9 (default
  in the Play build), Cloudflare for Families (security) or Cloudflare for Families (security + adult).
  AdGuard is not offered in the Play build.
- **Ad blocking:** none in the Play build (`AD_BLOCKING=false`): no ad or tracker lists, and no
  ad-blocking DNS provider. Play bans apps that block other apps' ads.
- **User consent:** the Shield and Phone Shield each show an explanation and an "Agree and turn on"
  button before Android's own VPN consent screen. Show this in the video.
- **Check:** the form may ask whether the VPN is the app's "core functionality". For the vault it is
  one of two core parts (the other is the work profile).

## 3. Foreground service types (Android 14+)

The manifest declares these. Play Console asks for each type, what it does and often a video.

| Service | Type | What to write |
|---|---|---|
| `VaultVpnService` (Vault Shield / Phone Shield) | `systemExempted` (vault copy: it is the profile owner and the always-on VPN), `specialUse` (fallback) | "Keeps the on-phone DNS filter running. The user turns it on and can turn it off at any time; a notification shows while it runs." The `specialUse` subtype in the manifest: "On-device DNS filter using VpnService to block malware, phishing and tracker domains" |
| `VaultGuardService` (soft storage limits) | `systemExempted` | "Runs only while the user has set a storage limit on a vault app: measures the app's size and pauses it at the limit." |

**Check:** if Play asks for a separate `specialUse` justification, use the VPN text above.

## 4. Permissions that need a reason

| Permission | Why the app needs it | Draft answer |
|---|---|---|
| `QUERY_ALL_PACKAGES` | The unknown-app scanner on the personal side must see every installed app to find ones from unknown sources with risky permissions. Play allows this for apps whose core purpose is device security. | "Security: the app scans installed apps for ones installed from outside an app store that ask for risky powers (device admin, screen reading, SMS), and warns the user. It needs the full list to do this. The list never leaves the phone." |
| `PACKAGE_USAGE_STATS` (usage access) | Measures vault apps' storage size for the soft storage limits. The user grants it in Settings, inside the vault. | "Used only to measure the size of apps in the vault when the user sets a storage limit. Nothing leaves the phone." |
| `REQUEST_DELETE_PACKAGES` | The "Remove" button for a risky app opens Android's own uninstall screen. The user confirms there. | "Lets the user remove a risky app from a warning; Android asks the user to confirm." |
| `READ_CONTACTS` / `WRITE_CONTACTS` | Vault copy only: writes decoy contacts and one trap contact into the vault's own address book (when the user turns on traps or fake contacts), and removes them later. The personal copy never asks for these and never reads the user's contacts. | **Check** the form. Contacts are not in Play's special "permissions declaration" list (that is SMS and call log), but the Data safety form must still be right: these contacts are made up by the app and stay on the phone. |
| Device admin / profile owner | The vault copy is the work profile's **profile owner** (created when the user sets up the vault). It uses Android's policy rules to keep the vault apart: no copy-paste or sharing across, only system keyboards and no accessibility services in the vault, blocked screenshots, pausing apps, per-app permissions, the PIN rule, and locking or deleting the vault. `device_admin.xml` lists `limit-password`, `force-lock` and `wipe-data`. | "The app creates a separate work profile (the vault) and manages only that profile. It cannot manage or wipe the user's personal side. Wipe means deleting the vault, which the user starts." **Check** Play's current Device Administrator / Android Enterprise policy text: it has changed in the past, and Play may ask why the app is not an enterprise (company) app. |

| `DETECT_SCREEN_RECORDING` (Android 15+) | A "normal" permission (no declaration): Android tells the app when **its own** screen is being recorded or shared, so it can warn about screen-share scams. It can't see other apps' screens. | Nothing to declare. |
| No `CAMERA` | QR scanning uses Google's code scanner (Play services shows the camera, the app gets only the decoded text), or a picture the user picks with Android's photo picker. | Nothing to declare. |
| `upi:` link handler (off by default) | An activity alias the user turns on ("Check UPI payment links first"). It shows who gets the money and hands over to the user's own UPI app; it never pays by itself. | Explain in the review notes; show it in the video. |

## 5. Data safety form

What leaves the phone, and to whom (everything else stays on the phone):

| Data | Where it goes | Why | Draft answer |
|---|---|---|---|
| Domain names that vault apps look up (and personal-side apps, when Phone Shield is on) | The DNS provider the user picks (Quad9 by default), encrypted | To answer DNS questions after the filter allows them | **Check.** Likely "Web browsing history → shared? No (sent to a service provider acting for the app) / collected? Yes, not stored by us, processed in transit, required while the Shield is on". Read Google's definitions of "collected" and "shared" carefully. |
| Device check: hardware attestation (bootloader state, verified boot, app identity, security patch level) and a Play Integrity token | **Your** verifier server (`server/`), and Google for Play Integrity | To tell the user whether the phone is in a trusted state | Only if you build with a verifier URL. **Check:** likely "App info and performance / Device or other IDs" depending on Google's definitions. The server has no database (challenges are signed, not stored), but **Cloud Run keeps request logs** (time, IP address): set a short log retention and say so. |
| Block lists | Downloaded from public list sites (jsDelivr / GitHub). Nothing about the user is sent. | Filtering | Not user data. |
| QR codes scanned with the camera | Google's code scanner (Google Play services, ML Kit) decodes the picture on the phone. Google says its ML Kit APIs may send **diagnostic and usage data** to Google. | QR scanning | **Check** Google's ML Kit "Data disclosure" page and copy its answer into the form. The QR content itself stays on the phone. |
| Gemini Nano explanations (phones that have it) | Runs on the phone through Android's AICore; the text is not sent. Google says ML Kit GenAI may send **diagnostic and usage data** (device and app identifiers, API use) to Google ([disclosure](https://developers.google.com/ml-kit/android-data-disclosure)). | Explaining a link or UPI check in plain words | **Check**: declare it like the QR scanner's ML Kit data (collected by a Google SDK, diagnostics). |
| A file's SHA-256 fingerprint | VirusTotal, **only** if the user taps "Check online" and confirms; it opens in the user's browser | To see whether virus scanners know the file | User-started, in the browser, not sent by the app. **Check** whether Google counts this; probably not collected. |

**Stays on the phone, never sent:** the installed-app list, the scanner's ratings, network activity
records, link checks (checked against the downloaded lists on the phone), trap and decoy data, panic
and sleep settings, the break-in alarm, all vault data, files opened with Safe Opener (encrypted on the
phone), UPI checks, scam-alarm signals and the family helper's name and number.

- **Encryption in transit:** yes (DNS-over-HTTPS; HTTPS to the verifier).
- **Can users delete their data?** Data on the phone: yes (turn features off, delete the vault, or
  uninstall). The verifier stores no device data; only Cloud Run's request logs, which expire.
- **No ads, no analytics, no crash reporting SDKs** are in the app. **Check** before each release that
  this is still true (look at `app/build.gradle.kts` dependencies).

## 5b. AI features

- **Play's AI-Generated Content policy** asks apps that generate content with AI to let users report or
  flag it inside the app. Every Gemini Nano answer has **Report answer**: it hides the answer and keeps
  it on the phone. Build with `-PaiReportEmail=you@example.com` to also open an email to you with the
  answer; do that before release so the reports reach you.
- **ML Kit GenAI terms** (https://developers.google.com/ml-kit/genai-terms): production use is allowed;
  users must be 18 or older (set the app's target age to 18+ in the content rating / target audience
  form), no medical use, follow Google's Generative AI Prohibited Use Policy.
- **Store listing:** say "on-device AI" only for what it is: "an on-device machine-learning model rates
  links, and on supported phones Google's Gemini Nano explains scams in plain words". Don't promise it
  catches every scam (it doesn't; see ml/README.md for the numbers).

## 6. Deception: explain the traps and decoys up front

Some features make fake data on purpose: **trap files, a trap contact, a trap link, and fake contacts**
in the vault. They are there to catch apps that steal data. Play's policies against deceptive behavior
are about deceiving **users**, but a reviewer may not see the difference unless you say it:

- In the store description and in the review notes, say: "Optional traps: the user can place made-up
  photos, notes, contacts and links **inside the vault**. Only an app that steals them would use them;
  if one does, the app pauses it and tells the user. The traps never leave the vault and contain no
  real data. Fake contact numbers are invalid numbers (+91 0...), so they can't reach a real person."
- They are off until the user taps "Set traps" (or turns on fake contacts). The card above the
  button explains what they are and what happens. Show that in a video.

## 7. Review notes (for the reviewer)

Draft text for "App access" / review instructions:

> Secure Vault creates a work profile ("the vault"). To test: install, open the app, tap "Create
> vault" and follow Android's setup screens. Inside the vault, open Vault Shield and tap "Agree and
> turn on", then accept Android's VPN request. To see the scanner, install any app from outside Play
> on the personal side and open Secure Vault. No account or login is needed.

## 8. Things to decide before submitting

- [ ] Final package name (section 1 of `docs/RELEASE.md`). It can't change after the first upload.
- [ ] Privacy policy URL. Play requires one for VPN and device-admin apps. It must match the Data safety form.
- [ ] Whether to ship the device check in the Play build (it needs your server running; see `server/`).
- [ ] Videos for the VPN, foreground services, device admin and traps.
- [ ] Target audience: adults (18+). Not designed for children.
