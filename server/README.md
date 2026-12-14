# Vault verifier (device check server)

A small Kotlin server that tells the Secure Vault app whether the phone and the app copy can be trusted.
On-phone root checks can be fooled by root hiders. This check can't be fooled the same way: the phone's
secure hardware signs what it sees, and the server checks it against Google's keys.

```
app                               server                              Google
 |-- POST /v1/challenge -------->  |  one-time challenge (5 min)
 |<-- challenge -----------------  |
 |  secure hardware makes a key bound to the challenge, signs a certificate chain
 |  Play Integrity token bound to SHA-256(challenge)  <------------------------->  Play
 |-- POST /v1/verify ----------->  |  chain -> Google root? revoked? record?   <--  revocation list
 |                                 |  token -> decodeIntegrityToken           <-->  Play Integrity API
 |<-- signed verdict ------------  |  ECDSA P-256 signature; the app has the public key built in
```

## What it checks

| Check | Fails when | Code |
|---|---|---|
| Chain ends in Google's hardware attestation root (RSA or the 2026 ECDSA P-384 root) | emulator, faked keys, uncertified phone | `UNTRUSTED_ROOT` |
| Every certificate signed by the next | tampered chain | `CHAIN_BROKEN` |
| Not on Google's revocation list | leaked phone keys | `REVOKED` |
| Dates (factory keys under the RSA root stay trusted after expiry, as Google advises; RKP certificates must be in date) | expired RKP chain | `CHAIN_EXPIRED` |
| Record read from the certificate nearest the root, strict DER | hand-made records | `ATTESTATION_MALFORMED`, `ATTESTATION_MISPLACED` |
| Challenge matches | replayed or copied answer | `CHALLENGE_MISMATCH` |
| Key in secure hardware (TEE or StrongBox) | software keystore | `SOFTWARE_KEYSTORE` |
| Bootloader locked, verified boot | unlocked or modified phone | `BOOTLOADER_UNLOCKED`, `BOOT_NOT_VERIFIED` (custom OS with locked bootloader = warning `CUSTOM_OS`) |
| Key made by our app, signed by our certificate | other app, repackaged app | `APP_MISMATCH`, `APP_SIGNATURE_MISMATCH` |
| Security patch under 12 months old | old phone | warning `PATCH_OLD` |
| Play Integrity: device | rooted, emulator | `PLAY_DEVICE_FAILS`; `PLAY_BASIC_ONLY` warns |
| Play Integrity: app copy (Play build only) | modified or sideloaded copy | `PLAY_APP_UNRECOGNIZED` |
| Play Integrity: environment (if enabled in Play Console) | Play Protect off, screen-capturing apps | warnings |

The verdict is PASS, WARN or FAIL (the worst finding), plus every finding with a plain-language text.
It is valid for 24 hours. Tested with real chains from Google's test data: Pixel 3 to Pixel 10, Sony,
RKP keys and the 2026 root (`src/test/resources/real-chains`).

## Run it on your computer

```bash
cd server
./gradlew test installDist                                   # 52 tests
build/install/vault-verifier/bin/vault-verifier keygen > dev.env   # dev keys, keep out of git
set -a; . ./dev.env; set +a
ALLOWED_SIGNATURES=<your debug cert SHA-256> build/install/vault-verifier/bin/vault-verifier
```

Your debug certificate digest: `keytool -list -v -keystore ~/.android/debug.keystore -storepass android -alias androiddebugkey | grep SHA256`

Build the app against it (the emulator reaches your computer at 10.0.2.2; plain HTTP is allowed there in debug builds only):

```bash
./gradlew assembleFullDebug assemblePlayDebug -PverifierUrl=http://10.0.2.2:8080 -PverifierPublicKey=<SIGNING_PUBLIC_KEY>
VERIFIER=1 VERIFIER_LOG=server.log scripts/smoke-test.sh
```

An emulator always **fails** (`UNTRUSTED_ROOT`: it has no Google-certified hardware). That is the right
answer. To pass, use a real phone with a locked bootloader. To see the other rules on an emulator, start
the server with `EXTRA_ROOTS_PEM` set to the emulator's root certificate: the verdict then says
`TEST_ROOT` (never do this on a real server).

## Deploy to Google Cloud Run

1. Install the Google Cloud CLI, `gcloud auth login`, and create a project with billing.
2. Get your **release** signing certificate digest (with Play App Signing: Play Console → Test and
   release → App integrity → App signing key certificate → SHA-256).
3. Run, from `server/`:
   ```bash
   PROJECT=<project-id> ALLOWED_SIGNATURES=<sha256 hex> deploy/cloud-run.sh
   ```
   It enables the APIs, makes the keys once and keeps them only in Secret Manager, deploys with
   a service account that can read nothing else, and prints the three lines for your Gradle properties.
4. Put those lines in `~/.gradle/gradle.properties` (not in the project) and build the release app.

**Play Integrity (optional, recommended for the Play build):** Play Console → Test and release → App
integrity → Play Integrity API → Link a Cloud project (the same project). Then deploy again with
`PLAY_INTEGRITY=on`. The website build gets the device verdict too (up to 10,000 checks a day for
apps outside Play), but Play can't vouch for that copy of the app.

**Cost:** Cloud Run's free tier (about 2 million requests a month) covers a daily check for tens of
thousands of phones. Secret Manager costs a few cents a month.

## Settings

| Variable | Meaning |
|---|---|
| `SIGNING_KEY`, `SIGNING_PUBLIC_KEY` | verdict key pair from `keygen`. Missing = a temporary key (dev only) |
| `CHALLENGE_KEY` | 32+ random bytes, base64 |
| `ALLOWED_SIGNATURES` | comma list of SHA-256 digests of your app signing certificates |
| `ALLOWED_PACKAGES` | default `com.securevault.app,com.securevault.app.full` |
| `PLAY_PACKAGES` | builds sold on Play, default `com.securevault.app` |
| `PLAY_INTEGRITY` | `on` to decode Play Integrity tokens |
| `EXTRA_ROOTS_PEM` | development only: extra trusted roots, flagged `TEST_ROOT` |

## Honest limits

- The verdict tells the **user** whether their phone is trustworthy. It can't stop a rooted phone from
  reading vault data: root can read everything, and an attacker with root can also patch the app so
  it never shows the warning. A server protects what the server gives out; this app has nothing to give.
- Google's revocation list and Play's verdicts are only as fresh as Google keeps them.
- Not yet run on Cloud Run or against a real phone from this repo: the chain checks are tested with
  Google's real phone chains, and the full app-to-server path on an Android 16 emulator.
