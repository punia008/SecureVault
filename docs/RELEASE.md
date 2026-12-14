# Releasing Secure Vault

## 1. Before the first release (once)

1. **Pick your real package name.** `applicationId` in `app/build.gradle.kts` is `com.securevault.app`
   (Play build) and `com.securevault.app.full` (website build). Change it to something you own, such as
   `in.yourcompany.securevault`. **You can never change it after the first upload to Play.**
2. **Make the release key** (one key for the Play upload; keep it forever):

   ```bash
   keytool -genkeypair -v -keystore ~/keys/securevault-release.jks -alias securevault \
     -keyalg RSA -keysize 4096 -validity 10000
   ```

   - Store the `.jks` file and both passwords in a password manager **and** a second safe place.
     If you lose them, you can't update the website build ever again. (Play App Signing lets Google
     reset the Play *upload* key, but not the website build's key.)
   - **Never put the `.jks` file or its passwords in git.** `.gitignore` already blocks `*.jks`,
     `*.keystore` and `keystore.properties`.
3. **Tell the build where the key is.** Create `keystore.properties` next to `settings.gradle.kts`:

   ```properties
   storeFile=/Users/<you>/keys/securevault-release.jks
   storePassword=...
   keyAlias=securevault
   keyPassword=...
   ```

   For CI instead: environment variables `SV_KEYSTORE_FILE`, `SV_KEYSTORE_PASSWORD`, `SV_KEY_ALIAS`
   and `SV_KEY_PASSWORD` (from GitHub repository secrets). Without a key, release builds are made
   unsigned: fine for checks, but they can't be installed.
4. **In Play Console, turn on Play App Signing** (the default for new apps). Google keeps the key that
   signs what users get; your key only signs uploads.

## 2. Every release

1. Raise `versionCode` (by 1) and `versionName` in `app/build.gradle.kts`.
2. Checks, all green:

   ```bash
   ./gradlew testPlayDebugUnitTest testFullDebugUnitTest lintPlayRelease lintFullRelease
   ```

   and the device test on GitHub (Actions → Android CI → Run workflow), or on a test emulator:
   `scripts/smoke-test.sh` and `FLAVOR=play scripts/smoke-test.sh`.
3. Build:

   ```bash
   ./gradlew bundlePlayRelease      # Play: app/build/outputs/bundle/playRelease/*.aab
   ./gradlew assembleFullRelease    # website: app/build/outputs/apk/full/release/*.apk
   ```

4. Check the website APK is signed with your key:

   ```bash
   "$HOME/Library/Android/sdk/build-tools/<version>/apksigner" verify --print-certs app/build/outputs/apk/full/release/*.apk
   ```

5. Upload the `.aab` to Play (internal testing first, then production). Put the website APK and its
   SHA-256 on your site.
6. Test the release build on at least one real phone (see the device matrix in TESTING.md).

## 3. The device check server

The device check is hidden until the app is built with a server address:
`-PverifierUrl=... -PverifierPublicKey=... -PplayCloudProject=...` (see `server/README.md`, and
`server/deploy/cloud-run.sh` to deploy it). Build the release with these set, or the check stays hidden.
