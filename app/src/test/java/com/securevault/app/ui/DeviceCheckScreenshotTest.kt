package com.securevault.app.ui

import android.app.Application
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import com.github.takahirom.roborazzi.captureScreenRoboImage
import com.securevault.app.integrity.Verdict
import com.securevault.app.integrity.Verdict.Reason
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the device check screens on the computer. Normal test runs only check that they draw;
 * `./gradlew testFullDebugUnitTest --tests '*DeviceCheckScreenshotTest*' -PrecordScreenshots` saves PNGs.
 *
 * The reasons are the vault server's own texts. The emulator case is what a real emulator run returned;
 * the phone cases use the facts in Google's real attestation samples (server/src/test/resources/real-chains).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w411dp-h914dp-420dpi", application = Application::class)
class DeviceCheckScreenshotTest {
    @get:Rule val compose = createComposeRule()

    private val now = System.currentTimeMillis() - 4 * 60_000

    private fun verdict(outcome: Verdict.Outcome, vararg reasons: Reason, locked: Boolean? = null,
                        boot: String? = null, level: String? = null, patch: Int? = null) = Verdict(
        outcome = outcome, reasons = reasons.toList(), packageName = "com.securevault.app",
        challenge = "c", issuedAt = now, expiresAt = now + 86_400_000L, bootState = boot,
        deviceLocked = locked, securityLevel = level, osPatchLevel = patch, playDeviceVerdicts = emptyList(),
    )

    // What the emulator got from the server on 9 Dec (server log: "verdict FAIL ... UNTRUSTED_ROOT").
    private val emulator = verdict(
        Verdict.Outcome.FAIL,
        Reason("UNTRUSTED_ROOT", "FAIL", "The key was not certified by Google's hardware attestation root. " +
            "Emulators, rooted phones with faked keys and some uncertified phones look like this."),
    )

    // Pixel 9 Pro sample (caiman_sdk36_SB_EC_RKP): StrongBox, locked, verified boot, November 2025 update.
    private val pixel = verdict(
        Verdict.Outcome.PASS,
        Reason("STRONGBOX", "INFO", "The key lives in a separate security chip (StrongBox)."),
        locked = true, boot = "VERIFIED", level = "STRONG_BOX", patch = 202511,
    )

    // Pixel 8 Pro developer phone sample (akita_sdk34_TEE_EC_NONE): unlocked, unverified boot, August 2024.
    private val unlocked = verdict(
        Verdict.Outcome.FAIL,
        Reason("BOOTLOADER_UNLOCKED", "FAIL",
            "The bootloader is unlocked: the phone's software can be changed, so nothing on it can be trusted."),
        Reason("BOOT_NOT_VERIFIED", "FAIL", "Verified boot is off or failed: the operating system may have been changed."),
        Reason("PATCH_OLD", "WARN", "The phone's last security update is from 2024-08, 28 months ago."),
        locked = false, boot = "UNVERIFIED", level = "TRUSTED_ENVIRONMENT", patch = 202408,
    )

    private fun shoot(name: String, v: Verdict?, details: Boolean, checking: Boolean = false) {
        compose.setContent {
            SecureVaultTheme {
                val scope = rememberCoroutineScope()
                val ui = remember {
                    DeviceCheckUi(v, null, scope).also { it.showDetails = details; it.checking = checking }
                }
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Vault", style = MaterialTheme.typography.headlineSmall)
                        Text("")
                        DeviceCheckFailCard(ui)
                        Text("")
                        SectionTitle("Protection")
                        DeviceCheckRow(ui)
                    }
                }
                DeviceCheckDialog(ui)
            }
        }
        compose.waitForIdle()
        captureScreenRoboImage("build/outputs/roborazzi/$name.png")
    }

    @Test fun emulatorVault() = shoot("device-check-1-emulator-vault", emulator, details = false)

    @Test fun emulatorDetails() = shoot("device-check-2-emulator-details", emulator, details = true)

    @Test fun checkingAgain() = shoot("device-check-3-checking", emulator, details = true, checking = true)

    @Test fun pixelPasses() = shoot("device-check-4-pixel-9-pro-pass", pixel, details = true)

    @Test fun unlockedPhone() = shoot("device-check-5-unlocked-phone", unlocked, details = true)
}
