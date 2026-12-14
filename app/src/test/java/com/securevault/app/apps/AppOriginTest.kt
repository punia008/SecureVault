package com.securevault.app.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppOriginTest {
    private fun facts(
        initiator: String?,
        initiatorIsSystem: Boolean = true,
        installer: String? = initiator,
        installerIsSystem: Boolean = initiatorIsSystem,
        system: Boolean = false,
        source: Int = AppOrigin.SOURCE_UNSPECIFIED,
    ) = SourceFacts(system, initiator, initiatorIsSystem, installer, installerIsSystem, source)

    @Test fun preinstalledAppsAreSystem() {
        val o = AppOrigin.classify(facts(null, system = true))
        assertEquals(OriginKind.SYSTEM, o.kind)
        assertFalse(o.isUnknownSource)
    }

    @Test fun playAndPhoneStoresAreTrusted() {
        assertEquals(Origin(OriginKind.STORE, "Google Play"), AppOrigin.classify(facts("com.android.vending")))
        assertEquals(Origin(OriginKind.STORE, "Galaxy Store"), AppOrigin.classify(facts("com.sec.android.app.samsungapps")))
    }

    @Test fun aSideloadedFakeStoreIsNotTrusted() {
        // On a phone without Play, an attacker can install an app called com.android.vending.
        val o = AppOrigin.classify(facts("com.android.vending", initiatorIsSystem = false))
        assertEquals(OriginKind.SIDELOADED, o.kind)
        assertTrue(o.isUnknownSource)
    }

    @Test fun adbCantFakePlayWithInstallerName() {
        // adb install -i com.android.vending sets the installer, but Android records the shell as initiator.
        val o = AppOrigin.classify(facts(AppOrigin.SHELL, installer = "com.android.vending"))
        assertEquals(OriginKind.ADB, o.kind)
    }

    @Test fun apkFilesAreSideloaded() {
        assertEquals(
            Origin(OriginKind.SIDELOADED),
            AppOrigin.classify(facts("com.google.android.packageinstaller", source = AppOrigin.SOURCE_DOWNLOADED_FILE)),
        )
        assertEquals("Installed from an APK file", AppOrigin.describe(Origin(OriginKind.SIDELOADED)))
    }

    @Test fun anotherAppInstallingIsADropperUnlessItIsAKnownStore() {
        val dropper = AppOrigin.classify(facts("com.free.vpn.pro", initiatorIsSystem = false))
        assertEquals(Origin(OriginKind.SIDELOADED, "com.free.vpn.pro"), dropper)
        assertEquals(
            "Installed by Free VPN, which is not an app store",
            AppOrigin.describe(dropper) { if (it == "com.free.vpn.pro") "Free VPN" else it },
        )
        val fdroid = AppOrigin.classify(facts("org.fdroid.fdroid", initiatorIsSystem = false))
        assertEquals(OriginKind.OTHER_STORE, fdroid.kind)
        assertTrue(fdroid.isUnknownSource)
    }

    @Test fun oldInstallsFallBackToTheInstallerName() {
        assertEquals(OriginKind.STORE, AppOrigin.classify(facts(null, installer = "com.android.vending", installerIsSystem = true)).kind)
        assertEquals(OriginKind.UNKNOWN, AppOrigin.classify(facts(null, installer = null)).kind)
        assertEquals(OriginKind.UNKNOWN, AppOrigin.classify(facts(null, installer = "com.android.vending", installerIsSystem = false)).kind)
    }
}

class RiskScoreTest {
    @Test fun bankingTrojanPowersAreHigh() {
        val r = RiskScore.assess(
            setOf("android.permission.RECEIVE_SMS", "android.permission.SYSTEM_ALERT_WINDOW"),
            hasAccessibilityService = true, hasNotificationListener = false, hasDeviceAdmin = false,
        )
        assertEquals(Risk.HIGH, r.risk)
        assertEquals("Can read your screen and tap for you (accessibility)", r.reasons.first())
        assertTrue(r.reasons.contains("Can draw over other apps (fake login screens)"))
    }

    @Test fun smsPermissionsAreListedOnce() {
        val r = RiskScore.assess(
            setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS"),
            hasAccessibilityService = false, hasNotificationListener = false, hasDeviceAdmin = false,
        )
        assertEquals(1, r.reasons.size)
    }

    @Test fun cameraAppIsMediumAndPlainAppIsLow() {
        assertEquals(Risk.MEDIUM, RiskScore.assess(setOf("android.permission.CAMERA"), false, false, false).risk)
        val low = RiskScore.assess(setOf("android.permission.INTERNET"), false, false, false)
        assertEquals(Risk.LOW, low.risk)
        assertTrue(low.reasons.isEmpty())
    }

    @Test fun notificationReadersAndAdminsAreHigh() {
        assertEquals(Risk.HIGH, RiskScore.assess(emptySet(), false, true, false).risk)
        assertEquals(Risk.HIGH, RiskScore.assess(emptySet(), false, false, true).risk)
    }
}
