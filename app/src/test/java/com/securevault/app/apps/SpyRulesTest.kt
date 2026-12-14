package com.securevault.app.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SpyRulesTest {
    private fun app(unknown: Boolean = false) = AppPowers("com.x", "X", fromUnknownSource = unknown)

    @Test fun ordinaryAppsAreNotListed() {
        assertNull(SpyRules.assess(app()))
        assertNull("a store app may use location and camera", SpyRules.assess(app().copy(location = true, camera = true, locationAlways = true)))
        assertNull("an unknown app with no powers", SpyRules.assess(app(unknown = true)))
    }

    @Test fun aWhatsAppApkWithScreenAccessIsDangerous() {
        val f = SpyRules.assess(app(unknown = true).copy(screenReader = true, installedDaysAgo = 0))!!
        assertEquals(SpyLevel.DANGER, f.level)
        assertEquals(SpyFix.SCREEN_ACCESS, f.fixes.first())
        assertTrue(f.reasons.any { "installed today" in it })
        assertEquals(SpyFix.REMOVE, f.fixes.last())
    }

    @Test fun unknownAppsTrackingOrReadingSmsAreDangerous() {
        assertEquals(SpyLevel.DANGER, SpyRules.assess(app(unknown = true).copy(locationAlways = true))!!.level)
        assertEquals(SpyLevel.DANGER, SpyRules.assess(app(unknown = true).copy(sms = true))!!.level)
        val cam = SpyRules.assess(app(unknown = true).copy(camera = true))!!
        assertEquals("camera alone: check it", SpyLevel.CHECK, cam.level)
        assertTrue(SpyFix.PERMISSIONS in cam.fixes)
    }

    @Test fun storeAppsWithStrongPowersAreCheckedNotCondemned() {
        val pm = SpyRules.assess(app().copy(screenReader = true))!! // a password manager, for example
        assertEquals(SpyLevel.CHECK, pm.level)
        val two = SpyRules.assess(app().copy(screenReader = true, notificationReader = true))!!
        assertEquals("two spy powers at once", SpyLevel.DANGER, two.level)
    }

    @Test fun remoteControlApps() {
        val plain = SpyRules.assess(app().copy(pkg = "com.anydesk.anydeskandroid", remoteControl = true))!!
        assertEquals(SpyLevel.CHECK, plain.level)
        val withScreen = SpyRules.assess(app().copy(remoteControl = true, screenReader = true))!!
        assertEquals("remote control with screen access", SpyLevel.DANGER, withScreen.level)
        assertTrue("com.teamviewer.quicksupport.market" in SpyRules.REMOTE_CONTROL_APPS)
    }

    @Test fun adminsGetTheAdminFixFirstSoRemovalWorks() {
        val f = SpyRules.assess(app(unknown = true).copy(deviceAdmin = true))!!
        assertEquals(listOf(SpyFix.ADMIN, SpyFix.REMOVE), f.fixes)
    }

    @Test fun keyChangesOnlyWhenPowersChange() {
        val a = SpyRules.assess(app(unknown = true).copy(screenReader = true))!!
        val same = SpyRules.assess(app(unknown = true).copy(screenReader = true))!!
        val more = SpyRules.assess(app(unknown = true).copy(screenReader = true, notificationReader = true))!!
        assertEquals(a.key, same.key)
        assertTrue(a.key != more.key)
    }

    @Test fun dangerousFirst() {
        val check = SpyRules.assess(app().copy(pkg = "a", label = "A", screenReader = true))!!
        val danger = SpyRules.assess(app(unknown = true).copy(pkg = "b", label = "B", screenReader = true))!!
        assertEquals(listOf("b", "a"), SpyRules.sort(listOf(check, danger)).map { it.pkg })
    }
}
