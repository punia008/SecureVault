package com.securevault.app.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PermGroupTest {
    @Test fun `every group has permissions with full names`() {
        PermGroup.entries.forEach { g ->
            assertTrue("${g.name} is empty", g.perms.isNotEmpty())
            g.perms.forEach { assertTrue("$it", it.startsWith("android.permission.")) }
        }
    }

    @Test fun `no permission is in two groups`() {
        val all = PermGroup.entries.flatMap { it.perms }
        assertEquals(all.groupBy { it }.filterValues { it.size > 1 }.keys.toString(), all.size, all.toSet().size)
    }

    @Test fun `dangerous permissions an attacker wants are covered`() {
        val all = PermGroup.entries.flatMap { it.perms }.toSet()
        listOf(
            "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.READ_CONTACTS", "android.permission.READ_SMS", "android.permission.READ_CALL_LOG",
            "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_EXTERNAL_STORAGE",
        ).forEach { assertTrue("$it not blockable", it in all) }
    }
}
