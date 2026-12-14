package com.securevault.app.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The add-to-vault request comes from outside the vault, so its input is untrusted. */
class PackageNamesTest {
    @Test fun `real package names pass`() {
        listOf("com.android.chrome", "com.google.android.deskclock", "org.app_1.x", "a.b").forEach {
            assertTrue(it, PackageNames.isValid(it))
        }
    }

    @Test fun `malformed or hostile names are rejected`() {
        listOf(
            null, "", "chrome", ".com.app", "com.app.", "com..app", "1com.app", "com.1app",
            "com.app/../../data", "com.app;rm -rf", "com.app\nInjected", "com.app ", "com.äpp",
            "a." + "b".repeat(300),
        ).forEach { assertFalse("$it", PackageNames.isValid(it)) }
    }

    @Test fun `labels are cut to one short line`() {
        assertEquals("Line one line two", PackageNames.cleanLabel("Line one\n\tline two", "pkg"))
        assertEquals(60, PackageNames.cleanLabel("x".repeat(500), "pkg").length)
    }

    @Test fun `missing or blank label falls back to the package name`() {
        assertEquals("com.app.x", PackageNames.cleanLabel(null, "com.app.x"))
        assertEquals("com.app.x", PackageNames.cleanLabel(" \n ", "com.app.x"))
    }
}
