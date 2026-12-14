package com.securevault.app.storage

import com.securevault.app.storage.QuotaPolicy.Sample
import com.securevault.app.vault.RootCheck
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AdaptiveQuotaTest {
    private val gb = 1L shl 30

    @Test fun farFromTheLimitChecksRarely() {
        assertEquals(QuotaPolicy.MAX_DELAY_MS, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb / 10, gb))))
        assertEquals(QuotaPolicy.MAX_DELAY_MS, QuotaPolicy.nextCheckDelayMs(emptyList()))
    }

    @Test fun closeToTheLimitChecksSooner() {
        assertEquals(60_000L, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb / 100 * 80, gb))))
        assertEquals(30_000L, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb / 100 * 95, gb))))
        assertEquals(QuotaPolicy.MIN_DELAY_MS, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb, gb))))
    }

    @Test fun fastGrowthChecksBeforeHalfTheHeadroomIsGone() {
        val mb = 1L shl 20
        // 3.5 of 4 GB used, 512 MB left, growing 10 MB/s: full in 51.2 s, so check after 25.6 s.
        val d = QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb / 2 * 7, gb * 4, 10.0 * mb), Sample(0, gb)))
        assertEquals(25_600L, d)
        // 512 MB left at 100 MB/s = 2.56 s, clamped to the 10 s minimum.
        assertEquals(QuotaPolicy.MIN_DELAY_MS, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb / 2, gb, 100.0 * mb))))
    }

    @Test fun appsWithoutALimitAreIgnored() {
        assertEquals(QuotaPolicy.MAX_DELAY_MS, QuotaPolicy.nextCheckDelayMs(listOf(Sample(gb, 0, 1e9))))
    }
}

class RootCheckTest {
    private fun facts(
        tags: String = "release-keys", type: String = "user", su: List<String> = emptyList(),
        apps: List<String> = emptyList(), vb: String? = "green",
    ) = RootCheck.Facts(tags, type, su, apps, vb)

    @Test fun cleanPhoneHasNoSigns() = assertTrue(RootCheck.assess(facts()).isEmpty())

    @Test fun eachSignIsReported() {
        assertEquals(1, RootCheck.assess(facts(apps = listOf("Magisk"))).size)
        assertEquals(1, RootCheck.assess(facts(su = listOf("/system/xbin/su"))).size)
        assertEquals(1, RootCheck.assess(facts(tags = "test-keys")).size)
        assertEquals(1, RootCheck.assess(facts(type = "userdebug")).size)
        assertEquals(listOf("The bootloader is unlocked"), RootCheck.assess(facts(vb = "orange")))
        assertTrue(RootCheck.assess(facts(vb = null)).isEmpty())
    }
}
