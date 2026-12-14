package com.securevault.app.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkCheckTest {
    private fun v(url: String, blocked: ((String) -> Boolean)? = null) = LinkCheck.check(url, blocked).verdict

    @Test fun findsLinksInMessages() {
        val text = "Dear customer, your KYC is pending. Update now: https://sbi-kyc-update.xyz/login. Or www.example.com!"
        assertEquals(listOf("https://sbi-kyc-update.xyz/login", "www.example.com"), LinkCheck.extractLinks(text))
    }

    @Test fun realSitesHaveNoKnownProblems() {
        assertEquals(LinkCheck.Verdict.NO_KNOWN_PROBLEMS, v("https://www.onlinesbi.sbi/"))
        assertEquals(LinkCheck.Verdict.NO_KNOWN_PROBLEMS, v("https://www.amazon.in/dp/B0123"))
        assertEquals(LinkCheck.Verdict.NO_KNOWN_PROBLEMS, v("https://wikipedia.org/wiki/India"))
        assertEquals("a brand inside a word is not a brand", LinkCheck.Verdict.NO_KNOWN_PROBLEMS, v("https://www.raspbian.org/"))
        assertEquals(LinkCheck.Verdict.NO_KNOWN_PROBLEMS, v("https://paytmmall.com/offers"))
    }

    @Test fun fakeBankLinksAreDangerous() {
        val r = LinkCheck.check("https://sbi-kyc-update.xyz/login", null)
        assertEquals(LinkCheck.Verdict.DANGER, r.verdict)
        assertTrue(r.reasons.any { "SBI" in it })
        assertEquals(LinkCheck.Verdict.DANGER, v("https://hdfc-netbanking-secure.com"))
    }

    @Test fun apkDownloadsAndListedSitesAreDangerous() {
        assertEquals(LinkCheck.Verdict.DANGER, v("https://files.example.com/wedding-card.apk"))
        assertEquals(LinkCheck.Verdict.DANGER, v("https://tracker.example.net/x") { it == "tracker.example.net" })
        assertEquals(LinkCheck.Verdict.DANGER, v("https://www.google.com@evil.example/"))
    }

    @Test fun smallSignsAreSuspicious() {
        assertEquals(LinkCheck.Verdict.SUSPICIOUS, v("https://bit.ly/3abcd"))
        assertEquals(LinkCheck.Verdict.SUSPICIOUS, v("https://my-shop.top/"))
        assertEquals(LinkCheck.Verdict.SUSPICIOUS, v("https://xn--pple-43d.com/"))
        assertEquals(LinkCheck.Verdict.SUSPICIOUS, v("not a link"))
    }
}
