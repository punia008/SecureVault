package com.securevault.app.upi

import com.securevault.app.upi.UpiCheck.Level
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigDecimal

class UpiCheckTest {
    private fun check(s: String) = UpiCheck.assess(UpiCheck.parse(s)!!)

    @Test fun parsesAPaymentQr() {
        val r = UpiCheck.parse("upi://pay?pa=shop.kumar@okicici&pn=Kumar%20Stores&am=250.50&cu=INR&tn=Groceries&mc=5411")!!
        assertEquals("shop.kumar@okicici", r.payeeAddress)
        assertEquals("Kumar Stores", r.payeeName)
        assertEquals(BigDecimal("250.50"), r.amount)
        assertEquals("Groceries", r.note)
        assertEquals("5411", r.merchantCode)
    }

    @Test fun notUpi() {
        assertNull(UpiCheck.parse("https://example.com"))
        assertNull(UpiCheck.parse("hello"))
    }

    @Test fun normalShopPaymentIsOk() {
        val v = check("upi://pay?pa=shop.kumar@okicici&pn=Kumar%20Stores&am=250&cu=INR&mc=5411")
        assertEquals(Level.OK, v.level)
        assertTrue(v.headline, v.headline.contains("SENDS ₹250"))
        assertTrue(v.headline.contains("Kumar Stores"))
    }

    @Test fun refundScamIsDanger() {
        val v = check("upi://pay?pa=9876543210@ybl&pn=Amazon%20Refund&am=4999&tn=Scan%20to%20receive%20refund")
        assertEquals(Level.DANGER, v.level)
        assertTrue(v.points.any { it.contains("never gives you money") })
        assertTrue(v.points.any { it.contains("phone-number UPI ID") })
    }

    @Test fun hindiPrizeNoteIsDanger() {
        assertEquals(Level.DANGER, check("upi://pay?pa=a.b@okaxis&pn=KBC&tn=%E0%A4%87%E0%A4%A8%E0%A4%BE%E0%A4%AE").level)
    }

    @Test fun mandateIsDanger() {
        val v = check("upi://mandate?pa=x.y@okhdfcbank&pn=Some%20App&am=999")
        assertEquals(Level.DANGER, v.level)
        assertTrue(v.headline.contains("AUTOMATIC"))
    }

    @Test fun badOrMissingAddress() {
        assertEquals(Level.DANGER, check("upi://pay?pn=Someone&am=10").level)
        assertEquals(Level.DANGER, check("upi://pay?pa=not-an-id&pn=Someone").level)
    }

    @Test fun amounts() {
        assertEquals(Level.CAUTION, check("upi://pay?pa=a.b@okaxis&pn=A&am=15000").level)
        assertEquals(Level.DANGER, check("upi://pay?pa=a.b@okaxis&pn=A&am=250000").level)
        assertEquals("₹12,34,567", UpiCheck.rupees(BigDecimal(1234567)))
        assertEquals("₹999.50", UpiCheck.rupees(BigDecimal("999.5")))
        assertEquals("₹100", UpiCheck.rupees(BigDecimal("100")))
    }

    @Test fun noAmountNoName() {
        val v = check("upi://pay?pa=a.b@okaxis")
        assertEquals(Level.CAUTION, v.level)
        assertTrue(v.headline.contains("You type the amount"))
    }

    @Test fun firstValueWins() {
        // A second "pa" hidden at the end must not change what we show.
        assertEquals("good@okaxis", UpiCheck.parse("upi://pay?pa=good@okaxis&pn=A&pa=bad@ybl")!!.payeeAddress)
    }
}
