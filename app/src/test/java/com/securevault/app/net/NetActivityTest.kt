package com.securevault.app.net

import com.securevault.app.net.NetActivity.Connect
import com.securevault.app.net.NetActivity.Lookup
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetActivityTest {
    private val app = "com.example.app"
    private val day = 24L * 60 * 60 * 1000

    @Test fun connectionsGetTheNameTheAppLookedUp() {
        val a = NetActivity()
        a.add(listOf(
            Lookup(app, 1000, "Example.COM.", listOf("93.184.216.34")),
            Connect(app, 1001, "93.184.216.34", 443),
            Connect(app, 1002, "93.184.216.34", 80),
        ))
        val t = a.of(app).single()
        assertEquals("example.com", t.name)
        assertFalse(t.direct)
        assertEquals(1, t.lookups)
        assertEquals(2, t.connects)
        assertEquals(setOf(80, 443), t.ports)
        assertEquals(1002, t.last)
    }

    @Test fun addressesWithoutALookupAreMarkedDirect() {
        val a = NetActivity()
        a.add(listOf(Connect(app, 5, "45.33.32.156", 4444)))
        val t = a.of(app).single()
        assertTrue(t.direct)
        assertEquals("45.33.32.156", t.name)
    }

    @Test fun namesAreRememberedAcrossBatches() {
        val a = NetActivity()
        a.add(listOf(Lookup(app, 1, "cdn.example.net", listOf("1.2.3.4"))))
        val b = NetActivity.decode(a.encode())
        b.add(listOf(Connect(app, 2, "1.2.3.4", 443)))
        assertEquals(listOf("cdn.example.net"), b.of(app).map { it.name })
        assertEquals(1, b.of(app).single().connects)
    }

    @Test fun eachAppIsSeparate() {
        val a = NetActivity()
        a.add(listOf(
            Lookup("one", 1, "a.example", listOf("1.1.1.1")),
            Connect("two", 2, "1.1.1.1", 443), // "two" never looked it up itself
        ))
        assertTrue(a.of("two").single().direct)
        assertEquals(setOf("one", "two"), a.packages())
    }

    @Test fun loopbackIsIgnoredAndNewestComesFirst() {
        val a = NetActivity()
        a.add(listOf(
            Connect(app, 1, "127.0.0.1", 8080),
            Connect(app, 2, "::1", 8080),
            Lookup(app, 3, "old.example", emptyList()),
            Lookup(app, 9, "new.example", emptyList()),
        ))
        assertEquals(listOf("new.example", "old.example"), a.of(app).map { it.name })
    }

    @Test fun pruneDropsOldServersAndKeepsTheNewest() {
        val a = NetActivity()
        a.add(listOf(Lookup(app, 0, "ancient.example", emptyList())) + (1..10).map { Lookup(app, 8 * day + it, "s$it.example", emptyList()) })
        a.prune(now = 8 * day + 20, maxTargets = 3)
        assertEquals(listOf("s10.example", "s9.example", "s8.example"), a.of(app).map { it.name })
        a.prune(now = 30 * day)
        assertTrue("apps with nothing left disappear", a.packages().isEmpty())
    }

    @Test fun encodeAndDecodeKeepEverything() {
        val a = NetActivity()
        a.add(listOf(
            Lookup(app, 10, "example.com", listOf("93.184.216.34", "2606:2800:220:1::")),
            Connect(app, 11, "93.184.216.34", 443),
            Connect(app, 12, "10.0.0.5", 22),
        ))
        val b = NetActivity.decode(a.encode())
        assertEquals(a.encode(), b.encode())
        assertEquals(a.of(app), b.of(app))
    }

    @Test fun hostileTextCantBreakTheFile() {
        val a = NetActivity()
        a.add(listOf(Lookup("evil\tpkg\nA\tfake", 1, "x\texample.com\nT\tinjected\t0\t9\t9\t\t0\t0", listOf("1.2.3.4"))))
        val b = NetActivity.decode(a.encode())
        assertEquals(1, b.packages().size)
        assertEquals(1, b.of(b.packages().single()).size)
        assertFalse(b.encode().contains("injected\t"))
    }

    @Test fun damagedFilesAreReadAsFarAsPossible() {
        val text = "A\tcom.ok\nT\tgood.example\t0\t1\t2\t443\t5\t6\nT\tbroken\tline\nN\t1.2.3.4\nZ\twhat\n"
        val a = NetActivity.decode(text)
        assertEquals(listOf("good.example"), a.of("com.ok").map { it.name })
        assertTrue(NetActivity.decode("").packages().isEmpty())
    }

    @Test fun forgetRemovesAnApp() {
        val a = NetActivity()
        a.add(listOf(Lookup(app, 1, "a.example", emptyList())))
        a.forget(app)
        assertTrue(a.of(app).isEmpty())
    }
}
