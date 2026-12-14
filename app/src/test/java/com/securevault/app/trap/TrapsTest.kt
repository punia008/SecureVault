package com.securevault.app.trap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TrapsTest {
    @Test fun tokensAreUniqueAndSafe() {
        val tokens = (1..500).map { Traps.newToken() }.toSet()
        assertEquals(500, tokens.size)
        assertTrue(tokens.all { it.length == 10 && it.all { c -> c in "abcdefghijkmnpqrstuvwxyz23456789" } })
    }

    @Test fun trapHostsAreRecognised() {
        val t = Traps.Trap("abcdefghij", Traps.Kind.NOTE, 0)
        assertEquals("netbanking-abcdefghij.vault-backup.internal", t.host)
        assertTrue(Traps.isTrapHost(t.host))
        assertTrue(Traps.isTrapHost(t.host.uppercase() + "."))
        assertTrue(Traps.isTrapHost("vault-backup.internal"))
        assertFalse(Traps.isTrapHost("vault-backup.internal.evil.com"))
        assertFalse(Traps.isTrapHost("notvault-backup.internal"))
        assertFalse(Traps.isTrapHost("example.com"))
    }

    @Test fun matchFindsTheTrapIncludingSubdomains() {
        val a = Traps.Trap("aaaaaaaaaa", Traps.Kind.PHOTO, 0)
        val b = Traps.Trap("bbbbbbbbbb", Traps.Kind.CONTACT, 0)
        assertEquals(b, Traps.match(listOf(a, b), "support-bbbbbbbbbb.vault-backup.internal"))
        assertEquals(a, Traps.match(listOf(a, b), "www.wallet-aaaaaaaaaa.vault-backup.internal"))
        assertNull(Traps.match(listOf(a, b), "wallet-cccccccccc.vault-backup.internal"))
    }

    @Test fun encodeDecodeRoundTrip() {
        val list = listOf(
            Traps.Trap("aaaaaaaaaa", Traps.Kind.PHOTO, 5, "content://media/external/images/media/12"),
            Traps.Trap("bbbbbbbbbb", Traps.Kind.CONTACT, 6),
        )
        assertEquals(list, Traps.decode(Traps.encode(list)))
        assertEquals(emptyList<Traps.Trap>(), Traps.decode(""))
        assertEquals(emptyList<Traps.Trap>(), Traps.decode("x\tNOPE\t1"))
    }

    @Test fun noteAndPhraseCarryTheLink() {
        val t = Traps.Trap("abcdefghij", Traps.Kind.NOTE, 0)
        assertTrue(t.link in Traps.noteText(t))
        assertEquals(12, Traps.fakeRecoveryPhrase().size)
    }

    @Test fun fakeNumbersAreNeverValidIndianMobiles() {
        repeat(200) {
            val n = FakePeople.invalidIndianNumber()
            assertTrue(n, Regex("""\+91 0\d{4} \d{5}""").matches(n))
        }
        val names = FakePeople.names(25)
        assertEquals(25, names.size)
        assertEquals(25, names.toSet().size)
    }
}
