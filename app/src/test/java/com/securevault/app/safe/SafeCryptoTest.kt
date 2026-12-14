package com.securevault.app.safe

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class SafeCryptoTest {
    @get:Rule val tmp = TemporaryFolder()

    /** Stands in for the Keystore on the computer. */
    private val wrapper = object : SafeCrypto.KeyWrapper {
        val master = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
        override fun wrap(key: ByteArray): ByteArray {
            val iv = ByteArray(12) { 7 }
            val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, master, GCMParameterSpec(128, iv)) }
            return iv + c.doFinal(key)
        }
        override fun unwrap(wrapped: ByteArray): ByteArray {
            val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, master, GCMParameterSpec(128, wrapped, 0, 12)) }
            return c.doFinal(wrapped, 12, wrapped.size - 12)
        }
    }

    private fun roundTrip(size: Int) {
        val data = ByteArray(size).also { Random(size.toLong()).nextBytes(it) }
        val f = tmp.newFile()
        SafeCrypto.encryptBytes(data, f, wrapper)
        assertArrayEquals("size $size", data, SafeCrypto.decryptBytes(f, wrapper))
    }

    @Test fun roundTripsAtPieceEdges() {
        val c = SafeCrypto.CHUNK
        for (n in listOf(0, 1, 100, c - 1, c, c + 1, 2 * c, 3 * c + 17)) roundTrip(n)
    }

    @Test fun readsAnyRange() {
        val data = ByteArray(3 * SafeCrypto.CHUNK + 500).also { Random(1).nextBytes(it) }
        val f = tmp.newFile()
        SafeCrypto.encryptBytes(data, f, wrapper)
        SafeCrypto.Reader(f, wrapper).use { r ->
            assertEquals(data.size.toLong(), r.size)
            val buf = ByteArray(1000)
            val pos = SafeCrypto.CHUNK * 2L - 300
            var got = 0
            while (got < buf.size) got += r.read(pos + got, buf, got, buf.size - got)
            assertArrayEquals(data.copyOfRange(pos.toInt(), pos.toInt() + 1000), buf)
            assertEquals(-1, r.read(data.size.toLong(), buf, 0, 10))
        }
    }

    @Test fun contentIsNotPlain() {
        val data = "secret-bank-statement ".repeat(100).toByteArray()
        val f = tmp.newFile()
        SafeCrypto.encryptBytes(data, f, wrapper)
        assertEquals(-1, String(f.readBytes(), Charsets.ISO_8859_1).indexOf("secret-bank"))
    }

    private fun expectCorrupt(f: File) {
        try {
            SafeCrypto.decryptBytes(f, wrapper)
            fail("tampering not detected")
        } catch (_: SafeCrypto.Corrupt) {
        }
    }

    @Test fun detectsChangedByte() {
        val f = tmp.newFile()
        SafeCrypto.encryptBytes(ByteArray(1000) { 1 }, f, wrapper)
        val b = f.readBytes()
        b[b.size - 30] = (b[b.size - 30].toInt() xor 1).toByte()
        f.writeBytes(b)
        expectCorrupt(f)
    }

    @Test fun detectsCutOffEnd() {
        val c = SafeCrypto.CHUNK
        val f = tmp.newFile()
        SafeCrypto.encryptBytes(ByteArray(2 * c + 10) { 3 }, f, wrapper)
        // Drop the last piece entirely: the piece before it was not sealed as "last".
        val b = f.readBytes()
        f.writeBytes(b.copyOf(b.size - (12 + 10 + 16)))
        expectCorrupt(f)
    }

    @Test fun rejectsOtherFiles() {
        val f = tmp.newFile().apply { writeBytes("%PDF-1.7 not ours".toByteArray()) }
        expectCorrupt(f)
    }

    @Test fun pixelsHeader() {
        val h = SafePixels.header(10, 20)
        assertEquals(10 to 20, SafePixels.parse(h, 12L + 10 * 20 * 4))
        assertNull(SafePixels.parse(h, 12L + 10 * 20 * 4 - 1))
        assertNull(SafePixels.parse(SafePixels.header(0, 5), 12))
        assertNull(SafePixels.parse(SafePixels.header(5000, 5), 12L + 5000 * 5 * 4))
        assertEquals(1000 to 500, SafePixels.fit(4000, 2000, 1000))
        assertEquals(300 to 200, SafePixels.fit(300, 200, 1000))
    }
}
