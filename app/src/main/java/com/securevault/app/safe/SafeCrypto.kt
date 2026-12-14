package com.securevault.app.safe

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Files at rest. Each file gets its own random key, locked with a key that never leaves Android's
 * Keystore ([KeystoreWrapper]). The content is cut into 64 KB pieces, each sealed with AES-GCM, so a
 * video can be played from the middle without decrypting all of it, and any change, cut or reorder is
 * detected (each piece is tied to its number and to "is this the last piece").
 *
 * Layout: "SVE1" | wrapped key length (2 bytes) | wrapped key | pieces: [12-byte nonce | data + 16-byte tag]
 */
object SafeCrypto {
    const val CHUNK = 64 * 1024
    private const val NONCE = 12
    private const val TAG = 16
    private const val STRIDE = NONCE + CHUNK + TAG
    private val MAGIC = "SVE1".toByteArray()
    private val random = SecureRandom()

    /** Locks and unlocks the per-file keys. */
    interface KeyWrapper {
        fun wrap(key: ByteArray): ByteArray
        fun unwrap(wrapped: ByteArray): ByteArray
    }

    class Corrupt(msg: String) : java.io.IOException(msg)

    /** Writes [input] encrypted to [out]. Returns the number of plain bytes. */
    fun encrypt(input: InputStream, out: OutputStream, wrapper: KeyWrapper): Long {
        val w = Writer(out, wrapper)
        val buf = ByteArray(CHUNK)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            w.write(buf, 0, n)
            total += n
        }
        w.close()
        return total
    }

    fun encryptBytes(data: ByteArray, file: File, wrapper: KeyWrapper) {
        file.outputStream().use { encrypt(data.inputStream(), it, wrapper) }
    }

    fun decryptBytes(file: File, wrapper: KeyWrapper, cap: Long = 64L * 1024 * 1024): ByteArray {
        Reader(file, wrapper).use { r ->
            if (r.size > cap) throw Corrupt("too big")
            val out = ByteArray(r.size.toInt())
            var pos = 0
            while (pos < out.size) {
                val n = r.read(pos.toLong(), out, pos, out.size - pos)
                if (n <= 0) throw Corrupt("short read")
                pos += n
            }
            return out
        }
    }

    private fun aad(index: Long, last: Boolean) = ByteBuffer.allocate(9).putLong(index).put(if (last) 1 else 0).array()

    /** Encrypting stream. The last piece is written by [close], so always close it. */
    class Writer(private val out: OutputStream, wrapper: KeyWrapper) : OutputStream() {
        private val key = ByteArray(32).also { random.nextBytes(it) }
        private val spec = SecretKeySpec(key, "AES")
        private val buf = ByteArray(CHUNK)
        private var fill = 0
        private var index = 0L
        private var closed = false

        init {
            val wrapped = wrapper.wrap(key)
            out.write(MAGIC)
            out.write(byteArrayOf((wrapped.size shr 8).toByte(), wrapped.size.toByte()))
            out.write(wrapped)
        }

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            var o = off
            var left = len
            while (left > 0) {
                // A full buffer is written only when more data comes, so the last piece is always known.
                if (fill == CHUNK) flushChunk(last = false)
                val n = minOf(left, CHUNK - fill)
                System.arraycopy(b, o, buf, fill, n)
                fill += n
                o += n
                left -= n
            }
        }

        private fun flushChunk(last: Boolean) {
            val nonce = ByteArray(NONCE).also { random.nextBytes(it) }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, spec, GCMParameterSpec(TAG * 8, nonce))
            c.updateAAD(aad(index, last))
            out.write(nonce)
            out.write(c.doFinal(buf, 0, fill))
            index++
            fill = 0
        }

        override fun close() {
            if (closed) return
            closed = true
            flushChunk(last = true)
            out.flush()
            out.close()
            key.fill(0)
        }
    }

    /** Random-access decryption: read any range; only the pieces it touches are decrypted. */
    class Reader(file: File, wrapper: KeyWrapper) : AutoCloseable {
        private val raf = RandomAccessFile(file, "r")
        private val spec: SecretKeySpec
        private val dataStart: Long
        private val pieces: Long
        val size: Long
        private var cachedIndex = -1L
        private var cached = ByteArray(0)

        init {
            val magic = ByteArray(4)
            raf.readFully(magic)
            if (!magic.contentEquals(MAGIC)) throw Corrupt("not a vault file")
            val len = raf.readUnsignedShort()
            if (len !in 16..1024) throw Corrupt("bad key")
            val wrapped = ByteArray(len)
            raf.readFully(wrapped)
            val key = wrapper.unwrap(wrapped)
            spec = SecretKeySpec(key, "AES")
            key.fill(0)
            dataStart = 6L + len
            val body = raf.length() - dataStart
            if (body < NONCE + TAG) throw Corrupt("empty")
            pieces = (body + STRIDE - 1) / STRIDE
            val lastLen = body - (pieces - 1) * STRIDE - NONCE - TAG
            if (lastLen < 0) throw Corrupt("cut")
            size = (pieces - 1) * CHUNK + lastLen
        }

        private fun piece(i: Long): ByteArray {
            if (i == cachedIndex) return cached
            val last = i == pieces - 1
            val start = dataStart + i * STRIDE
            val len = if (last) (raf.length() - start).toInt() else STRIDE
            val raw = ByteArray(len)
            raf.seek(start)
            raf.readFully(raw)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, spec, GCMParameterSpec(TAG * 8, raw, 0, NONCE))
            c.updateAAD(aad(i, last))
            cached = try {
                c.doFinal(raw, NONCE, len - NONCE)
            } catch (e: javax.crypto.AEADBadTagException) {
                throw Corrupt("changed or damaged")
            }
            cachedIndex = i
            return cached
        }

        /** Reads up to [len] bytes at [pos]. Returns -1 at the end. */
        @Synchronized
        fun read(pos: Long, dst: ByteArray, off: Int, len: Int): Int {
            if (pos >= size) return -1
            if (len == 0) return 0
            val i = pos / CHUNK
            val p = piece(i)
            val inPiece = (pos - i * CHUNK).toInt()
            val n = minOf(len, p.size - inPiece)
            System.arraycopy(p, inPiece, dst, off, n)
            return n
        }

        fun inputStream(): InputStream = object : InputStream() {
            private var pos = 0L
            override fun read(): Int {
                val b = ByteArray(1)
                return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xFF
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val n = this@Reader.read(pos, b, off, len)
                if (n > 0) pos += n
                return n
            }
        }

        override fun close() = raf.close()
    }
}

/** The per-file keys are locked with an AES key that lives in Android's Keystore and can't be copied out. */
class KeystoreWrapper(private val alias: String = "safe_files_v1") : SafeCrypto.KeyWrapper {
    private fun master(): javax.crypto.SecretKey {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? javax.crypto.SecretKey)?.let { return it }
        val gen = javax.crypto.KeyGenerator.getInstance(android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            android.security.keystore.KeyGenParameterSpec.Builder(
                alias,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    override fun wrap(key: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, master())
        val iv = c.iv
        return byteArrayOf(iv.size.toByte()) + iv + c.doFinal(key)
    }

    override fun unwrap(wrapped: ByteArray): ByteArray {
        val ivLen = wrapped[0].toInt()
        if (ivLen !in 8..16 || wrapped.size < 1 + ivLen + 16) throw SafeCrypto.Corrupt("bad key")
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, master(), GCMParameterSpec(128, wrapped, 1, ivLen))
        return c.doFinal(wrapped, 1 + ivLen, wrapped.size - 1 - ivLen)
    }
}
