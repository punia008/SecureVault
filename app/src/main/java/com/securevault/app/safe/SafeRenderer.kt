package com.securevault.app.safe

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.system.Os
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.InputStream
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * The app's side of the sealed viewer. Blocking calls: use from a background thread. Files are passed
 * as in-memory files (memfd), so a shared file's bytes are never written to disk unencrypted.
 */
class SafeRenderer private constructor(private val ctx: Context, private val conn: ServiceConnection, private val api: ISafeRenderer) : AutoCloseable {

    class SealBroken(message: String) : Exception(message)

    /** Pages, or -1 broken, -2 password protected. */
    fun openPdf(pdf: ParcelFileDescriptor): Int = pdf.use { call { api.openPdf(it) } }

    fun renderPdfPage(index: Int, maxWidth: Int): Bitmap? {
        val out = memfd("page")
        return out.use {
            val ok = ParcelFileDescriptor.dup(it.fileDescriptor).use { d -> call { api.renderPdfPage(index, maxWidth, d) } }
            if (ok) readPixels(it) else null
        }
    }

    fun decodeImage(input: ParcelFileDescriptor, maxSide: Int): Pair<Bitmap?, String> {
        val out = memfd("image")
        return out.use {
            val err = input.use { i -> ParcelFileDescriptor.dup(it.fileDescriptor).use { d -> call { api.decodeImage(i, maxSide, d) } } }
            if (err.isEmpty()) (readPixels(it) to "") else (null to err)
        }
    }

    fun sealCheck(privateFile: String): Map<String, Boolean> = call { api.sealCheck(privateFile) }
        .associate { it.substringBefore('=') to (it.substringAfter('=') == "blocked") }

    fun closePdf() = runCatching { call { api.closePdf() } }

    override fun close() {
        runCatching { ctx.unbindService(conn) }
    }

    /** A call that may not take forever: a file made to hang the viewer is treated like one that crashes it. */
    private fun <T> call(block: () -> T): T {
        val f = worker.submit<T> { block() }
        return try {
            f.get(CALL_TIMEOUT_S, TimeUnit.SECONDS)
        } catch (_: TimeoutException) {
            f.cancel(true)
            close()
            throw SealBroken("The file took too long to open. It may be broken or made to attack phones.")
        } catch (e: java.util.concurrent.ExecutionException) {
            if (e.cause is android.os.DeadObjectException || e.cause is android.os.RemoteException) {
                throw SealBroken("The file crashed the sealed viewer. It may be broken or made to attack phones. Nothing left the sealed space.")
            }
            throw e.cause ?: e
        }
    }

    private fun readPixels(pfd: ParcelFileDescriptor): Bitmap? {
        val ch = FileInputStream(pfd.fileDescriptor).channel
        val size = ch.size()
        if (size < SafePixels.HEADER) return null
        val head = java.nio.ByteBuffer.allocate(SafePixels.HEADER)
        ch.read(head, 0)
        val (w, h) = SafePixels.parse(head.array(), size) ?: return null
        val map = ch.map(FileChannel.MapMode.READ_ONLY, SafePixels.HEADER.toLong(), size - SafePixels.HEADER)
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        bmp.copyPixelsFromBuffer(map)
        return bmp
    }

    companion object {
        private const val CALL_TIMEOUT_S = 30L
        private val worker = Executors.newCachedThreadPool { r -> Thread(r, "safe-render-call").apply { isDaemon = true } }

        /** Starts the sealed viewer and waits for it (at most 10 s). */
        fun connect(ctx: Context): SafeRenderer {
            val app = ctx.applicationContext
            val latch = CountDownLatch(1)
            var binder: IBinder? = null
            val conn = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                    binder = service
                    latch.countDown()
                }

                override fun onServiceDisconnected(name: ComponentName?) {}
            }
            val ok = app.bindService(Intent(app, SafeRenderService::class.java), conn, Context.BIND_AUTO_CREATE)
            if (!ok || !latch.await(10, TimeUnit.SECONDS) || binder == null) {
                runCatching { app.unbindService(conn) }
                throw SealBroken("The sealed viewer didn't start. Try again.")
            }
            return SafeRenderer(app, conn, ISafeRenderer.Stub.asInterface(binder))
        }

        /** A file that lives only in memory. */
        fun memfd(name: String): ParcelFileDescriptor {
            val fd: FileDescriptor = Os.memfd_create("sv-$name", 0)
            return ParcelFileDescriptor.dup(fd).also { Os.close(fd) }
        }

        /**
         * Copies [input] into an in-memory file, at most [cap] bytes, and fingerprints it on the way.
         * Returns null when it is bigger than [cap].
         */
        fun toMemfd(input: InputStream, cap: Long, digest: MessageDigest?): ParcelFileDescriptor? {
            val pfd = memfd("in")
            val out = java.io.FileOutputStream(pfd.fileDescriptor)
            val buf = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > cap) {
                    pfd.close()
                    return null
                }
                digest?.update(buf, 0, n)
                out.write(buf, 0, n)
            }
            Os.lseek(pfd.fileDescriptor, 0, android.system.OsConstants.SEEK_SET)
            return pfd
        }
    }
}
