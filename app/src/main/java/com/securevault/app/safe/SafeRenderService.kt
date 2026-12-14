package com.securevault.app.safe

import android.app.Service
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.pdf.PdfRenderer
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.provider.ContactsContract
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer

/**
 * The sealed viewer. Runs in its own isolated process (see the manifest): Android gives it a fresh
 * user ID with no internet, no storage, no contacts and no access to the app's files. Shared files
 * are opened only here; if one carries an exploit for Android's PDF or picture code, it lands in a
 * process that has nothing to steal and no way to send anything out. It returns pixels only.
 */
class SafeRenderService : Service() {
    private var renderer: PdfRenderer? = null
    private var pdfFd: ParcelFileDescriptor? = null

    private val binder = object : ISafeRenderer.Stub() {
        override fun openPdf(pdf: ParcelFileDescriptor): Int = synchronized(this) {
            closeLocked()
            return try {
                pdfFd = pdf
                val r = PdfRenderer(pdf)
                renderer = r
                r.pageCount
            } catch (_: SecurityException) {
                closeLocked()
                -2
            } catch (_: Throwable) {
                closeLocked()
                -1
            }
        }

        override fun renderPdfPage(index: Int, maxWidth: Int, dest: ParcelFileDescriptor): Boolean = synchronized(this) {
            dest.use {
                val r = renderer ?: return false
                if (index !in 0 until r.pageCount) return false
                return runCatching {
                    r.openPage(index).use { page ->
                        // Pages are measured in points (1/72 inch). Draw at the screen's width, at most 2x.
                        val scale = (maxWidth.toDouble() / page.width).coerceIn(0.1, 4.0)
                        val (w, h) = SafePixels.fit((page.width * scale).toInt(), (page.height * scale).toInt(), SafePixels.MAX_SIDE)
                        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                        bmp.eraseColor(Color.WHITE)
                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        writePixels(bmp, it)
                        bmp.recycle()
                    }
                    true
                }.getOrDefault(false)
            }
        }

        override fun closePdf() = synchronized(this) { closeLocked() }

        override fun decodeImage(input: ParcelFileDescriptor, maxSide: Int, dest: ParcelFileDescriptor): String {
            input.use { inp ->
                dest.use { o ->
                    return try {
                        val bytes = FileInputStream(inp.fileDescriptor).use { s -> readCapped(s, MAX_IMAGE_BYTES) }
                            ?: return "too big"
                        val src = ImageDecoder.createSource(ByteBuffer.wrap(bytes))
                        val decoded = ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                            val (w, h) = SafePixels.fit(info.size.width, info.size.height, maxSide.coerceIn(1, SafePixels.MAX_SIDE))
                            decoder.setTargetSize(w, h)
                        }
                        // Pictures with see-through parts get a white background, like a printout.
                        val flat = Bitmap.createBitmap(decoded.width, decoded.height, Bitmap.Config.ARGB_8888)
                        android.graphics.Canvas(flat).apply {
                            drawColor(Color.WHITE)
                            drawBitmap(decoded, 0f, 0f, null)
                        }
                        decoded.recycle()
                        writePixels(flat, o)
                        flat.recycle()
                        ""
                    } catch (t: Throwable) {
                        t.javaClass.simpleName
                    }
                }
            }
        }

        override fun sealCheck(privateFile: String?): List<String> = listOf(
            "internet=" + reached {
                Socket().use { it.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(1, 1, 1, 1)), 443), 2000) }
            },
            "dns=" + reached { InetAddress.getByName("example.com") },
            "app_files=" + reached { FileInputStream(File(privateFile ?: "/")).use { it.read() } },
            "contacts=" + reached {
                contentResolver.query(ContactsContract.Contacts.CONTENT_URI, null, null, null, null)!!.close()
            },
            "storage=" + reached { File("/sdcard/").list()!!.size },
        )
    }

    private inline fun reached(block: () -> Unit): String = try {
        block()
        "reached"
    } catch (_: Throwable) {
        "blocked"
    }

    private fun closeLocked() {
        runCatching { renderer?.close() }
        runCatching { pdfFd?.close() }
        renderer = null
        pdfFd = null
    }

    private fun writePixels(bmp: Bitmap, out: ParcelFileDescriptor) {
        val buf = ByteBuffer.allocateDirect(bmp.byteCount)
        bmp.copyPixelsToBuffer(buf)
        buf.flip()
        FileOutputStream(out.fileDescriptor).channel.use { ch ->
            ch.position(0)
            ch.write(ByteBuffer.wrap(SafePixels.header(bmp.width, bmp.height)))
            while (buf.hasRemaining()) ch.write(buf)
            ch.truncate(ch.position())
        }
    }

    private fun readCapped(s: java.io.InputStream, cap: Int): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        val b = ByteArray(64 * 1024)
        while (true) {
            val n = s.read(b)
            if (n < 0) break
            if (out.size() + n > cap) return null
            out.write(b, 0, n)
        }
        return out.toByteArray()
    }

    override fun onCreate() {
        super.onCreate()
        android.util.Log.i("SafeRender", "Sealed viewer started: isolated=${android.os.Process.isIsolated()}")
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        synchronized(binder) { closeLocked() }
        super.onDestroy()
    }

    private companion object {
        const val MAX_IMAGE_BYTES = 60 * 1024 * 1024
    }
}
