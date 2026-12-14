package com.securevault.app.safe

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.core.content.edit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.DigestInputStream
import java.security.MessageDigest

/** One file opened safely. Only clean copies are kept for pictures and PDFs; the original is gone. */
data class SafeItem(
    val id: String,
    val name: String,
    val kind: FileSniffer.Kind,
    val size: Long,
    val sha256: String,
    val addedAt: Long,
    val pages: Int,
    val reasons: List<String>,
) {
    val group get() = kind.group
}

/**
 * The safe-files library of this copy of the app (personal or vault). Everything is encrypted at rest
 * ([SafeCrypto]) in the app's private storage; no other app can open it, and there is no "open with".
 */
object SafeStore {
    const val MAX_PAGES = 300
    private const val PAGE_WIDTH = 1240
    private const val IMAGE_SIDE = 2560
    private const val MAX_PICTURE_BYTES = 100L * 1024 * 1024
    private const val MAX_MEDIA_BYTES = 500L * 1024 * 1024
    private const val MAX_TEXT_BYTES = 2L * 1024 * 1024

    val wrapper: SafeCrypto.KeyWrapper by lazy { KeystoreWrapper() }

    sealed interface Result {
        data class Done(val item: SafeItem) : Result
        /** A program hiding as a file: not kept. */
        data class Stopped(val verdict: FileSniffer.Verdict) : Result
        /** A type we can't show safely yet. */
        data class Unsupported(val verdict: FileSniffer.Verdict) : Result
        data class Failed(val message: String) : Result
    }

    private fun root(ctx: Context) = File(ctx.filesDir, "safe").apply { mkdirs() }
    private fun dir(ctx: Context, id: String) = File(root(ctx), id)
    fun pageFile(ctx: Context, id: String, n: Int) = File(dir(ctx, id), "page-$n.sve")
    fun mediaFile(ctx: Context, id: String) = File(dir(ctx, id), "media.sve")
    fun textFile(ctx: Context, id: String) = File(dir(ctx, id), "text.sve")

    /** Reads the first bytes and says what the file really is. Blocking. */
    fun check(ctx: Context, uri: Uri, name: String?, mime: String?): FileSniffer.Verdict {
        val head = ctx.contentResolver.openInputStream(uri)!!.use { s ->
            val b = ByteArray(FileSniffer.HEAD_BYTES)
            var n = 0
            while (n < b.size) {
                val r = s.read(b, n, b.size - n)
                if (r < 0) break
                n += r
            }
            b.copyOf(n)
        }
        return FileSniffer.sniff(head, name, mime)
    }

    /** Checks, cleans and keeps a shared file. Blocking; [progress] gets short status lines. */
    fun import(ctx: Context, uri: Uri, name: String, mime: String?, progress: (String) -> Unit): Result {
        val verdict = try {
            check(ctx, uri, name, mime)
        } catch (_: Exception) {
            return Result.Failed("Couldn't read the file. Ask the sender to send it again.")
        }
        if (verdict.level == FileSniffer.Level.DANGER) {
            android.util.Log.w("SafeOpen", "Stopped ${verdict.kind.name}")
            SafeStats.stopped(ctx, name)
            return Result.Stopped(verdict)
        }
        val g = verdict.kind.group
        if (g !in setOf(FileSniffer.Group.IMAGE, FileSniffer.Group.PDF, FileSniffer.Group.VIDEO, FileSniffer.Group.AUDIO,
                FileSniffer.Group.TEXT, FileSniffer.Group.WEB)
        ) {
            return Result.Unsupported(verdict)
        }
        val id = java.util.UUID.randomUUID().toString()
        val d = dir(ctx, id).apply { mkdirs() }
        val digest = MessageDigest.getInstance("SHA-256")
        return try {
            val (size, pages) = when (g) {
                FileSniffer.Group.IMAGE, FileSniffer.Group.PDF -> cleanPictures(ctx, uri, id, g, digest, progress)
                FileSniffer.Group.VIDEO, FileSniffer.Group.AUDIO -> {
                    progress("Locking it in encrypted storage...")
                    val n = ctx.contentResolver.openInputStream(uri)!!.use { s ->
                        mediaFile(ctx, id).outputStream().use { o -> SafeCrypto.encrypt(Capped(DigestInputStream(s, digest), MAX_MEDIA_BYTES), o, wrapper) }
                    }
                    n to 0
                }
                else -> {
                    val bytes = ctx.contentResolver.openInputStream(uri)!!.use { s -> Capped(DigestInputStream(s, digest), MAX_TEXT_BYTES, truncate = true).readBytes() }
                    SafeCrypto.encryptBytes(bytes, textFile(ctx, id), wrapper)
                    bytes.size.toLong() to 0
                }
            }
            val item = SafeItem(
                id = id, name = name, kind = verdict.kind, size = size,
                sha256 = digest.digest().joinToString("") { "%02x".format(it) },
                addedAt = System.currentTimeMillis(), pages = pages, reasons = verdict.reasons,
            )
            SafeCrypto.encryptBytes(toJson(item).toString().toByteArray(), File(d, "meta.sve"), wrapper)
            SafeStats.opened(ctx)
            android.util.Log.i("SafeOpen", "Opened ${item.kind.name} safely (${item.pages} page(s), ${item.size} bytes)")
            Result.Done(item)
        } catch (e: SafeRenderer.SealBroken) {
            d.deleteRecursively()
            SafeStats.stopped(ctx, name)
            Result.Failed(e.message ?: "The sealed viewer stopped.")
        } catch (e: TooBig) {
            d.deleteRecursively()
            Result.Failed(e.message!!)
        } catch (e: Exception) {
            d.deleteRecursively()
            Result.Failed("Couldn't open it safely (${e.javaClass.simpleName}). It may be damaged.")
        }
    }

    private class TooBig(msg: String) : Exception(msg)

    /** Pictures and PDFs: opened in the sealed viewer; only the pixels come back and are kept. */
    private fun cleanPictures(
        ctx: Context, uri: Uri, id: String, g: FileSniffer.Group, digest: MessageDigest, progress: (String) -> Unit,
    ): Pair<Long, Int> {
        progress("Opening it in the sealed viewer...")
        val mem = ctx.contentResolver.openInputStream(uri)!!.use { s -> SafeRenderer.toMemfd(s, MAX_PICTURE_BYTES, digest) }
            ?: throw TooBig("It is bigger than 100 MB, too big to open safely here.")
        val size = mem.statSize
        mem.use {
            SafeRenderer.connect(ctx).use { r ->
                if (g == FileSniffer.Group.IMAGE) {
                    val (bmp, err) = r.decodeImage(ParcelFileDescriptor.dup(mem.fileDescriptor), IMAGE_SIDE)
                    bmp ?: throw IllegalStateException(err)
                    savePage(ctx, id, 0, bmp, photo = true)
                    return size to 1
                }
                val count = r.openPdf(ParcelFileDescriptor.dup(mem.fileDescriptor))
                if (count == -2) throw TooBig("This PDF is locked with a password, so it can't be opened safely here.")
                if (count <= 0) throw IllegalStateException("broken PDF")
                val pages = minOf(count, MAX_PAGES)
                for (i in 0 until pages) {
                    progress("Making a clean copy: page ${i + 1} of $pages")
                    val bmp = r.renderPdfPage(i, PAGE_WIDTH) ?: throw IllegalStateException("page ${i + 1}")
                    savePage(ctx, id, i, bmp, photo = false)
                }
                r.closePdf()
                return size to pages
            }
        }
    }

    private fun savePage(ctx: Context, id: String, n: Int, bmp: Bitmap, photo: Boolean) {
        val out = java.io.ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.WEBP_LOSSY, if (photo) 90 else 85, out)
        bmp.recycle()
        SafeCrypto.encryptBytes(out.toByteArray(), pageFile(ctx, id, n), wrapper)
    }

    /** A clean page as a picture. The bytes are our own WebP, so decoding them is safe. */
    fun loadPage(ctx: Context, id: String, n: Int): Bitmap? = runCatching {
        val b = SafeCrypto.decryptBytes(pageFile(ctx, id, n), wrapper)
        BitmapFactory.decodeByteArray(b, 0, b.size)
    }.getOrNull()

    fun loadText(ctx: Context, id: String): String =
        String(SafeCrypto.decryptBytes(textFile(ctx, id), wrapper), Charsets.UTF_8)

    fun list(ctx: Context): List<SafeItem> =
        root(ctx).listFiles().orEmpty().mapNotNull { d ->
            runCatching { fromJson(JSONObject(String(SafeCrypto.decryptBytes(File(d, "meta.sve"), wrapper)))) }.getOrNull()
                ?: run {
                    // A half-written import (the app was closed) or a file that was changed: remove it.
                    if (System.currentTimeMillis() - d.lastModified() > 3_600_000L) d.deleteRecursively()
                    null
                }
        }.sortedByDescending { it.addedAt }

    fun get(ctx: Context, id: String): SafeItem? = runCatching {
        fromJson(JSONObject(String(SafeCrypto.decryptBytes(File(dir(ctx, id), "meta.sve"), wrapper))))
    }.getOrNull()

    fun delete(ctx: Context, id: String) {
        if (id.matches(Regex("[0-9a-f-]{36}"))) dir(ctx, id).deleteRecursively()
    }

    private fun toJson(i: SafeItem) = JSONObject()
        .put("id", i.id).put("name", i.name).put("kind", i.kind.name).put("size", i.size).put("sha256", i.sha256)
        .put("added", i.addedAt).put("pages", i.pages).put("reasons", JSONArray(i.reasons))

    private fun fromJson(o: JSONObject) = SafeItem(
        id = o.getString("id"), name = o.getString("name"),
        kind = runCatching { FileSniffer.Kind.valueOf(o.getString("kind")) }.getOrDefault(FileSniffer.Kind.UNKNOWN),
        size = o.getLong("size"), sha256 = o.getString("sha256"), addedAt = o.getLong("added"), pages = o.getInt("pages"),
        reasons = o.optJSONArray("reasons")?.let { a -> (0 until a.length()).map { a.getString(it) } }.orEmpty(),
    )

    /** Stops reading at [cap]: throws, or (for text) just ends there. */
    private class Capped(private val s: java.io.InputStream, private val cap: Long, private val truncate: Boolean = false) : java.io.InputStream() {
        private var n = 0L
        override fun read(): Int {
            val b = ByteArray(1)
            return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (n >= cap) {
                if (truncate) return -1
                throw TooBig("It is bigger than ${cap / 1024 / 1024} MB, too big to keep safely here.")
            }
            val r = s.read(b, off, minOf(len.toLong(), cap - n + 1).toInt())
            if (r > 0) n += r
            if (truncate && n > cap) return (r - (n - cap)).toInt().also { n = cap }
            return r
        }
    }
}

/** Counts for the home screen and the weekly report. */
object SafeStats {
    private fun p(ctx: Context) = ctx.applicationContext.getSharedPreferences("safe_stats", Context.MODE_PRIVATE)
    fun opened(ctx: Context) = p(ctx).edit { putInt("opened", p(ctx).getInt("opened", 0) + 1) }
    fun stopped(ctx: Context, name: String) = p(ctx).edit {
        putInt("stopped", p(ctx).getInt("stopped", 0) + 1)
        putString("last_stopped", name.take(80))
        putLong("last_stopped_at", System.currentTimeMillis())
    }
    fun openedCount(ctx: Context) = p(ctx).getInt("opened", 0)
    fun stoppedCount(ctx: Context) = p(ctx).getInt("stopped", 0)
    fun lastStopped(ctx: Context): String? = p(ctx).getString("last_stopped", null)
}
