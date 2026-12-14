package com.securevault.app.trap

import android.content.ContentValues
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.net.Uri
import android.provider.MediaStore
import android.util.Log
import androidx.core.content.edit
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Plants and removes the trap files in the vault's own storage (never the personal side). We create them
 * through MediaStore, so no storage permission is needed and Android lets only us delete them. Other vault
 * apps can read the photo if they have photo access, and the note only with "all files" access: exactly the
 * apps worth watching.
 */
object TrapStore {
    private const val TAG = "TrapStore"

    fun list(ctx: Context): List<Traps.Trap> = Traps.decode(prefs(ctx).getString("traps", "").orEmpty())

    fun planted(ctx: Context) = list(ctx).isNotEmpty()

    @Synchronized
    fun plant(ctx: Context): Int {
        val have = list(ctx).map { it.kind }.toSet()
        val added = mutableListOf<Traps.Trap>()
        if (Traps.Kind.PHOTO !in have) runCatching { plantPhoto(ctx) }.onFailure { Log.w(TAG, "Photo trap failed", it) }.getOrNull()?.let { added += it }
        if (Traps.Kind.NOTE !in have) runCatching { plantNote(ctx) }.onFailure { Log.w(TAG, "Note trap failed", it) }.getOrNull()?.let { added += it }
        if (Traps.Kind.CONTACT !in have) runCatching { TrapContacts.plant(ctx) }.onFailure { Log.w(TAG, "Contact trap failed", it) }.getOrNull()?.let { added += it }
        save(ctx, list(ctx) + added)
        Log.i(TAG, "Planted ${added.size} trap(s)")
        return added.size
    }

    @Synchronized
    fun remove(ctx: Context) {
        for (t in list(ctx)) {
            runCatching {
                if (t.kind == Traps.Kind.CONTACT) TrapContacts.remove(ctx, t) else if (t.uri.isNotEmpty()) ctx.contentResolver.delete(Uri.parse(t.uri), null, null)
            }.onFailure { Log.w(TAG, "Could not remove ${t.kind}", it) }
        }
        save(ctx, emptyList())
    }

    private fun plantPhoto(ctx: Context): Traps.Trap {
        val trap = Traps.Trap(Traps.newToken(), Traps.Kind.PHOTO, System.currentTimeMillis())
        val words = Traps.fakeRecoveryPhrase()
        val bmp = Bitmap.createBitmap(1080, 1500, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.WHITE)
        val title = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 56f; typeface = Typeface.DEFAULT_BOLD; color = Color.BLACK }
        val body = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 48f; color = Color.BLACK }
        val small = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 36f; color = Color.DKGRAY }
        c.drawText("Secret Recovery Phrase", 80f, 160f, title)
        c.drawText("Write it down. Never share it.", 80f, 230f, small)
        words.forEachIndexed { i, w ->
            val x = if (i % 2 == 0) 80f else 560f
            c.drawText("${i + 1}. $w", x, 360f + (i / 2) * 110f, body)
        }
        c.drawText("Backup and restore:", 80f, 1130f, small)
        c.drawText(trap.link, 80f, 1190f, small)
        val name = "Screenshot_" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(System.currentTimeMillis() - 86_400_000L * 40)) + ".jpg"
        val values = ContentValues().apply {
            put(MediaStore.Images.Media.DISPLAY_NAME, name)
            put(MediaStore.Images.Media.MIME_TYPE, "image/jpeg")
            put(MediaStore.Images.Media.RELATIVE_PATH, "Pictures/Screenshots")
            put(MediaStore.Images.Media.IS_PENDING, 1)
        }
        val r = ctx.contentResolver
        val uri = r.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values) ?: error("MediaStore refused the photo")
        r.openOutputStream(uri)!!.use { bmp.compress(Bitmap.CompressFormat.JPEG, 90, it) }
        bmp.recycle()
        r.update(uri, ContentValues().apply { put(MediaStore.Images.Media.IS_PENDING, 0) }, null, null)
        return trap.copy(uri = uri.toString())
    }

    private fun plantNote(ctx: Context): Traps.Trap {
        val trap = Traps.Trap(Traps.newToken(), Traps.Kind.NOTE, System.currentTimeMillis())
        fun values(folder: String) = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "passwords.txt")
            put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
            put(MediaStore.MediaColumns.RELATIVE_PATH, folder)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val r = ctx.contentResolver
        // Documents first (where people keep notes); some phones only let apps add text files to Download.
        val uri = runCatching { r.insert(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY), values("Documents")) }.getOrNull()
            ?: r.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values("Download"))
            ?: error("MediaStore refused the note")
        r.openOutputStream(uri)!!.use { it.write(Traps.noteText(trap).toByteArray()) }
        r.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
        return trap.copy(uri = uri.toString())
    }

    private fun save(ctx: Context, traps: List<Traps.Trap>) = prefs(ctx).edit(commit = true) { putString("traps", Traps.encode(traps)) }

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("traps", Context.MODE_PRIVATE)
}
