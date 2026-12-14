package com.securevault.app.vault

import android.content.Context
import android.os.FileObserver
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.notify.Notifications
import java.io.File

/**
 * Trap file ("canary") in the vault copy's private folder. Normal apps can't open it at all, and
 * this app never reads it. So if anything touches it, it is root, ADB or forensic access:
 * we lock the vault and warn the user. Only works while one of our services is running,
 * and a root attacker can kill us first, so silence does not prove the phone is safe.
 */
object CanaryWatch {
    private const val TAG = "CanaryWatch"
    private const val KEY_ALERT_PENDING = "alert_pending"
    private const val KEY_SEEN = "seen_trip"
    const val FILE_NAME = "backup_keys.db"
    private const val EVENTS = FileObserver.OPEN or FileObserver.ACCESS or FileObserver.MODIFY or
        FileObserver.ATTRIB or FileObserver.DELETE_SELF or FileObserver.MOVE_SELF

    private var observer: FileObserver? = null
    @Volatile private var lastTrip = 0L

    @Synchronized
    fun start(ctx: Context) {
        if (!Vault.isVaultCopy(ctx)) return
        val app = ctx.applicationContext
        showPendingAlert(app)
        if (observer != null || !enabled(app)) return
        val f = File(app.filesDir, FILE_NAME)
        if (!f.exists()) {
            // Looks like something worth stealing. The content is random and means nothing.
            f.writeText("SQLite format 3\u0000" + java.util.UUID.randomUUID())
        }
        observer = object : FileObserver(f, EVENTS) {
            override fun onEvent(event: Int, path: String?) = tripped(app, event)
        }.also { it.startWatching() }
    }

    @Synchronized
    fun stop() {
        observer?.stopWatching()
        observer = null
    }

    private fun tripped(ctx: Context, event: Int) {
        val now = System.currentTimeMillis()
        if (now - lastTrip < 60_000) return // one alarm per minute is enough
        lastTrip = now
        Log.w(TAG, "Trap file touched (event $event)")
        prefs(ctx).edit {
            putLong("last_trip", now)
            putInt("trips", prefs(ctx).getInt("trips", 0) + 1)
        }
        if (!Vault.canLock(ctx)) {
            // Without its own PIN, locking the vault would lock the whole phone: warn only.
            Notifications.canary(ctx, locked = false, at = now)
            return
        }
        // Locking stops the vault user at once and Android deletes the vault's notifications with it,
        // and the personal side can't be told (Android blocks the background start, and we keep no
        // cross-profile channel open on purpose). So save the alert first; it is shown on unlock.
        prefs(ctx).edit(commit = true) { putBoolean(KEY_ALERT_PENDING, true) }
        val locked = runCatching { Vault.lock(ctx).first }.getOrDefault(false)
        if (!locked) {
            prefs(ctx).edit { putBoolean(KEY_ALERT_PENDING, false) }
            Notifications.canary(ctx, locked = false, at = now)
        }
    }

    /** After the vault is unlocked again: explain why it was locked. */
    private fun showPendingAlert(ctx: Context) {
        val p = prefs(ctx)
        if (!p.getBoolean(KEY_ALERT_PENDING, false)) return
        p.edit { putBoolean(KEY_ALERT_PENDING, false) }
        Notifications.canary(ctx, locked = true, at = p.getLong("last_trip", 0))
    }

    /** When the alarm last went off, or 0. Shown on the vault screen until the user dismisses it. */
    fun unseenTrip(ctx: Context): Long {
        val p = prefs(ctx)
        val last = p.getLong("last_trip", 0)
        return if (last > p.getLong(KEY_SEEN, 0)) last else 0
    }

    fun markSeen(ctx: Context) = prefs(ctx).edit { putLong(KEY_SEEN, prefs(ctx).getLong("last_trip", 0)) }

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("enabled", true)

    fun setEnabled(ctx: Context, on: Boolean) {
        prefs(ctx).edit { putBoolean("enabled", on) }
        if (on) start(ctx) else stop()
    }

    fun lastTrip(ctx: Context): Long = prefs(ctx).getLong("last_trip", 0L)

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("canary", Context.MODE_PRIVATE)
}
