package com.securevault.app.net

import android.content.Context
import androidx.core.content.edit
import com.securevault.app.BuildConfig
import java.time.LocalDate

/** Vault Shield settings, kept on the phone only. */
class ShieldSettings(ctx: Context) {
    private val p = ctx.applicationContext.getSharedPreferences("shield", Context.MODE_PRIVATE)

    /** The user read the VPN disclosure and tapped "Agree" (Play requires this before the VPN starts). */
    var consented: Boolean
        get() = p.getBoolean("consented", false)
        set(v) = p.edit { putBoolean("consented", v) }

    var enabled: Boolean
        get() = p.getBoolean("enabled", false)
        set(v) = p.edit { putBoolean("enabled", v) }

    /** Block all vault internet while the Shield is not running ("lockdown"). */
    var lockdown: Boolean
        get() = p.getBoolean("lockdown", true)
        set(v) = p.edit { putBoolean("lockdown", v) }

    /** Also block other encrypted-DNS services and DNS-over-TLS, so apps can't skip the filter. */
    var strict: Boolean
        get() = p.getBoolean("strict", false)
        set(v) = p.edit { putBoolean("strict", v) }

    var dohId: String
        get() = p.getString("doh", null) ?: DohServers.default(BuildConfig.AD_BLOCKING).id
        set(v) = p.edit { putString("doh", v) }

    fun dohServer() = DohServers.byId(dohId, BuildConfig.AD_BLOCKING)

    fun listEnabled(src: BlocklistSource): Boolean = p.getBoolean("list_${src.id}", src.defaultOn)

    fun setListEnabled(src: BlocklistSource, on: Boolean) = p.edit { putBoolean("list_${src.id}", on) }

    var customBlocked: Set<String>
        get() = p.getStringSet("custom_blocked", emptySet()).orEmpty().toSet()
        set(v) = p.edit { putStringSet("custom_blocked", v) }

    var customAllowed: Set<String>
        get() = p.getStringSet("custom_allowed", emptySet()).orEmpty().toSet()
        set(v) = p.edit { putStringSet("custom_allowed", v) }

    /** Vault apps that skip the Shield (they break with it). They still get internet. */
    var skipApps: Set<String>
        get() = p.getStringSet("skip_apps", emptySet()).orEmpty().toSet()
        set(v) = p.edit { putStringSet("skip_apps", v) }

    // ----- download info per list -----

    fun listCount(id: String) = p.getInt("count_$id", 0)
    fun listUpdatedAt(id: String) = p.getLong("updated_$id", 0L)
    fun listEtag(id: String): String? = p.getString("etag_$id", null)

    fun saveListInfo(id: String, count: Int, etag: String?, at: Long) = p.edit {
        putInt("count_$id", count)
        putLong("updated_$id", at)
        if (etag != null) putString("etag_$id", etag) else remove("etag_$id")
    }

    var lastUpdateError: String?
        get() = p.getString("update_error", null)
        set(v) = p.edit { if (v == null) remove("update_error") else putString("update_error", v) }

    // ----- counters -----

    fun addBlocked(n: Long) {
        if (n <= 0) return
        val today = LocalDate.now().toString()
        p.edit {
            val sameDay = p.getString("blocked_day", null) == today
            putString("blocked_day", today)
            putLong("blocked_today", (if (sameDay) p.getLong("blocked_today", 0) else 0) + n)
            putLong("blocked_total", p.getLong("blocked_total", 0) + n)
        }
    }

    fun blockedToday(): Long =
        if (p.getString("blocked_day", null) == LocalDate.now().toString()) p.getLong("blocked_today", 0) else 0

    fun blockedTotal(): Long = p.getLong("blocked_total", 0)

    var lastError: String?
        get() = p.getString("last_error", null)
        set(v) = p.edit { if (v == null) remove("last_error") else putString("last_error", v) }
}
