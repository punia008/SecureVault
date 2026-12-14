package com.securevault.app.storage

import android.content.Context
import androidx.core.content.edit

/** Small on-device store for vault settings: known apps, storage limits and permission blocks. */
class VaultRegistry(ctx: Context) {
    private val p = ctx.applicationContext.getSharedPreferences("vault_registry", Context.MODE_PRIVATE)

    var blockScreenshots: Boolean
        get() = p.getBoolean(KEY_SCREENSHOTS, true)
        set(value) = p.edit { putBoolean(KEY_SCREENSHOTS, value) }

    /** Android answers "Deny" for vault apps' new permission requests, without asking. */
    var autoDenyPermissions: Boolean
        get() = p.getBoolean("auto_deny_permissions", false)
        set(value) = p.edit { putBoolean("auto_deny_permissions", value) }

    /**
     * Apps from unknown sources start with risky permissions blocked, and stay paused while Vault Shield
     * is off. On unless the user turns it off.
     */
    var strictUnknownApps: Boolean
        get() = p.getBoolean("strict_unknown_apps", true)
        set(value) = p.edit { putBoolean("strict_unknown_apps", value) }

    /**
     * Android's "Install unknown apps" is off in the vault unless the user allows it here. Our own
     * "copy into the vault" installs (full build) lift the block just for that install.
     */
    var allowApkInstalls: Boolean
        get() = p.getBoolean("allow_apk_installs", false)
        set(value) = p.edit { putBoolean("allow_apk_installs", value) }

    /** Apps WE paused because Vault Shield was off (not apps the user paused by hand). */
    fun shieldPaused(): Set<String> = p.getStringSet(KEY_SHIELD_PAUSED, emptySet()).orEmpty().toSet()

    fun setShieldPaused(pkgs: Set<String>) = p.edit { putStringSet(KEY_SHIELD_PAUSED, pkgs) }

    /** Apps from unknown sources that already got their first-time permission blocks. */
    fun defaultsApplied(): Set<String> = p.getStringSet(KEY_DEFAULTS, emptySet()).orEmpty().toSet()

    fun markDefaultsApplied(pkg: String) = p.edit { putStringSet(KEY_DEFAULTS, defaultsApplied() + pkg) }

    // ----- Known apps (so hidden apps still show in the list) -----

    fun knownPackages(): Set<String> = p.getStringSet(KEY_KNOWN, emptySet()).orEmpty().toSet()

    fun remember(pkg: String, label: String) {
        val known = knownPackages()
        p.edit {
            if (pkg !in known) putStringSet(KEY_KNOWN, known + pkg)
            putString("label_$pkg", label)
        }
    }

    fun label(pkg: String): String? = p.getString("label_$pkg", null)

    fun forget(pkg: String) = p.edit {
        putStringSet(KEY_KNOWN, knownPackages() - pkg)
        remove("label_$pkg")
        remove("limit_$pkg")
        remove("deny_$pkg")
        remove("warned_$pkg")
        putStringSet(KEY_QUOTA_PAUSED, quotaPaused() - pkg)
        putStringSet(KEY_SHIELD_PAUSED, shieldPaused() - pkg)
        // A reinstall from an unknown source gets its first-time blocks again.
        putStringSet(KEY_DEFAULTS, defaultsApplied() - pkg)
    }

    // ----- Storage limits -----

    fun limitBytes(pkg: String): Long = p.getLong("limit_$pkg", 0L)

    fun setLimit(pkg: String, bytes: Long) = p.edit {
        if (bytes <= 0) remove("limit_$pkg") else putLong("limit_$pkg", bytes)
        remove("warned_$pkg")
    }

    fun packagesWithLimit(): List<String> =
        p.all.keys.filter { it.startsWith("limit_") }.map { it.removePrefix("limit_") }

    fun hasAnyLimit(): Boolean = p.all.keys.any { it.startsWith("limit_") }

    fun warned(pkg: String): Boolean = p.getBoolean("warned_$pkg", false)

    fun setWarned(pkg: String, value: Boolean) = p.edit { putBoolean("warned_$pkg", value) }

    /** Apps WE paused because of the limit (not apps the user paused by hand). */
    fun quotaPaused(): Set<String> = p.getStringSet(KEY_QUOTA_PAUSED, emptySet()).orEmpty().toSet()

    fun setQuotaPaused(pkg: String, paused: Boolean) = p.edit {
        val now = quotaPaused()
        putStringSet(KEY_QUOTA_PAUSED, if (paused) now + pkg else now - pkg)
    }

    // ----- Permission blocks -----

    fun denials(pkg: String): Set<String> = p.getStringSet("deny_$pkg", emptySet()).orEmpty().toSet()

    fun setDenied(pkg: String, group: String, denied: Boolean) = p.edit {
        val now = denials(pkg)
        val next = if (denied) now + group else now - group
        if (next.isEmpty()) remove("deny_$pkg") else putStringSet("deny_$pkg", next)
    }

    fun allDenials(): Map<String, Set<String>> =
        p.all.keys.filter { it.startsWith("deny_") }
            .associate { key -> key.removePrefix("deny_") to denials(key.removePrefix("deny_")) }

    private companion object {
        const val KEY_SCREENSHOTS = "block_screenshots"
        const val KEY_KNOWN = "known"
        const val KEY_QUOTA_PAUSED = "quota_paused"
        const val KEY_SHIELD_PAUSED = "shield_paused"
        const val KEY_DEFAULTS = "untrusted_defaults_done"
    }
}
