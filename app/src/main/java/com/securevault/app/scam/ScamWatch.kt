package com.securevault.app.scam

import android.content.Context
import android.media.AudioManager
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.apps.SpyRules
import com.securevault.app.notify.Notifications

/** Runs [ScamRules] on what the Shield sees. Called from the tunnel's watch hook (a background thread). */
object ScamWatch {
    private const val TAG = "ScamWatch"
    @Volatile private var remoteSeenAt = 0L
    @Volatile private var remoteName: String? = null

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("scam_watch", Context.MODE_PRIVATE)

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("on", true)
    fun setEnabled(ctx: Context, on: Boolean) = prefs(ctx).edit { putBoolean("on", on) }

    fun alarms(ctx: Context) = prefs(ctx).getInt("alarms", 0)

    fun onLookup(ctx: Context, name: String) {
        if (!enabled(ctx)) return
        ScamRules.remoteApp(name)?.let {
            remoteSeenAt = System.currentTimeMillis()
            remoteName = it
            return
        }
        if (!ScamRules.isMoney(name)) return
        val p = prefs(ctx)
        val alarm = ScamRules.decide(
            ScamRules.Signals(
                now = System.currentTimeMillis(),
                remoteSeenAt = remoteSeenAt.takeIf { it > 0 },
                remoteName = remoteName,
                remoteInstalled = installedRemoteApps(ctx),
                inCall = inCall(ctx),
                lastAlarmAt = p.getLong("last", 0).takeIf { it > 0 },
            ),
        ) ?: return
        Log.w(TAG, "Scam alarm: ${alarm.title}")
        p.edit {
            putLong("last", System.currentTimeMillis())
            putInt("alarms", p.getInt("alarms", 0) + 1)
        }
        val hindi = ctx.resources.configuration.locales[0].language == "hi"
        val title = if (!hindi) alarm.title else ctx.getString(
            if (alarm.remote) com.securevault.app.R.string.warn_scam_title else com.securevault.app.R.string.warn_scam_call_title,
        )
        val text = if (!hindi) alarm.text else ctx.getString(com.securevault.app.R.string.warn_scam_text) + "\n\n" + alarm.text
        Notifications.scamAlarm(ctx, title, text, FamilyHelper.get(ctx))
    }

    private fun installedRemoteApps(ctx: Context): List<String> {
        val pm = ctx.packageManager
        return SpyRules.REMOTE_CONTROL_APPS.mapNotNull { pkg ->
            runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrNull()
        }.distinct()
    }

    /** Phone calls and WhatsApp-style calls both switch the audio mode; no permission needed to read it. */
    private fun inCall(ctx: Context): Boolean = runCatching {
        val m = ctx.getSystemService(AudioManager::class.java).mode
        m == AudioManager.MODE_IN_CALL || m == AudioManager.MODE_IN_COMMUNICATION
    }.getOrDefault(false)
}

/** A person the user trusts, to call with one tap from a scam alarm. Kept on the phone only. */
object FamilyHelper {
    data class Person(val name: String, val number: String)

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("family", Context.MODE_PRIVATE)

    fun get(ctx: Context): Person? {
        val p = prefs(ctx)
        val number = p.getString("number", null) ?: return null
        return Person(p.getString("name", null) ?: number, number)
    }

    fun set(ctx: Context, person: Person?) = prefs(ctx).edit {
        if (person == null) clear() else putString("name", person.name).putString("number", person.number)
    }
}
