package com.securevault.app.apps

import android.content.Context
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.PanicMode
import com.securevault.app.vault.SleepSchedule

/**
 * Several rules pause vault apps: quarantine, sleep hours, panic, storage limits, and "unknown apps wait
 * for the Shield". Each remembers what it paused. A rule may only resume an app no other rule still holds;
 * otherwise, for example, turning the Shield on would wake a quarantined app.
 */
object PauseHolds {
    enum class Rule { QUARANTINE, SLEEP, PANIC, STORAGE_LIMIT, WAIT_FOR_SHIELD }

    /** Apps that a rule other than [except] still wants paused. */
    fun heldByOthers(ctx: Context, except: Rule): Set<String> {
        val reg = VaultRegistry(ctx)
        val out = HashSet<String>()
        if (except != Rule.QUARANTINE) out += Quarantine.all(ctx).keys
        if (except != Rule.SLEEP) out += SleepSchedule.paused(ctx)
        if (except != Rule.PANIC) out += PanicMode.held(ctx)
        if (except != Rule.STORAGE_LIMIT) out += reg.quotaPaused()
        if (except != Rule.WAIT_FOR_SHIELD) out += reg.shieldPaused()
        return out
    }

    /** Pure part, for tests: what [rule] may resume out of [wantsToResume]. */
    fun mayResume(wantsToResume: Set<String>, heldByOthers: Set<String>): Set<String> = wantsToResume - heldByOthers
}
