package com.securevault.app.apps

/*
 * Stricter rules for vault apps from unknown sources (not from the phone or a trusted store).
 * Pure logic, no Android calls, so it is unit-tested. UntrustedApps applies it.
 */
object UntrustedRules {
    /**
     * Permission groups an app from an unknown source starts with blocked. These are the ones spyware
     * and banking trojans want. The user can unblock any of them on the app's page.
     * Not blocked: notifications and nearby devices (headphones, watches), which honest apps need often.
     */
    val DEFAULT_BLOCKED = listOf(
        PermGroup.CAMERA,
        PermGroup.MICROPHONE,
        PermGroup.LOCATION,
        PermGroup.CONTACTS,
        PermGroup.PHONE,
        PermGroup.SMS,
        PermGroup.CALENDAR,
        PermGroup.MEDIA,
        PermGroup.SENSORS,
    )

    /** Which of [requested] to block for a new app from an unknown source. */
    fun groupsToBlock(requested: Collection<PermGroup>): List<PermGroup> = DEFAULT_BLOCKED.filter { it in requested }

    /** Apps that still need their first-time blocks. Each app gets them once, so the user's later choices stay. */
    fun needsDefaults(untrusted: Set<String>, alreadyDone: Set<String>): Set<String> = untrusted - alreadyDone

    /**
     * What to pause and resume so that apps from unknown sources only run while Vault Shield is on.
     * [freeze]: pause these now. [release]: resume these now. [pausedByUs]: what to remember as paused by this rule.
     */
    data class Plan(val freeze: Set<String>, val release: Set<String>, val pausedByUs: Set<String>)

    /**
     * @param untrusted apps from unknown sources in the vault right now
     * @param shieldOn Vault Shield is turned on
     * @param ruleOn the user's "Stricter rules for unknown apps" switch
     * @param suspended apps that are paused right now, by anyone
     * @param pausedByUs apps this rule paused earlier
     * @param quotaPaused apps paused for going over their storage limit (that rule resumes them, not this one)
     */
    fun gate(
        untrusted: Set<String>,
        shieldOn: Boolean,
        ruleOn: Boolean,
        suspended: Set<String>,
        pausedByUs: Set<String>,
        quotaPaused: Set<String>,
    ): Plan {
        if (shieldOn || !ruleOn) {
            // Resume only what we paused and what is still paused. Never resume an app the user or the
            // storage limit paused.
            return Plan(emptySet(), (pausedByUs intersect suspended) - quotaPaused, emptySet())
        }
        // Pause every unknown app that runs freely, including one the user resumed by hand.
        // An app the user or the storage limit already paused is left alone and not claimed.
        val freeze = untrusted - suspended
        // Keep earlier claims while the app is still there and paused (a hidden app is not listed as
        // installed, but it is still paused). Forget apps that were removed.
        val keep = pausedByUs intersect (untrusted + suspended)
        return Plan(freeze, emptySet(), keep + freeze)
    }
}
