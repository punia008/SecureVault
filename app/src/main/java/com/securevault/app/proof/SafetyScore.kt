package com.securevault.app.proof

/**
 * The safety score on the home screen: 0-100, from things the user can see and fix. Pure, so it can be
 * tested. A single real danger (a spy app, a rooted phone) caps the score below 50, however good the rest is.
 */
object SafetyScore {
    data class Facts(
        val vaultSide: Boolean,
        val hasVault: Boolean = false,
        val shieldOn: Boolean,
        val screenLock: Boolean,
        val spyDanger: Int = 0,
        val unknownApps: Int = 0,
        val patchDays: Long?,
        val rootSigns: Int,
        val trapsSet: Boolean = false,
        val autoProtect: Boolean = false,
        val quarantined: Int = 0,
        val upiLinkGuard: Boolean = false,
    )

    enum class Fix { CREATE_VAULT, TURN_ON_SHIELD, SET_SCREEN_LOCK, SPY_CHECK, UNKNOWN_APPS, UPDATE_PHONE, ROOT, SET_TRAPS, AUTO_PROTECT, QUARANTINE, UPI_GUARD }

    data class Item(val title: String, val ok: Boolean, val weight: Int, val fix: Fix, val todo: String, val danger: Boolean = false)

    data class Result(val score: Int, val items: List<Item>) {
        val todo get() = items.filter { !it.ok }.sortedWith(compareByDescending<Item> { it.danger }.thenByDescending { it.weight })
    }

    const val PATCH_OLD_DAYS = 90L

    fun compute(f: Facts): Result {
        val items = mutableListOf<Item>()
        if (!f.vaultSide) {
            items += Item("Vault created", f.hasVault, 20, Fix.CREATE_VAULT, "Create your vault for apps you don't fully trust")
        }
        items += Item(
            if (f.vaultSide) "Vault Shield on" else "Phone Shield on", f.shieldOn, if (f.vaultSide) 25 else 20,
            Fix.TURN_ON_SHIELD, "Turn on the Shield to block scam and malware sites",
        )
        items += Item(
            "Screen lock set", f.screenLock, 15, Fix.SET_SCREEN_LOCK,
            if (f.vaultSide) "Set a vault PIN" else "Set a screen lock (PIN, pattern or fingerprint)",
        )
        if (!f.vaultSide) {
            items += Item(
                "No spy apps", f.spyDanger == 0, 20, Fix.SPY_CHECK,
                "${f.spyDanger} app(s) can spy on you: see Spy check", danger = f.spyDanger > 0,
            )
            items += Item(
                "No unchecked apps", f.unknownApps == 0, 5, Fix.UNKNOWN_APPS,
                "${f.unknownApps} app(s) from outside an app store: move them to the vault or remove them",
            )
        } else {
            items += Item("Traps set", f.trapsSet, 15, Fix.SET_TRAPS, "Set traps to catch apps that steal data")
            items += Item("Auto-protect on", f.autoProtect, 15, Fix.AUTO_PROTECT, "Turn on Auto-protect")
            items += Item(
                "No app in quarantine", f.quarantined == 0, 10, Fix.QUARANTINE,
                "${f.quarantined} caught app(s) still in quarantine: delete them", danger = f.quarantined > 0,
            )
        }
        val patchOk = f.patchDays == null || f.patchDays <= PATCH_OLD_DAYS
        items += Item(
            "Security updates", patchOk, 10, Fix.UPDATE_PHONE,
            "Security update is ${f.patchDays ?: 0} days old: check for a system update",
        )
        items += Item("Phone not rooted", f.rootSigns == 0, 5, Fix.ROOT, "This phone shows signs of rooting", danger = f.rootSigns > 0)
        items += Item("UPI link check on", f.upiLinkGuard, 5, Fix.UPI_GUARD, "Turn on \"Check UPI payment links first\"")

        val total = items.sumOf { it.weight }
        var score = Math.round(items.filter { it.ok }.sumOf { it.weight } * 100.0 / total).toInt()
        if (items.any { it.danger && !it.ok }) score = minOf(score, 45)
        return Result(score.coerceIn(0, 100), items)
    }
}
