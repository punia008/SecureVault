package com.securevault.app.scam

/**
 * The screen-share scam: someone calls ("bank", "courier", "police"), gets the victim to install a
 * remote-control app, then watches them open their bank or UPI app and type the PIN. The Shield sees
 * both from the website lookups, without any extra permission: a remote-control session, then a bank.
 * Pure, so it can be tested.
 */
object ScamRules {
    /** Remote-control services (their relay servers). Name shown to the user -> domain. */
    private val REMOTE = mapOf(
        "anydesk.com" to "AnyDesk",
        "net.anydesk.com" to "AnyDesk",
        "teamviewer.com" to "TeamViewer",
        "rustdesk.com" to "RustDesk",
        "airdroid.com" to "AirDroid",
        "airdroid.cn" to "AirDroid",
        "splashtop.com" to "Splashtop",
        "realvnc.com" to "VNC Viewer",
        "zohoassist.com" to "Zoho Assist",
        "assist.zoho.com" to "Zoho Assist",
        "assist.zoho.in" to "Zoho Assist",
        "remotedesktop.google.com" to "Chrome Remote Desktop",
        "screenmeet.com" to "ScreenMeet",
    )

    /** Banks, UPI and wallets common in India (their app and web servers). */
    private val MONEY = setOf(
        "onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "yonobusiness.sbi", "yonosbi.sbi",
        "icicibank.com", "hdfcbank.com", "hdfcbank.net", "payzapp.in", "axisbank.com", "axisbank.co.in",
        "kotak.com", "kotak.bank.in", "pnbindia.in", "bankofbaroda.in", "bankofbaroda.co.in", "canarabank.com",
        "unionbankofindia.co.in", "idfcfirstbank.com", "yesbank.in", "indusind.com", "federalbank.co.in",
        "bankofindia.co.in", "centralbankofindia.co.in", "indianbank.in", "iob.in", "ucobank.com", "aubank.in",
        "rblbank.com", "bandhanbank.com", "idbibank.in", "dbs.com", "sc.com", "citibank.co.in",
        "phonepe.com", "paytm.com", "paytmbank.com", "paytmpayments.com", "mobikwik.com", "freecharge.in",
        "npci.org.in", "bhimupi.org.in", "pay.google.com", "paisa-pa.googleapis.com", "cred.club", "amazonpay.in",
        "paypal.com", "razorpay.com",
    )

    private fun suffixMatch(name: String, set: Collection<String>): String? {
        var n = name.trimEnd('.').lowercase()
        while (true) {
            if (n in set) return n
            val dot = n.indexOf('.')
            if (dot < 0) return null
            n = n.substring(dot + 1)
        }
    }

    /** The remote-control app this lookup belongs to, or null. */
    fun remoteApp(name: String): String? = suffixMatch(name, REMOTE.keys)?.let { REMOTE[it] }

    fun isMoney(name: String): Boolean = suffixMatch(name, MONEY) != null

    fun watches(name: String): Boolean = remoteApp(name) != null || isMoney(name)

    data class Signals(
        val now: Long,
        /** When the Shield last saw a remote-control app talk to its servers, and which one. */
        val remoteSeenAt: Long?,
        val remoteName: String?,
        /** Remote-control apps installed (names). */
        val remoteInstalled: List<String>,
        /** A phone or internet call is going on. */
        val inCall: Boolean,
        val lastAlarmAt: Long?,
    )

    /** [remote]: a remote-control session was seen (else: a call with a remote app installed). */
    data class Alarm(val title: String, val text: String, val remote: Boolean = true)

    const val REMOTE_WINDOW_MS = 30 * 60_000L
    const val QUIET_MS = 10 * 60_000L

    /** A bank or payment app is being opened now: should we warn? */
    fun decide(s: Signals): Alarm? {
        if (s.lastAlarmAt != null && s.now - s.lastAlarmAt < QUIET_MS) return null
        val recentRemote = s.remoteSeenAt != null && s.now - s.remoteSeenAt in 0..REMOTE_WINDOW_MS
        val tail = " Scammers get people to install these apps, then watch them type their PIN. If someone on the " +
            "phone asked you to install it or to open your bank, hang up. Your bank will never ask for this."
        return when {
            recentRemote -> Alarm(
                "Stop: someone may be watching your screen",
                "${s.remoteName ?: "A remote-control app"} was active a few minutes ago, and now a bank or payment app is opening.$tail",
            )
            s.inCall && s.remoteInstalled.isNotEmpty() -> Alarm(
                "Careful: you are on a call while opening your bank",
                "${s.remoteInstalled.joinToString()} is installed. It lets another person see your screen.$tail",
                remote = false,
            )
            else -> null
        }
    }
}
