package com.securevault.app.net

import java.net.IDN
import java.net.URI

/**
 * "Is this link safe?" Checks a link on the phone: against the Shield's block lists (if downloaded) and
 * against simple signs scam links share. Nothing is uploaded. It can only say "no known problems", never
 * "safe": a brand-new scam site is in no list yet.
 */
object LinkCheck {
    enum class Verdict(val title: String) {
        DANGER("Dangerous: don't open it"),
        SUSPICIOUS("Suspicious: be careful"),
        NO_KNOWN_PROBLEMS("No known problems"),
    }

    data class Result(
        val url: String,
        val host: String,
        val verdict: Verdict,
        val reasons: List<String>,
        /** What the on-device AI said about the site name (null: not run, or the name is a brand's real site). */
        val ai: com.securevault.app.ai.SiteAi.Rating? = null,
    )

    private val URL_RE = Regex("""(?i)\b((?:https?://|www\.)[^\s<>"'`]+)""")

    fun extractLinks(text: String): List<String> =
        URL_RE.findAll(text).map { it.value.trimEnd('.', ',', ')', ']', '!', '?', ';', ':') }.distinct().take(10).toList()

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "tiny.cc",
        "rebrand.ly", "s.id", "v.gd", "t.ly", "shorturl.gg", "bitly.ws",
    )
    private val RISKY_TLDS = setOf(
        "xyz", "top", "icu", "click", "zip", "mov", "work", "rest", "cfd", "sbs", "buzz", "monster", "cam", "quest",
        "loan", "win", "bid", "kim", "gq", "tk", "ml", "cf", "ga", "lol", "live", "shop",
    )
    private val SCAM_WORDS = listOf(
        "kyc", "refund", "reward", "lottery", "prize", "bonus", "cashback", "verify", "update-account", "blocked",
        "suspend", "electricity", "bill-pay", "pan-update", "aadhaar", "free-recharge", "giftcard", "claim",
    )

    /** Brands scammers copy, with the real domains (and their subdomains) they use. */
    private val BRANDS = mapOf(
        "sbi" to listOf("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "sbi"),
        "hdfc" to listOf("hdfcbank.com", "hdfc.com", "hdfcbank.bank.in"),
        "icici" to listOf("icicibank.com", "icici.bank.in"),
        "axisbank" to listOf("axisbank.com", "axis.bank.in"),
        "paytm" to listOf("paytm.com", "paytmbank.com", "paytm.in", "paytmmall.com", "paytmpayments.com"),
        "phonepe" to listOf("phonepe.com"),
        "amazon" to listOf("amazon.in", "amazon.com", "amazon.co.uk", "amazonpay.in", "amazonaws.com", "media-amazon.com"),
        "flipkart" to listOf("flipkart.com"),
        "whatsapp" to listOf("whatsapp.com", "whatsapp.net", "wa.me"),
        "incometax" to listOf("incometax.gov.in"),
        "indiapost" to listOf("indiapost.gov.in"),
        "npci" to listOf("npci.org.in"),
        "aadhaar" to listOf("uidai.gov.in"),
        "epfo" to listOf("epfindia.gov.in"),
    )

    fun hostOf(url: String): String? = runCatching {
        val withScheme = if (url.startsWith("www.", ignoreCase = true)) "https://$url" else url
        URI(withScheme).host?.lowercase()?.trimEnd('.')
    }.getOrNull()

    private fun isUnder(host: String, domain: String) = host == domain || host.endsWith(".$domain")

    /**
     * [blocked]: true if the Shield's lists block the host (null when no lists are downloaded).
     * [ai]: the on-device AI site model (SiteAi), or null.
     */
    fun check(
        url: String,
        blocked: ((String) -> Boolean)?,
        ai: ((String) -> com.securevault.app.ai.SiteAi.Rating)? = null,
    ): Result {
        val host = hostOf(url) ?: return Result(url, "", Verdict.SUSPICIOUS, listOf("This doesn't look like a normal web link"))
        val danger = mutableListOf<String>()
        val warn = mutableListOf<String>()
        if (blocked?.invoke(host) == true) danger += "It is on a list of known scam, malware or tracking sites"
        val path = url.substringAfter(host, "").lowercase()
        if (path.substringBefore('?').endsWith(".apk")) danger += "It downloads an app (APK). Never install apps from links in messages"
        if ('@' in url.substringBefore(host)) danger += "It hides the real site behind an @ sign"
        if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)) warn += "It uses a number instead of a site name"
        if (host.split('.').any { it.startsWith("xn--") }) warn += "It uses look-alike letters (the name may copy a real site)"
        else if (runCatching { IDN.toASCII(host) != host }.getOrDefault(false)) warn += "It uses look-alike letters (the name may copy a real site)"
        if (host in SHORTENERS) warn += "It is a short link: you can't see where it really goes"
        if (host.substringAfterLast('.') in RISKY_TLDS) warn += "It ends in .${host.substringAfterLast('.')}, a name scammers use a lot"
        val words = (host + path).replace('_', '-')
        SCAM_WORDS.firstOrNull { it in words }?.let { warn += "It uses a word scam links use (\"$it\")" }
        // A brand at the start of a part of the name ("sbi-kyc", "sbikyc"), not inside a word ("lesbian").
        val parts = host.split('.', '-')
        val brandsRealSite = BRANDS.values.any { real -> real.any { isUnder(host, it) } }
        // The AI reads only the name; on a brand's own site, or a short link, it has nothing useful to say.
        val rating = if (ai == null || brandsRealSite || host in SHORTENERS) null else runCatching { ai(host) }.getOrNull()
        if (rating?.flagged == true) warn += "Our on-device AI says this site name looks like a scam site (${rating.percent}% sure)"
        for ((brand, real) in BRANDS) {
            if (parts.any { it.startsWith(brand) } && real.none { isUnder(host, it) }) {
                danger += "It pretends to be ${brand.uppercase()}, but it isn't their real website"
                break
            }
        }
        if (url.startsWith("http://", ignoreCase = true)) warn += "It isn't encrypted (http)"
        if (host.length > 50 || host.count { it == '.' } >= 5) warn += "The site name is unusually long"
        val verdict = when {
            danger.isNotEmpty() -> Verdict.DANGER
            warn.size >= 2 -> Verdict.DANGER
            warn.isNotEmpty() -> Verdict.SUSPICIOUS
            else -> Verdict.NO_KNOWN_PROBLEMS
        }
        return Result(url, host, verdict, danger + warn, rating)
    }
}
