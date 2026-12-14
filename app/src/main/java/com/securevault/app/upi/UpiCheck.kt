package com.securevault.app.upi

import java.math.BigDecimal
import java.net.URLDecoder

/**
 * Reads a UPI payment QR or link ("upi://pay?pa=...&am=...") and says in plain words what it will do.
 * The scam it is built for: "Scan this to RECEIVE your refund / prize / payment". Scanning a UPI QR and
 * typing the PIN only ever SENDS money. Pure, so it can be tested.
 */
object UpiCheck {
    data class Request(
        val kind: String, // "pay" or "mandate" (automatic payments)
        val payeeAddress: String?,
        val payeeName: String?,
        val amount: BigDecimal?,
        val currency: String?,
        val note: String?,
        val merchantCode: String?,
    )

    enum class Level { OK, CAUTION, DANGER }

    data class Verdict(val level: Level, val headline: String, val points: List<String>)

    /** Words that only make sense for receiving money: in a payment QR they mean a scam. */
    private val RECEIVE_WORDS = listOf(
        "receive", "refund", "cashback", "cash back", "prize", "lottery", "won ", "winner", "reward", "gift",
        "kyc", "salary", "job", "loan", "customs", "parcel", "electricity", "bill update", "verify", "verification",
        "army", "olx", "returned", "credited", "credit to", "claim",
        // Hindi words people often see in these messages (romanised and Devanagari).
        "inaam", "इनाम", "रिफंड", "लॉटरी", "प्राप्त",
    )

    fun parse(raw: String): Request? {
        val s = raw.trim()
        val lower = s.lowercase()
        val kind = when {
            lower.startsWith("upi://pay") -> "pay"
            lower.startsWith("upi://mandate") -> "mandate"
            else -> return null
        }
        val query = s.substringAfter('?', "")
        val params = mutableMapOf<String, String>()
        for (part in query.split('&')) {
            if (part.isBlank()) continue
            val k = part.substringBefore('=').trim().lowercase()
            val v = runCatching { URLDecoder.decode(part.substringAfter('=', ""), "UTF-8") }.getOrDefault(part.substringAfter('=', ""))
            if (k !in params) params[k] = v.trim() // the first value counts, like most UPI apps
        }
        return Request(
            kind = kind,
            payeeAddress = params["pa"]?.takeIf { it.isNotEmpty() },
            payeeName = params["pn"]?.takeIf { it.isNotEmpty() },
            amount = params["am"]?.let { runCatching { BigDecimal(it) }.getOrNull() },
            currency = params["cu"]?.takeIf { it.isNotEmpty() },
            note = params["tn"]?.takeIf { it.isNotEmpty() },
            merchantCode = params["mc"]?.takeIf { it.isNotEmpty() && it != "0000" },
        )
    }

    fun rupees(a: BigDecimal): String {
        val whole = a.setScale(0, java.math.RoundingMode.DOWN)
        val paise = a.subtract(whole).movePointRight(2).setScale(0, java.math.RoundingMode.HALF_UP).toInt()
        val n = whole.toLong()
        // Indian grouping: 12,34,567
        val s = n.toString()
        val grouped = if (s.length <= 3) s else {
            val last3 = s.takeLast(3)
            val rest = s.dropLast(3).reversed().chunked(2).joinToString(",").reversed()
            "$rest,$last3"
        }
        return "₹" + grouped + if (paise > 0) ".%02d".format(paise) else ""
    }

    fun assess(r: Request): Verdict {
        val points = mutableListOf<String>()
        var level = Level.OK
        fun raise(l: Level) {
            if (l.ordinal > level.ordinal) level = l
        }
        val who = r.payeeName?.let { "\"$it\"" + (r.payeeAddress?.let { a -> " ($a)" } ?: "") } ?: r.payeeAddress ?: "someone"
        val headline = when {
            r.kind == "mandate" -> "This sets up AUTOMATIC payments from your account to $who"
            r.amount != null && r.amount.signum() > 0 -> "Paying this SENDS ${rupees(r.amount)} from your account to $who"
            else -> "This QR SENDS money from your account to $who. You type the amount."
        }
        if (r.kind == "mandate") {
            raise(Level.DANGER)
            points += "A mandate lets them take money again and again. Only accept one you set up yourself (a SIP, a subscription)."
        }
        val addr = r.payeeAddress
        if (addr == null || !Regex("^[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9.-]{1,63}$").matches(addr)) {
            raise(Level.DANGER)
            points += "The receiver's UPI ID is missing or not valid. Real payment QRs always have one."
        }
        r.note?.let { n ->
            val l = n.lowercase()
            val hit = RECEIVE_WORDS.firstOrNull { it in "$l " }
            if (hit != null) {
                raise(Level.DANGER)
                points += "The note says \"$n\", as if you would get money. A payment QR never gives you money: this is a common scam."
            }
        }
        if (r.payeeName == null) {
            raise(Level.CAUTION)
            points += "No receiver name. Check the name your UPI app shows before you type your PIN."
        }
        if (addr != null && Regex("^[0-9]{10}@").containsMatchIn(addr) && r.merchantCode == null) {
            points += "The receiver is a person's phone-number UPI ID, not a registered shop."
        }
        r.amount?.let { a ->
            if (a > BigDecimal(100_000)) {
                raise(Level.DANGER)
                points += "${rupees(a)} is more than most UPI payments are allowed to be. Be very careful."
            } else if (a >= BigDecimal(10_000)) {
                raise(Level.CAUTION)
                points += "This is a large amount (${rupees(a)})."
            }
        }
        if (r.currency != null && !r.currency.equals("INR", ignoreCase = true)) {
            raise(Level.CAUTION)
            points += "The currency is ${r.currency}, not rupees."
        }
        points += "Scanning a QR or typing your UPI PIN is ONLY for sending money. You never need either to receive money."
        if (level == Level.OK) points.add(0, "Nothing unusual found. Check the name and amount once more in your UPI app.")
        return Verdict(level, headline, points)
    }
}
