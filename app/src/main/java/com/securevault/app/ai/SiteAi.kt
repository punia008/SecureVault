package com.securevault.app.ai

import android.content.Context
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import kotlin.math.exp
import kotlin.math.sqrt

/**
 * On-device AI that reads a site name and says how much it looks like a scam site.
 *
 * A machine-learning model (logistic regression over hashed letter patterns), trained on 160,000 known
 * phishing site names and 150,000 normal ones (ml/README.md). It runs on the phone in under a millisecond;
 * nothing is uploaded. It only sees the name, never the page, so it is one signal among the others:
 * it flags only at [FLAG] and skips the 20,000 most-linked sites (scammers copy their names, which
 * makes the real ones look suspicious to the model).
 *
 * The features must match ml/features.py exactly; SiteAiTest checks scores against vectors from it.
 */
object SiteAi {
    /** Flag a site at this score: in testing it caught 58% of unseen scam sites and wrongly flagged 0.24% of normal ones. */
    const val FLAG = 0.95f

    data class Rating(val score: Float, val popular: Boolean) {
        val flagged get() = !popular && score >= FLAG
        val percent get() = (score * 100).toInt().coerceIn(0, 100)
    }

    class Model(private val bits: Int, private val scale: Float, private val w: ShortArray) {
        fun score(host: String): Float {
            val feats = features(host)
            val mask = (1 shl bits) - 1
            val counts = HashMap<Int, Int>(feats.size * 2)
            for (f in feats) {
                val i = fnv1a(f) and mask
                counts[i] = (counts[i] ?: 0) + 1
            }
            val s = 1.0 / sqrt(feats.size.toDouble())
            var z = 0.0
            for ((i, c) in counts) z += w[i] * scale.toDouble() * c * s
            z = z.coerceIn(-30.0, 30.0)
            return (1.0 / (1.0 + exp(-z))).toFloat()
        }
    }

    fun fnv1a(s: String): Int {
        var h = 0x811C9DC5.toInt()
        for (b in s.toByteArray(Charsets.UTF_8)) {
            h = h xor (b.toInt() and 0xFF)
            h *= 0x01000193
        }
        return h
    }

    private fun grams(s: String, out: MutableList<String>) {
        val cps = s.codePoints().toArray()
        for (n in 3..5) for (i in 0..cps.size - n) out += "c:" + String(cps, i, n)
    }

    private fun cpLen(s: String) = s.codePointCount(0, s.length)

    fun normalize(host: String): String {
        var h = host.trim().lowercase(Locale.ROOT).trimEnd('.')
        if (h.startsWith("www.")) h = h.substring(4)
        return h
    }

    fun features(host: String): List<String> {
        val h = normalize(host)
        val f = mutableListOf("b")
        grams("^$h$", f)
        val labels = h.split('.')
        f += "tld:" + labels.last()
        f += "nl:" + minOf(labels.size, 6)
        for (t in h.split('.', '-')) if (cpLen(t) >= 3) f += "w:$t"
        f += "len:" + minOf(cpLen(h) / 8, 8)
        f += "dig:" + minOf(h.count { it.isDigit() }, 5)
        f += "hy:" + minOf(h.count { it == '-' }, 4)
        return f
    }

    fun load(input: InputStream): Model {
        val raw = input.readBytes()
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val magic = ByteArray(4).also { buf.get(it) }
        require(String(magic, Charsets.US_ASCII) == "SVM1") { "not a SecureVault model" }
        val bits = buf.int
        val scale = buf.float
        val w = ShortArray(1 shl bits)
        buf.asShortBuffer().get(w)
        return Model(bits, scale, w)
    }

    /** Sites where anyone can make a page: a page there is judged on its own name, never as "popular". */
    private val HOSTING = listOf(
        "blogspot.com", "github.io", "vercel.app", "web.app", "firebaseapp.com", "netlify.app", "pages.dev", "workers.dev",
        "r2.dev", "herokuapp.com", "glitch.me", "weebly.com", "wixsite.com", "000webhostapp.com", "azurewebsites.net",
        "cloudfront.net", "appspot.com", "onrender.com", "ngrok-free.app", "ngrok.io", "ngrok.app", "duckdns.org", "ddns.net",
        "no-ip.org", "wordpress.com", "tumblr.com", "square.site", "myshopify.com", "webflow.io", "framer.app",
        "framer.website", "replit.app", "repl.co", "surge.sh", "translate.goog", "ipfs.io", "dweb.link", "amazonaws.com",
        "windows.net", "godaddysites.com", "mystrikingly.com", "yolasite.com", "jimdosite.com", "carrd.co", "gitbook.io",
        "notion.site", "typedream.app", "weeblysite.com", "site123.me", "webnode.page", "wix.com", "sites.google.com",
        "googleusercontent.com", "storage.googleapis.com", "dropboxusercontent.com",
    )
    private val SECOND = setOf("co", "com", "net", "org", "gov", "ac", "edu", "nic", "res", "gen", "firm", "ind", "bank")

    /** The name a site owner registers ("hdfcbank.com" for netbanking.hdfcbank.com), or null on a hosting site. */
    fun site(host: String): String? {
        val h = normalize(host)
        if (HOSTING.any { h == it || h.endsWith(".$it") }) return null
        val p = h.split('.')
        return if (p.size >= 3 && p[p.size - 2] in SECOND) p.takeLast(3).joinToString(".") else p.takeLast(2).joinToString(".")
    }

    fun rate(model: Model, popular: Set<String>, host: String): Rating {
        val isPopular = site(host)?.let { it in popular } ?: false
        return Rating(model.score(host), isPopular)
    }

    @Volatile private var loaded: Pair<Model, Set<String>>? = null

    /** Loads the model the first time (about 0.5 MB, a few milliseconds). Call off the main thread. */
    fun get(ctx: Context): ((String) -> Rating)? {
        val m = loaded ?: runCatching {
            val model = ctx.assets.open("ai/scam_sites.svm").use { load(it) }
            val pop = ctx.assets.open("ai/popular_sites.txt").bufferedReader().useLines { l -> l.map { it.trim() }.filter { it.isNotEmpty() }.toHashSet() }
            (model to pop).also { loaded = it }
        }.getOrNull() ?: return null
        return { host -> rate(m.first, m.second, host) }
    }
}
