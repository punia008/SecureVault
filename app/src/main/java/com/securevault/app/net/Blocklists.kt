package com.securevault.app.net

import android.content.Context
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.securevault.app.BuildConfig
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

/** A downloadable block list. Lists are data, not code, so downloading them is allowed on Play. */
data class BlocklistSource(
    val id: String,
    val title: String,
    val description: String,
    val urls: List<String>,
    val license: String,
    /** Blocks ads. Not offered in the Play build (Play bans ad blocking). */
    val ads: Boolean,
    val defaultOn: Boolean,
    /** Only used in strict mode. */
    val strictOnly: Boolean = false,
    /** A real download of this list has at least this many domains; fewer means we got an error page. */
    val minEntries: Int = 1_000,
)

object BlocklistSources {
    private const val HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
    private const val HAGEZI_CDN = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/"

    val HAGEZI_PRO_MINI = BlocklistSource(
        "hagezi-pro-mini", "Ads, trackers and malware",
        "HaGeZi Multi PRO mini: about 120,000 of the most common ad, tracker and malware domains.",
        listOf(HAGEZI + "pro.mini-onlydomains.txt", HAGEZI_CDN + "pro.mini-onlydomains.txt"),
        "GPL-3.0, by HaGeZi", ads = true, defaultOn = true,
    )
    val HAGEZI_TIF_MINI = BlocklistSource(
        "hagezi-tif-mini", "Malware, phishing and scams",
        "HaGeZi Threat Intelligence Feeds mini: active malware, phishing and scam domains.",
        listOf(HAGEZI + "tif.mini-onlydomains.txt", HAGEZI_CDN + "tif.mini-onlydomains.txt"),
        "GPL-3.0, by HaGeZi", ads = false, defaultOn = true,
    )
    val STEVENBLACK = BlocklistSource(
        "stevenblack", "Ads and malware (alternative)",
        "StevenBlack unified hosts: about 90,000 ad and malware domains.",
        listOf("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        "MIT, by Steven Black", ads = true, defaultOn = false,
    )
    val HAGEZI_DOH = BlocklistSource(
        "hagezi-doh", "Other encrypted DNS services",
        "Stops apps from using their own DNS-over-HTTPS server to skip the filter.",
        listOf(HAGEZI + "doh-onlydomains.txt", HAGEZI_CDN + "doh-onlydomains.txt"),
        "GPL-3.0, by HaGeZi", ads = false, defaultOn = true, strictOnly = true, minEntries = 100,
    )

    private val ALL = listOf(HAGEZI_PRO_MINI, HAGEZI_TIF_MINI, STEVENBLACK, HAGEZI_DOH)

    /** Lists shown in this build. */
    fun available(adBlocking: Boolean = BuildConfig.AD_BLOCKING) = if (adBlocking) ALL else ALL.filter { !it.ads }

    /** Lists that should be loaded right now. */
    fun active(s: ShieldSettings) = available().filter { s.listEnabled(it) && (!it.strictOnly || s.strict) }
}

/** Downloaded lists on disk, and turning them into a [DomainBlocklist]. */
object BlocklistStore {
    private const val TAG = "Blocklists"
    private const val MAX_BYTES = 30L * 1024 * 1024

    private fun dir(ctx: Context) = File(ctx.filesDir, "blocklists").apply { mkdirs() }

    /** The list in fast form: sorted 64-bit hashes (see [CompactDomainSet]). */
    fun file(ctx: Context, id: String) = File(dir(ctx), "$id.bin")

    /** Active lists that have no usable copy on disk yet. */
    fun missing(ctx: Context, s: ShieldSettings = ShieldSettings(ctx)): List<BlocklistSource> =
        BlocklistSources.active(s).filter { !file(ctx, it.id).exists() }

    /** Builds the filter from every active list plus the user's own lists. */
    fun load(ctx: Context, s: ShieldSettings = ShieldSettings(ctx)): DomainBlocklist {
        // Version 1.2 kept the raw text; it is not needed any more.
        dir(ctx).listFiles { f -> f.name.endsWith(".txt") }?.forEach { it.delete() }
        val sets = mutableListOf<DomainSet>()
        for (src in BlocklistSources.active(s)) {
            val set = CompactDomainSet.readFrom(file(ctx, src.id))
            if (set != null) sets += set else Log.w(TAG, "No usable copy of ${src.id} yet")
        }
        val custom = s.customBlocked
        if (custom.isNotEmpty()) sets += SmallDomainSet(custom)
        return DomainBlocklist(sets, SmallDomainSet(s.customAllowed))
    }

    /**
     * Only the malware, phishing and scam list (both builds), for Auto-protect: an app that asks for one of
     * these names is not just showing ads. Null if it isn't downloaded. The user's "always allow" still wins.
     */
    fun loadThreats(ctx: Context, s: ShieldSettings = ShieldSettings(ctx)): DomainBlocklist? {
        val set = CompactDomainSet.readFrom(file(ctx, BlocklistSources.HAGEZI_TIF_MINI.id)) ?: return null
        return DomainBlocklist(listOf(set), SmallDomainSet(s.customAllowed))
    }

    private val locks = java.util.concurrent.ConcurrentHashMap<String, Any>()

    /**
     * Downloads one list if it changed. Returns true if a new copy was saved.
     * One download per list at a time: the daily job and "update now" can overlap.
     */
    @Throws(IOException::class)
    fun download(ctx: Context, src: BlocklistSource, s: ShieldSettings = ShieldSettings(ctx)): Boolean =
        synchronized(locks.getOrPut(src.id) { Any() }) { downloadAny(ctx, src, s) }

    private fun downloadAny(ctx: Context, src: BlocklistSource, s: ShieldSettings): Boolean {
        var last: IOException? = null
        for (url in src.urls) {
            try {
                return downloadFrom(ctx, src, url, s)
            } catch (e: IOException) {
                last = e
                Log.w(TAG, "Download of ${src.id} from $url failed: $e")
            }
        }
        throw last ?: IOException("no address for ${src.id}")
    }

    private fun downloadFrom(ctx: Context, src: BlocklistSource, url: String, s: ShieldSettings): Boolean {
        val target = file(ctx, src.id)
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", "SecureVault-Shield")
            if (target.exists()) s.listEtag(src.id)?.let { conn.setRequestProperty("If-None-Match", it) }
            when (conn.responseCode) {
                HttpURLConnection.HTTP_NOT_MODIFIED -> {
                    s.saveListInfo(src.id, s.listCount(src.id), s.listEtag(src.id), System.currentTimeMillis())
                    return false
                }
                HttpURLConnection.HTTP_OK -> Unit
                else -> throw IOException("HTTP ${conn.responseCode}")
            }
            // Leftovers from a download that was killed half-way.
            target.parentFile?.listFiles { f -> f.name.startsWith("${src.id}-") && f.name.endsWith(".part") }
                ?.forEach { it.delete() }
            val tmp = File.createTempFile("${src.id}-", ".part", target.parentFile)
            var bytes = 0L
            try {
                conn.inputStream.use { input ->
                    tmp.outputStream().use { out ->
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            bytes += n
                            if (bytes > MAX_BYTES) throw IOException("list is too big")
                            out.write(buf, 0, n)
                        }
                    }
                }
            } catch (e: IOException) {
                tmp.delete()
                throw e
            }
            // Turn the text into the fast form once, here, instead of at every start of the Shield.
            val builder = CompactDomainSet.Builder()
            val count = try {
                tmp.bufferedReader().useLines { lines -> DomainBlocklist.parseInto(lines) { builder.add(it) } }
            } finally {
                tmp.delete()
            }
            if (count < src.minEntries) throw IOException("only $count domains: not a real list")
            builder.build().writeTo(target)
            s.saveListInfo(src.id, count, conn.getHeaderField("ETag"), System.currentTimeMillis())
            return true
        } finally {
            conn.disconnect()
        }
    }
}

/** Keeps the lists fresh: once a day, and right away when the Shield is turned on or a list is switched on. */
class BlocklistWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val s = ShieldSettings(applicationContext)
        if (!s.enabled) return Result.success()
        var changed = false
        var error: String? = null
        for (src in BlocklistSources.active(s)) {
            try {
                if (BlocklistStore.download(applicationContext, src, s)) changed = true
            } catch (e: IOException) {
                error = "${src.title}: ${e.message}"
            }
        }
        s.lastUpdateError = error
        if (changed) VaultVpnService.reloadLists()
        return if (error != null && runAttemptCount < 3) Result.retry() else Result.success()
    }

    companion object {
        private const val DAILY = "blocklists_daily"
        private const val NOW = "blocklists_now"

        private val network = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()

        fun schedule(ctx: Context, runNow: Boolean) {
            val wm = WorkManager.getInstance(ctx)
            wm.enqueueUniquePeriodicWork(
                DAILY,
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<BlocklistWorker>(1, TimeUnit.DAYS).setConstraints(network).build(),
            )
            if (runNow) {
                wm.enqueueUniqueWork(
                    NOW,
                    ExistingWorkPolicy.REPLACE,
                    OneTimeWorkRequestBuilder<BlocklistWorker>().setConstraints(network).build(),
                )
            }
        }

        fun cancel(ctx: Context) {
            WorkManager.getInstance(ctx).cancelUniqueWork(DAILY)
            WorkManager.getInstance(ctx).cancelUniqueWork(NOW)
        }
    }
}
