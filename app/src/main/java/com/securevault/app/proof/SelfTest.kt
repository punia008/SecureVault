package com.securevault.app.proof

import android.app.KeyguardManager
import android.content.Context
import androidx.core.content.edit
import com.securevault.app.net.DnsResolver
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService
import com.securevault.app.safe.KeystoreWrapper
import com.securevault.app.safe.SafeCrypto
import com.securevault.app.safe.SafeRenderer
import com.securevault.app.vault.RootCheck
import com.securevault.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.InetAddress

/**
 * "Test my protection": real checks, run now, on this phone. Each one tries the thing it protects
 * against and reports what actually happened, so "protected" is shown, not just claimed.
 */
object SelfTest {
    /** pass: true passed, false failed, null not checked (with the reason in [detail]). */
    data class Outcome(val pass: Boolean?, val detail: String)

    data class Check(val title: String, val run: suspend (Context) -> Outcome)

    fun checks(ctx: Context): List<Check> {
        val vault = Vault.isVaultCopy(ctx)
        val shield = if (vault) "Vault Shield" else "Phone Shield"
        return listOf(
            Check("$shield is running") {
                when {
                    !ShieldSettings(it).enabled -> Outcome(false, "It is off. Turn it on to block scam and malware sites.")
                    VaultVpnService.status == VaultVpnService.Status.ON -> Outcome(true, "Every website lookup goes through the Shield.")
                    else -> Outcome(false, "It is on, but not running right now. Open the Shield screen to restart it.")
                }
            },
            Check("A test scam site is blocked") {
                if (VaultVpnService.status != VaultVpnService.Status.ON) return@Check Outcome(null, "Needs the Shield.")
                val a = lookup(DnsResolver.SELF_TEST_HOST)
                when {
                    a == null -> Outcome(false, "The lookup was not answered by the Shield. Is Private DNS set to a fixed server?")
                    a.all { it.isAnyLocalAddress } -> Outcome(true, "We asked for a site on the block list; the Shield answered \"nowhere\" (0.0.0.0).")
                    else -> Outcome(false, "The test site was not blocked.")
                }
            },
            Check("Internet works through the Shield") {
                if (VaultVpnService.status != VaultVpnService.Status.ON) return@Check Outcome(null, "Needs the Shield.")
                if (VaultVpnService.cutOff) return@Check Outcome(false, "The Shield can't reach its encrypted DNS server right now.")
                val a = lookup("example.com")
                if (a != null && a.any { !it.isAnyLocalAddress }) {
                    Outcome(true, "Normal sites still work, and lookups go encrypted to ${ShieldSettings(it).dohServer().title}.")
                } else {
                    Outcome(false, "A normal site didn't load. Check your connection.")
                }
            },
            Check("The file viewer is sealed off") { c ->
                val canary = File(c.filesDir, "selftest-private.txt").apply { writeText("private") }
                try {
                    val r = withContext(Dispatchers.IO) { SafeRenderer.connect(c).use { it.sealCheck(canary.absolutePath) } }
                    val reached = r.filterValues { blocked -> !blocked }.keys
                    if (reached.isEmpty() && r.size >= 5) {
                        Outcome(true, "We tried from inside the viewer: no internet, no app files, no contacts, no photos.")
                    } else {
                        Outcome(false, "The viewer could reach: ${reached.joinToString()}.")
                    }
                } catch (e: Exception) {
                    Outcome(false, e.message ?: "The viewer didn't start.")
                } finally {
                    canary.delete()
                }
            },
            Check("Stored files are encrypted") { c ->
                withContext(Dispatchers.IO) {
                    runCatching {
                        val f = File(c.cacheDir, "selftest.sve")
                        val secret = "selftest-secret-${System.nanoTime()}".toByteArray()
                        SafeCrypto.encryptBytes(secret, f, KeystoreWrapper())
                        val raw = f.readBytes()
                        val back = SafeCrypto.decryptBytes(f, KeystoreWrapper())
                        f.delete()
                        val hidden = String(raw, Charsets.ISO_8859_1).indexOf("selftest-secret") < 0
                        if (hidden && back.contentEquals(secret)) {
                            Outcome(true, "Files are locked with a key kept in the phone's secure hardware store.")
                        } else {
                            Outcome(false, "Encryption check failed.")
                        }
                    }.getOrElse { Outcome(false, "The phone's key store didn't work (${it.javaClass.simpleName}).") }
                }
            },
            Check("On-device AI spots a fake bank site") { c ->
                val ai = withContext(Dispatchers.IO) { com.securevault.app.ai.SiteAi.get(c) }
                    ?: return@Check Outcome(false, "The AI model didn't load.")
                val fake = ai("sbi-kyc-update.xyz")
                val real = ai("amazon.in")
                val nano = when (com.securevault.app.ai.AiExplainer.status()) {
                    com.securevault.app.ai.AiExplainer.Status.READY -> " Gemini Nano is ready to explain scams in plain words."
                    com.securevault.app.ai.AiExplainer.Status.DOWNLOADABLE, com.securevault.app.ai.AiExplainer.Status.DOWNLOADING ->
                        " This phone can also get Gemini Nano (offered on a link check)."
                    else -> ""
                }
                if (fake.flagged && !real.flagged) {
                    Outcome(true, "It rated a made-up fake SBI site ${fake.percent}% scam-like and left a real shop alone, on this phone.$nano")
                } else {
                    Outcome(false, "The AI model gave an unexpected answer (${fake.percent}%).")
                }
            },
            Check(if (vault) "The vault has a PIN" else "Screen lock is set") { c ->
                val secure = c.getSystemService(KeyguardManager::class.java).isDeviceSecure
                if (secure) Outcome(true, "Someone who picks up your phone can't open it.") else Outcome(false, "Set a PIN, pattern or password.")
            },
            Check("No signs of rooting") { c ->
                val signs = withContext(Dispatchers.IO) { RootCheck.check(c) }
                if (signs.isEmpty()) Outcome(true, "Android's own protections are intact.") else Outcome(false, signs.joinToString("; "))
            },
        )
    }

    private suspend fun lookup(host: String): Array<InetAddress>? = withContext(Dispatchers.IO) {
        withTimeoutOrNull(8_000) { runCatching { InetAddress.getAllByName(host) }.getOrNull() }
    }

    fun saveResult(ctx: Context, passed: Int, total: Int) = prefs(ctx).edit {
        putInt("passed", passed)
        putInt("total", total)
        putLong("at", System.currentTimeMillis())
    }

    /** (passed, total, time) of the last run, or null. */
    fun lastResult(ctx: Context): Triple<Int, Int, Long>? {
        val p = prefs(ctx)
        val at = p.getLong("at", 0)
        return if (at == 0L) null else Triple(p.getInt("passed", 0), p.getInt("total", 0), at)
    }

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("selftest", Context.MODE_PRIVATE)
}
