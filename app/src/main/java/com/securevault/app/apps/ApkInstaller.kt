package com.securevault.app.apps

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.BuildConfig
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.Vault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.io.IOException

/**
 * Full build only: copies an app that is installed on the personal side into the vault, using
 * Android's normal installer. The user confirms on Android's own screen. The vault copy gets its own
 * empty data, like any vault app.
 *
 * The APK files of installed apps are shared by all users on the phone and readable by apps, so the
 * vault copy can read them directly; no file crosses the wall through us.
 */
object ApkInstaller {
    private const val TAG = "ApkInstaller"

    sealed interface Status {
        data object Copying : Status
        data object WaitingForUser : Status
        data object Done : Status
        data class Failed(val reason: String) : Status
    }

    private val _status = MutableStateFlow<Map<String, Status>>(emptyMap())
    val status: StateFlow<Map<String, Status>> = _status

    private fun set(pkg: String, s: Status) = _status.update { it + (pkg to s) }

    /** The APK files of an app installed for another user (the personal side), or null. */
    data class Apk(val files: List<File>) {
        val totalBytes: Long get() = files.sumOf { it.length() }
    }

    /**
     * The APK files of [pkg] as installed on the personal side, or null. [claimedPaths] come from the
     * personal copy, which any personal app could imitate, so each path must be an installed APK under
     * /data/app that parses as exactly [pkg]. Android checks the files again when the session commits.
     */
    fun findApk(ctx: Context, pkg: String, claimedPaths: List<String>): Apk? {
        if (!BuildConfig.APK_INSTALL) return null
        val fromPm = runCatching { packageInfo(ctx.packageManager, pkg) }.getOrNull()?.applicationInfo?.let { app ->
            listOfNotNull(app.sourceDir) + (app.splitSourceDirs?.toList() ?: emptyList())
        }
        val paths = fromPm?.takeIf { it.isNotEmpty() } ?: claimedPaths
        if (paths.isEmpty() || paths.size > MAX_FILES) return null
        val files = paths.map(::File)
        if (!files.all { isInstalledApk(it) && it.canRead() }) return null
        val pm = ctx.packageManager
        if (!files.all { f -> archivePackage(pm, f) == pkg }) return null
        return Apk(files)
    }

    private const val MAX_FILES = 64

    private fun archivePackage(pm: PackageManager, f: File): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(f.path, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(f.path, 0)
        }?.packageName
    }.getOrNull()

    /** Only real installed APKs: never a file some other app points us at. */
    private fun isInstalledApk(f: File): Boolean {
        val path = runCatching { f.canonicalPath }.getOrNull() ?: return false
        return path.startsWith("/data/app/") && path.endsWith(".apk")
    }

    private fun packageInfo(pm: PackageManager, pkg: String): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.MATCH_UNINSTALLED_PACKAGES.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES)
        }

    /** Copies the files into an install session and asks Android to install. Call off the main thread. */
    fun install(ctx: Context, pkg: String, label: String, apk: Apk) {
        set(pkg, Status.Copying)
        liftInstallRestrictions(ctx)
        val installer = ctx.packageManager.packageInstaller
        var sessionId = -1
        try {
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                setAppPackageName(pkg) // Android refuses the session if the files are a different app
                setInstallReason(PackageManager.INSTALL_REASON_USER)
                setSize(apk.totalBytes)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    setPackageSource(PackageInstaller.PACKAGE_SOURCE_LOCAL_FILE)
                }
            }
            sessionId = installer.createSession(params)
            installer.openSession(sessionId).use { session ->
                for (f in apk.files) {
                    f.inputStream().use { input ->
                        session.openWrite(f.name, 0, f.length()).use { out ->
                            input.copyTo(out, 256 * 1024)
                            session.fsync(out)
                        }
                    }
                }
                val result = Intent(ctx, InstallResultReceiver::class.java)
                    .putExtra(Vault.EXTRA_PKG, pkg)
                    .putExtra(Vault.EXTRA_LABEL, label)
                // Mutable: Android adds the result to this intent.
                val pending = PendingIntent.getBroadcast(
                    ctx, sessionId, result, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                session.commit(pending.intentSender)
            }
        } catch (e: IOException) {
            fail(ctx, pkg, sessionId, "Couldn't copy the app: ${e.message}")
        } catch (e: SecurityException) {
            fail(ctx, pkg, sessionId, "Android refused the install: ${e.message}")
        } catch (e: IllegalArgumentException) {
            fail(ctx, pkg, sessionId, "Android refused the install: ${e.message}")
        }
    }

    private fun fail(ctx: Context, pkg: String, sessionId: Int, reason: String) {
        Log.w(TAG, "Install of $pkg failed: $reason")
        if (sessionId >= 0) runCatching { ctx.packageManager.packageInstaller.abandonSession(sessionId) }
        restoreInstallRestrictions(ctx)
        set(pkg, Status.Failed(reason))
    }

    internal fun onResult(ctx: Context, intent: Intent) {
        val pkg = intent.getStringExtra(Vault.EXTRA_PKG) ?: return
        val label = intent.getStringExtra(Vault.EXTRA_LABEL) ?: pkg
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                if (confirm == null) {
                    fail(ctx, pkg, -1, "Android didn't show its install screen")
                    return
                }
                set(pkg, Status.WaitingForUser)
                // Our "Add to vault" screen is open, so Android lets us start its install screen.
                runCatching { ctx.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    .onFailure { fail(ctx, pkg, -1, "Couldn't open Android's install screen") }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                VaultRegistry(ctx).remember(pkg, label)
                restoreInstallRestrictions(ctx)
                // A copied APK is from an unknown source: block its risky permissions before its first launch.
                UntrustedApps.syncAsync(ctx)
                set(pkg, Status.Done)
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> {
                restoreInstallRestrictions(ctx)
                set(pkg, Status.Failed("The install was cancelled."))
            }
            else -> {
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "unknown error"
                restoreInstallRestrictions(ctx)
                set(pkg, Status.Failed("Android couldn't install it ($msg)."))
            }
        }
    }

    private val INSTALL_RESTRICTIONS = listOf(
        UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
        UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY,
    )

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("apk_installer", Context.MODE_PRIVATE)

    /** Lifts the "no unknown sources" rules only if they are on, and remembers which to put back. */
    private fun liftInstallRestrictions(ctx: Context) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val on = dpm.getUserRestrictions(admin)
        val lifted = INSTALL_RESTRICTIONS.filter { on.getBoolean(it) }
        if (lifted.isEmpty()) return
        // commit, not apply: this must be on disk before we lift anything, so a crash can't lose it.
        prefs(ctx).edit(commit = true) { putStringSet("lifted", lifted.toSet()) }
        lifted.forEach { runCatching { dpm.clearUserRestriction(admin, it) } }
    }

    /** True between lifting the install block and putting it back. */
    fun installInProgress(ctx: Context): Boolean = prefs(ctx).getStringSet("lifted", emptySet()).orEmpty().isNotEmpty()

    /** Puts back what [liftInstallRestrictions] lifted. Also called at boot, in case we were killed mid-install. */
    fun restoreInstallRestrictions(ctx: Context) {
        val lifted = prefs(ctx).getStringSet("lifted", emptySet()).orEmpty()
        if (lifted.isEmpty()) return
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        lifted.forEach { runCatching { dpm.addUserRestriction(admin, it) } }
        prefs(ctx).edit { remove("lifted") }
    }
}

/** Gets the install result from Android. Not exported: only our own PendingIntent reaches it. */
class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = ApkInstaller.onResult(context, intent)
}
