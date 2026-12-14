package com.securevault.app.vault

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.lifecycleScope
import com.securevault.app.BuildConfig
import com.securevault.app.apps.ApkInstaller
import com.securevault.app.apps.VaultApps
import com.securevault.app.ui.SecureVaultTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Runs in the vault copy. The personal copy sends "add this app"; we ask the user first,
 * because any personal app could send this request.
 */
class AddToVaultActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = intent.getStringExtra(Vault.EXTRA_PKG)
        if (pkg == null || !PackageNames.isValid(pkg) || !Vault.isVaultCopy(this)) {
            finish()
            return
        }
        val label = PackageNames.cleanLabel(intent.getStringExtra(Vault.EXTRA_LABEL), fallback = pkg)
        val fromStore = intent.getBooleanExtra(Vault.EXTRA_FROM_STORE, true)
        val apkPaths = intent.getStringArrayExtra(Vault.EXTRA_APK_PATHS)?.toList().orEmpty()

        setContent {
            SecureVaultTheme {
                var result by remember { mutableStateOf<VaultApps.AddResult?>(null) }
                var needsPermission by remember { mutableStateOf(false) }
                val installs by ApkInstaller.status.collectAsState()
                val install = installs[pkg]
                val busy = install == ApkInstaller.Status.Copying || install == ApkInstaller.Status.WaitingForUser

                AlertDialog(
                    onDismissRequest = { if (!busy) finish() },
                    title = { Text("Add to vault") },
                    text = {
                        Text(
                            install?.let { describe(it, label) }
                                ?: if (needsPermission) PERMISSION_HELP else null
                                    ?: result?.let { describe(it, label) }
                                    ?: intro(label),
                        )
                    },
                    confirmButton = {
                        val r = result
                        when {
                            r == null -> TextButton(onClick = { result = VaultApps.addToVault(this, pkg, label, fromStore, apkPaths) }) {
                                Text("Add")
                            }
                            r is VaultApps.AddResult.CanCopyApk && (install == null || install is ApkInstaller.Status.Failed) ->
                                TextButton(onClick = {
                                    if (!packageManager.canRequestPackageInstalls()) {
                                        // Ask first: leaving Android's install screen for Settings cancels the install.
                                        needsPermission = true
                                        startActivity(
                                            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.fromParts("package", packageName, null)),
                                        )
                                    } else {
                                        needsPermission = false
                                        lifecycleScope.launch(Dispatchers.IO) { ApkInstaller.install(applicationContext, pkg, label, r.apk) }
                                    }
                                }) { Text(if (install == null) "Copy into vault" else "Try again") }
                            busy -> Unit
                            else -> TextButton(onClick = { finish() }) { Text("Done") }
                        }
                    },
                    dismissButton = {
                        if (!busy && install != ApkInstaller.Status.Done && (result == null || result is VaultApps.AddResult.CanCopyApk)) {
                            TextButton(onClick = { finish() }) { Text("Cancel") }
                        }
                    },
                )
            }
        }
    }

    private companion object {
        const val PERMISSION_HELP =
            "Turn on \"Allow from this source\" for Secure Vault, then come back here and tap Copy into vault again. " +
                "This lets Secure Vault install apps inside the vault only."
    }

    private fun intro(label: String) =
        "\"$label\" will be added to your vault as a separate copy. " +
            "Its data on the personal side does not move, so you will need to log in again."

    private fun describe(r: VaultApps.AddResult, label: String) = when (r) {
        VaultApps.AddResult.AlreadyThere -> "\"$label\" is already in your vault."
        VaultApps.AddResult.EnabledSystemApp -> "\"$label\" is now in your vault."
        VaultApps.AddResult.OpenedPlayStore ->
            "Play Store opened inside the vault. Tap Install there. The first time, " +
                "Play Store may ask you to sign in to a Google account inside the vault."
        is VaultApps.AddResult.CanCopyApk ->
            "\"$label\" is not from Google Play, so Secure Vault will copy the version on this phone " +
                "(${Formatter.formatShortFileSize(this, r.apk.totalBytes)}) into the vault.\n\n" +
                "Android asks you to confirm. The first time, it also asks you to allow Secure Vault to " +
                "install apps: turn that on, then go back.\n\n" +
                "This copy won't update by itself. To update it, update the personal copy, then add it again."
        VaultApps.AddResult.NotAvailable ->
            if (BuildConfig.APK_INSTALL) {
                "\"$label\" can't be added: Play Store isn't available in the vault. Apps from Google Play are " +
                    "installed from Play Store inside the vault, so Play keeps both copies updated."
            } else {
                "\"$label\" can't be added: Play Store is not available in the vault. Apps that aren't on " +
                    "Play Store can be copied into the vault with the full version of Secure Vault."
            }
    }

    private fun describe(s: ApkInstaller.Status, label: String) = when (s) {
        ApkInstaller.Status.Copying -> "Copying \"$label\" into the vault..."
        ApkInstaller.Status.WaitingForUser -> "Confirm the install on Android's screen."
        ApkInstaller.Status.Done ->
            "\"$label\" is now in your vault. Open Secure Vault on the personal side to remove the personal copy."
        is ApkInstaller.Status.Failed -> s.reason
    }
}
