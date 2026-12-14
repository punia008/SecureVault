package com.securevault.app.storage

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.securevault.app.apps.ApkInstaller
import com.securevault.app.apps.PermissionLockdown
import com.securevault.app.apps.ScanWorker
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.apps.UntrustedAppsWorker
import com.securevault.app.net.Shield
import com.securevault.app.vault.CanaryWatch
import com.securevault.app.vault.Vault
import com.securevault.app.vault.VaultPolicies
import kotlin.concurrent.thread

/** After a reboot or an update of this app: apply the vault rules again and restart the guard. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (!Vault.isVaultCopy(context)) {
            ScanWorker.schedule(context) // personal copy: keep the unknown-app check running
            Shield.resume(context) // Phone Shield, if the user turned it on
            return
        }
        // First, and on this thread: with lockdown on, vault apps have no internet until the Shield is back,
        // and Android may kill a slow receiver (seen after updates on a busy phone).
        Shield.resume(context)
        val pending = goAsync()
        thread(name = "vault-boot") {
            try {
                ApkInstaller.restoreInstallRestrictions(context) // in case we were killed mid-install
                VaultPolicies.applyBase(context)
                PermissionLockdown.reapplyAll(context)
                UntrustedApps.sync(context)
                UntrustedAppsWorker.schedule(context)
                Guard.sync(context)
                CanaryWatch.start(context)
                com.securevault.app.vault.SleepSchedule.apply(context)
            } finally {
                pending.finish()
            }
        }
    }
}
