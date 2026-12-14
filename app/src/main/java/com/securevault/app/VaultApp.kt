package com.securevault.app

import android.app.Application
import kotlin.concurrent.thread
import com.securevault.app.net.Shield
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.CanaryWatch

class VaultApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // The sealed file viewer (SafeRenderService) runs in an isolated process with no system services:
        // notifications, files and the VPN are all off limits there (Android 11 crashes the process on
        // the first call). It needs none of this.
        if (android.os.Process.isIsolated()) return
        Notifications.createChannels(this)
        // Vault copy only (start() checks): watch the trap file whenever our process runs, not only
        // while the Shield or the storage guard is on. Also shows an alarm saved before the vault locked.
        CanaryWatch.start(this)
        // Android does not restart an always-on VPN after its app was killed (low memory, "Close app"
        // on a not-responding dialog): it only shows "VPN disconnected", and in lockdown vault apps then
        // have no internet. Any later start of our process (a broadcast, a check, the user) brings it back.
        thread(name = "shield-resume") {
            runCatching {
                if (VaultVpnService.status == VaultVpnService.Status.OFF && ShieldSettings(this).enabled) Shield.resume(this)
            }
        }
    }
}
