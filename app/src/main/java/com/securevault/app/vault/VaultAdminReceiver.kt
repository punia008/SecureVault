package com.securevault.app.vault

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import com.securevault.app.net.NetLog
import kotlin.concurrent.thread

/** The Profile Owner's receiver. Android calls it inside the new vault when setup finishes. */
class VaultAdminReceiver : DeviceAdminReceiver() {
    override fun onProfileProvisioningComplete(context: Context, intent: Intent) {
        // On Android 12+ PolicyComplianceActivity also runs. finish() is safe to call twice.
        VaultSetup.finish(context)
    }

    /** A batch of Android's network log is ready (only while "Record network activity" is on). */
    override fun onNetworkLogsAvailable(context: Context, intent: Intent, batchToken: Long, networkLogsCount: Int) {
        val done = goAsync()
        val app = context.applicationContext
        thread(name = "vault-netlog") {
            try {
                NetLog.collect(app, batchToken)
            } finally {
                done.finish()
            }
        }
    }
}
