package com.securevault.app.vault

import android.app.Activity
import android.os.Bundle

/** Android 12+: runs INSIDE the new vault at the end of setup. We apply the vault rules here. */
class PolicyComplianceActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VaultSetup.finish(this)
        setResult(RESULT_OK)
        finish()
    }
}
