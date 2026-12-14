package com.securevault.app.vault

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.os.Build
import android.os.Bundle

/**
 * Android 12+ asks the app which kind of setup it wants. We always want a work profile.
 * The answer must come from Android's allowed list, or setup fails.
 */
class ProvisioningModeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Android only opens this screen on 12+ (API 31), where these constants exist.
        val mode: Int? = if (Build.VERSION.SDK_INT >= 31) {
            val allowed: List<Int> = intent.getIntegerArrayListExtra(
                DevicePolicyManager.EXTRA_PROVISIONING_ALLOWED_PROVISIONING_MODES,
            ) ?: emptyList()
            val workProfile = DevicePolicyManager.PROVISIONING_MODE_MANAGED_PROFILE
            val workProfileOnPersonal = DevicePolicyManager.PROVISIONING_MODE_MANAGED_PROFILE_ON_PERSONAL_DEVICE
            when {
                allowed.isEmpty() -> workProfile
                workProfile in allowed -> workProfile
                workProfileOnPersonal in allowed -> workProfileOnPersonal
                else -> null
            }
        } else {
            null
        }
        if (mode == null) {
            setResult(RESULT_CANCELED)
        } else {
            setResult(RESULT_OK, Intent().putExtra(DevicePolicyManager.EXTRA_PROVISIONING_MODE, mode))
        }
        finish()
    }
}
