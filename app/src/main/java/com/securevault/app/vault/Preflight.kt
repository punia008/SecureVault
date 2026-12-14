package com.securevault.app.vault

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build

/** Checks the phone before setup, so setup does not fail without a reason. */
object Preflight {
    data class Result(val canStart: Boolean, val tip: String?)

    fun check(ctx: Context): Result {
        val allowed = runCatching {
            Vault.dpm(ctx).isProvisioningAllowed(DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE)
        }.getOrDefault(false)
        if (!allowed) {
            return Result(
                canStart = false,
                tip = "This phone can't create a vault right now. It may already have a work profile " +
                    "(from your company, Island or Shelter), or the phone maker blocks it. " +
                    "Remove the other work profile first.",
            )
        }
        return Result(canStart = true, tip = oemTip())
    }

    /**
     * Clone-app features use the same system as the vault and can make setup fail.
     * The feature names below must be checked on real phones of each brand.
     */
    fun oemTip(): String? = when (Build.MANUFACTURER.lowercase()) {
        "xiaomi", "redmi", "poco" -> "If you use Dual apps or Second space, turn them off first."
        "oppo", "realme" -> "If you use App Cloner (Clone apps), turn it off first."
        "vivo", "iqoo" -> "If you use App clone, turn it off first."
        "oneplus" -> "If you use Parallel Apps, turn it off first."
        "samsung" -> "If you use Dual Messenger, turn it off first."
        else -> null
    }
}
