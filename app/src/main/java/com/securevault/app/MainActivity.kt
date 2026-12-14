package com.securevault.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import com.securevault.app.ui.PersonalScreen
import com.securevault.app.ui.SecureVaultTheme
import com.securevault.app.ui.VaultScreen
import com.securevault.app.vault.Vault

/** One activity, two faces: the personal copy shows PersonalScreen, the vault copy shows VaultScreen. */
class MainActivity : ComponentActivity() {
    private val resumeTick = mutableIntStateOf(0)
    private val openPkg = mutableStateOf<String?>(null)
    private val openShield = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        openPkg.value = intent.getStringExtra(EXTRA_OPEN_PKG)
        openShield.value = intent.getBooleanExtra(EXTRA_OPEN_SHIELD, false)
        val isVault = Vault.isVaultCopy(this)
        setContent {
            SecureVaultTheme {
                if (isVault) {
                    VaultScreen(
                        resumeTick = resumeTick.intValue,
                        openPkg = openPkg.value,
                        onOpenPkgHandled = { openPkg.value = null },
                        openShield = openShield.value,
                        onOpenShieldHandled = { openShield.value = false },
                    )
                } else {
                    PersonalScreen(
                        resumeTick = resumeTick.intValue,
                        openShield = openShield.value,
                        onOpenShieldHandled = { openShield.value = false },
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        resumeTick.intValue++
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        openPkg.value = intent.getStringExtra(EXTRA_OPEN_PKG)
        openShield.value = intent.getBooleanExtra(EXTRA_OPEN_SHIELD, false)
    }

    companion object {
        const val EXTRA_OPEN_PKG = "com.securevault.app.extra.OPEN_PKG"
        const val EXTRA_OPEN_SHIELD = "com.securevault.app.extra.OPEN_SHIELD"
    }
}
