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
    /** Android 15+: true while this screen is being recorded or shared (screen-share scams). */
    private val recorded = mutableStateOf(false)
    private val recordingCallback = java.util.function.Consumer<Int> { state ->
        recorded.value = state == android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        openPkg.value = intent.getStringExtra(EXTRA_OPEN_PKG)
        openShield.value = intent.getBooleanExtra(EXTRA_OPEN_SHIELD, false)
        val isVault = Vault.isVaultCopy(this)
        setContent {
            SecureVaultTheme {
                androidx.compose.foundation.layout.Column {
                if (recorded.value) com.securevault.app.ui.RecordingBanner()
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
    }

    override fun onStart() {
        super.onStart()
        if (android.os.Build.VERSION.SDK_INT >= 35) {
            runCatching {
                val state = windowManager.addScreenRecordingCallback(mainExecutor, recordingCallback)
                recordingCallback.accept(state)
            }
        }
    }

    override fun onStop() {
        if (android.os.Build.VERSION.SDK_INT >= 35) runCatching { windowManager.removeScreenRecordingCallback(recordingCallback) }
        super.onStop()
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
