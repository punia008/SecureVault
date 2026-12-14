package com.securevault.app.safe

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.securevault.app.BuildConfig
import com.securevault.app.ui.Safety
import com.securevault.app.ui.SecureVaultTheme
import com.securevault.app.ui.ShieldMark
import com.securevault.app.ui.ShieldState
import com.securevault.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Open safely": the share menu, "Open with" (for example an email attachment) and the in-app file picker
 * all land here. Checks what the file really is, stops programs that pretend to be files, and opens the
 * rest in the sealed viewer. On the personal side the file can go to the vault instead.
 */
class SafeOpenActivity : ComponentActivity() {
    private sealed interface Step {
        data object Checking : Step
        data class Choose(val verdict: FileSniffer.Verdict) : Step
        data class Working(val line: String) : Step
        data class Stopped(val verdict: FileSniffer.Verdict) : Step
        data class Unsupported(val verdict: FileSniffer.Verdict) : Step
        data class Failed(val message: String) : Step
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val uri = fileUri(intent)
        if (uri == null || uri.scheme != "content") {
            android.widget.Toast.makeText(this, "Nothing to open.", android.widget.Toast.LENGTH_SHORT).show()
            finish()
            return
        }
        val name = (intent.getStringExtra(Vault.EXTRA_LABEL) ?: displayName(uri) ?: uri.lastPathSegment ?: "file")
            .replace(Regex("[\\p{Cntrl}/\\\\]"), "_").take(120)
        val mime = intent.type?.takeIf { it != "*/*" } ?: runCatching { contentResolver.getType(uri) }.getOrNull()
        val inVault = Vault.isVaultCopy(this)
        val vaultReady = !inVault && Vault.vaultProfile(this)?.let { !Vault.isVaultPaused(this, it) } == true

        setContent {
            SecureVaultTheme {
                var step by remember { mutableStateOf<Step>(Step.Checking) }
                val scope = rememberCoroutineScope()
                fun importHere() {
                    step = Step.Working("Opening it in the sealed viewer...")
                    scope.launch {
                        val r = withContext(Dispatchers.IO) {
                            SafeStore.import(this@SafeOpenActivity, uri, name, mime) { line -> step = Step.Working(line) }
                        }
                        when (r) {
                            is SafeStore.Result.Done -> {
                                startActivity(Intent(this@SafeOpenActivity, SafeViewerActivity::class.java).putExtra(SafeViewerActivity.EXTRA_ID, r.item.id))
                                finish()
                            }
                            is SafeStore.Result.Stopped -> step = Step.Stopped(r.verdict)
                            is SafeStore.Result.Unsupported -> step = Step.Unsupported(r.verdict)
                            is SafeStore.Result.Failed -> step = Step.Failed(r.message)
                        }
                    }
                }
                LaunchedEffect(Unit) {
                    val v = withContext(Dispatchers.IO) { runCatching { SafeStore.check(this@SafeOpenActivity, uri, name, mime) }.getOrNull() }
                    step = when {
                        v == null -> Step.Failed("Couldn't read the file. Ask the sender to send it again.")
                        v.level == FileSniffer.Level.DANGER -> {
                            android.util.Log.w("SafeOpen", "Stopped ${v.kind.name}")
                            withContext(Dispatchers.IO) { SafeStats.stopped(this@SafeOpenActivity, name) }
                            Step.Stopped(v)
                        }
                        v.kind.group in UNSUPPORTED -> Step.Unsupported(v)
                        vaultReady -> Step.Choose(v)
                        else -> {
                            importHere()
                            Step.Working("Opening it in the sealed viewer...")
                        }
                    }
                }
                Surface(Modifier.fillMaxSize()) {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Spacer(Modifier.height(32.dp))
                        when (val s = step) {
                            Step.Checking -> Status(ShieldState.BUSY, "Checking what this file really is...", name)
                            is Step.Working -> Status(ShieldState.BUSY, s.line, name)
                            is Step.Choose -> {
                                Status(if (s.verdict.level == FileSniffer.Level.OK) ShieldState.OK else ShieldState.WARN, s.verdict.kind.title, name)
                                Reasons(s.verdict)
                                Text(
                                    "Best: open it in the vault. It is shown there as a clean copy, and even the viewer can't " +
                                        "reach your personal photos, contacts or accounts.",
                                    style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center,
                                )
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { sendToVault(uri, name, safe = true) }) { Text("Open in the vault (best)") }
                                OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { importHere() }) { Text("Open here, sealed off") }
                            }
                            is Step.Stopped -> {
                                Status(ShieldState.BAD, getString(com.securevault.app.R.string.warn_file_stopped), name, Safety.Bad)
                                Reasons(s.verdict)
                                Text(
                                    getString(com.securevault.app.R.string.warn_file_stopped_help),
                                    style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center,
                                )
                                if (BuildConfig.APK_INSTALL && s.verdict.kind == FileSniffer.Kind.APK && (vaultReady || inVault)) {
                                    Text(
                                        "If you really need this app, install it only in the vault with try mode (Add apps to vault > from a file).",
                                        style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center,
                                    )
                                }
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                            is Step.Unsupported -> {
                                Status(ShieldState.WARN, s.verdict.kind.title, name)
                                Reasons(s.verdict)
                                if (vaultReady) {
                                    Button(modifier = Modifier.fillMaxWidth(), onClick = { sendToVault(uri, name, safe = false) }) {
                                        Text("Open with a vault app")
                                    }
                                }
                                OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                            is Step.Failed -> {
                                Status(ShieldState.WARN, "Couldn't open it safely", name)
                                Text(s.message, textAlign = TextAlign.Center)
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun Status(state: ShieldState, title: String, name: String, color: androidx.compose.ui.graphics.Color? = null) {
        ShieldMark(state, 88.dp)
        Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center, color = color ?: MaterialTheme.colorScheme.onSurface)
        Text(name, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    @Composable
    private fun Reasons(v: FileSniffer.Verdict) {
        v.reasons.forEach {
            Text(
                it, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center,
                color = if (v.level == FileSniffer.Level.DANGER) Safety.Bad else MaterialTheme.colorScheme.onSurface,
            )
        }
    }

    private fun sendToVault(uri: Uri, name: String, safe: Boolean) {
        val i = Intent(Vault.openInVaultAction(this)).setDataAndType(uri, intent.type ?: "*/*")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION).putExtra(Vault.EXTRA_LABEL, name).putExtra(EXTRA_SAFE, safe)
        try {
            startActivity(i)
            finish()
        } catch (_: ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "Couldn't reach the vault. Open the vault once, then try again.", android.widget.Toast.LENGTH_LONG).show()
        } catch (_: SecurityException) {
            android.widget.Toast.makeText(this, "Couldn't pass the file to the vault. Use \"Open here\".", android.widget.Toast.LENGTH_LONG).show()
        }
    }

    private fun displayName(uri: Uri): String? = runCatching {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull()

    companion object {
        /** From the personal side: open with the sealed viewer (true) or with a vault app (false). */
        const val EXTRA_SAFE = "com.securevault.app.extra.SAFE"
        private val UNSUPPORTED = setOf(FileSniffer.Group.OFFICE, FileSniffer.Group.ARCHIVE, FileSniffer.Group.OTHER)

        @Suppress("DEPRECATION")
        fun fileUri(i: Intent): Uri? = when (i.action) {
            Intent.ACTION_SEND -> i.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
            else -> i.data
        }
    }
}
