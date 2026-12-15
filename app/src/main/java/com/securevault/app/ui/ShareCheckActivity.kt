package com.securevault.app.ui

import com.securevault.app.ai.SiteAi
import androidx.compose.ui.Alignment
import androidx.compose.foundation.layout.Row
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.securevault.app.net.BlocklistSources
import com.securevault.app.net.BlocklistStore
import com.securevault.app.net.LinkCheck
import com.securevault.app.net.ShieldSettings
import com.securevault.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * "Check with Secure Vault" in the share menu. A link: checked on the phone, then opened in the vault
 * (or here, if the user insists). A file: handed to Safe Opener.
 */
class ShareCheckActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val text = intent.getStringExtra(Intent.EXTRA_TEXT) ?: intent.dataString.orEmpty()
        @Suppress("DEPRECATION")
        val file: Uri? = intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
        // Files go to Safe Opener: it checks what the file really is and opens it sealed off.
        if (file != null) {
            runCatching {
                startActivity(
                    Intent(this, com.securevault.app.safe.SafeOpenActivity::class.java).setAction(Intent.ACTION_VIEW)
                        .setDataAndType(file, intent.type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                )
            }
            finish()
            return
        }
        val inVaultCopy = Vault.isVaultCopy(this)
        val hasVault = !inVaultCopy && Vault.vaultProfile(this) != null

        setContent {
            SecureVaultTheme {
                var results by remember { mutableStateOf<List<LinkCheck.Result>?>(null) }
                var listsMissing by remember { mutableStateOf(false) }
                var note by remember { mutableStateOf<String?>(null) }
                LaunchedEffect(Unit) {
                    run {
                        val links = LinkCheck.extractLinks(text)
                        val s = ShieldSettings(this@ShareCheckActivity)
                        val have = BlocklistSources.available().any { s.listCount(it.id) > 0 }
                        listsMissing = !have
                        results = withContext(Dispatchers.IO) {
                            val list = if (have) runCatching { BlocklistStore.load(this@ShareCheckActivity) }.getOrNull() else null
                            val ai = SiteAi.get(this@ShareCheckActivity)
                            links.map { LinkCheck.check(it, list?.let { l -> { h: String -> l.isBlocked(h) } }, ai) }
                        }
                    }
                }
                AlertDialog(
                    onDismissRequest = { finish() },
                    title = { Text("Is this link safe?") },
                    text = {
                        Column(Modifier.heightIn(max = 460.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            run {
                                val r = results
                                when {
                                    r == null -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        ShieldMark(ShieldState.BUSY, 28.dp)
                                        Text("Checking...")
                                    }
                                    r.isEmpty() -> Text("No link found in what you shared.")
                                    else -> r.forEach { res ->
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                            ShieldMark(
                                                when (res.verdict) {
                                                    LinkCheck.Verdict.DANGER -> ShieldState.BAD
                                                    LinkCheck.Verdict.SUSPICIOUS -> ShieldState.WARN
                                                    LinkCheck.Verdict.NO_KNOWN_PROBLEMS -> ShieldState.OK
                                                },
                                                32.dp,
                                                Modifier.shakeOnce(res.verdict == LinkCheck.Verdict.DANGER),
                                            )
                                            Text(res.host.ifEmpty { res.url }, style = MaterialTheme.typography.titleSmall)
                                        }
                                        Text(
                                            res.verdict.title,
                                            color = when (res.verdict) {
                                                LinkCheck.Verdict.DANGER -> MaterialTheme.colorScheme.error
                                                LinkCheck.Verdict.SUSPICIOUS -> androidx.compose.ui.graphics.Color(0xFFB26A00)
                                                LinkCheck.Verdict.NO_KNOWN_PROBLEMS -> androidx.compose.ui.graphics.Color(0xFF2E7D32)
                                            },
                                        )
                                        res.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, modifier = Modifier.enter()) }
                                        AiSiteScore(res.ai)
                                    }
                                }
                                if (!r.isNullOrEmpty()) {
                                    AiExplainCard(text, r.flatMap { res -> listOf("${res.host.ifEmpty { res.url }}: ${res.verdict.title}") + res.reasons })
                                }
                                if (r?.any { it.verdict == LinkCheck.Verdict.NO_KNOWN_PROBLEMS } == true) {
                                    Text(
                                        "\"No known problems\" is not a promise: new scam sites appear every day. Never type " +
                                            "your PIN, OTP or password on a site you reached from a message.",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                if (listsMissing) {
                                    Text(
                                        "Turn on Phone Shield to also check links against lists of known scam sites.",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                            note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        }
                    },
                    confirmButton = {
                        val first = results?.firstOrNull()
                        when {
                            first != null && hasVault -> TextButton(onClick = {
                                note = sendToVault(Intent(Vault.openInVaultAction(this)).putExtra(Vault.EXTRA_URL, first.url))
                            }) { Text("Open in vault") }
                            first != null && inVaultCopy && first.verdict != LinkCheck.Verdict.DANGER -> TextButton(onClick = {
                                openHere(first.url)
                            }) { Text("Open") }
                            else -> TextButton(onClick = { finish() }) { Text("Close") }
                        }
                    },
                    dismissButton = {
                        val first = results?.firstOrNull()
                        if (first != null && !inVaultCopy && first.verdict != LinkCheck.Verdict.DANGER) {
                            TextButton(onClick = { openHere(first.url) }) { Text("Open here") }
                        } else if (first != null) {
                            TextButton(onClick = { finish() }) { Text("Close") }
                        }
                    },
                )
            }
        }
    }

    private fun sendToVault(i: Intent): String? = try {
        startActivity(i)
        finish()
        null
    } catch (_: ActivityNotFoundException) {
        "Couldn't reach the vault. Open the vault once (it updates its settings), then try again."
    }

    private fun openHere(url: String) {
        val u = if (url.startsWith("www.", ignoreCase = true)) "https://$url" else url
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        finish()
    }
}
