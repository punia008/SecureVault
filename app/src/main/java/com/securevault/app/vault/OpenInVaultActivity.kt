package com.securevault.app.vault

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.securevault.app.ui.SecureVaultTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Runs in the vault copy: opens a link or file the personal side sent, with vault apps only. Asks first,
 * because any personal app could send this request. Files are copied into the vault and the personal copy
 * is never written to.
 */
class OpenInVaultActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!Vault.isVaultCopy(this)) {
            finish()
            return
        }
        val url = intent.getStringExtra(Vault.EXTRA_URL)?.takeIf { it.startsWith("http://") || it.startsWith("https://") || it.startsWith("www.") }
        val file = intent.data?.takeIf { url == null && it.scheme == "content" }
        if (url == null && file == null) {
            finish()
            return
        }
        // Safe Opener on the personal side chose "Open in the vault": the vault's own sealed viewer takes it.
        if (file != null && intent.getBooleanExtra(com.securevault.app.safe.SafeOpenActivity.EXTRA_SAFE, false)) {
            runCatching {
                startActivity(
                    Intent(this, com.securevault.app.safe.SafeOpenActivity::class.java).setAction(Intent.ACTION_VIEW)
                        .setDataAndType(file, intent.type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        .putExtra(Vault.EXTRA_LABEL, intent.getStringExtra(Vault.EXTRA_LABEL)),
                )
            }
            finish()
            return
        }
        val name = PackageNames.cleanLabel(intent.getStringExtra(Vault.EXTRA_LABEL), fallback = "file")
            .replace(Regex("[^A-Za-z0-9._ -]"), "_").take(80)
        setContent {
            SecureVaultTheme {
                AlertDialog(
                    onDismissRequest = { finish() },
                    title = { Text("Open in the vault?") },
                    text = {
                        Text(
                            if (url != null) "Open this link with a vault browser?\n\n$url" else "Open \"$name\" with a vault app?\n\n" +
                                "A copy is made in the vault. Delete it in the vault's Files app when you are done.",
                        )
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            if (url != null) openUrl(url) else lifecycleScope.launch { openFile(file!!, name) }
                        }) { Text("Open") }
                    },
                    dismissButton = { TextButton(onClick = { finish() }) { Text("Cancel") } },
                )
            }
        }
    }

    private fun openUrl(url: String) {
        val u = if (url.startsWith("www.")) "https://$url" else url
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u)).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "No browser in the vault. Add Chrome to the vault first.", android.widget.Toast.LENGTH_LONG).show()
        }
        finish()
    }

    private suspend fun openFile(src: Uri, name: String) {
        val type = intent.type?.takeIf { it != "*/*" } ?: contentResolver.getType(src) ?: "application/octet-stream"
        val copy = withContext(Dispatchers.IO) {
            runCatching {
                val dir = File(cacheDir, "opened").apply { mkdirs() }
                // Old copies go: a file opened last week shouldn't stay around.
                dir.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 7 * 86_400_000L }?.forEach { it.delete() }
                val out = File(dir, name)
                contentResolver.openInputStream(src)!!.use { input ->
                    out.outputStream().use { o ->
                        // At most 200 MB: a shared file bigger than that is not worth filling the vault for.
                        val buf = ByteArray(64 * 1024)
                        var total = 0L
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > 200L * 1024 * 1024) error("too big")
                            o.write(buf, 0, n)
                        }
                    }
                }
                out
            }.getOrNull()
        }
        if (copy == null) {
            android.widget.Toast.makeText(this, "Couldn't copy the file into the vault.", android.widget.Toast.LENGTH_LONG).show()
            finish()
            return
        }
        val uri = FileProvider.getUriForFile(this, "$packageName.files", copy)
        try {
            startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, type).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
        } catch (_: ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "No vault app can open this file type.", android.widget.Toast.LENGTH_LONG).show()
        }
        finish()
    }
}
