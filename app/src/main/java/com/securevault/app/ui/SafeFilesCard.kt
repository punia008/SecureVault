package com.securevault.app.ui

import androidx.compose.animation.animateContentSize
import android.content.Intent
import android.text.format.DateUtils
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.safe.SafeItem
import com.securevault.app.safe.SafeOpenActivity
import com.securevault.app.safe.SafeStats
import com.securevault.app.safe.SafeStore
import com.securevault.app.safe.SafeViewerActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Home-screen card: "Open a file safely" and the files opened so far. */
@Composable
fun SafeFilesCard(resumeTick: Int) {
    val ctx = LocalContext.current
    var items by remember { mutableStateOf<List<SafeItem>?>(null) }
    var showAll by remember { mutableStateOf(false) }
    LaunchedEffect(resumeTick) { items = withContext(Dispatchers.IO) { SafeStore.list(ctx) } }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            ctx.startActivity(
                Intent(ctx, SafeOpenActivity::class.java).setAction(Intent.ACTION_VIEW).setData(uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
            )
        }
    }
    Card(Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ShieldMark(ShieldState.OK, 36.dp)
                Column(Modifier.weight(1f)) {
                    Text("Open files safely", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Photos, PDFs, videos and email attachments open in a sealed viewer with no internet and no " +
                            "access to your data. Apps pretending to be files are stopped.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            val stopped = SafeStats.stoppedCount(ctx)
            if (stopped > 0) {
                Text(
                    "Stopped so far: $stopped harmful file(s)" + (SafeStats.lastStopped(ctx)?.let { ", last: \"$it\"" } ?: ""),
                    color = Safety.Bad, style = MaterialTheme.typography.bodySmall,
                )
            }
            Text(
                "Tip: in WhatsApp, Gmail or Files, tap Share or \"Open with\" and choose Secure Vault.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(modifier = Modifier.fillMaxWidth(), onClick = { runCatching { pick.launch(arrayOf("*/*")) } }) {
                Text("Open a file safely")
            }
            val list = items.orEmpty()
            (if (showAll) list else list.take(3)).forEach { item ->
                Row(
                    Modifier.fillMaxWidth().clickable {
                        ctx.startActivity(Intent(ctx, SafeViewerActivity::class.java).putExtra(SafeViewerActivity.EXTRA_ID, item.id))
                    }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(item.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1)
                        Text(
                            item.kind.title + " · " + Formatter.formatShortFileSize(ctx, item.size) + " · " +
                                DateUtils.getRelativeTimeSpanString(item.addedAt),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text("Open", color = MaterialTheme.colorScheme.primary)
                }
            }
            if (list.size > 3) {
                TextButton(onClick = { showAll = !showAll }) { Text(if (showAll) "Show fewer" else "Show all ${list.size}") }
            }
        }
    }
}
