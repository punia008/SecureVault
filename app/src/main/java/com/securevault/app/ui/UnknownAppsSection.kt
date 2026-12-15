package com.securevault.app.ui

import androidx.compose.ui.Alignment
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Box
import androidx.compose.animation.animateContentSize
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.UserHandle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.Risk
import com.securevault.app.apps.UnknownApp

/** What the section needs from the screen. */
class UnknownAppsUi(
    val apps: List<UnknownApp>?,
    val vault: UserHandle?,
    val inVault: Set<String>,
    val onMoveToVault: (UnknownApp) -> Unit,
    val onUninstall: (UnknownApp) -> Unit,
    val onTrust: (UnknownApp) -> Unit,
)

fun LazyListScope.unknownAppsSection(ui: UnknownAppsUi) {
    item { SectionTitle("Apps from unknown sources") }
    val apps = ui.apps
    when {
        apps == null -> item {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ShieldMark(ShieldState.BUSY, 28.dp)
                Text("Checking your apps...")
            }
        }
        apps.isEmpty() -> item {
            InfoCard(
                "All clear",
                "Every app came with the phone or from a trusted app store. Secure Vault checks again every " +
                    "15 minutes and tells you when an app from an unknown source is installed.",
            )
        }
        else -> {
            item {
                Text(
                    "These apps were not installed from Google Play or another store that came with your phone, " +
                        "so no store checked them. Move the ones you need into the vault, where they can't see your " +
                        "personal data, and remove the rest.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            items(apps, key = { it.pkg }) { app -> Box(Modifier.animateItem()) { UnknownAppCard(app, ui) } }
        }
    }
}

@Composable
private fun UnknownAppCard(app: UnknownApp, ui: UnknownAppsUi) {
    val high = app.report.risk == Risk.HIGH
    Card(
        colors = if (high) {
            CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
        } else {
            CardDefaults.cardColors()
        },
        modifier = Modifier.fillMaxWidth().enter().animateContentSize(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(app.label, style = MaterialTheme.typography.titleMedium)
            Text(app.originText, style = MaterialTheme.typography.bodyMedium)
            Text(
                when (app.report.risk) {
                    Risk.HIGH -> "Looks dangerous"
                    Risk.MEDIUM -> "Has sensitive permissions"
                    Risk.LOW -> "No sensitive permissions"
                },
                style = MaterialTheme.typography.labelLarge,
                color = if (high) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            app.report.reasons.take(4).forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            if (high) {
                Text(
                    "This is how banking and spy apps work. Unless you know exactly why it needs this, remove it.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            val moved = app.pkg in ui.inVault
            if (moved) {
                Text("It's in your vault now. Remove this personal copy so it can't see your personal data.")
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (high || moved) {
                    Button(onClick = { ui.onUninstall(app) }) { Text(if (moved) "Remove personal copy" else "Remove") }
                    if (!moved && ui.vault != null) TextButton(onClick = { ui.onMoveToVault(app) }) { Text("Move to vault") }
                } else {
                    if (ui.vault != null) Button(onClick = { ui.onMoveToVault(app) }) { Text("Move to vault") }
                    OutlinedButton(onClick = { ui.onUninstall(app) }) { Text("Remove") }
                }
                TextButton(onClick = { ui.onTrust(app) }) { Text("I trust it") }
            }
        }
    }
}

/** Opens Android's uninstall screen (needs REQUEST_DELETE_PACKAGES). Returns an error message or null. */
fun uninstallApp(ctx: Context, pkg: String): String? = try {
    ctx.startActivity(Intent(Intent.ACTION_DELETE, Uri.fromParts("package", pkg, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    null
} catch (_: ActivityNotFoundException) {
    "Couldn't open the uninstall screen. Remove the app in Settings > Apps."
}
