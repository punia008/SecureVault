package com.securevault.app.ui

import androidx.compose.ui.Alignment
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Box
import androidx.compose.animation.animateContentSize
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
import com.securevault.app.apps.SpyFinding
import com.securevault.app.apps.SpyFix
import com.securevault.app.apps.SpyLevel

class SpyCheckUi(
    val findings: List<SpyFinding>?,
    val showHelp: Boolean,
    val onToggleHelp: () -> Unit,
    val onFix: (SpyFinding, SpyFix) -> Unit,
    val onTrust: (SpyFinding) -> Unit,
)

private fun SpyFix.label() = when (this) {
    SpyFix.SCREEN_ACCESS -> "Turn off screen access"
    SpyFix.NOTIFICATION_ACCESS -> "Turn off notification access"
    SpyFix.ADMIN -> "Remove admin"
    SpyFix.PERMISSIONS -> "Permissions"
    SpyFix.REMOVE -> "Remove app"
}

fun LazyListScope.spyCheckSection(ui: SpyCheckUi) {
    item { SectionTitle("Spy check") }
    val list = ui.findings
    val dangers = list?.count { it.level == SpyLevel.DANGER } ?: 0
    item {
        Row(Modifier.enter(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        ShieldMark(
            when {
                list == null -> ShieldState.BUSY
                dangers > 0 -> ShieldState.BAD
                list.isEmpty() -> ShieldState.OK
                else -> ShieldState.WARN
            },
            32.dp,
            Modifier.shakeOnce(dangers > 0, buzz = false), // seen on every visit: no buzz
        )
        Text(
            when {
                list == null -> "Checking which apps can watch you..."
                list.isEmpty() -> "No app can read your screen, read your codes, act as admin or track you without a store check."
                dangers > 0 -> "$dangers app(s) can spy on you. Take the access away, then remove them."
                else -> "Nothing dangerous. These apps have strong powers; check you gave them on purpose."
            },
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        }
    }
    if (list != null) items(list, key = { "spy_" + it.pkg }) { f -> Box(Modifier.animateItem()) { SpyCard(f, ui) } }
    item {
        OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = ui.onToggleHelp) {
            Text(if (ui.showHelp) "Hide the emergency steps" else "Someone may be watching my phone")
        }
    }
    if (ui.showHelp) item { EmergencySteps() }
}

@Composable
private fun SpyCard(f: SpyFinding, ui: SpyCheckUi) {
    val danger = f.level == SpyLevel.DANGER
    Card(
        colors = if (danger) CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer) else CardDefaults.cardColors(),
        modifier = Modifier.fillMaxWidth().enter().animateContentSize(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(f.label, style = MaterialTheme.typography.titleMedium)
            Text(
                if (danger) "Can spy on you" else "Check this",
                style = MaterialTheme.typography.labelLarge,
                color = if (danger) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            f.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            if (SpyFix.ADMIN in f.fixes) {
                Text(
                    "Remove its admin first (Device admin apps), otherwise Android won't let you remove the app.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                f.fixes.forEachIndexed { i, fix ->
                    if (i == 0) Button(onClick = { ui.onFix(f, fix) }) { Text(fix.label()) } else OutlinedButton(onClick = { ui.onFix(f, fix) }) { Text(fix.label()) }
                }
                TextButton(onClick = { ui.onTrust(f) }) { Text("I trust it") }
            }
        }
    }
}

@Composable
private fun EmergencySteps() {
    InfoCard(
        "If someone may be watching your phone",
        "1. Turn on airplane mode now. A spy app can't send anything without internet.\n" +
            "2. In the list above, take away screen access, notification access and admin, then remove the app. " +
            "Remove any app you don't recognise, and remote-control apps (AnyDesk, TeamViewer) someone asked you to install.\n" +
            "3. From another phone or computer, change your Google password and turn on two-step verification in WhatsApp " +
            "(Settings > Account). Change your UPI PIN and bank passwords.\n" +
            "4. If money may be at risk, call your bank now. In India, report fraud at 1930 or cybercrime.gov.in.\n" +
            "5. Signs to watch: a green dot at the top means the camera or microphone is in use; a cast or record icon " +
            "means your screen is being shared.\n" +
            "6. If it still feels wrong, back up your photos and reset the phone (Settings > System > Reset).",
    )
}
