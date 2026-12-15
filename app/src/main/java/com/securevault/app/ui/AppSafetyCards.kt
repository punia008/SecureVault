package com.securevault.app.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.Grade
import com.securevault.app.apps.Quarantine
import com.securevault.app.apps.Report
import com.securevault.app.apps.ReportCards
import com.securevault.app.apps.TrialRules
import com.securevault.app.apps.TryMode
import com.securevault.app.apps.UploadAlarm
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun Grade.color(): Color = when (this) {
    Grade.SAFE -> Color(0xFF2E7D32)
    Grade.WATCH -> Color(0xFFB26A00)
    Grade.RISKY -> Color(0xFFC62828)
}

/** Safe / Watch / Risky, with the reasons. */
@Composable
fun ReportCardBox(pkg: String, resumeTick: Int, changed: Int) {
    val ctx = LocalContext.current
    var report by remember { mutableStateOf<Report?>(null) }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(pkg, resumeTick, changed, tick) { report = withContext(Dispatchers.IO) { ReportCards.load(ctx, pkg) } }
    val r = report ?: return
    Card(Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Report card: ${r.grade.title}", style = MaterialTheme.typography.titleMedium, color = r.grade.color())
            r.bad.forEach { Text("✗ $it", style = MaterialTheme.typography.bodySmall) }
            r.good.forEach { Text("✓ $it", style = MaterialTheme.typography.bodySmall) }
            if (r.bad.none { "Contacts" in it || "without a name" in it } && r.good.none { "tracker" in it }) {
                Text(
                    "Turn on \"Record network activity\" to grade what the app does, not only what it asks for.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (r.bad.any { "upload" in it }) {
                TextButton(onClick = {
                    UploadAlarm.mute(ctx, pkg)
                    tick++
                }) { Text("Big uploads are normal for this app") }
            }
        }
    }
}

/** Quarantine and try mode for one vault app. */
@Composable
fun ContainCard(pkg: String, resumeTick: Int, onChanged: () -> Unit, say: (String) -> Unit) {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    val reason = remember(pkg, resumeTick, tick) { Quarantine.reason(ctx, pkg) }
    val trialEnd = remember(pkg, resumeTick, tick) { TryMode.deadline(ctx, pkg) }
    fun changed() {
        tick++
        onChanged()
    }
    Card(
        colors = if (reason != null) CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer) else CardDefaults.cardColors(),
        modifier = Modifier.fillMaxWidth().enter().animateContentSize(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (reason != null) {
                Text("In quarantine", style = MaterialTheme.typography.titleMedium)
                Text("$reason. It has no internet and is paused.", style = MaterialTheme.typography.bodySmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { uninstall(ctx, pkg)?.let(say) }) { Text("Delete app") }
                    TextButton(onClick = {
                        Quarantine.release(ctx, pkg)
                        changed()
                        say("Released.")
                    }) { Text("Release") }
                }
            } else {
                Text("Suspicious?", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Quarantine cuts its internet and pauses it at once. Its data stays until you delete it.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(onClick = {
                    Quarantine.contain(ctx, pkg, "You quarantined it")
                    changed()
                    say("Quarantined.")
                }) { Text("Quarantine") }
            }
            Text("Try mode", style = MaterialTheme.typography.titleSmall)
            Text(
                if (trialEnd > 0) TrialRules.describe(trialEnd, System.currentTimeMillis()) + ", with its data."
                else "Just trying it? Secure Vault deletes it for you when the time is up.",
                style = MaterialTheme.typography.bodySmall,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (trialEnd > 0) {
                    OutlinedButton(onClick = {
                        TryMode.keep(ctx, pkg)
                        changed()
                        say("Kept. It won't be deleted.")
                    }) { Text("Keep it") }
                } else {
                    OutlinedButton(onClick = {
                        TryMode.start(ctx, pkg, 1)
                        changed()
                        say("It will be deleted in 1 day.")
                    }) { Text("Delete after 1 day") }
                    OutlinedButton(onClick = {
                        TryMode.start(ctx, pkg, 7)
                        changed()
                        say("It will be deleted in 7 days.")
                    }) { Text("After 7 days") }
                }
            }
        }
    }
}

/** Sleep hours for vault apps. */
@Composable
fun SleepCard(say: (String) -> Unit, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    var on by remember { mutableStateOf(com.securevault.app.vault.SleepSchedule.enabled(ctx)) }
    var start by remember { mutableIntStateOf(com.securevault.app.vault.SleepSchedule.start(ctx)) }
    var end by remember { mutableIntStateOf(com.securevault.app.vault.SleepSchedule.end(ctx)) }
    fun save() {
        com.securevault.app.vault.SleepSchedule.set(ctx, on, start, end)
        onChanged()
    }
    Column {
        SwitchRow(
            "Sleep hours",
            "Vault apps are paused from ${com.securevault.app.vault.SleepRules.format(start)} to " +
                "${com.securevault.app.vault.SleepRules.format(end)}: they can't run, send data or disturb you. " +
                "Starts and ends within 15 minutes.",
            on,
        ) { v ->
            on = v
            Thread { save() }.start()
            say(if (v) "Sleep hours on." else "Sleep hours off. Apps wake up now.")
        }
        if (on) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(horizontal = 16.dp)) {
                listOf(Triple("Night", 23 * 60, 7 * 60), Triple("Work", 9 * 60, 18 * 60), Triple("Study", 16 * 60, 20 * 60)).forEach { (name, s, e) ->
                    val chosen = start == s && end == e
                    if (chosen) {
                        Button(onClick = {}) { Text(name) }
                    } else {
                        OutlinedButton(onClick = {
                            start = s
                            end = e
                            Thread { save() }.start()
                        }) { Text(name) }
                    }
                }
            }
        }
    }
}

/** Auto-protect: the switch, what it does, and what it did. */
@Composable
fun AutoProtectCard(resumeTick: Int) {
    val ctx = LocalContext.current
    var on by remember { mutableStateOf(com.securevault.app.apps.AutoProtect.enabled(ctx)) }
    var tick by remember { mutableIntStateOf(0) }
    val events = remember(resumeTick, tick) { com.securevault.app.apps.AutoProtect.events(ctx) }
    Card(Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(vertical = 8.dp)) {
            SwitchRow(
                "Auto-protect",
                "Stops an app by itself (no internet, paused) and tells you, when it:\n" +
                    "• contacts a known malware or scam server\n" +
                    "• is built like spy or banking malware (screen reading, admin or SMS)\n" +
                    "• sends a lot of data out\n" +
                    "Apps not from an app store are stopped at the first sign. Store apps only after 3 different " +
                    "bad servers in a day; otherwise you get a warning. Browsers are never stopped for a bad link " +
                    "you opened: the Shield blocks the site instead. Malware servers are seen while Vault Shield " +
                    "or \"Record network activity\" is on.",
                on,
            ) { v ->
                on = v
                com.securevault.app.apps.AutoProtect.setEnabled(ctx, v)
            }
            if (events.isNotEmpty()) {
                Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("What it did", style = MaterialTheme.typography.titleSmall)
                    events.take(10).forEach { e ->
                        Text(
                            "• ${android.text.format.DateFormat.getDateFormat(ctx).format(java.util.Date(e.time))}: " +
                                "${e.label}: ${e.reason}." + if (e.quarantined) " Quarantined." else " Warned.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    TextButton(onClick = {
                        com.securevault.app.apps.AutoProtect.clearEvents(ctx)
                        tick++
                    }) { Text("Clear the list") }
                }
            }
        }
    }
}
