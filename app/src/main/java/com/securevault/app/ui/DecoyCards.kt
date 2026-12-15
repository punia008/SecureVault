package com.securevault.app.ui

import androidx.compose.animation.animateContentSize
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.text.format.DateFormat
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.Quarantine
import com.securevault.app.apps.VaultApps
import com.securevault.app.trap.TrapAlarm
import com.securevault.app.trap.TrapContacts
import com.securevault.app.trap.TrapStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Date

/** Apps in quarantine: shown at the top of the vault screen until the user releases or deletes them. */
@Composable
fun QuarantineCard(resumeTick: Int, onChanged: () -> Unit, say: (String) -> Unit) {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    val held = remember(resumeTick, tick) {
        Quarantine.all(ctx).filterKeys { VaultApps.labelOf(ctx, it) != null }
    }
    if (held.isEmpty()) return
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("In quarantine", style = MaterialTheme.typography.titleMedium)
            Text(
                "These apps have no internet and are paused, so they can't run or send anything. Delete them, " +
                    "unless you are sure it was a mistake.",
                style = MaterialTheme.typography.bodyMedium,
            )
            held.forEach { (pkg, reason) ->
                Text(VaultApps.labelOf(ctx, pkg) ?: pkg, style = MaterialTheme.typography.titleSmall)
                Text(reason, style = MaterialTheme.typography.bodySmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { uninstall(ctx, pkg)?.let(say) }) { Text("Delete app") }
                    TextButton(onClick = {
                        Quarantine.release(ctx, pkg)
                        tick++
                        onChanged()
                        say("Released. It has its old internet setting again.")
                    }) { Text("It was a mistake: release") }
                }
            }
        }
    }
}

/** Trap data: fake secrets that catch apps that steal and use them. */
@Composable
fun TrapDataCard(resumeTick: Int, say: (String) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tick by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    val traps = remember(resumeTick, tick) { TrapStore.list(ctx) }
    val events = remember(resumeTick, tick) { TrapAlarm.events(ctx) }
    InfoCard(
        "Trap data",
        "Secure Vault puts fake secrets in the vault: a photo of a crypto wallet phrase, a passwords note and a " +
            "\"Bank Support\" contact. Each has a secret link. Nothing real ever opens it, so if a vault app " +
            "uses it, that app stole it: it is cut off and paused at once, and you get an alert.\n\n" +
            "Don't open the trap links yourself. Works best with Vault Shield or \"Record network activity\" on. " +
            "It catches apps that use the stolen data on this phone, not thieves who open it somewhere else.",
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (traps.isEmpty()) {
                Button(enabled = !busy, onClick = {
                    busy = true
                    scope.launch {
                        val n = withContext(Dispatchers.IO) { runCatching { TrapStore.plant(ctx) }.getOrDefault(0) }
                        busy = false
                        tick++
                        say(if (n > 0) "$n trap(s) set." else "Couldn't set the traps.")
                    }
                }) { Text(if (busy) "Setting traps..." else "Set traps") }
            } else {
                traps.forEach { Text("• ${it.kind.title} (${it.kind.where})", style = MaterialTheme.typography.bodySmall) }
                OutlinedButton(enabled = !busy, onClick = {
                    busy = true
                    scope.launch {
                        withContext(Dispatchers.IO) { TrapStore.remove(ctx) }
                        busy = false
                        tick++
                        say("Traps removed.")
                    }
                }) { Text("Remove traps") }
            }
            if (events.isNotEmpty()) {
                Text("Caught", style = MaterialTheme.typography.titleSmall)
                events.take(10).forEach { e ->
                    Text(
                        "• ${DateFormat.getDateFormat(ctx).format(Date(e.time))} ${DateFormat.getTimeFormat(ctx).format(Date(e.time))}: " +
                            "${e.label} used ${e.kind?.title?.lowercase() ?: "a trap link"} (seen by ${e.via})" +
                            if (e.contained) ". Quarantined." else ".",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                TextButton(onClick = {
                    TrapAlarm.clearEvents(ctx)
                    tick++
                }) { Text("Clear the list") }
            }
        }
    }
}

/** Fake contacts: apps that insist on contacts (loan apps) get made-up people instead of real ones. */
@Composable
fun FakeContactsCard(resumeTick: Int, say: (String) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var count by remember { mutableIntStateOf(-1) }
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(resumeTick, tick) { count = withContext(Dispatchers.IO) { TrapContacts.fakeCount(ctx) } }
    InfoCard(
        "Fake contacts for nosy apps",
        "The vault has its own address book, separate from your real contacts. Some apps (many loan apps) won't " +
            "work without contacts access, then message everyone in it. Fill the vault's address book with " +
            "made-up people: every number is invalid, so nobody real can be called or harassed.\n\n" +
            if (count > 0) "$count fake contact(s) in the vault now." else "No fake contacts yet.",
    ) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                scope.launch {
                    val n = withContext(Dispatchers.IO) { runCatching { TrapContacts.addFakes(ctx) }.getOrDefault(0) }
                    tick++
                    say(if (n > 0) "Added $n fake contacts." else "Couldn't add contacts.")
                }
            }) { Text("Add 25 fake contacts") }
            if (count > 0) {
                OutlinedButton(onClick = {
                    scope.launch {
                        val n = withContext(Dispatchers.IO) { runCatching { TrapContacts.removeFakes(ctx) }.getOrDefault(0) }
                        tick++
                        say("Removed $n fake contacts.")
                    }
                }) { Text("Remove them") }
            }
        }
    }
}

/** Android's own uninstall screen, inside the vault. */
fun uninstall(ctx: Context, pkg: String): String? = try {
    ctx.startActivity(Intent(Intent.ACTION_DELETE, Uri.fromParts("package", pkg, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    null
} catch (_: ActivityNotFoundException) {
    "Couldn't open the uninstall screen."
}
