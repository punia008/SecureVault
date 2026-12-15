package com.securevault.app.ui

import android.content.Context
import android.text.format.DateUtils
import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.Quarantine
import com.securevault.app.apps.PermissionLockdown
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.apps.VaultApps
import com.securevault.app.net.AppFirewall
import com.securevault.app.net.BlocklistStore
import com.securevault.app.net.FirewallMode
import com.securevault.app.net.NetActivity
import com.securevault.app.net.NetLog
import com.securevault.app.net.ShieldSettings
import com.securevault.app.storage.Guard
import com.securevault.app.storage.QuotaChecker
import com.securevault.app.storage.UsageAccess
import com.securevault.app.storage.VaultRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val LIMIT_CHOICES = listOf(
    0L to "No limit",
    250_000_000L to "250 MB",
    500_000_000L to "500 MB",
    1_000_000_000L to "1 GB",
    2_000_000_000L to "2 GB",
    5_000_000_000L to "5 GB",
)

/** One vault app: pause, hide, internet (firewall), block permissions, storage limit. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppDetailScreen(pkg: String, resumeTick: Int, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val reg = remember { VaultRegistry(ctx) }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    fun say(text: String) {
        scope.launch { snackbar.showSnackbar(text) }
    }
    var tick by remember { mutableIntStateOf(0) }

    val entry = remember(pkg, tick, resumeTick) { VaultApps.entry(ctx, pkg) }
    val groups = remember(pkg, tick, resumeTick) {
        PermissionLockdown.requestedGroups(ctx, pkg).map { it to PermissionLockdown.isDenied(ctx, pkg, it) }
    }
    val hasUsage = remember(tick, resumeTick) { UsageAccess.granted(ctx) }
    val used = remember(pkg, tick, resumeTick) { if (hasUsage) QuotaChecker.usedBytes(ctx, pkg) else null }
    val limit = remember(pkg, tick) { reg.limitBytes(pkg) }
    val firewall = remember(pkg, tick) { AppFirewall.mode(ctx, pkg) }
    val shieldOn = remember(tick, resumeTick) { ShieldSettings(ctx).enabled }
    val netLogOn = remember(resumeTick) { NetLog.enabled(ctx) }
    var activity by remember { mutableStateOf<NetSummary?>(null) }
    var showAllActivity by remember { mutableStateOf(false) }
    LaunchedEffect(pkg, resumeTick) { activity = withContext(Dispatchers.IO) { NetSummary.load(ctx, pkg) } }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(entry?.label ?: pkg) },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        if (entry == null) {
            Text("This app is no longer in the vault.", modifier = Modifier.padding(pad).padding(16.dp))
            return@Scaffold
        }
        LazyColumn(
            modifier = Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    AppIcon(pkg, 48.dp)
                    Text(pkg, style = MaterialTheme.typography.bodySmall)
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        enabled = !entry.suspended && !entry.hidden,
                        onClick = { if (!VaultApps.launch(ctx, pkg)) say("This app can't be opened.") },
                    ) { Text("Open") }
                    OutlinedButton(onClick = { VaultApps.openAppSettings(ctx, pkg) }) { Text("App settings") }
                }
            }
            item { ReportCardBox(pkg, resumeTick, changed = tick) }
            item { ContainCard(pkg, resumeTick, onChanged = { tick++ }, say = ::say) }

            item { SectionTitle("Control") }
            item {
                val waitsForShield = entry.suspended && UntrustedApps.mustStayPaused(ctx, pkg)
                SwitchRow(
                    "Paused",
                    if (waitsForShield) {
                        "This app is from an unknown source, so it stays paused until you turn on Vault Shield."
                    } else {
                        "A paused app can't open, and its notifications are hidden."
                    },
                    entry.suspended,
                ) { v ->
                    if (!v && Quarantine.reason(ctx, pkg) != null) {
                        say("It is in quarantine. Release it first (above), if you trust it.")
                    } else if (!v && UntrustedApps.mustStayPaused(ctx, pkg)) {
                        say("Turn on Vault Shield first, or turn off \"Stricter rules for unknown apps\" on the vault screen.")
                    } else if (!VaultApps.setSuspended(ctx, pkg, v)) {
                        say("Android does not allow pausing this app.")
                    } else if (!v) {
                        reg.setQuotaPaused(pkg, false)
                        if (limit > 0 && used != null && used >= limit) {
                            say("Still over its limit, so it will be paused again soon. Clean up or raise the limit.")
                        }
                    }
                    tick++
                }
            }
            item {
                SwitchRow("Hidden", "Removes the app icon. The app's data stays.", entry.hidden) { v ->
                    if (!VaultApps.setHidden(ctx, pkg, v)) say("Android does not allow hiding this app.")
                    tick++
                }
            }

            item { SectionTitle("Internet") }
            items(FirewallMode.entries, key = { "fw_" + it.name }) { mode ->
                ListItem(
                    headlineContent = { Text(mode.title) },
                    supportingContent = { Text(mode.description) },
                    leadingContent = { RadioButton(selected = firewall == mode, onClick = null) },
                    modifier = Modifier.animateItem().selectable(selected = firewall == mode, role = Role.RadioButton) {
                        AppFirewall.setMode(ctx, pkg, mode)
                        tick++
                    },
                )
            }
            if (firewall != FirewallMode.NORMAL) {
                item {
                    Text(
                        when {
                            AppFirewall.skipsShield(ctx, pkg) ->
                                "This app skips Vault Shield, so this rule can't apply. Remove it from \"Apps that skip " +
                                    "the Shield\" in Vault Shield."
                            !shieldOn -> "Works while Vault Shield is on. Turn it on to apply this rule."
                            else -> "Applied now. Connections the app already had are cut."
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            item { SectionTitle("Network activity") }
            val act = activity
            item {
                Text(
                    when {
                        act == null -> "Loading…"
                        act.targets.isEmpty() && !netLogOn ->
                            "Turn on \"Record network activity\" on the vault screen to see which servers this app uses."
                        act.targets.isEmpty() -> "Nothing recorded yet. Android sends new activity in batches, up to 90 minutes late."
                        else -> buildString {
                            append("${act.targets.size} server(s) in the last 7 days")
                            if (act.blocked.isNotEmpty()) append(", ${act.blocked.size} blocked by Vault Shield")
                            if (act.direct > 0) {
                                append(". ${act.direct} reached without a name lookup: some apps use their own DNS, ")
                                append("but malware often uses fixed addresses")
                            }
                            append('.')
                        }
                    },
                )
            }
            if (act != null) {
                val shown = if (showAllActivity) act.targets else act.targets.take(15)
                items(shown, key = { "net_" + it.name }) { t ->
                    ListItem(
                        modifier = Modifier.animateItem(),
                        headlineContent = { Text(t.name) },
                        supportingContent = {
                            Text(
                                listOfNotNull(
                                    when {
                                        t.name in act.blocked -> "Blocked by Vault Shield"
                                        t.direct -> "No name lookup"
                                        else -> null
                                    },
                                    "${t.lookups} lookup(s), ${t.connects} connection(s)".takeIf { t.lookups + t.connects > 0 },
                                    t.ports.takeIf { it.isNotEmpty() }?.let { "port " + it.joinToString(", ") },
                                    DateUtils.getRelativeTimeSpanString(t.last).toString(),
                                ).joinToString(" · "),
                            )
                        },
                    )
                }
                if (act.targets.size > shown.size) {
                    item { TextButton(onClick = { showAllActivity = true }) { Text("Show all ${act.targets.size}") } }
                }
            }

            item { SectionTitle("Block permissions") }
            if (groups.isEmpty()) {
                item { Text("This app doesn't ask for any sensitive permissions.") }
            } else {
                items(groups, key = { it.first.name }) { (group, denied) ->
                    SwitchRow(
                        "Block ${group.title}",
                        if (denied) "Blocked. The app can't get it, and it can't be turned on in Settings." else "Not blocked. You decide when the app asks.",
                        denied,
                    ) { v ->
                        PermissionLockdown.setDenied(ctx, pkg, group, v)
                        tick++
                    }
                }
            }

            item { SectionTitle("Storage limit") }
            item {
                Text(
                    when {
                        !hasUsage -> "Size unknown. Allow usage access to measure it."
                        used == null -> "Size unknown."
                        else -> "Uses ${Formatter.formatShortFileSize(ctx, used)} now."
                    },
                )
            }
            if (!hasUsage) {
                item {
                    InfoCard(
                        "Allow usage access",
                        "To measure app sizes, turn on Usage access for Secure Vault. " +
                            "This opens the vault's own Settings.",
                    ) {
                        Button(onClick = { runCatching { ctx.startActivity(UsageAccess.settingsIntent()) } }) {
                            Text("Open settings")
                        }
                    }
                }
            }
            items(LIMIT_CHOICES, key = { it.first }) { (bytes, title) ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.animateItem().fillMaxWidth().clickable {
                        reg.setLimit(pkg, bytes)
                        Guard.syncAsync(ctx)
                        tick++
                    },
                ) {
                    RadioButton(selected = limit == bytes, onClick = null)
                    Text(title)
                }
            }
            item {
                Text(
                    "The limit is checked every 90 seconds. An app that writes very fast can still go " +
                        "over the limit before it is paused. Android has no hard limit for app storage.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

/** What an app did on the network, with the servers Vault Shield's lists block. */
private class NetSummary(val targets: List<NetActivity.Target>, val blocked: Set<String>) {
    val direct = targets.count { it.direct }

    companion object {
        fun load(ctx: Context, pkg: String): NetSummary {
            val targets = NetLog.of(ctx, pkg)
            val names = targets.filter { !it.direct }
            val blocked = if (names.isEmpty()) {
                emptySet()
            } else {
                runCatching { BlocklistStore.load(ctx) }.getOrNull()
                    ?.let { list -> names.filter { list.isBlocked(it.name) }.map { it.name }.toSet() }
                    .orEmpty()
            }
            return NetSummary(targets, blocked)
        }
    }
}
