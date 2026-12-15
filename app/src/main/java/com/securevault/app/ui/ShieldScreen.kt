package com.securevault.app.ui

import com.securevault.app.vault.Vault
import android.provider.Settings
import android.content.Intent
import android.content.Context
import android.app.Activity
import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.dp
import com.securevault.app.BuildConfig
import com.securevault.app.apps.VaultApps
import com.securevault.app.net.BlocklistSources
import com.securevault.app.net.BlocklistWorker
import com.securevault.app.net.DohServers
import com.securevault.app.net.DomainBlocklist
import com.securevault.app.net.Shield
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService
import com.securevault.app.notify.Notifications
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The Shield screen, for both copies: Vault Shield in the vault, Phone Shield on the personal side. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShieldScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val s = remember { ShieldSettings(ctx) }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    fun say(t: String) {
        scope.launch { snackbar.showSnackbar(t) }
    }
    var tick by remember { mutableIntStateOf(0) }
    var showDisclosure by remember { mutableStateOf(false) }
    var input by remember { mutableStateOf("") }
    // Refresh the counters every 2 seconds while this screen is open.
    LaunchedEffect(Unit) {
        while (true) {
            delay(2_000)
            tick++
        }
    }
    val enabled = remember(tick) { s.enabled }
    val running = remember(tick) { VaultVpnService.status == VaultVpnService.Status.ON }
    val isVault = remember { Vault.isVaultCopy(ctx) }
    val name = remember { Shield.title(ctx) }
    val who = remember { Shield.apps(ctx) }
    val vaultApps = remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    LaunchedEffect(Unit) {
        vaultApps.value = withContext(Dispatchers.Default) {
            if (isVault) VaultApps.list(ctx).map { it.pkg to it.label } else launchableApps(ctx)
        }
    }

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) {
            Shield.start(ctx)
            BlocklistWorker.schedule(ctx, runNow = true)
        } else {
            s.enabled = false
            say("The Shield needs the VPN permission to work.")
        }
        tick++
    }

    fun turnOn() {
        when (val r = Shield.enable(ctx)) {
            Shield.Result.On -> say("$name is on. Downloading block lists...")
            is Shield.Result.NeedsConsent -> consent.launch(r.intent)
            is Shield.Result.Failed -> say(r.message)
        }
        tick++
    }

    fun restartIfOn() {
        if (s.enabled) Shield.start(ctx, restart = true)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(name) },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        LazyColumn(
            modifier = Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item { ShieldHero(running, s.blockedToday() + VaultVpnService.unsavedBlocked(), if (running) VaultVpnService.stats.queries.get() else 0L) }
            item {
                SwitchRow(
                    name,
                    when {
                        !enabled -> "Off. ${who.replaceFirstChar { it.uppercase() }} use the internet directly."
                        running -> "On · %,d blocked today · %,d in total".format(
                            s.blockedToday() + VaultVpnService.unsavedBlocked(), s.blockedTotal() + VaultVpnService.unsavedBlocked(),
                        )
                        else -> "Starting..."
                    },
                    enabled,
                ) { on ->
                    if (on) {
                        if (s.consented) turnOn() else showDisclosure = true
                    } else {
                        Shield.disable(ctx)
                        tick++
                    }
                }
            }
            if (VaultVpnService.cutOff) item { InfoCard("Restart your phone", Notifications.SHIELD_CUT_OFF_TEXT) }
            s.lastError?.let { err -> item { InfoCard("Problem", err) } }
            item {
                InfoCard(
                    "What it does",
                    (if (BuildConfig.AD_BLOCKING) HONEST_FULL else HONEST_PLAY).replace("every vault app", "all $who") +
                        if (isVault) "" else "\n\nApps in your vault are not covered here: they have their own Vault Shield.",
                )
            }

            item { SectionTitle("Encrypted DNS") }
            items(DohServers.available(BuildConfig.AD_BLOCKING), key = { it.id }) { srv ->
                val selected = remember(tick) { s.dohId } == srv.id
                ListItem(
                    modifier = Modifier.clickable {
                        s.dohId = srv.id
                        restartIfOn()
                        tick++
                    },
                    headlineContent = { Text(srv.title) },
                    supportingContent = { Text(srv.description) },
                    leadingContent = { RadioButton(selected = selected, onClick = null) },
                )
            }

            item { SectionTitle("Block lists") }
            items(BlocklistSources.available().filter { !it.strictOnly }, key = { it.id }) { src ->
                val on = remember(tick) { s.listEnabled(src) }
                SwitchRow(src.title, listInfo(s, src.id, src.description), on) { v ->
                    s.setListEnabled(src, v)
                    if (v) BlocklistWorker.schedule(ctx, runNow = true) else VaultVpnService.reloadLists()
                    tick++
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(enabled = enabled, onClick = {
                        BlocklistWorker.schedule(ctx, runNow = true)
                        say("Updating block lists...")
                    }) { Text("Update lists now") }
                }
            }
            s.lastUpdateError?.let { e -> item { Text("Last update problem: $e", color = MaterialTheme.colorScheme.error) } }
            item {
                Text(
                    "Lists by HaGeZi (GPL-3.0) and Steven Black (MIT), downloaded straight from their projects.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            item { SectionTitle("Protection") }
            if (!isVault) item {
                // Only an admin can make a VPN always-on; on the personal side the user does it in Settings.
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "To keep the Shield on after restarts, and block internet if it ever stops: open VPN " +
                            "settings, tap the gear next to Secure Vault, and turn on \"Always-on VPN\" and " +
                            "\"Block connections without VPN\".",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedButton(onClick = {
                        runCatching {
                            ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }.onFailure { say("Open Settings > Network > VPN.") }
                    }) { Text("Open VPN settings") }
                }
            }
            if (isVault) item {
                val lock = remember(tick) { s.lockdown }
                SwitchRow(
                    "Block internet when the Shield is off",
                    "If the Shield stops or crashes, vault apps get no internet instead of going unprotected.",
                    lock,
                ) { v ->
                    s.lockdown = v
                    if (s.enabled) Shield.applyAlwaysOn(ctx)
                    tick++
                }
            }
            item {
                val strict = remember(tick) { s.strict }
                SwitchRow(
                    "Strict mode",
                    "Also blocks other encrypted-DNS services and DNS-over-TLS, so apps can't go around the filter. " +
                        "A few apps may stop working.",
                    strict,
                ) { v ->
                    s.strict = v
                    VaultVpnService.setStrict(v)
                    if (v) BlocklistWorker.schedule(ctx, runNow = true) else VaultVpnService.reloadLists()
                    tick++
                }
            }

            item { SectionTitle("Your own rules") }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        label = { Text("Website, for example ads.example.com") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = {
                            val d = DomainBlocklist.normalizeUserDomain(input)
                            if (d == null) say("That is not a website name.") else {
                                s.customBlocked = s.customBlocked + d
                                s.customAllowed = s.customAllowed - d
                                input = ""
                                VaultVpnService.reloadLists()
                                tick++
                            }
                        }) { Text("Block") }
                        OutlinedButton(onClick = {
                            val d = DomainBlocklist.normalizeUserDomain(input)
                            if (d == null) say("That is not a website name.") else {
                                s.customAllowed = s.customAllowed + d
                                s.customBlocked = s.customBlocked - d
                                input = ""
                                VaultVpnService.reloadLists()
                                tick++
                            }
                        }) { Text("Always allow") }
                    }
                }
            }
            val rules = s.customBlocked.sorted().map { it to true } + s.customAllowed.sorted().map { it to false }
            items(rules, key = { "${it.second}/${it.first}" }) { (d, blocked) ->
                ListItem(
                    modifier = Modifier.animateItem(),
                    headlineContent = { Text(d) },
                    supportingContent = { Text(if (blocked) "Blocked by you" else "Always allowed") },
                    trailingContent = {
                        TextButton(onClick = {
                            if (blocked) s.customBlocked = s.customBlocked - d else s.customAllowed = s.customAllowed - d
                            VaultVpnService.reloadLists()
                            tick++
                        }) { Text("Remove") }
                    },
                )
            }

            item { SectionTitle("Apps that skip the Shield") }
            item {
                Text(
                    "Use this only for an app that breaks with the Shield. It then gets internet without any filter.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            items(vaultApps.value.filter { it.first != ctx.packageName }, key = { "skip/" + it.first }) { (pkg, label) ->
                val skipped = remember(tick) { pkg in s.skipApps }
                SwitchRow(label, if (skipped) "Not filtered" else "Filtered", skipped) { v ->
                    s.skipApps = if (v) s.skipApps + pkg else s.skipApps - pkg
                    if (s.enabled) {
                        if (isVault) Shield.applyAlwaysOn(ctx)
                        Shield.start(ctx, restart = true)
                    }
                    tick++
                }
            }

            item { SectionTitle("Recently blocked") }
            val recent = VaultVpnService.stats.recentBlocked().take(20)
            if (recent.isEmpty()) {
                item { Text("Nothing blocked yet.", style = MaterialTheme.typography.bodySmall) }
            } else {
                items(recent, key = { "recent/$it" }) { d ->
                    ListItem(
                        modifier = Modifier.animateItem(),
                        headlineContent = { Text(d) },
                        trailingContent = {
                            TextButton(onClick = {
                                s.customAllowed = s.customAllowed + d
                                VaultVpnService.reloadLists()
                                say("$d is now always allowed.")
                                tick++
                            }) { Text("Allow") }
                        },
                    )
                }
            }
        }
    }

    if (showDisclosure) {
        VpnDisclosure(
            isVault = isVault,
            dnsName = s.dohServer().title,
            onAgree = {
                showDisclosure = false
                s.consented = true
                turnOn()
            },
            onDecline = {
                showDisclosure = false
                say("The Shield stays off. You can read this again any time.")
            },
        )
    }
}

private fun listInfo(s: ShieldSettings, id: String, description: String): String {
    val n = s.listCount(id)
    val at = s.listUpdatedAt(id)
    if (n == 0 || at == 0L) return "$description Not downloaded yet."
    val ago = DateUtils.getRelativeTimeSpanString(at, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS)
    return "$description %,d domains, updated $ago.".format(n)
}

/**
 * The VPN disclosure Play requires before the VPN starts: separate from other disclosures,
 * says what data is handled, and needs an active "Agree" tap (Back is not consent).
 */
@Composable
private fun VpnDisclosure(isVault: Boolean, dnsName: String, onAgree: () -> Unit, onDecline: () -> Unit) {
    val name = if (isVault) "Vault Shield" else "Phone Shield"
    val who = if (isVault) "vault apps" else "your personal apps"
    AlertDialog(
        onDismissRequest = onDecline,
        title = { Text("Before you turn on $name") },
        text = {
            Column(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                Text(
                    (
                        if (isVault) {
                            "Vault Shield uses Android's VpnService to create a VPN for the apps inside your vault only. " +
                                "Your personal apps are not affected.\n\n"
                        } else {
                            "Phone Shield uses Android's VpnService to create a VPN for the apps on the personal side of " +
                                "this phone. Apps in your vault are not affected: they have their own Vault Shield.\n\n"
                        }
                        ) +
                        "• All internet traffic of $who passes through Secure Vault on this phone.\n" +
                        "• Secure Vault reads only the website names that $who look up (DNS), to block " +
                        (if (BuildConfig.AD_BLOCKING) "ad, tracker, malware and phishing sites" else "malware, phishing and scam sites") +
                        ". It does not read page contents, messages or passwords.\n" +
                        "• Website names are sent encrypted to the DNS service you chose ($dnsName). " +
                        "Other traffic goes to its normal destination unchanged.\n" +
                        "• Nothing is sent to us. Counters and the list of blocked sites stay on this phone.\n" +
                        "• $name does not change your IP address or hide your location.\n" +
                        "• You can turn it off at any time on this screen.",
                )
            }
        },
        confirmButton = { TextButton(onClick = onAgree) { Text("Agree and turn on") } },
        dismissButton = { TextButton(onClick = onDecline) { Text("No thanks") } },
    )
}

private const val HONEST_FULL =
    "Blocks known ad, tracker, malware and phishing servers for every vault app. It can't remove ads that " +
        "come from the same servers as the content (YouTube, Instagram, Facebook): no DNS filter can. For those, " +
        "use the app's own ad-free plan. Your IP address is not hidden."

private const val HONEST_PLAY =
    "Blocks known malware, phishing and scam servers for every vault app, and sends website lookups " +
        "encrypted. Your IP address is not hidden."

/** Personal side: every app with an icon, for the "skip the Shield" list. */
private fun launchableApps(ctx: Context): List<Pair<String, String>> {
    val pm = ctx.packageManager
    val main = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return pm.queryIntentActivities(main, 0)
        .map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
        .distinctBy { it.first }
        .sortedBy { it.second.lowercase() }
}
