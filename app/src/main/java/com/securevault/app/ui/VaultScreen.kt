package com.securevault.app.ui

import com.securevault.app.notify.WeeklyReport
import com.securevault.app.vault.PanicMode
import com.securevault.app.apps.TryMode
import com.securevault.app.apps.ReportCards
import com.securevault.app.apps.Grade
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.text.format.DateFormat
import android.util.Log
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.BuildConfig
import com.securevault.app.apps.PermissionLockdown
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.apps.UntrustedAppsWorker
import com.securevault.app.integrity.DeviceCheck
import com.securevault.app.apps.VaultApps
import com.securevault.app.net.AppFirewall
import com.securevault.app.net.FirewallMode
import com.securevault.app.net.NetLog
import com.securevault.app.net.Shield
import com.securevault.app.net.ShieldSettings
import com.securevault.app.storage.Guard
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.CanaryWatch
import com.securevault.app.vault.PatchAge
import com.securevault.app.vault.RootCheck
import com.securevault.app.vault.Vault
import com.securevault.app.vault.VaultPolicies
import com.securevault.app.vault.VaultSetup
import java.time.LocalDate
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The vault copy's main screen. */
@Composable
fun VaultScreen(
    resumeTick: Int,
    openPkg: String?,
    onOpenPkgHandled: () -> Unit,
    openShield: Boolean = false,
    onOpenShieldHandled: () -> Unit = {},
) {
    val ctx = LocalContext.current
    var selected by remember { mutableStateOf<String?>(null) }
    var showShield by remember { mutableStateOf(false) }

    LaunchedEffect(openShield) {
        if (openShield) {
            showShield = true
            onOpenShieldHandled()
        }
    }

    // A notification can ask us to open one app's page.
    LaunchedEffect(openPkg) {
        if (openPkg != null) {
            selected = openPkg
            onOpenPkgHandled()
        }
    }
    // Make sure setup finished (safe to repeat), re-apply saved permission blocks
    // (an app update may have added permissions), and sync the storage guard.
    LaunchedEffect(Unit) {
        withContext(Dispatchers.Default) {
            VaultSetup.finish(ctx)
            PermissionLockdown.reapplyAll(ctx)
            UntrustedApps.sync(ctx)
            UntrustedAppsWorker.schedule(ctx)
            // These start services; on a busy phone that can take seconds, so not on the main thread.
            Guard.sync(ctx)
            Shield.resume(ctx)
        }
    }

    val sel = selected
    if (showShield) {
        BackHandler { showShield = false }
        SlideInPage("shield") { ShieldScreen(onBack = { showShield = false }) }
    } else if (sel != null) {
        BackHandler { selected = null }
        SlideInPage("app:$sel") { AppDetailScreen(pkg = sel, resumeTick = resumeTick, onBack = { selected = null }) }
    } else {
        // A new moment each time home comes back, so it builds up again.
        EnterScope { VaultHome(resumeTick = resumeTick, onOpenApp = { selected = it }, onOpenShield = { showShield = true }) }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VaultHome(resumeTick: Int, onOpenApp: (String) -> Unit, onOpenShield: () -> Unit) {
    val ctx = LocalContext.current
    val reg = remember { VaultRegistry(ctx) }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    fun say(text: String) {
        scope.launch { snackbar.showSnackbar(text) }
    }

    var refresh by remember { mutableIntStateOf(0) }
    var apps by remember { mutableStateOf<List<VaultApps.AppEntry>?>(null) }
    var grades by remember { mutableStateOf<Map<String, Grade>>(emptyMap()) }
    var panic by remember { mutableStateOf(PanicMode.isOn(ctx)) }
    var blockShots by remember { mutableStateOf(reg.blockScreenshots) }
    var autoDeny by remember { mutableStateOf(reg.autoDenyPermissions) }
    var canary by remember { mutableStateOf(CanaryWatch.enabled(ctx)) }
    var strictUnknown by remember { mutableStateOf(reg.strictUnknownApps) }
    var allowApks by remember { mutableStateOf(reg.allowApkInstalls) }
    var netLog by remember { mutableStateOf(NetLog.enabled(ctx)) }
    var askNetLog by remember { mutableStateOf(false) }
    var askAllowApks by remember { mutableStateOf(false) }
    val patchDays = remember { PatchAge.daysOld(android.os.Build.VERSION.SECURITY_PATCH, LocalDate.now()) }
    var tripAt by remember { mutableLongStateOf(CanaryWatch.unseenTrip(ctx)) }
    val deviceCheck = rememberDeviceCheck(resumeTick)
    var rootSigns by remember { mutableStateOf(emptyList<String>()) }
    LaunchedEffect(resumeTick) { rootSigns = withContext(Dispatchers.IO) { RootCheck.check(ctx) } }
    var showSystemApps by remember { mutableStateOf(false) }
    var showDelete by remember { mutableStateOf(false) }
    val needsPin = remember(resumeTick) { Vault.needsOwnPin(ctx) }

    LaunchedEffect(resumeTick, refresh) {
        apps = withContext(Dispatchers.Default) {
            UntrustedApps.sync(ctx)
            VaultApps.list(ctx)
        }
        grades = withContext(Dispatchers.IO) {
            runCatching { ReportCards.loadAll(ctx, apps.orEmpty().map { it.pkg }).mapValues { it.value.grade } }.getOrDefault(emptyMap())
        }
    }

    if (DeviceCheck.configured) DeviceCheckDialog(deviceCheck)
    Scaffold(
        topBar = { TopAppBar(title = { Text("Vault") }) },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { pad ->
        LazyColumn(
            modifier = Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item { ProtectionCard(resumeTick + refresh, onOpenShield = onOpenShield, say = ::say) }
            if (needsPin) {
                item {
                    InfoCard(
                        "Set your vault PIN",
                        "The vault needs its own PIN, separate from your phone's lock screen. " +
                            "Without it, the vault opens whenever the phone is unlocked.",
                    ) {
                        Button(onClick = {
                            runCatching {
                                ctx.startActivity(
                                    Intent(DevicePolicyManager.ACTION_SET_NEW_PASSWORD)
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                )
                            }
                        }) { Text("Set vault PIN") }
                    }
                }
            }

            if (tripAt > 0) {
                item {
                    InfoCard(
                        "The break-in alarm went off",
                        "On ${DateFormat.getDateFormat(ctx).format(Date(tripAt))} at " +
                            "${DateFormat.getTimeFormat(ctx).format(Date(tripAt))}, something with root or computer " +
                            "(ADB) access opened the vault's trap file. If that wasn't you testing, your phone may be " +
                            "rooted or infected: back up and reset it.",
                    ) {
                        OutlinedButton(onClick = {
                            CanaryWatch.markSeen(ctx)
                            tripAt = 0
                        }) { Text("I understand") }
                    }
                }
            }
            item {
                if (panic) {
                    InfoCard(
                        "Panic mode is on",
                        "Every vault app is paused and has no internet. Turn it off when you have checked your apps.",
                    ) {
                        Button(onClick = {
                            scope.launch(Dispatchers.IO) { PanicMode.off(ctx) }
                            panic = false
                            refresh++
                            say("Panic mode is off.")
                        }) { Text("Turn off panic mode") }
                    }
                } else {
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        onClick = {
                            panic = true
                            scope.launch {
                                val msg = withContext(Dispatchers.IO) { PanicMode.on(ctx) }
                                refresh++
                                say(msg)
                            }
                        },
                    ) { Text("Panic: stop every vault app now") }
                }
            }
            item { QuarantineCard(resumeTick, onChanged = { refresh++ }, say = ::say) }
            if (DeviceCheck.configured) item { DeviceCheckFailCard(deviceCheck) }
            if (rootSigns.isNotEmpty()) {
                item {
                    InfoCard(
                        "This phone may be rooted",
                        rootSigns.joinToString("\n") { "• $it" } + "\n\nRoot can read every app's data, including the " +
                            "vault's. The vault can't protect against it. If you didn't root this phone yourself, " +
                            "back up and reset it.",
                    )
                }
            }

            val patchLevel = PatchAge.level(patchDays)
            if (patchDays != null && patchLevel != PatchAge.Level.OK) {
                item {
                    InfoCard(
                        if (patchLevel == PatchAge.Level.VERY_OLD) "This phone's security update is very old" else "This phone's security update is old",
                        "The last security update is from ${android.os.Build.VERSION.SECURITY_PATCH} " +
                            "(${PatchAge.describe(patchDays)} ago). Old phones have known holes that malware can use " +
                            "to break out of the vault. Look for an update in Settings, under System or Software update. " +
                            "If none comes, be extra careful with apps from unknown sources.",
                    )
                }
            }

            item { SectionTitle("Apps in your vault") }
            val list = apps
            when {
                list == null -> item { Text("Loading...") }
                list.isEmpty() -> item {
                    Text(
                        "No apps yet. Add apps from Play Store or switch on preinstalled apps below. " +
                            "You can also use \"Add apps to vault\" in the personal Secure Vault app.",
                    )
                }
                else -> items(list, key = { it.pkg }) { app ->
                    ListItem(
                        headlineContent = { Text(app.label) },
                        overlineContent = grades[app.pkg]?.let { g -> { Text(g.title, color = g.color()) } },
                        supportingContent = { Text(statusLine(ctx, app, reg)) },
                        leadingContent = { AppIcon(app.pkg) },
                        modifier = Modifier.animateItem().clickable { onOpenApp(app.pkg) },
                    )
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        if (!VaultApps.openPlayStore(ctx)) say("Play Store is not available in the vault.")
                    }) { Text("Open Play Store") }
                    OutlinedButton(onClick = { showSystemApps = true }) { Text("Preinstalled apps") }
                }
            }

            item { SectionTitle("Safe tools") }
            item { SafeFilesCard(resumeTick) }
            item { UpiCard(resumeTick) }
            item { ScamCard(resumeTick, say = ::say) }
            item { SectionTitle("Protection") }
            item { AutoProtectCard(resumeTick) }
            item {
                val shieldOn = remember(resumeTick) { ShieldSettings(ctx).enabled }
                val waiting = remember(resumeTick, apps) { UntrustedApps.pausedForShield(ctx).size }
                ListItem(
                    modifier = Modifier.clickable { onOpenShield() },
                    headlineContent = { Text("Vault Shield (VPN)") },
                    supportingContent = {
                        Text(
                            if (shieldOn) {
                                "On · encrypted DNS, blocks " + if (BuildConfig.AD_BLOCKING) "ads, trackers and malware" else "malware and phishing"
                            } else if (waiting > 0) {
                                "Off · $waiting app(s) from unknown sources are paused until you turn it on"
                            } else {
                                "Off · tap to protect vault apps' internet"
                            },
                        )
                    },
                    trailingContent = { Text(if (shieldOn) "On" else "Off", color = MaterialTheme.colorScheme.primary) },
                )
            }
            if (DeviceCheck.configured) item { DeviceCheckRow(deviceCheck) }
            item {
                SwitchRow(
                    "Stricter rules for unknown apps",
                    "Apps that didn't come from Play Store or another trusted store start with camera, microphone, " +
                        "location, contacts, SMS, files and similar blocked, and stay paused while Vault Shield is off. " +
                        "You can unblock each one on the app's page.",
                    strictUnknown,
                ) { v ->
                    strictUnknown = v
                    reg.strictUnknownApps = v
                    UntrustedApps.syncAsync(ctx) // pauses or resumes them now
                    refresh++
                }
            }
            item {
                SwitchRow(
                    "Allow installing APK files",
                    if (allowApks) {
                        "On: vault apps such as a browser or file manager can install apps from files. " +
                            "They get the stricter rules above."
                    } else if (BuildConfig.APK_INSTALL) {
                        "Off: vault apps can't install apps from files or the browser. Use Play Store, or " +
                            "\"Add apps to vault\" in the personal Secure Vault app."
                    } else {
                        "Off: vault apps can't install apps from files or the browser. Use Play Store."
                    },
                    allowApks,
                ) { v ->
                    if (v) {
                        askAllowApks = true
                    } else {
                        allowApks = false
                        reg.allowApkInstalls = false
                        runCatching { VaultPolicies.applyInstallRule(ctx) }
                    }
                }
            }
            item {
                SwitchRow(
                    "Block screenshots",
                    "Vault apps can't be captured in screenshots or screen recordings.",
                    blockShots,
                ) { v ->
                    blockShots = v
                    reg.blockScreenshots = v
                    runCatching { Vault.dpm(ctx).setScreenCaptureDisabled(Vault.admin(ctx), v) }
                }
            }
            item {
                SwitchRow(
                    "Deny new permission requests",
                    "Vault apps get \"Deny\" without a prompt when they ask for camera, location, contacts and so on. " +
                        "Permissions you already allowed stay.",
                    autoDeny,
                ) { v ->
                    autoDeny = v
                    reg.autoDenyPermissions = v
                    runCatching { VaultPolicies.applyPermissionPolicy(ctx) }
                    // Let apps ask again for what the policy denied (the user's own Block switches stay).
                    if (!v) {
                        scope.launch(Dispatchers.IO) {
                            val n = PermissionLockdown.releaseAutoDenied(ctx)
                            Log.i("VaultScreen", "Auto-deny off: released $n permissions")
                        }
                    }
                }
            }
            item {
                SwitchRow(
                    "Break-in alarm",
                    "A trap file in the vault. If something with root or computer (ADB) access opens it, the vault " +
                        "locks and you get an alert.",
                    canary,
                ) { v ->
                    canary = v
                    CanaryWatch.setEnabled(ctx, v)
                }
            }
            item { SleepCard(say = ::say, onChanged = { refresh++ }) }
            item {
                var auto by remember { mutableStateOf(TryMode.autoTrial(ctx)) }
                SwitchRow(
                    "New apps start in try mode",
                    "Apps you install from now on are deleted after 7 days, unless you tap \"Keep it\" on their page.",
                    auto,
                ) { v ->
                    auto = v
                    scope.launch(Dispatchers.IO) { TryMode.setAutoTrial(ctx, v) }
                }
            }
            item {
                var weekly by remember { mutableStateOf(WeeklyReport.enabled(ctx)) }
                SwitchRow("Weekly safety report", "A short summary every week: what was blocked, caught and needs a look.", weekly) { v ->
                    weekly = v
                    WeeklyReport.setEnabled(ctx, v)
                }
            }
            item { SectionTitle("Traps and fake data") }
            item { TrapDataCard(resumeTick, say = ::say) }
            item { FakeContactsCard(resumeTick, say = ::say) }
            item {
                if (NetLog.supported) {
                    SwitchRow(
                        "Record network activity",
                        "Android notes which servers each vault app looks up and connects to, also while Vault Shield " +
                            "is off. See it on each app's page. Kept on this phone for 7 days.",
                        netLog,
                    ) { v ->
                        if (v) {
                            askNetLog = true
                        } else if (NetLog.setEnabled(ctx, false)) {
                            netLog = false
                            say("Stopped. The recorded activity was deleted.")
                        }
                    }
                } else {
                    ListItem(
                        headlineContent = { Text("Record network activity") },
                        supportingContent = { Text("Needs Android 12 or newer.") },
                    )
                }
            }
            item {
                OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { say(Vault.lockNow(ctx)) }) {
                    Text("Lock vault now")
                }
            }
            item {
                OutlinedButton(
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    onClick = { showDelete = true },
                ) { Text("Delete vault") }
            }
        }
    }

    if (showSystemApps) {
        SystemAppsDialog(
            onDismiss = { showSystemApps = false },
            onAdd = { kinds ->
                showSystemApps = false
                val n = VaultApps.addSystemApps(ctx, kinds)
                say(if (n > 0) "Added $n app(s) to the vault." else "Nothing new to add. These apps may already be in the vault.")
                refresh++
            },
        )
    }

    if (askAllowApks) {
        AlertDialog(
            onDismissRequest = { askAllowApks = false },
            title = { Text("Allow installing APK files?") },
            text = {
                Text(
                    "Apps from APK files are not checked by Play Store and are the most common way malware gets " +
                        "onto phones. In the vault they can't reach your personal apps and data, but they can see " +
                        "what you put in the vault. Only install files from developers you trust.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    askAllowApks = false
                    allowApks = true
                    reg.allowApkInstalls = true
                    runCatching { VaultPolicies.applyInstallRule(ctx) }
                }) { Text("Allow") }
            },
            dismissButton = { TextButton(onClick = { askAllowApks = false }) { Text("Cancel") } },
        )
    }

    if (askNetLog) {
        AlertDialog(
            onDismissRequest = { askNetLog = false },
            title = { Text("Record network activity?") },
            text = {
                Text(
                    "Android will note the names and addresses of the servers vault apps use, not what they send. " +
                        "Secure Vault keeps a summary on this phone for 7 days and never uploads it. While this is on, " +
                        "Android shows a notice that the work profile's network activity is monitored. New activity " +
                        "can take up to 90 minutes to appear.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    askNetLog = false
                    if (NetLog.setEnabled(ctx, true)) netLog = true else say("Android refused to turn it on.")
                }) { Text("Turn on") }
            },
            dismissButton = { TextButton(onClick = { askNetLog = false }) { Text("Cancel") } },
        )
    }

    if (showDelete) {
        AlertDialog(
            onDismissRequest = { showDelete = false },
            title = { Text("Delete the whole vault?") },
            text = {
                Text(
                    "Every app and all data inside the vault will be deleted. This can't be undone. " +
                        "Your personal apps and data are not touched.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showDelete = false
                    say("Deleting the vault…")
                    scope.launch(Dispatchers.IO) {
                        runCatching { Vault.deleteVault(ctx) }
                            .onFailure { e -> withContext(Dispatchers.Main) { say("Could not delete: ${e.message}") } }
                    }
                }) { Text("Delete vault", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { showDelete = false }) { Text("Cancel") } },
        )
    }
}

private fun statusLine(ctx: Context, app: VaultApps.AppEntry, reg: VaultRegistry): String {
    val parts = mutableListOf<String>()
    if (app.suspended) {
        parts += when (app.pkg) {
            in reg.quotaPaused() -> "Paused: over storage limit"
            in reg.shieldPaused() -> "Paused until Vault Shield is on"
            else -> "Paused"
        }
    }
    if (app.hidden) parts += "Hidden"
    AppFirewall.mode(ctx, app.pkg).takeIf { it != FirewallMode.NORMAL }?.let { parts += it.title }
    val limit = reg.limitBytes(app.pkg)
    if (limit > 0) parts += "Limit ${android.text.format.Formatter.formatShortFileSize(ctx, limit)}"
    val blocked = reg.denials(app.pkg).size
    if (blocked > 0) parts += "$blocked permission group(s) blocked"
    return if (parts.isEmpty()) "No rules" else parts.joinToString(" · ")
}

@Composable
private fun SystemAppsDialog(onDismiss: () -> Unit, onAdd: (Set<VaultApps.SystemAppKind>) -> Unit) {
    var chosen by remember { mutableStateOf(emptySet<VaultApps.SystemAppKind>()) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Switch on preinstalled apps") },
        text = {
            Column {
                Text("These apps come with your phone. They get a separate copy inside the vault.")
                VaultApps.SystemAppKind.entries.forEach { kind ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth().clickable {
                            chosen = if (kind in chosen) chosen - kind else chosen + kind
                        },
                    ) {
                        Checkbox(checked = kind in chosen, onCheckedChange = null)
                        Text(kind.title)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = chosen.isNotEmpty(), onClick = { onAdd(chosen) }) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
