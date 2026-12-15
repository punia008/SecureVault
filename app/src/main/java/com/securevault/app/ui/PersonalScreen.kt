package com.securevault.app.ui

import androidx.compose.material3.ButtonDefaults
import com.securevault.app.vault.PanicMode
import androidx.compose.material3.MaterialTheme
import com.securevault.app.net.ShieldSettings
import androidx.activity.compose.BackHandler
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.OriginKind
import com.securevault.app.apps.ScanWorker
import com.securevault.app.apps.ScannerState
import com.securevault.app.apps.SpyCheck
import com.securevault.app.apps.SpyFinding
import com.securevault.app.apps.UnknownApp
import com.securevault.app.apps.UnknownAppScanner
import com.securevault.app.vault.Preflight
import com.securevault.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The personal copy: create the vault, open it, and send apps to it. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PersonalScreen(resumeTick: Int, openShield: Boolean = false, onOpenShieldHandled: () -> Unit = {}) {
    val ctx = LocalContext.current
    val activity = LocalActivity.current
    var vault by remember { mutableStateOf(Vault.vaultProfile(ctx)) }
    var message by remember { mutableStateOf<String?>(null) }
    var showPicker by remember { mutableStateOf(false) }
    val preflight = remember(resumeTick) { Preflight.check(ctx) }
    var unknownApps by remember { mutableStateOf<List<UnknownApp>?>(null) }
    var inVault by remember { mutableStateOf(emptySet<String>()) }
    var scanTick by remember { mutableIntStateOf(0) }
    var spyFindings by remember { mutableStateOf<List<SpyFinding>?>(null) }
    var showSpyHelp by remember { mutableStateOf(false) }
    var showShield by remember { mutableStateOf(false) }
    var panic by remember { mutableStateOf(PanicMode.isOn(ctx)) }
    LaunchedEffect(openShield) {
        if (openShield) {
            showShield = true
            onOpenShieldHandled()
        }
    }
    if (showShield) {
        BackHandler { showShield = false }
        SlideInPage("shield") { ShieldScreen(onBack = { showShield = false }) }
        return
    }

    LaunchedEffect(resumeTick) {
        vault = Vault.vaultProfile(ctx)
        ScanWorker.schedule(ctx)
    }
    LaunchedEffect(resumeTick, scanTick) {
        val v = vault
        val found = withContext(Dispatchers.Default) { UnknownAppScanner.scan(ctx) }
        unknownApps = found
        inVault = found.filter { UnknownAppScanner.isInVault(ctx, it.pkg, v) }.map { it.pkg }.toSet()
        // The user has seen these now: the background check shouldn't notify about them again.
        val state = ScannerState(ctx)
        state.notified = state.notified + found.map { it.key }
        val spies = withContext(Dispatchers.Default) { SpyCheck.scan(ctx) }
        spyFindings = spies
        SpyCheck.markSeen(ctx, spies)
    }

    val setupLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        vault = Vault.vaultProfile(ctx)
        message = if (r.resultCode == Activity.RESULT_OK) {
            "Vault created. Open it and set your vault PIN."
        } else {
            // Android returns the same code for "user tapped back" and "setup failed".
            "The vault was not created. If you stopped the setup, tap Create vault to try again. " +
                (Preflight.oemTip() ?: "If it failed, restart the phone and try again.")
        }
    }

    EnterScope {
    Scaffold(topBar = { TopAppBar(title = { Text("Secure Vault") }) }) { pad ->
        LazyColumn(
            modifier = Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            message?.let { m -> item { InfoCard("Note", m) } }
            item {
                ProtectionCard(
                    resumeTick,
                    spyDanger = spyFindings?.count { it.level == com.securevault.app.apps.SpyLevel.DANGER },
                    unknownApps = unknownApps?.count { it.pkg !in inVault },
                    onOpenShield = { showShield = true },
                    onCreateVault = {
                        try {
                            setupLauncher.launch(Vault.provisioningIntent(ctx))
                        } catch (_: ActivityNotFoundException) {
                            message = "This phone does not support work profiles, so a vault can't be created."
                        }
                    },
                    say = { message = it },
                )
            }
            val v = vault
            if (v == null) {
                item {
                    InfoCard(
                        "Create your vault",
                        "The vault is a separate, locked space on this phone. Apps inside it can't see your " +
                            "personal photos, files, contacts or apps. You will set a separate PIN for it.\n\n" +
                            "Keep Wi-Fi or mobile data on: on many phones Android first downloads a small " +
                            "Google setup component. This can take a few minutes.",
                    )
                }
                preflight.tip?.let { tip -> item { InfoCard("Before you start", tip) } }
                item {
                    Button(
                        enabled = preflight.canStart,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            try {
                                setupLauncher.launch(Vault.provisioningIntent(ctx))
                            } catch (_: ActivityNotFoundException) {
                                message = "This phone does not support work profiles, so a vault can't be created."
                            }
                        },
                    ) { Text("Create vault") }
                }
            } else {
                val paused = Vault.isVaultPaused(ctx, v)
                item {
                    InfoCard(
                        if (paused) "Your vault is paused" else "Your vault is ready",
                        if (paused) {
                            "Turn on work apps (Quick Settings, or the Work tab in your launcher), then come back."
                        } else {
                            "Apps in the vault have a small briefcase badge. They can't see your personal data."
                        },
                    )
                }
                item {
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            val ok = activity != null && Vault.openVault(activity)
                            if (!ok) message = "Couldn't open the vault. If it is paused, turn on work apps first."
                        },
                    ) { Text("Open vault") }
                }
                item {
                    OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { showPicker = true }) {
                        Text("Add apps to vault")
                    }
                }
            }
            item { SectionTitle("Safe tools") }
            item { SafeFilesCard(resumeTick) }
            item { UpiCard(resumeTick) }
            item { ScamCard(resumeTick, say = { message = it }) }
            item { SectionTitle("Phone Shield") }
            item {
                val on = remember(resumeTick) { ShieldSettings(ctx).enabled }
                Text(
                    if (on) {
                        "On: scam, phishing and malware websites are blocked for every app on the personal side."
                    } else {
                        "Blocks scam, phishing and malware websites for every app on this phone, including links " +
                            "you open from WhatsApp or SMS. Nothing leaves your phone except encrypted website lookups."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            item {
                var warn by remember { mutableStateOf(com.securevault.app.apps.AutoProtect.enabled(ctx)) }
                SwitchRow(
                    "Warn me about malware servers",
                    "While Phone Shield is on: tells you when an app (not a browser) contacts a known malware or scam " +
                        "server. The Shield blocks the server either way.",
                    warn,
                ) { v ->
                    warn = v
                    com.securevault.app.apps.AutoProtect.setEnabled(ctx, v)
                }
            }
            item {
                OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { showShield = true }) {
                    Text(if (remember(resumeTick) { ShieldSettings(ctx).enabled }) "Phone Shield settings" else "Turn on Phone Shield")
                }
            }
            item {
                if (panic) {
                    InfoCard(
                        "Panic mode is on",
                        "Phone Shield is blocking all internet for your personal apps. Follow the emergency steps " +
                            "below, then turn this off.",
                    ) {
                        Button(onClick = {
                            PanicMode.off(ctx)
                            panic = false
                            message = "Panic mode is off. Internet is back."
                        }) { Text("Turn off panic mode") }
                    }
                } else {
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        onClick = {
                            message = PanicMode.on(ctx)
                            panic = true
                            showSpyHelp = true
                        },
                    ) { Text("Panic: cut internet for all apps") }
                }
            }
            spyCheckSection(
                SpyCheckUi(
                    findings = spyFindings,
                    showHelp = showSpyHelp,
                    onToggleHelp = { showSpyHelp = !showSpyHelp },
                    onFix = { f, fix -> message = SpyCheck.open(ctx, fix, f.pkg) },
                    onTrust = {
                        ScannerState(ctx).trust(it.pkg)
                        scanTick++
                    },
                ),
            )
            unknownAppsSection(
                UnknownAppsUi(
                    apps = unknownApps,
                    vault = vault,
                    inVault = inVault,
                    onMoveToVault = { message = sendToVault(ctx, it.pkg, it.label) },
                    onUninstall = { message = uninstallApp(ctx, it.pkg) },
                    onTrust = {
                        ScannerState(ctx).trust(it.pkg)
                        scanTick++
                    },
                ),
            )
        }
    }
    }

    if (showPicker) {
        PersonalAppPicker(
            onDismiss = { showPicker = false },
            onPick = { pkg, label ->
                showPicker = false
                message = sendToVault(ctx, pkg, label)
            },
        )
    }
}

private data class PersonalApp(val pkg: String, val label: String, val isSystem: Boolean)

@Composable
private fun PersonalAppPicker(onDismiss: () -> Unit, onPick: (String, String) -> Unit) {
    val ctx = LocalContext.current
    var apps by remember { mutableStateOf<List<PersonalApp>?>(null) }
    LaunchedEffect(Unit) { apps = withContext(Dispatchers.Default) { loadPersonalApps(ctx) } }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pick an app") },
        text = {
            val list = apps
            if (list == null) {
                Text("Loading apps...")
            } else {
                LazyColumn(Modifier.heightIn(max = 440.dp)) {
                    items(list, key = { it.pkg }) { app ->
                        ListItem(
                            headlineContent = { Text(app.label) },
                            supportingContent = { Text(if (app.isSystem) "Preinstalled app" else app.pkg) },
                            leadingContent = { AppIcon(app.pkg) },
                            modifier = Modifier.animateItem().clickable { onPick(app.pkg, app.label) },
                        )
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

private fun loadPersonalApps(ctx: Context): List<PersonalApp> {
    val pm = ctx.packageManager
    return pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
        .map { it.activityInfo.applicationInfo }
        .distinctBy { it.packageName }
        .filter { it.packageName != ctx.packageName }
        .map { PersonalApp(it.packageName, pm.getApplicationLabel(it).toString(), (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0) }
        .sortedBy { it.label.lowercase() }
}

/** Sends the request across the vault wall. The vault copy asks the user to confirm. */
private fun sendToVault(ctx: Context, pkg: String, label: String): String? = try {
    val origin = UnknownAppScanner.originOf(ctx, pkg)
    val app = runCatching { ctx.packageManager.getApplicationInfo(pkg, 0) }.getOrNull()
    val paths = listOfNotNull(app?.sourceDir) + (app?.splitSourceDirs?.toList() ?: emptyList())
    ctx.startActivity(
        Intent(Vault.addToVaultAction(ctx))
            .putExtra(Vault.EXTRA_PKG, pkg)
            .putExtra(Vault.EXTRA_LABEL, label)
            .putExtra(Vault.EXTRA_FROM_STORE, origin.kind == OriginKind.STORE || origin.kind == OriginKind.SYSTEM)
            .putExtra(Vault.EXTRA_APK_PATHS, paths.toTypedArray()),
    )
    null
} catch (_: ActivityNotFoundException) {
    "Couldn't reach the vault. Open the vault once, then try again."
}
