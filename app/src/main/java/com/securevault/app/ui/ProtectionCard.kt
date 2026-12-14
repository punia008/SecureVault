package com.securevault.app.ui

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.text.format.DateUtils
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.expandVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.securevault.app.R
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.securevault.app.apps.AutoProtect
import com.securevault.app.apps.Quarantine
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService
import com.securevault.app.proof.SafetyScore
import com.securevault.app.proof.SelfTest
import com.securevault.app.safe.SafeStats
import com.securevault.app.trap.TrapAlarm
import com.securevault.app.trap.TrapStore
import com.securevault.app.upi.UpiGuard
import com.securevault.app.vault.PatchAge
import com.securevault.app.vault.RootCheck
import com.securevault.app.vault.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.time.LocalDate

/**
 * The top of both home screens: the safety score, what was blocked today (live, by name), what to fix,
 * and "Test my protection". Built so the user can see the app working, not just trust that it is.
 *
 * [spyDanger] and [unknownApps]: the personal screen already scans for these; null on the vault side.
 */
@Composable
fun ProtectionCard(
    resumeTick: Int,
    spyDanger: Int? = null,
    unknownApps: Int? = null,
    onOpenShield: () -> Unit,
    onCreateVault: (() -> Unit)? = null,
    say: (String) -> Unit,
) {
    val ctx = LocalContext.current
    val vaultSide = remember { Vault.isVaultCopy(ctx) }
    var refresh by remember { mutableIntStateOf(0) }
    var result by remember { mutableStateOf<SafetyScore.Result?>(null) }
    var showTest by remember { mutableStateOf(false) }
    LaunchedEffect(resumeTick, refresh, spyDanger, unknownApps) {
        result = withContext(Dispatchers.Default) { SafetyScore.compute(facts(ctx, vaultSide, spyDanger, unknownApps)) }
    }
    // Live: what the Shield blocked, refreshed every few seconds while the screen is open.
    var blockedToday by remember { mutableStateOf(0L) }
    var recent by remember { mutableStateOf(emptyList<Pair<String, Long>>()) }
    LaunchedEffect(resumeTick) {
        while (true) {
            val s = ShieldSettings(ctx)
            blockedToday = s.blockedToday() + VaultVpnService.unsavedBlocked()
            recent = VaultVpnService.stats.recentBlockedWithTime().take(3)
            delay(4_000)
        }
    }

    val r = result
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                ScoreRing(r?.score ?: 0, 96.dp)
                Column(Modifier.weight(1f)) {
                    val score = r?.score ?: 0
                    Text(
                        when {
                            r == null -> "Checking..."
                            score >= 80 -> stringResource(R.string.protect_good)
                            score >= 50 -> stringResource(R.string.protect_almost)
                            else -> stringResource(R.string.protect_attention)
                        },
                        style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                    )
                    Text(stringResource(R.string.protect_score, score), style = MaterialTheme.typography.bodyMedium)
                    SelfTest.lastResult(ctx)?.let { (p, t, at) ->
                        Text(
                            "Last test: $p of $t passed, " + DateUtils.getRelativeTimeSpanString(at),
                            style = MaterialTheme.typography.bodySmall,
                            color = if (p == t) Safety.Good else Safety.Warn,
                        )
                    }
                }
            }

            // Proof: counts the user can believe because each one has a name behind it.
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Stat("$blockedToday", stringResource(R.string.protect_blocked_today))
                val stopped = remember(resumeTick) { SafeStats.stoppedCount(ctx) }
                if (stopped > 0) Stat("$stopped", "harmful files stopped")
                val scams = remember(resumeTick) { UpiGuard.scams(ctx) }
                if (scams > 0) Stat("$scams", "scam QRs caught")
                if (vaultSide) {
                    val caught = remember(resumeTick) { TrapAlarm.events(ctx).size }
                    if (caught > 0) Stat("$caught", "apps caught by traps")
                }
            }
            if (recent.isNotEmpty()) {
                Text(stringResource(R.string.protect_just_blocked), style = MaterialTheme.typography.labelLarge)
                recent.forEach { (name, at) ->
                    AnimatedVisibility(true, enter = fadeIn() + expandVertically()) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(Modifier.size(8.dp).background(Safety.Bad, CircleShape))
                            Text(name, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f), maxLines = 1)
                            Text(DateUtils.getRelativeTimeSpanString(at, System.currentTimeMillis(), DateUtils.SECOND_IN_MILLIS).toString(), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            } else if (VaultVpnService.status != VaultVpnService.Status.ON) {
                Text(
                    "Turn on the Shield to see scam, malware and tracker sites being blocked here, live.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            r?.todo?.take(3)?.forEach { item ->
                Row(
                    Modifier.fillMaxWidth().background(
                        (if (item.danger) Safety.Bad else Safety.Warn).copy(alpha = 0.10f), RoundedCornerShape(8.dp),
                    ).padding(start = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(item.todo, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                    TextButton(onClick = {
                        fix(ctx, item.fix, onOpenShield, onCreateVault, say)
                        refresh++
                    }) { Text("Fix") }
                }
            }
            Button(modifier = Modifier.fillMaxWidth(), onClick = { showTest = true }) { Text(stringResource(R.string.protect_test)) }
        }
    }
    if (showTest) {
        SelfTestDialog(onDone = {
            showTest = false
            refresh++
        })
    }
}

@Composable
private fun Stat(value: String, label: String) {
    Row(
        Modifier.background(MaterialTheme.colorScheme.surface, RoundedCornerShape(16.dp)).padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(value, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(6.dp))
        Text(label, style = MaterialTheme.typography.bodySmall)
    }
}

private fun facts(ctx: Context, vaultSide: Boolean, spyDanger: Int?, unknownApps: Int?): SafetyScore.Facts {
    val profile = if (vaultSide) null else Vault.vaultProfile(ctx)
    return SafetyScore.Facts(
        vaultSide = vaultSide,
        hasVault = profile != null,
        shieldOn = ShieldSettings(ctx).enabled,
        screenLock = ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure,
        spyDanger = spyDanger ?: 0,
        unknownApps = unknownApps ?: 0,
        patchDays = PatchAge.daysOld(android.os.Build.VERSION.SECURITY_PATCH, LocalDate.now()),
        rootSigns = runCatching { RootCheck.check(ctx).size }.getOrDefault(0),
        trapsSet = vaultSide && runCatching { TrapStore.planted(ctx) }.getOrDefault(false),
        autoProtect = AutoProtect.enabled(ctx),
        quarantined = if (vaultSide) runCatching { Quarantine.all(ctx).size }.getOrDefault(0) else 0,
        upiLinkGuard = UpiGuard.linksOn(ctx),
    )
}

private fun fix(ctx: Context, f: SafetyScore.Fix, onOpenShield: () -> Unit, onCreateVault: (() -> Unit)?, say: (String) -> Unit) {
    fun open(i: Intent, fallback: Intent? = null) {
        try {
            ctx.startActivity(i)
        } catch (_: Exception) {
            fallback?.let { runCatching { ctx.startActivity(it) } }
        }
    }
    when (f) {
        SafetyScore.Fix.CREATE_VAULT -> onCreateVault?.invoke()
        SafetyScore.Fix.TURN_ON_SHIELD -> onOpenShield()
        SafetyScore.Fix.SET_SCREEN_LOCK -> open(Intent(DevicePolicyManager.ACTION_SET_NEW_PASSWORD), Intent(Settings.ACTION_SECURITY_SETTINGS))
        SafetyScore.Fix.UPDATE_PHONE -> open(Intent("android.settings.SYSTEM_UPDATE_SETTINGS"), Intent(Settings.ACTION_DEVICE_INFO_SETTINGS))
        SafetyScore.Fix.UPI_GUARD -> {
            UpiGuard.setLinksOn(ctx, true)
            say("UPI link check is on. When you tap a payment link, choose Secure Vault first.")
        }
        SafetyScore.Fix.AUTO_PROTECT -> {
            AutoProtect.setEnabled(ctx, true)
            say("Auto-protect is on.")
        }
        SafetyScore.Fix.SPY_CHECK -> say("See \"Spy check\" further down: it shows each app and a button to take its power away.")
        SafetyScore.Fix.UNKNOWN_APPS -> say("See \"Apps from outside an app store\" further down: move them to the vault or remove them.")
        SafetyScore.Fix.SET_TRAPS -> say("See \"Traps and fake data\" further down and tap Set traps.")
        SafetyScore.Fix.QUARANTINE -> say("See the quarantine card at the top: delete the caught app(s).")
        SafetyScore.Fix.ROOT -> say(
            "Rooting turns off Android's own protections. If you didn't root this phone yourself, back up and reset it.",
        )
    }
}

/** Runs the checks one by one, so the user sees each pass (or fail) happen. */
@Composable
fun SelfTestDialog(onDone: () -> Unit) {
    val ctx = LocalContext.current
    val checks = remember { SelfTest.checks(ctx) }
    val outcomes = remember { mutableStateListOf<SelfTest.Outcome?>().apply { repeat(checks.size) { add(null) } } }
    var running by remember { mutableIntStateOf(0) }
    LaunchedEffect(Unit) {
        checks.forEachIndexed { i, c ->
            running = i
            delay(350) // short pause so each step is visible
            val o = runCatching { c.run(ctx) }.getOrElse { SelfTest.Outcome(false, it.message ?: "Error") }
            outcomes[i] = o
            android.util.Log.i("SelfTest", "${when (o.pass) { true -> "PASS"; false -> "FAIL"; null -> "SKIP" }} ${c.title}: ${o.detail}")
        }
        running = checks.size
        val done = outcomes.filterNotNull().filter { it.pass != null }
        SelfTest.saveResult(ctx, done.count { it.pass == true }, done.size)
        android.util.Log.i("SelfTest", "Finished: ${done.count { it.pass == true }} of ${done.size} passed")
    }
    AlertDialog(
        onDismissRequest = { if (running >= checks.size) onDone() },
        title = { Text(if (running < checks.size) "Testing your protection..." else "Test finished") },
        text = {
            Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                checks.forEachIndexed { i, c ->
                    val o = outcomes[i]
                    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (o == null && i != running) {
                            Box(Modifier.size(24.dp).background(MaterialTheme.colorScheme.surfaceVariant, CircleShape))
                        } else {
                            ShieldMark(
                                when {
                                    o == null -> ShieldState.BUSY
                                    o.pass == true -> ShieldState.OK
                                    o.pass == false -> ShieldState.BAD
                                    else -> ShieldState.WARN
                                },
                                24.dp,
                            )
                        }
                        Column(Modifier.weight(1f)) {
                            Text(c.title, style = MaterialTheme.typography.titleSmall)
                            if (o != null) Text(o.detail, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (running >= checks.size) {
                    val done = outcomes.filterNotNull().filter { it.pass != null }
                    val passed = done.count { it.pass == true }
                    Text(
                        "$passed of ${done.size} checks passed." + if (passed == done.size) " Your protection is working." else " Fix the red ones above.",
                        style = MaterialTheme.typography.titleSmall,
                        color = if (passed == done.size) Safety.Good else Safety.Bad,
                    )
                }
            }
        },
        confirmButton = { TextButton(enabled = running >= checks.size, onClick = onDone) { Text("Done") } },
    )
}
