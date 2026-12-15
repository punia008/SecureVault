package com.securevault.app.ui

import android.content.Context
import android.text.format.DateFormat
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.integrity.DeviceCheck
import com.securevault.app.integrity.Verdict
import com.securevault.app.integrity.VerdictStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.util.Date

/** Screen state for the device check (key attestation + Play Integrity, judged by the vault server). */
@Stable
class DeviceCheckUi(verdict: Verdict?, error: String?, private val scope: CoroutineScope) {
    var verdict by mutableStateOf(verdict)
    var error by mutableStateOf(error)
    var checking by mutableStateOf(false)
    var showDetails by mutableStateOf(false)

    /** Runs in the vault screen's scope, so closing the dialog or scrolling doesn't cancel it. */
    fun start(ctx: Context) {
        scope.launch { run(ctx) }
    }

    suspend fun run(ctx: Context) {
        if (checking) return
        checking = true
        when (val r = DeviceCheck.run(ctx)) {
            is DeviceCheck.Result.Done -> {
                verdict = r.verdict
                error = null
            }
            is DeviceCheck.Result.Failed -> error = r.message
        }
        checking = false
    }
}

/** Loads the last verdict and re-checks on its own when there is none or it is a day old. */
@Composable
fun rememberDeviceCheck(resumeTick: Int): DeviceCheckUi {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val ui = remember { VerdictStore(ctx).let { DeviceCheckUi(it.load(), it.lastError, scope) } }
    LaunchedEffect(resumeTick) {
        val v = ui.verdict
        if ((v == null || v.expired()) && DeviceCheck.shouldAutoRun(ctx)) ui.run(ctx)
    }
    return ui
}

private fun Verdict.Outcome.label() = when (this) {
    Verdict.Outcome.PASS -> "Passed"
    Verdict.Outcome.WARN -> "Warning"
    Verdict.Outcome.FAIL -> "Failed"
}

private fun mark(severity: String) = when (severity) {
    "FAIL" -> "✗"
    "WARN" -> "!"
    else -> "•"
}

/**
 * The row in "Protection". Tapping it shows the details ([DeviceCheckDialog], which the vault screen
 * hosts outside its list: a dialog inside a lazy list item vanishes when the item scrolls away).
 */
@Composable
fun DeviceCheckRow(ui: DeviceCheckUi) {
    val ctx = LocalContext.current
    val v = ui.verdict
    ListItem(
        modifier = Modifier.clickable { ui.showDetails = true },
        headlineContent = { Text("Device check") },
        supportingContent = {
            Text(
                when {
                    ui.checking -> "Checking with the phone's secure hardware…"
                    v == null && ui.error != null -> "Couldn't check: ${ui.error}"
                    v == null -> "Not checked yet · tap to check"
                    else -> {
                        val top = v.shown.firstOrNull { it.severity != "INFO" }?.text
                        val whenText = "${DateFormat.getDateFormat(ctx).format(Date(v.issuedAt))} " +
                            DateFormat.getTimeFormat(ctx).format(Date(v.issuedAt))
                        (top ?: "Secure hardware confirms a locked, unmodified phone.") +
                            "\nChecked $whenText" + if (v.expired()) " (out of date)" else ""
                    }
                },
            )
        },
        trailingContent = {
            if (ui.checking) {
                ShieldMark(ShieldState.BUSY, 26.dp) // spins while the secure hardware and the server answer
            } else {
                Text(
                    v?.outcome?.label() ?: "–",
                    color = when (v?.outcome) {
                        Verdict.Outcome.FAIL -> MaterialTheme.colorScheme.error
                        else -> MaterialTheme.colorScheme.primary
                    },
                )
            }
        },
    )
}

/** Shown at the top of the vault screen when the phone failed. */
@Composable
fun DeviceCheckFailCard(ui: DeviceCheckUi) {
    val v = ui.verdict ?: return
    if (v.outcome != Verdict.Outcome.FAIL) return
    InfoCard(
        "This phone failed the device check",
        v.shown.filter { it.severity == "FAIL" }.joinToString("\n") { "✗ ${it.text}" } +
            "\n\nThe vault keeps vault apps apart, but on a phone like this someone with control of it may be " +
            "able to read vault data. If you didn't unlock or root this phone yourself, back up and reset it.",
    ) {
        OutlinedButton(onClick = { ui.showDetails = true }) { Text("Details") }
    }
}

/** Call once, outside any lazy list. Shows itself when [DeviceCheckUi.showDetails] is set. */
@Composable
fun DeviceCheckDialog(ui: DeviceCheckUi) {
    if (!ui.showDetails) return
    val ctx = LocalContext.current
    val v = ui.verdict
    AlertDialog(
        onDismissRequest = { ui.showDetails = false },
        title = {
            Text(
                when {
                    ui.checking -> "Checking…"
                    v == null -> "Device check"
                    v.outcome == Verdict.Outcome.PASS -> "This phone passed"
                    v.outcome == Verdict.Outcome.WARN -> "Passed, with warnings"
                    else -> "This phone failed"
                },
            )
        },
        text = {
            Column(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                if (v != null) {
                    for (r in v.shown) Text("${mark(r.severity)} ${r.text}", Modifier.padding4())
                    val facts = buildList {
                        v.securityLevel?.let {
                            add("Key kept in: " + if (it == "STRONG_BOX") "security chip (StrongBox)" else if (it == "TRUSTED_ENVIRONMENT") "secure hardware (TEE)" else "software")
                        }
                        v.deviceLocked?.let { add("Bootloader: " + if (it) "locked" else "unlocked") }
                        v.bootState?.let { add("Verified boot: ${it.lowercase().replace('_', ' ')}") }
                        v.osPatchLevel?.let { add("Security update: ${it / 100}-${(it % 100).toString().padStart(2, '0')}") }
                        if (v.playDeviceVerdicts.isNotEmpty()) {
                            add("Google Play: " + v.playDeviceVerdicts.joinToString { it.removePrefix("MEETS_").removeSuffix("_INTEGRITY").lowercase() })
                        }
                    }
                    if (facts.isNotEmpty()) {
                        Text("")
                        facts.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                    }
                    Text("")
                }
                ui.error?.let { Text("Last try: $it", color = MaterialTheme.colorScheme.error) }
                Text(
                    "Your phone's secure hardware signs what it sees, and the vault server checks it against " +
                        "Google's keys. Apps that hide root on the phone can't fake this.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            TextButton(enabled = !ui.checking, onClick = { ui.start(ctx) }) {
                Text(if (v == null) "Check now" else "Check again")
            }
        },
        dismissButton = { TextButton(onClick = { ui.showDetails = false }) { Text("Close") } },
    )
}

private fun Modifier.padding4() = this.padding(bottom = 4.dp)
