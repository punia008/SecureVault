package com.securevault.app.ui

import androidx.compose.animation.animateContentSize
import android.app.Activity
import android.content.Intent
import android.provider.ContactsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.net.ShieldSettings
import com.securevault.app.scam.FamilyHelper
import com.securevault.app.scam.ScamWatch

/** Home-screen card: the screen-share scam alarm, and the family member to call from it. */
@Composable
fun ScamCard(resumeTick: Int, say: (String) -> Unit) {
    val ctx = LocalContext.current
    var on by remember(resumeTick) { mutableStateOf(ScamWatch.enabled(ctx)) }
    var helper by remember(resumeTick) { mutableStateOf(FamilyHelper.get(ctx)) }
    // Picking one phone number gives us read access to that one row only: no contacts permission needed.
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val uri = r.data?.data
        if (r.resultCode != Activity.RESULT_OK || uri == null) return@rememberLauncherForActivityResult
        val person = runCatching {
            ctx.contentResolver.query(
                uri,
                arrayOf(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER),
                null, null, null,
            )?.use { c -> if (c.moveToFirst()) FamilyHelper.Person(c.getString(0) ?: c.getString(1), c.getString(1)) else null }
        }.getOrNull()
        if (person == null) {
            say("Couldn't read that contact. Try again.")
        } else {
            FamilyHelper.set(ctx, person)
            helper = person
        }
    }
    Card(Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ShieldMark(if (on) ShieldState.OK else ShieldState.WARN, 36.dp)
                Column(Modifier.weight(1f)) {
                    Text("Screen-share scam alarm", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Warns you if a remote-control app (AnyDesk, TeamViewer...) was used and then your bank or UPI " +
                            "app opens: the way \"bank\" callers empty accounts.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            if (!ShieldSettings(ctx).enabled) {
                Text("Needs the Shield to be on.", style = MaterialTheme.typography.bodySmall, color = Safety.Warn)
            }
            val alarms = remember(resumeTick) { ScamWatch.alarms(ctx) }
            if (alarms > 0) Text("$alarms alarm(s) so far", style = MaterialTheme.typography.bodySmall, color = Safety.Bad)
            SwitchRow("Warn me", "Uses only the Shield's website lookups. Nothing is sent anywhere.", on) {
                ScamWatch.setEnabled(ctx, it)
                on = it
            }
            Text("Family helper", style = MaterialTheme.typography.titleSmall)
            val h = helper
            Text(
                if (h == null) {
                    "Choose someone you trust. The alarm then has a button to call them, so you can ask before you pay."
                } else {
                    "${h.name} (${h.number}). The alarm has a button to call them."
                },
                style = MaterialTheme.typography.bodySmall,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    runCatching {
                        pick.launch(Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI))
                    }.onFailure { say("No contacts app found.") }
                }) { Text(if (h == null) "Choose a person" else "Change") }
                if (h != null) {
                    TextButton(onClick = {
                        runCatching {
                            ctx.startActivity(Intent(Intent.ACTION_DIAL, android.net.Uri.fromParts("tel", h.number, null)))
                        }
                    }) { Text("Call ${h.name}") }
                }
            }
        }
    }
}
