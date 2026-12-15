package com.securevault.app.ui

import androidx.compose.animation.animateContentSize
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.securevault.app.upi.UpiCheckActivity
import com.securevault.app.upi.UpiGuard

/** Home-screen card: check a payment QR before paying, and catch UPI links tapped in chats. */
@Composable
fun UpiCard(resumeTick: Int) {
    val ctx = LocalContext.current
    var links by remember(resumeTick) { mutableStateOf(UpiGuard.linksOn(ctx)) }
    fun open(mode: String) = runCatching {
        ctx.startActivity(Intent(ctx, UpiCheckActivity::class.java).putExtra(UpiCheckActivity.EXTRA_MODE, mode))
    }
    Card(Modifier.fillMaxWidth().enter().animateContentSize()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ShieldMark(ShieldState.OK, 36.dp)
                Column(Modifier.weight(1f)) {
                    Text("Check a payment QR", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Before you pay: see who gets the money and how much. Catches \"scan to receive money\" scams.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            val scams = remember(resumeTick) { UpiGuard.scams(ctx) }
            val checked = remember(resumeTick) { UpiGuard.checked(ctx) }
            if (checked > 0) {
                Text(
                    "$checked QR code(s) checked" + if (scams > 0) ", $scams scam(s) caught" else "",
                    style = MaterialTheme.typography.bodySmall, color = if (scams > 0) Safety.Bad else Safety.Good,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(modifier = Modifier.weight(1f), onClick = { open(UpiCheckActivity.MODE_SCAN) }) { Text("Scan QR") }
                OutlinedButton(modifier = Modifier.weight(1f), onClick = { open(UpiCheckActivity.MODE_PHOTO) }) { Text("QR from a photo") }
            }
            SwitchRow(
                "Check UPI payment links first",
                "When you tap a payment link in a chat, choose Secure Vault: it shows who gets the money before your UPI app opens.",
                links,
            ) {
                UpiGuard.setLinksOn(ctx, it)
                links = it
            }
        }
    }
}
