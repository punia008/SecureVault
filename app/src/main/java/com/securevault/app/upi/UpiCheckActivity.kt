package com.securevault.app.upi

import com.securevault.app.ui.AiSiteScore
import com.securevault.app.ui.AiExplainCard
import com.securevault.app.ai.SiteAi
import com.securevault.app.ui.shakeOnce
import com.securevault.app.ui.enter
import com.securevault.app.ui.EnterScope
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.edit
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.securevault.app.net.LinkCheck
import com.securevault.app.safe.SafeRenderer
import com.securevault.app.ui.Safety
import com.securevault.app.ui.SecureVaultTheme
import com.securevault.app.ui.ShieldMark
import com.securevault.app.ui.ShieldState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Is this QR safe to pay?" Three ways in: a UPI payment link tapped in a chat (when the user turned
 * the link check on), the camera scanner, or a QR in a photo or screenshot. Says in plain words who
 * gets money and how much, and warns about "scan to receive" scams before any UPI app opens.
 */
class UpiCheckActivity : ComponentActivity() {
    private sealed interface Step {
        data object Waiting : Step
        data class Upi(val raw: String, val request: UpiCheck.Request, val verdict: UpiCheck.Verdict) : Step
        data class Link(val result: LinkCheck.Result) : Step
        data class Other(val text: String) : Step
        data class Failed(val message: String) : Step
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        val fromLink = intent.action == Intent.ACTION_VIEW && intent.data?.scheme.equals("upi", ignoreCase = true)
        val mode = intent.getStringExtra(EXTRA_MODE)
        setContent {
            SecureVaultTheme {
                var step by remember { mutableStateOf<Step>(Step.Waiting) }
                val scope = rememberCoroutineScope()
                fun show(raw: String?) {
                    if (raw.isNullOrBlank()) {
                        step = Step.Failed("No QR code found. Try a sharper picture, or scan with the camera.")
                        return
                    }
                    scope.launch {
                        val s = withContext(Dispatchers.IO) {
                            classify(raw).also { r ->
                                (r as? Step.Upi)?.let {
                                    android.util.Log.i("UpiCheck", "${it.verdict.level}: ${it.verdict.headline}")
                                    UpiGuard.counted(this@UpiCheckActivity, it.verdict.level == UpiCheck.Level.DANGER)
                                }
                            }
                        }
                        step = s
                    }
                }
                val photo = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
                    if (uri == null) {
                        finish()
                        return@rememberLauncherForActivityResult
                    }
                    scope.launch {
                        val r = withContext(Dispatchers.IO) { runCatching { qrFromPicture(uri) } }
                        r.onSuccess { show(it) }.onFailure { step = Step.Failed(it.message ?: "Couldn't read that picture.") }
                    }
                }
                LaunchedEffect(Unit) {
                    when {
                        fromLink -> show(intent.dataString)
                        mode == MODE_PHOTO -> photo.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                        else -> {
                            val opts = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
                            GmsBarcodeScanning.getClient(this@UpiCheckActivity, opts).startScan()
                                .addOnSuccessListener { show(it.rawValue) }
                                .addOnCanceledListener { finish() }
                                .addOnFailureListener {
                                    step = Step.Failed(
                                        "The camera scanner isn't ready on this phone (it needs Google Play services). " +
                                            "Take a screenshot or photo of the QR and use \"QR from a photo\".",
                                    )
                                }
                        }
                    }
                }
                Surface(Modifier.fillMaxSize()) {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Spacer(Modifier.height(24.dp))
                        EnterScope(step) { when (val s = step) {
                            Step.Waiting -> {
                                ShieldMark(ShieldState.BUSY, 88.dp)
                                Text("Reading the QR code...", style = MaterialTheme.typography.titleMedium)
                            }
                            is Step.Upi -> {
                                val v = s.verdict
                                ShieldMark(
                                    when (v.level) {
                                        UpiCheck.Level.OK -> ShieldState.OK
                                        UpiCheck.Level.CAUTION -> ShieldState.WARN
                                        UpiCheck.Level.DANGER -> ShieldState.BAD
                                    },
                                    88.dp,
                                    Modifier.shakeOnce(v.level == UpiCheck.Level.DANGER),
                                )
                                if (v.level == UpiCheck.Level.DANGER) {
                                    Text(getString(com.securevault.app.R.string.warn_upi_stop), style = MaterialTheme.typography.headlineSmall, color = Safety.Bad, fontWeight = FontWeight.Bold, modifier = Modifier.shakeOnce(true, buzz = false))
                                }
                                if (com.securevault.app.ui.isHindi(this@UpiCheckActivity)) {
                                    // Hindi: the two things that matter most, in Hindi; the details stay below in English.
                                    val r = s.request
                                    val who = r.payeeName ?: r.payeeAddress ?: "?"
                                    Text(
                                        if (r.amount != null && r.amount.signum() > 0) {
                                            getString(com.securevault.app.R.string.warn_upi_send, UpiCheck.rupees(r.amount), who)
                                        } else {
                                            getString(com.securevault.app.R.string.warn_upi_send_open, who)
                                        },
                                        style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center,
                                    )
                                    Text(getString(com.securevault.app.R.string.warn_upi_rule), style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
                                }
                                Text(v.headline, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                                v.points.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth().enter()) }
                                AiExplainCard(
                                    buildString {
                                        append("A UPI payment QR code. Paying it sends ")
                                        append(s.request.amount?.let { "Rs " + UpiCheck.rupees(it) } ?: "money (amount not fixed)")
                                        append(" to ").append(s.request.payeeName ?: "an unnamed payee")
                                        s.request.payeeAddress?.let { append(" (UPI ID ").append(it).append(")") }
                                        s.request.note?.let { append(". Note on the payment: ").append(it) }
                                    },
                                    listOf(v.headline) + v.points,
                                )
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text(getString(com.securevault.app.R.string.warn_upi_dont_pay)) }
                                OutlinedButton(
                                    modifier = Modifier.fillMaxWidth(),
                                    colors = if (v.level == UpiCheck.Level.DANGER) ButtonDefaults.outlinedButtonColors(contentColor = Safety.Bad) else ButtonDefaults.outlinedButtonColors(),
                                    onClick = { pay(s.raw) },
                                ) { Text(if (v.level == UpiCheck.Level.DANGER) "I understand, pay anyway" else "Pay with my UPI app") }
                            }
                            is Step.Link -> {
                                val r = s.result
                                ShieldMark(
                                    when (r.verdict) {
                                        LinkCheck.Verdict.DANGER -> ShieldState.BAD
                                        LinkCheck.Verdict.SUSPICIOUS -> ShieldState.WARN
                                        LinkCheck.Verdict.NO_KNOWN_PROBLEMS -> ShieldState.OK
                                    },
                                    88.dp,
                                    Modifier.shakeOnce(r.verdict == LinkCheck.Verdict.DANGER),
                                )
                                Text("This QR opens a website", style = MaterialTheme.typography.titleLarge)
                                Text(r.url, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                                Text(r.verdict.title, style = MaterialTheme.typography.titleMedium)
                                r.reasons.forEach { Text("• $it", modifier = Modifier.fillMaxWidth().enter()) }
                                AiSiteScore(r.ai)
                                AiExplainCard(r.url, listOf(r.verdict.title) + r.reasons)
                                Text(
                                    "Never type your PIN, OTP or card number on a site you reached from a QR code.",
                                    style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center,
                                )
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                            is Step.Other -> {
                                ShieldMark(ShieldState.OK, 88.dp)
                                Text("This QR is not a payment", style = MaterialTheme.typography.titleLarge)
                                Text(s.text.take(500), style = MaterialTheme.typography.bodyMedium)
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                            is Step.Failed -> {
                                ShieldMark(ShieldState.WARN, 88.dp)
                                Text(s.message, textAlign = TextAlign.Center)
                                Button(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Close") }
                            }
                        } }
                    }
                }
            }
        }
    }

    private fun classify(raw: String): Step {
        UpiCheck.parse(raw)?.let { return Step.Upi(raw, it, UpiCheck.assess(it)) }
        val link = LinkCheck.extractLinks(raw).firstOrNull()
        if (link != null) {
            val list = runCatching { com.securevault.app.net.BlocklistStore.load(this) }.getOrNull()
            return Step.Link(LinkCheck.check(link, list?.let { l -> { h: String -> l.isBlocked(h) } }, SiteAi.get(this)))
        }
        return Step.Other(raw)
    }

    /** Hands the payment to the user's UPI app (never back to us). */
    private fun pay(raw: String) {
        val i = Intent(Intent.ACTION_VIEW, Uri.parse(raw))
        val chooser = Intent.createChooser(i, "Pay with")
            .putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(ComponentName(packageName, LINK_GUARD)))
        try {
            startActivity(chooser)
            finish()
        } catch (_: ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "No UPI app found on this side of the phone.", android.widget.Toast.LENGTH_LONG).show()
        }
    }

    /** The picture is decoded in the sealed viewer; only its pixels come back to read the QR from. */
    private fun qrFromPicture(uri: Uri): String? {
        val bmp: Bitmap = SafeRenderer.connect(this).use { r ->
            val input = contentResolver.openInputStream(uri)!!.use { SafeRenderer.toMemfd(it, 40L * 1024 * 1024, null) }
                ?: error("That picture is too big.")
            val (b, err) = r.decodeImage(input, 2000)
            b ?: error("Couldn't read that picture ($err).")
        }
        val w = bmp.width
        val h = bmp.height
        val px = IntArray(w * h)
        bmp.getPixels(px, 0, w, 0, 0, w, h)
        bmp.recycle()
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        )
        val src = RGBLuminanceSource(w, h, px)
        return runCatching { MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(src)), hints).text }.getOrNull()
            ?: runCatching { MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(src.invert())), hints).text }.getOrNull()
    }

    companion object {
        const val EXTRA_MODE = "com.securevault.app.extra.QR_MODE"
        const val MODE_SCAN = "scan"
        const val MODE_PHOTO = "photo"
        /** The "upi:" link handler. Off by default; the user turns it on (UpiGuard). */
        const val LINK_GUARD = "com.securevault.app.upi.UpiLinkGuard"
    }
}

/** The user's choice and small counters for the home screen. */
object UpiGuard {
    private fun p(ctx: Context) = ctx.applicationContext.getSharedPreferences("upi", Context.MODE_PRIVATE)

    fun linksOn(ctx: Context): Boolean = ctx.packageManager.getComponentEnabledSetting(
        ComponentName(ctx.packageName, UpiCheckActivity.LINK_GUARD),
    ) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED

    fun setLinksOn(ctx: Context, on: Boolean) {
        ctx.packageManager.setComponentEnabledSetting(
            ComponentName(ctx.packageName, UpiCheckActivity.LINK_GUARD),
            if (on) PackageManager.COMPONENT_ENABLED_STATE_ENABLED else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
            PackageManager.DONT_KILL_APP,
        )
    }

    fun counted(ctx: Context, scam: Boolean) = p(ctx).edit {
        putInt("checked", p(ctx).getInt("checked", 0) + 1)
        if (scam) putInt("scams", p(ctx).getInt("scams", 0) + 1)
    }

    fun checked(ctx: Context) = p(ctx).getInt("checked", 0)
    fun scams(ctx: Context) = p(ctx).getInt("scams", 0)
}
