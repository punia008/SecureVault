package com.securevault.app.ui

import android.content.Intent
import androidx.core.net.toUri
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.securevault.app.BuildConfig
import com.securevault.app.ai.AiExplainer
import com.securevault.app.ai.SiteAi
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** The AI colours: violet to blue. */
object AiColors {
    val Violet = Color(0xFF6A3DE8)
    val Blue = Color(0xFF1E88E5)
    val brush get() = Brush.linearGradient(listOf(Violet, Blue))
}

/** A four-point spark, the AI mark. Turns and glows while the AI is working. */
@Composable
fun AiSpark(size: Dp = 16.dp, working: Boolean = false) {
    val moving = working && motionOn()
    val t = if (moving) {
        rememberInfiniteTransition(label = "spark").animateFloat(0f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing)), label = "t")
    } else null
    Canvas(Modifier.size(size)) {
        val turn = (t?.value ?: 0f) * 90f
        val glow = if (t != null) 0.85f + 0.15f * kotlin.math.sin(t.value * 2 * Math.PI.toFloat()) else 1f
        rotate(turn) {
            val c = center; val r = this.size.minDimension / 2 * glow; val k = r * 0.22f
            val p = Path().apply {
                moveTo(c.x, c.y - r); quadraticTo(c.x + k, c.y - k, c.x + r, c.y); quadraticTo(c.x + k, c.y + k, c.x, c.y + r)
                quadraticTo(c.x - k, c.y + k, c.x - r, c.y); quadraticTo(c.x - k, c.y - k, c.x, c.y - r); close()
            }
            drawPath(p, AiColors.brush)
        }
    }
}

/** "On-device AI" pill. A light sweeps across it while the AI is working. */
@Composable
fun AiBadge(working: Boolean = false, label: String = "On-device AI") {
    val moving = working && motionOn()
    val sweep = if (moving) {
        rememberInfiniteTransition(label = "sweep").animateFloat(-0.3f, 1.3f, infiniteRepeatable(tween(1300, easing = LinearEasing)), label = "x")
    } else null
    Row(
        Modifier.clip(RoundedCornerShape(50)).background(AiColors.brush)
            .then(if (sweep != null) Modifier.drawBehind {
                val x = sweep.value * size.width
                drawRect(Brush.horizontalGradient(listOf(Color.Transparent, Color.White.copy(alpha = 0.35f), Color.Transparent), startX = x - 40f, endX = x + 40f))
            } else Modifier)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Box(Modifier.size(12.dp).clip(RoundedCornerShape(50)).background(Color.White), contentAlignment = Alignment.Center) { AiSpark(9.dp, working) }
        Text(label, color = Color.White, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
    }
}

/** What the site model said about a link: a bar that fills to the score, and plain words. */
@Composable
fun AiSiteScore(rating: SiteAi.Rating?) {
    if (rating == null) return
    val hi = isHindi(LocalContext.current)
    if (rating.popular) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AiBadge()
            Text(if (hi) "जानी-मानी साइट: AI जाँच ज़रूरी नहीं" else "Well-known site: the AI skips it", style = MaterialTheme.typography.bodySmall)
        }
        return
    }
    val (words, color) = when {
        rating.flagged -> (if (hi) "नाम धोखे वाली साइट जैसा है" else "Name looks like a scam site") to Safety.Bad
        rating.score >= 0.5f -> (if (hi) "नाम थोड़ा अजीब है" else "Name looks a bit unusual") to Safety.Warn
        else -> (if (hi) "नाम सामान्य लगता है" else "Name looks normal") to Safety.Good
    }
    val moving = motionOn()
    val fill = remember(rating) { Animatable(if (moving) 0f else rating.score) }
    LaunchedEffect(rating) { fill.animateTo(rating.score, tween(900)) }
    Column(Modifier.fillMaxWidth().enter(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AiBadge()
            Text("$words · ${rating.percent}%", style = MaterialTheme.typography.bodySmall, color = color, fontWeight = FontWeight.SemiBold)
        }
        Canvas(Modifier.fillMaxWidth().height(6.dp)) {
            val r = CornerRadius(size.height / 2)
            drawRoundRect(color.copy(alpha = 0.15f), cornerRadius = r)
            drawRoundRect(color, size = size.copy(width = size.width * fill.value), cornerRadius = r, topLeft = Offset.Zero)
        }
    }
}

private sealed interface Ai {
    data object Looking : Ai
    data object Absent : Ai
    data object CanDownload : Ai
    data class Downloading(val mb: Long?) : Ai
    data class Writing(val text: String) : Ai
    data class Done(val text: String) : Ai
    data object Reported : Ai
}

/**
 * Gemini Nano, on the phone, explains in plain words what could go wrong. Shows nothing at all on
 * phones without it. The answer is written live, word by word, while the model works.
 */
@Composable
fun AiExplainCard(item: String, facts: List<String>) {
    val ctx = LocalContext.current
    val hi = isHindi(ctx)
    val scope = rememberCoroutineScope()
    var st by remember(item) { mutableStateOf<Ai>(Ai.Looking) }
    fun run() = scope.launch {
        st = Ai.Writing("")
        var last = ""
        AiExplainer.explain(item, facts, hi).collect { last = it; st = Ai.Writing(it) }
        st = if (last.isBlank()) Ai.Absent else Ai.Done(last)
    }
    LaunchedEffect(item) {
        when (AiExplainer.status()) {
            AiExplainer.Status.READY -> run()
            AiExplainer.Status.DOWNLOADABLE -> st = Ai.CanDownload
            AiExplainer.Status.DOWNLOADING -> {
                st = Ai.Downloading(null)
                while (AiExplainer.status() == AiExplainer.Status.DOWNLOADING) delay(3000)
                if (AiExplainer.status() == AiExplainer.Status.READY) run() else st = Ai.Absent
            }
            AiExplainer.Status.UNAVAILABLE -> st = Ai.Absent
        }
    }
    val s = st
    if (s == Ai.Looking || s == Ai.Absent) return
    AiFrame(working = s is Ai.Writing || s is Ai.Downloading) {
        when (s) {
            Ai.CanDownload -> {
                Text(
                    if (hi) "यह फ़ोन Google का ऑन-डिवाइस AI चला सकता है। एक बार डाउनलोड करें; उसके बाद सब कुछ फ़ोन पर ही रहता है।"
                    else "This phone can run Google's on-device AI. Download it once; after that everything stays on the phone.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(onClick = {
                    scope.launch {
                        st = Ai.Downloading(null)
                        runCatching { AiExplainer.download().collect { b -> st = Ai.Downloading(b / 1_000_000) } }
                        if (AiExplainer.status() == AiExplainer.Status.READY) run() else st = Ai.Absent
                    }
                }) { Text(if (hi) "AI डाउनलोड करें" else "Get the on-device AI") }
            }
            is Ai.Downloading -> {
                Text((if (hi) "AI डाउनलोड हो रहा है" else "Downloading the AI") + (s.mb?.let { " · $it MB" } ?: "..."), style = MaterialTheme.typography.bodySmall)
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            is Ai.Writing -> {
                if (s.text.isEmpty()) {
                    Text(if (hi) "AI पढ़ रहा है..." else "The AI is reading it...", style = MaterialTheme.typography.bodyMedium)
                    LinearProgressIndicator(Modifier.fillMaxWidth(), color = AiColors.Violet)
                } else {
                    Text(s.text + " ▍", style = MaterialTheme.typography.bodyMedium)
                }
            }
            is Ai.Done -> {
                Text(s.text, style = MaterialTheme.typography.bodyMedium)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (hi) "AI गलत हो सकता है। फ़ैसला ऊपर की जाँच से है।" else "AI can be wrong. The checks above decide.",
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = {
                        AiExplainer.report(ctx, s.text)
                        val to = BuildConfig.AI_REPORT_EMAIL
                        if (to.isNotEmpty()) {
                            runCatching {
                                ctx.startActivity(
                                    Intent(Intent.ACTION_SENDTO, "mailto:".toUri()).putExtra(Intent.EXTRA_EMAIL, arrayOf(to))
                                        .putExtra(Intent.EXTRA_SUBJECT, "SecureVault: wrong or harmful AI answer")
                                        .putExtra(Intent.EXTRA_TEXT, "The AI said:\n\n${s.text}\n\nWhat was wrong:\n")
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                )
                            }
                        }
                        st = Ai.Reported
                    }) { Text(if (hi) "रिपोर्ट करें" else "Report answer") }
                }
            }
            Ai.Reported -> Text(
                if (hi) "रिपोर्ट हो गई। यह जवाब छिपा दिया गया।" else "Reported, thank you. The answer is hidden.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** The AI card's frame: violet-blue border, the badge (busy while [working]) and "Gemini Nano, on this phone". */
@Composable
fun AiFrame(working: Boolean, content: @Composable ColumnScope.() -> Unit) {
    val hi = isHindi(LocalContext.current)
    Column(
        Modifier.fillMaxWidth().enter().clip(RoundedCornerShape(16.dp))
            .border(1.5.dp, AiColors.brush, RoundedCornerShape(16.dp))
            .background(AiColors.Violet.copy(alpha = 0.05f)).padding(12.dp).animateContentSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AiBadge(working = working, label = if (hi) "AI सलाह" else "AI explains")
            Text("Gemini Nano · " + if (hi) "इसी फ़ोन पर" else "on this phone", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        content()
    }
}
