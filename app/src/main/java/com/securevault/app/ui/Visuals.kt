package com.securevault.app.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Colors that mean the same everywhere: green safe, amber look, red danger. */
object Safety {
    val Good = Color(0xFF2E7D32)
    val Warn = Color(0xFFB26A00)
    val Bad = Color(0xFFC62828)
    val Busy = Color(0xFF1565C0)
}

enum class ShieldState { OK, WARN, BAD, BUSY }

/** A drawn shield with a tick, "!" or cross. BUSY pulses (checking). */
@Composable
fun ShieldMark(state: ShieldState, size: Dp = 72.dp, modifier: Modifier = Modifier) {
    val color = when (state) {
        ShieldState.OK -> Safety.Good
        ShieldState.WARN -> Safety.Warn
        ShieldState.BAD -> Safety.Bad
        ShieldState.BUSY -> Safety.Busy
    }
    val pulse = if (state == ShieldState.BUSY) {
        val t = rememberInfiniteTransition(label = "pulse")
        t.animateFloat(0.92f, 1.06f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "pulse").value
    } else {
        1f
    }
    val label = when (state) {
        ShieldState.OK -> "Protected"
        ShieldState.WARN -> "Needs a look"
        ShieldState.BAD -> "Danger"
        ShieldState.BUSY -> "Checking"
    }
    Canvas(modifier.size(size).scale(pulse).semantics { contentDescription = label }) {
        val w = this.size.width
        val h = this.size.height
        val shield = Path().apply {
            moveTo(w * 0.5f, h * 0.04f)
            lineTo(w * 0.9f, h * 0.18f)
            cubicTo(w * 0.9f, h * 0.55f, w * 0.75f, h * 0.82f, w * 0.5f, h * 0.96f)
            cubicTo(w * 0.25f, h * 0.82f, w * 0.1f, h * 0.55f, w * 0.1f, h * 0.18f)
            close()
        }
        drawPath(shield, color)
        val s = Stroke(width = w * 0.09f, cap = StrokeCap.Round)
        when (state) {
            ShieldState.OK -> drawPath(
                Path().apply {
                    moveTo(w * 0.3f, h * 0.5f)
                    lineTo(w * 0.45f, h * 0.65f)
                    lineTo(w * 0.72f, h * 0.36f)
                },
                Color.White, style = s,
            )
            ShieldState.WARN -> {
                drawLine(Color.White, Offset(w * 0.5f, h * 0.3f), Offset(w * 0.5f, h * 0.58f), s.width, StrokeCap.Round)
                drawCircle(Color.White, w * 0.055f, Offset(w * 0.5f, h * 0.73f))
            }
            ShieldState.BAD -> {
                drawLine(Color.White, Offset(w * 0.34f, h * 0.34f), Offset(w * 0.66f, h * 0.66f), s.width, StrokeCap.Round)
                drawLine(Color.White, Offset(w * 0.66f, h * 0.34f), Offset(w * 0.34f, h * 0.66f), s.width, StrokeCap.Round)
            }
            ShieldState.BUSY -> drawArc(
                Color.White, -90f, 270f, false,
                topLeft = Offset(w * 0.3f, h * 0.3f), size = Size(w * 0.4f, w * 0.4f), style = s,
            )
        }
    }
}

/** The safety score as a ring that fills up, with the number in the middle. */
@Composable
fun ScoreRing(score: Int, size: Dp = 112.dp) {
    val anim by animateFloatAsState(score.coerceIn(0, 100) / 100f, tween(900), label = "score")
    val color = when {
        score >= 80 -> Safety.Good
        score >= 50 -> Safety.Warn
        else -> Safety.Bad
    }
    val track = MaterialTheme.colorScheme.surfaceVariant
    Box(Modifier.size(size).semantics { contentDescription = "Safety score $score out of 100" }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val stroke = this.size.width * 0.1f
            val inset = stroke / 2
            val arcSize = Size(this.size.width - stroke, this.size.height - stroke)
            drawArc(track, -90f, 360f, false, Offset(inset, inset), arcSize, style = Stroke(stroke))
            drawArc(color, -90f, 360f * anim, false, Offset(inset, inset), arcSize, style = Stroke(stroke, cap = StrokeCap.Round))
        }
        Text("${(anim * 100).toInt()}", fontSize = (size.value * 0.3f).sp, fontWeight = FontWeight.Bold, color = color)
    }
}

/** Shown on top of the app while Android reports that the screen is being recorded or shared. */
@Composable
fun RecordingBanner() {
    androidx.compose.foundation.layout.Row(
        Modifier.fillMaxWidth().background(Safety.Bad).statusBarsPadding().padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(10.dp),
    ) {
        ShieldMark(ShieldState.BAD, 28.dp)
        Text(
            androidx.compose.ui.res.stringResource(com.securevault.app.R.string.warn_recording),
            color = Color.White, style = MaterialTheme.typography.bodyMedium,
        )
    }
}

/** True when the app is shown in Hindi (phone language, or the app's own language in Android settings). */
fun isHindi(ctx: android.content.Context): Boolean = ctx.resources.configuration.locales[0].language == "hi"
