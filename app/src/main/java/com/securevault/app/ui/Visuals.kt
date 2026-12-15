package com.securevault.app.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.spring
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

/** Colors that mean the same everywhere: green safe, amber look, red danger. */
object Safety {
    val Good = Color(0xFF2E7D32)
    val Warn = Color(0xFFB26A00)
    val Bad = Color(0xFFC62828)
    val Busy = Color(0xFF1565C0)
}

enum class ShieldState { OK, WARN, BAD, BUSY }

/**
 * A drawn shield with a tick, "!" or cross. The sign draws itself in (with a small pop) when the state
 * changes, so a finished check is seen happening; BUSY shows a spinning arc (checking).
 */
@Composable
fun ShieldMark(state: ShieldState, size: Dp = 72.dp, modifier: Modifier = Modifier) {
    val color = when (state) {
        ShieldState.OK -> Safety.Good
        ShieldState.WARN -> Safety.Warn
        ShieldState.BAD -> Safety.Bad
        ShieldState.BUSY -> Safety.Busy
    }
    val moving = motionOn()
    val draw = remember { Animatable(if (moving) 0f else 1f) }
    val pop = remember { Animatable(1f) }
    LaunchedEffect(state) {
        if (!moving) return@LaunchedEffect
        draw.snapTo(0f)
        if (state != ShieldState.BUSY) {
            pop.snapTo(0.82f)
            launch { pop.animateTo(1f, spring(dampingRatio = 0.45f, stiffness = 500f)) }
        }
        draw.animateTo(1f, tween(450))
    }
    val spin = if (state == ShieldState.BUSY && moving) {
        rememberInfiniteTransition(label = "spin").animateFloat(0f, 360f, infiniteRepeatable(tween(900, easing = LinearEasing)), label = "spin")
    } else {
        null
    }
    val label = when (state) {
        ShieldState.OK -> "Protected"
        ShieldState.WARN -> "Needs a look"
        ShieldState.BAD -> "Danger"
        ShieldState.BUSY -> "Checking"
    }
    Canvas(
        modifier.size(size).graphicsLayer {
            scaleX = pop.value
            scaleY = pop.value
        }.semantics { contentDescription = label },
    ) {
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
        val f = draw.value
        // Draws the part of a path between [from] and [to] of the animation: the sign "writes" itself.
        fun partial(p: Path, from: Float = 0f, to: Float = 1f) {
            val t = ((f - from) / (to - from)).coerceIn(0f, 1f)
            if (t <= 0f) return
            val m = PathMeasure().apply { setPath(p, false) }
            val out = Path()
            m.getSegment(0f, m.length * t, out, true)
            drawPath(out, Color.White, style = s)
        }
        when (state) {
            ShieldState.OK -> partial(
                Path().apply {
                    moveTo(w * 0.3f, h * 0.5f)
                    lineTo(w * 0.45f, h * 0.65f)
                    lineTo(w * 0.72f, h * 0.36f)
                },
            )
            ShieldState.WARN -> {
                partial(Path().apply { moveTo(w * 0.5f, h * 0.3f); lineTo(w * 0.5f, h * 0.58f) }, 0f, 0.7f)
                if (f > 0.7f) drawCircle(Color.White, w * 0.055f * ((f - 0.7f) / 0.3f), Offset(w * 0.5f, h * 0.73f))
            }
            ShieldState.BAD -> {
                partial(Path().apply { moveTo(w * 0.34f, h * 0.34f); lineTo(w * 0.66f, h * 0.66f) }, 0f, 0.5f)
                partial(Path().apply { moveTo(w * 0.66f, h * 0.34f); lineTo(w * 0.34f, h * 0.66f) }, 0.5f, 1f)
            }
            ShieldState.BUSY -> rotate(spin?.value ?: 0f, Offset(w * 0.5f, h * 0.5f)) {
                drawArc(
                    Color.White, -90f, 270f, false,
                    topLeft = Offset(w * 0.3f, h * 0.3f), size = Size(w * 0.4f, w * 0.4f), style = s,
                )
            }
        }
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
