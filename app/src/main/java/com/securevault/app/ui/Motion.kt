package com.securevault.app.ui

import android.os.SystemClock
import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.State
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import java.text.NumberFormat

/*
 * Motion that shows real work. Every moving thing here stands for something the app is really doing
 * (the Shield checking lookups, a file being scanned, a test running); nothing moves just to look busy.
 *
 * Rules: endless animations change only what is drawn (read inside Canvas or graphicsLayer), never
 * the screen's text or structure, so screen readers and test tools see a still screen. They stop when
 * the user turned animations off in Android (Settings > Accessibility > Remove animations), and when
 * the screen is not visible (Compose draws nothing then).
 */

/** False when the user (or a test run) turned Android's animations off. */
@Composable
fun motionOn(): Boolean {
    val ctx = LocalContext.current
    return remember {
        runCatching { Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) }.getOrDefault(1f) > 0f
    }
}

/** 0 → 1 over [millis], forever. Read `.value` only inside draw code. */
@Composable
private fun loop(millis: Int, label: String): State<Float> =
    rememberInfiniteTransition(label = label).animateFloat(0f, 1f, infiniteRepeatable(tween(millis, easing = LinearEasing)), label = label)

/**
 * The safety score as a ring that fills up. When [live] (the Shield is running), a bright spark
 * circles the ring and sonar waves go out from it: the Shield is checking every website lookup.
 */
@Composable
fun ScoreRing(score: Int, size: Dp = 112.dp, live: Boolean = false) {
    val color = when {
        score >= 80 -> Safety.Good
        score >= 50 -> Safety.Warn
        else -> Safety.Bad
    }
    val fill = remember { Animatable(0f) }
    LaunchedEffect(score) { fill.animateTo(score.coerceIn(0, 100) / 100f, tween(1100)) }
    val track = MaterialTheme.colorScheme.surface
    val moving = live && motionOn()
    val orbit = if (moving) loop(2600, "orbit") else null
    val sonar = if (moving) loop(2400, "sonar") else null
    val outer = size * 1.28f
    Box(
        Modifier.size(outer).semantics { contentDescription = "Safety score $score out of 100" + if (live) ", Shield watching" else "" },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(outer)) {
            val c = center
            val ringR = size.toPx() / 2
            val stroke = ringR * 0.2f
            // Sonar: three waves, each starting at the ring and fading as it grows.
            sonar?.let { s ->
                repeat(3) { k ->
                    val p = (s.value + k / 3f) % 1f
                    drawCircle(color.copy(alpha = (1f - p) * 0.35f), ringR + (this.size.minDimension / 2 - ringR) * p, c, style = Stroke(2.dp.toPx()))
                }
            }
            val r = ringR - stroke / 2
            val tl = Offset(c.x - r, c.y - r)
            val box = Size(r * 2, r * 2)
            drawArc(track, -90f, 360f, false, tl, box, style = Stroke(stroke))
            drawArc(color, -90f, 360f * fill.value, false, tl, box, style = Stroke(stroke, cap = StrokeCap.Round))
            // The spark: a short bright tail running round the ring.
            orbit?.let { o ->
                rotate(o.value * 360f, c) {
                    drawArc(
                        Brush.sweepGradient(0f to Color.Transparent, 0.75f to Color.Transparent, 1f to Color.White.copy(alpha = 0.85f), center = c),
                        -90f, 360f, false, tl, box, style = Stroke(stroke * 0.55f, cap = StrokeCap.Round),
                    )
                    // Its bright head (the sweep gradient ends at 3 o'clock, before the rotation).
                    drawCircle(Color.White.copy(alpha = 0.35f), stroke * 0.75f, Offset(c.x + r, c.y))
                    drawCircle(Color.White, stroke * 0.38f, Offset(c.x + r, c.y))
                }
            }
        }
        Text(
            "${(fill.value * 100).toInt()}",
            style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Bold), color = color,
        )
    }
}

/** A small dot that breathes while something is live. */
@Composable
fun LiveDot(color: Color = Safety.Good, live: Boolean = true) {
    val pulse = if (live && motionOn()) {
        rememberInfiniteTransition(label = "dot").animateFloat(0.25f, 1f, infiniteRepeatable(tween(800), RepeatMode.Reverse), label = "dot")
    } else {
        null
    }
    Box(
        Modifier.size(10.dp).graphicsLayer {
            alpha = pulse?.value ?: 1f
            val s = 0.8f + 0.25f * (pulse?.value ?: 0.8f)
            scaleX = s
            scaleY = s
        }.background(if (live) color else MaterialTheme.colorScheme.outline, CircleShape),
    )
}

/** A number that counts up to its new value (1,234 style), so a change is seen, not just shown. */
@Composable
fun CountUp(value: Long, style: TextStyle = MaterialTheme.typography.bodyMedium, color: Color = Color.Unspecified, fontWeight: FontWeight? = null) {
    val moving = motionOn()
    val a = remember { Animatable(if (moving) 0f else value.toFloat()) }
    LaunchedEffect(value) { a.animateTo(value.toFloat(), tween(if (value - a.value > 5) 900 else 400)) }
    Text(NumberFormat.getIntegerInstance().format(a.value.toLong()), style = style, color = color, fontWeight = fontWeight)
}

/**
 * One line that cycles through what is being watched right now ("Checking every website lookup",
 * "Watching for spy apps"...), sliding up every few seconds. Only real, running protections go in [lines].
 */
@Composable
fun WatchTicker(lines: List<String>, live: Boolean) {
    if (lines.isEmpty()) return
    var i by remember(lines) { mutableIntStateOf(0) }
    LaunchedEffect(lines, live) {
        while (live && lines.size > 1) {
            delay(3_500)
            i = (i + 1) % lines.size
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        LiveDot(live = live)
        AnimatedContent(
            targetState = lines[i % lines.size],
            transitionSpec = { (slideInVertically { it } + fadeIn()) togetherWith (slideOutVertically { -it } + fadeOut()) },
            modifier = Modifier.clipToBounds(),
            label = "ticker",
        ) { line ->
            Text(line, style = MaterialTheme.typography.bodySmall, color = if (live) Safety.Good else MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

/**
 * A page with a scanning beam moving down it: a file being looked through. [tint] turns it red for a
 * stopped file, green for a clean one.
 */
@Composable
fun FileScan(size: Dp = 112.dp, scanning: Boolean = true, tint: Color = Safety.Busy) {
    val beam = if (scanning && motionOn()) {
        rememberInfiniteTransition(label = "beam").animateFloat(0f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing), RepeatMode.Reverse), label = "beam")
    } else {
        null
    }
    val paper = MaterialTheme.colorScheme.surface
    val ink = MaterialTheme.colorScheme.outline
    Canvas(Modifier.size(size).semantics { contentDescription = if (scanning) "Scanning the file" else "File" }) {
        val w = this.size.width
        val h = this.size.height
        val left = w * 0.2f
        val top = h * 0.06f
        val pw = w * 0.6f
        val ph = h * 0.88f
        val fold = pw * 0.28f
        val page = Path().apply {
            moveTo(left, top)
            lineTo(left + pw - fold, top)
            lineTo(left + pw, top + fold)
            lineTo(left + pw, top + ph)
            lineTo(left, top + ph)
            close()
        }
        drawPath(page, paper)
        drawPath(page, tint, style = Stroke(w * 0.035f))
        drawPath(Path().apply {
            moveTo(left + pw - fold, top)
            lineTo(left + pw - fold, top + fold)
            lineTo(left + pw, top + fold)
        }, tint, style = Stroke(w * 0.03f))
        // Text lines on the page.
        for (k in 0 until 6) {
            val y = top + fold + ph * 0.1f + k * ph * 0.1f
            val len = if (k % 3 == 2) 0.5f else 0.75f
            drawRoundRect(ink.copy(alpha = 0.5f), Offset(left + pw * 0.12f, y), Size(pw * len, h * 0.025f), CornerRadius(h * 0.0125f))
        }
        beam?.let { b ->
            val y = top + ph * b.value
            drawRect(
                Brush.verticalGradient(listOf(Color.Transparent, tint.copy(alpha = 0.35f), Color.Transparent), startY = y - h * 0.12f, endY = y + h * 0.12f),
                Offset(left - w * 0.08f, y - h * 0.12f), Size(pw + w * 0.16f, h * 0.24f),
            )
            drawLine(tint, Offset(left - w * 0.08f, y), Offset(left + pw + w * 0.08f, y), w * 0.025f, StrokeCap.Round)
        }
    }
}

/** A step list: done steps get a tick that draws itself in, the current one spins, later ones wait. */
@Composable
fun StepList(steps: List<String>, current: Int, failed: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        steps.forEachIndexed { i, s ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                when {
                    i < current -> ShieldMark(ShieldState.OK, 26.dp)
                    i == current && failed -> ShieldMark(ShieldState.BAD, 26.dp)
                    i == current -> ShieldMark(ShieldState.BUSY, 26.dp)
                    else -> Box(Modifier.size(26.dp).background(MaterialTheme.colorScheme.surfaceVariant, CircleShape))
                }
                Text(
                    s,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = if (i == current) FontWeight.SemiBold else null,
                    color = if (i > current) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

// ---- Shared motion for every screen -------------------------------------------------------------

/** One per screen: when it started, and how many elements have come in so far. */
class EnterStagger(val start: Long = SystemClock.uptimeMillis()) {
    var next = 0
}

val LocalEnter = staticCompositionLocalOf<EnterStagger?> { null }

/** Starts a new "screen opened" moment for [content] (each page and each activity has one). */
@Composable
fun EnterScope(key: Any? = Unit, content: @Composable () -> Unit) {
    val s = remember(key) { EnterStagger() }
    CompositionLocalProvider(LocalEnter provides s, content = content)
}

/**
 * Fades and lifts the element in when the screen opens, a moment after the one above it, so the
 * screen builds up instead of popping in. Only during the first half second: rows that scroll into
 * view later just appear.
 */
@Composable
fun Modifier.enter(): Modifier {
    val s = LocalEnter.current ?: return this
    if (!motionOn()) return this
    val wait = remember { if (SystemClock.uptimeMillis() - s.start < 500) (s.next++).coerceAtMost(8) * 55L else -1L }
    if (wait < 0) return this
    val a = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        delay(wait)
        a.animateTo(1f, tween(380, easing = FastOutSlowInEasing))
    }
    return graphicsLayer {
        alpha = a.value
        translationY = (1f - a.value) * 20.dp.toPx()
    }
}

/** Fades the element in whenever it first appears (for things that arrive later, like a decrypted page). */
@Composable
fun Modifier.fadeInOnce(): Modifier {
    if (!motionOn()) return this
    val a = remember { Animatable(0f) }
    LaunchedEffect(Unit) { a.animateTo(1f, tween(350)) }
    return graphicsLayer { alpha = a.value }
}

/** Shakes the element once (a "no!" for a danger verdict), with a short buzz if [buzz]. */
@Composable
fun Modifier.shakeOnce(active: Boolean, buzz: Boolean = true): Modifier {
    if (!active) return this
    val haptic = LocalHapticFeedback.current
    val moving = motionOn()
    val x = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        if (buzz) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        if (!moving) return@LaunchedEffect
        delay(250) // after the screen settled, so the shake is seen
        x.animateTo(0f, keyframes {
            durationMillis = 520
            -12f at 60
            12f at 140
            -9f at 220
            9f at 300
            -4f at 380
            4f at 450
        })
    }
    return graphicsLayer { translationX = x.value.dp.toPx() }
}

/** A page that slides in from the right as it opens, then builds up its parts in order. */
@Composable
fun SlideInPage(key: Any, content: @Composable () -> Unit) {
    val moving = motionOn()
    val a = remember(key) { Animatable(if (moving) 0f else 1f) }
    LaunchedEffect(key) { a.animateTo(1f, tween(320, easing = FastOutSlowInEasing)) }
    Box(
        Modifier.graphicsLayer {
            alpha = 0.3f + 0.7f * a.value
            translationX = (1f - a.value) * size.width * 0.25f
        },
    ) { EnterScope(key, content) }
}

/** The Shield's live header: a pulsing shield, and counters that count up as sites are blocked. */
@Composable
fun ShieldHero(running: Boolean, blockedToday: Long, checked: Long) {
    Row(
        Modifier.enter(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            SonarWaves(running)
            ShieldMark(if (running) ShieldState.OK else ShieldState.WARN, 48.dp)
        }
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                LiveDot(live = running)
                Text(if (running) "Working now" else "Not running", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
            Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                CountUp(blockedToday, MaterialTheme.typography.headlineSmall, Safety.Bad, FontWeight.Bold)
                Text("blocked today", style = MaterialTheme.typography.bodyMedium)
            }
            if (running && checked > 0) {
                Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    CountUp(checked, MaterialTheme.typography.titleMedium, MaterialTheme.colorScheme.primary, FontWeight.Bold)
                    Text("lookups checked", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

/** Sonar waves only (no score), for around a shield. */
@Composable
private fun SonarWaves(running: Boolean, size: Dp = 88.dp) {
    val sonar = if (running && motionOn()) loop(2400, "hero") else null
    Canvas(Modifier.size(size)) {
        sonar?.let { s ->
            val r0 = this.size.minDimension * 0.28f
            repeat(3) { k ->
                val p = (s.value + k / 3f) % 1f
                drawCircle(Safety.Good.copy(alpha = (1f - p) * 0.4f), r0 + (this.size.minDimension / 2 - r0) * p, style = Stroke(2.dp.toPx()))
            }
        }
    }
}
