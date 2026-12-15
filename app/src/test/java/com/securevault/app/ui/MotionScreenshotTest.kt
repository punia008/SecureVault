package com.securevault.app.ui

import android.app.Application
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.github.takahirom.roborazzi.captureScreenRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the live parts (score ring with its spark and sonar, the watching line, counters, the file
 * scan and step list) at a moment mid-animation. Normal runs check that they draw;
 * `./gradlew testFullDebugUnitTest --tests '*MotionScreenshotTest*' -PrecordScreenshots` saves PNGs.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w411dp-h914dp-420dpi", application = Application::class)
class MotionScreenshotTest {
    @get:Rule val compose = createComposeRule()

    private fun shot(name: String, millis: Long, content: @Composable () -> Unit) {
        compose.mainClock.autoAdvance = false
        compose.setContent {
            SecureVaultTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) { content() }
                }
            }
        }
        compose.mainClock.advanceTimeBy(millis)
        compose.waitForIdle()
        captureScreenRoboImage("build/outputs/roborazzi/$name.png")
    }

    @Composable
    private fun Chip(value: Long, label: String) {
        Row(
            Modifier.background(MaterialTheme.colorScheme.surface, RoundedCornerShape(16.dp)).padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            CountUp(value, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
            Text(label, style = MaterialTheme.typography.bodySmall)
        }
    }

    @Composable
    private fun HomeCard(score: Int, live: Boolean, lines: List<String>) {
        Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    ScoreRing(score, 84.dp, live = live)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(if (score >= 80) "You're well protected" else "Almost there", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        Text("Safety score: $score of 100", style = MaterialTheme.typography.bodyMedium)
                        WatchTicker(lines, live = live)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Chip(1284, "blocked today")
                    Chip(23519, "lookups checked")
                }
            }
        }
    }

    @Test
    fun liveHome() = shot("motion_home_live", 1_300) {
        HomeCard(92, live = true, lines = listOf("Checking every website lookup", "Blocking scam and malware sites"))
        HomeCard(58, live = false, lines = listOf("Watching for spy apps"))
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
            ShieldMark(ShieldState.BUSY, 56.dp)
            ShieldMark(ShieldState.OK, 56.dp)
            ShieldMark(ShieldState.WARN, 56.dp)
            ShieldMark(ShieldState.BAD, 56.dp)
        }
    }

    @Test
    fun safeOpenerWorking() = shot("motion_safe_opener", 700) {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(14.dp)) {
            FileScan(120.dp)
            Text("Making a clean copy: page 3 of 8", style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
            Text("electricity-bill.pdf", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            LinearProgressIndicator(progress = { 3 / 8f }, modifier = Modifier.fillMaxWidth())
            StepList(
                listOf(
                    "Read what the file really is",
                    "Open it in a sealed room: no internet, none of your data",
                    "Keep only clean pictures, locked with encryption",
                ),
                current = 2,
            )
        }
    }

    @Test
    fun shieldAndCards() = shot("motion_shield_cards", 260) {
        ShieldHero(running = true, blockedToday = 1284, checked = 23519)
        // Cards and titles a moment after the screen opened: the lower ones are still coming in.
        SectionTitle("Safe tools")
        InfoCard("Open files safely", "Photos, PDFs and videos open in a sealed viewer.")
        InfoCard("UPI QR check", "See who gets the money before you pay.")
        InfoCard("Screen-share scam alarm", "Warns you if someone may be watching your screen.")
    }

    @Test
    fun aiCards() = shot("ai_cards", 1500) {
        Text("sbi-kyc-update.xyz", style = MaterialTheme.typography.titleSmall)
        Text("Dangerous: don't open it", color = MaterialTheme.colorScheme.error)
        AiSiteScore(com.securevault.app.ai.SiteAi.Rating(0.998f, popular = false))
        Text("kirana-store.in", style = MaterialTheme.typography.titleSmall)
        AiSiteScore(com.securevault.app.ai.SiteAi.Rating(0.62f, popular = false))
        Text("swiggy.com", style = MaterialTheme.typography.titleSmall)
        AiSiteScore(com.securevault.app.ai.SiteAi.Rating(0.02f, popular = false))
        Text("amazon.in", style = MaterialTheme.typography.titleSmall)
        AiSiteScore(com.securevault.app.ai.SiteAi.Rating(0.99f, popular = true))
        // Layout only: on a real phone this text is written live by Gemini Nano.
        AiFrame(working = false) {
            Text("This link pretends to be SBI but is not their website. Don't open it or type any details. If you are worried about your account, call the number on the back of your card.")
        }
    }
}
