package com.securevault.app.safe

import com.securevault.app.ui.fadeInOnce
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.pdf.PdfDocument
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.net.Uri
import android.os.Bundle
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.FileProvider
import com.securevault.app.ui.Safety
import com.securevault.app.ui.SecureVaultTheme
import com.securevault.app.ui.ShieldMark
import com.securevault.app.ui.ShieldState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** Shows a safe file: clean page pictures, plain text, or sound and video from encrypted storage. */
class SafeViewerActivity : ComponentActivity() {
    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots or screen sharing of what is open here.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val id = intent.getStringExtra(EXTRA_ID)
        setContent {
            SecureVaultTheme {
                val item by produceState<SafeItem?>(null) { value = withContext(Dispatchers.IO) { id?.let { SafeStore.get(this@SafeViewerActivity, it) } } }
                var showHash by remember { mutableStateOf(false) }
                var confirmDelete by remember { mutableStateOf(false) }
                var note by remember { mutableStateOf<String?>(null) }
                val scope = rememberCoroutineScope()
                Scaffold(topBar = { TopAppBar(title = { Text(item?.name ?: "Safe file", maxLines = 1) }) }) { pad ->
                    val it = item
                    Column(Modifier.padding(pad).fillMaxSize()) {
                        Row(
                            Modifier.fillMaxWidth().background(Safety.Good.copy(alpha = 0.12f)).padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            ShieldMark(ShieldState.OK, 28.dp)
                            Text(
                                when (it?.group) {
                                    FileSniffer.Group.IMAGE, FileSniffer.Group.PDF ->
                                        "Clean copy: only the pictures of the pages. Links, scripts and hidden code were left behind."
                                    FileSniffer.Group.VIDEO, FileSniffer.Group.AUDIO ->
                                        "Kept encrypted. Android plays it in its own locked-down media process."
                                    else -> "Shown as plain text: nothing in it can run, and links can't be tapped."
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        note?.let { n -> Text(n, Modifier.padding(16.dp), color = MaterialTheme.colorScheme.error) }
                        Box(Modifier.weight(1f).fillMaxWidth()) {
                            when {
                                it == null -> Text("Opening...", Modifier.padding(16.dp))
                                it.group == FileSniffer.Group.IMAGE || it.group == FileSniffer.Group.PDF -> Pages(it)
                                it.group == FileSniffer.Group.VIDEO || it.group == FileSniffer.Group.AUDIO -> Player(it)
                                else -> TextView(it)
                            }
                        }
                        if (it != null) {
                            Row(Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.SpaceEvenly) {
                                if (it.group == FileSniffer.Group.IMAGE || it.group == FileSniffer.Group.PDF) {
                                    TextButton(onClick = {
                                        scope.launch {
                                            val f = withContext(Dispatchers.IO) { runCatching { cleanCopy(it) }.getOrNull() }
                                            if (f == null) note = "Couldn't make the clean copy." else shareClean(f, it)
                                        }
                                    }) { Text("Share clean copy") }
                                }
                                TextButton(onClick = { showHash = true }) { Text("Check online") }
                                TextButton(onClick = { confirmDelete = true }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                            }
                        }
                    }
                }
                val cur = item
                if (showHash && cur != null) {
                    AlertDialog(
                        onDismissRequest = { showHash = false },
                        title = { Text("Check this file online?") },
                        text = {
                            Text(
                                "This opens VirusTotal in your browser with the file's fingerprint (SHA-256), not the file. " +
                                    "If dozens of virus scanners know it, you will see it there. Nothing else is sent.\n\n${cur.sha256}",
                            )
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                showHash = false
                                runCatching {
                                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/file/${cur.sha256}")))
                                }
                            }) { Text("Open VirusTotal") }
                        },
                        dismissButton = { TextButton(onClick = { showHash = false }) { Text("Cancel") } },
                    )
                }
                if (confirmDelete && cur != null) {
                    AlertDialog(
                        onDismissRequest = { confirmDelete = false },
                        title = { Text("Delete this file?") },
                        text = { Text("\"${cur.name}\" is deleted from Secure Vault. This can't be undone.") },
                        confirmButton = {
                            TextButton(onClick = {
                                SafeStore.delete(this@SafeViewerActivity, cur.id)
                                finish()
                            }) { Text("Delete") }
                        },
                        dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
                    )
                }
            }
        }
    }

    @Composable
    private fun Pages(item: SafeItem) {
        var scale by remember { mutableFloatStateOf(1f) }
        var offsetX by remember { mutableFloatStateOf(0f) }
        val zoom = rememberTransformableState { z, pan, _ ->
            scale = (scale * z).coerceIn(1f, 5f)
            offsetX = if (scale == 1f) 0f else offsetX + pan.x
        }
        LazyColumn(
            Modifier.fillMaxSize().background(Color(0xFF424242)).transformable(zoom)
                .graphicsLayer(scaleX = scale, scaleY = scale, translationX = offsetX),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(item.pages) { n ->
                val bmp by produceState<Bitmap?>(null, item.id, n) {
                    value = withContext(Dispatchers.IO) { SafeStore.loadPage(this@SafeViewerActivity, item.id, n) }
                }
                val b = bmp
                if (b == null) {
                    Box(Modifier.fillMaxWidth().aspectRatio(0.707f).background(Color.White))
                } else {
                    Image(
                        b.asImageBitmap(), contentDescription = if (item.pages > 1) "Page ${n + 1}" else "Picture",
                        modifier = Modifier.fillMaxWidth().fadeInOnce(), contentScale = ContentScale.FillWidth,
                    )
                }
            }
            if (item.pages >= SafeStore.MAX_PAGES) {
                item { Text("Only the first ${SafeStore.MAX_PAGES} pages are shown.", Modifier.padding(16.dp), color = Color.White) }
            }
        }
    }

    @Composable
    private fun TextView(item: SafeItem) {
        val text by produceState<String?>(null, item.id) {
            value = withContext(Dispatchers.IO) { runCatching { SafeStore.loadText(this@SafeViewerActivity, item.id) }.getOrElse { "Couldn't open it." } }
        }
        Text(
            text ?: "Opening...",
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            fontFamily = if (item.group == FileSniffer.Group.WEB) FontFamily.Monospace else FontFamily.Default,
            style = MaterialTheme.typography.bodyMedium,
        )
    }

    @Composable
    private fun Player(item: SafeItem) {
        val video = item.group == FileSniffer.Group.VIDEO
        var player by remember { mutableStateOf<MediaPlayer?>(null) }
        var playing by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }
        var ratio by remember { mutableFloatStateOf(16f / 9f) }
        DisposableEffect(item.id) {
            val reader = runCatching { SafeCrypto.Reader(SafeStore.mediaFile(this@SafeViewerActivity, item.id), SafeStore.wrapper) }.getOrNull()
            val mp = MediaPlayer()
            if (reader == null) {
                error = "Couldn't open it: the stored file is damaged."
            } else {
                runCatching {
                    mp.setDataSource(object : MediaDataSource() {
                        override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int) = reader.read(position, buffer, offset, size)
                        override fun getSize() = reader.size
                        override fun close() {}
                    })
                    mp.setOnVideoSizeChangedListener { _, w, h -> if (w > 0 && h > 0) ratio = w.toFloat() / h }
                    mp.setOnCompletionListener { playing = false }
                    mp.setOnErrorListener { _, _, _ ->
                        error = "Android couldn't play it. It may be damaged or an unusual format."
                        true
                    }
                    mp.prepareAsync()
                    player = mp
                }.onFailure { error = "Android couldn't play it." }
            }
            onDispose {
                runCatching { mp.release() }
                runCatching { reader?.close() }
            }
        }
        Column(Modifier.fillMaxSize().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            if (video) {
                AndroidView(
                    factory = { c ->
                        SurfaceView(c).apply {
                            holder.addCallback(object : SurfaceHolder.Callback {
                                override fun surfaceCreated(h: SurfaceHolder) { runCatching { player?.setDisplay(h) } }
                                override fun surfaceChanged(h: SurfaceHolder, f: Int, w: Int, hh: Int) { runCatching { player?.setDisplay(h) } }
                                override fun surfaceDestroyed(h: SurfaceHolder) { runCatching { player?.setDisplay(null) } }
                            })
                        }
                    },
                    modifier = Modifier.fillMaxWidth().aspectRatio(ratio),
                )
            } else {
                ShieldMark(ShieldState.OK, 96.dp)
            }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button(enabled = player != null && error == null, onClick = {
                val p = player ?: return@Button
                runCatching { if (p.isPlaying) p.pause() else p.start() }
                playing = runCatching { p.isPlaying }.getOrDefault(false)
            }) { Text(if (playing) "Pause" else "Play") }
        }
    }

    /** A new file made only of the page pictures: a PDF for documents, a JPEG for photos. */
    private fun cleanCopy(item: SafeItem): File {
        val dir = File(cacheDir, "clean").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val base = item.name.substringBeforeLast('.').replace(Regex("[^A-Za-z0-9._ -]"), "_").take(60).ifBlank { "file" }
        if (item.group == FileSniffer.Group.IMAGE) {
            val bmp = SafeStore.loadPage(this, item.id, 0) ?: error("page")
            return File(dir, "$base-clean.jpg").also { f -> f.outputStream().use { bmp.compress(Bitmap.CompressFormat.JPEG, 92, it) } }
        }
        val doc = PdfDocument()
        try {
            for (n in 0 until item.pages) {
                val bmp = SafeStore.loadPage(this, item.id, n) ?: error("page")
                // 1240 px wide pages -> A4-ish points (595 wide).
                val w = 595
                val h = (bmp.height * 595.0 / bmp.width).toInt().coerceAtLeast(1)
                val page = doc.startPage(PdfDocument.PageInfo.Builder(w, h, n + 1).create())
                page.canvas.drawBitmap(bmp, null, android.graphics.Rect(0, 0, w, h), android.graphics.Paint(android.graphics.Paint.FILTER_BITMAP_FLAG))
                doc.finishPage(page)
                bmp.recycle()
            }
            return File(dir, "$base-clean.pdf").also { f -> f.outputStream().use { doc.writeTo(it) } }
        } finally {
            doc.close()
        }
    }

    private fun shareClean(f: File, item: SafeItem) {
        val uri = FileProvider.getUriForFile(this, "$packageName.files", f)
        val type = if (item.group == FileSniffer.Group.IMAGE) "image/jpeg" else "application/pdf"
        startActivity(
            Intent.createChooser(
                Intent(Intent.ACTION_SEND).setType(type).putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                "Share clean copy",
            ),
        )
    }

    companion object {
        const val EXTRA_ID = "com.securevault.app.extra.SAFE_ID"
    }
}
