package com.securevault.app.safe

/**
 * What a file really is, from its first bytes (never from its name). Pure, so it can be tested.
 * Reading bytes is safe: nothing here parses the file the way a viewer would.
 */
object FileSniffer {
    enum class Kind(val title: String, val group: Group) {
        JPEG("JPEG photo", Group.IMAGE), PNG("PNG picture", Group.IMAGE), GIF("GIF picture", Group.IMAGE),
        WEBP("WebP picture", Group.IMAGE), HEIC("HEIC photo", Group.IMAGE), BMP("BMP picture", Group.IMAGE),
        PDF("PDF document", Group.PDF),
        MP4("MP4 video", Group.VIDEO), MKV("MKV / WebM video", Group.VIDEO), AVI("AVI video", Group.VIDEO),
        MP3("MP3 audio", Group.AUDIO), OGG("Ogg audio", Group.AUDIO), WAV("WAV audio", Group.AUDIO),
        APK("Android app (APK)", Group.APP), DEX("Android program code (DEX)", Group.APP),
        ELF("Linux program", Group.APP), EXE("Windows program", Group.APP), SCRIPT("Script (program text)", Group.APP),
        HTML("Web page", Group.WEB), SVG("SVG picture (can hold scripts)", Group.WEB),
        WORD("Word document", Group.OFFICE), EXCEL("Excel sheet", Group.OFFICE), POWERPOINT("PowerPoint", Group.OFFICE),
        OLD_OFFICE("Old Office document (can hold macros)", Group.OFFICE),
        ZIP("ZIP archive", Group.ARCHIVE), RAR("RAR archive", Group.ARCHIVE), SEVEN_ZIP("7-Zip archive", Group.ARCHIVE),
        TEXT("Plain text", Group.TEXT),
        UNKNOWN("Unknown type", Group.OTHER),
    }

    enum class Group { IMAGE, PDF, VIDEO, AUDIO, APP, WEB, OFFICE, ARCHIVE, TEXT, OTHER }

    enum class Level { OK, CAUTION, DANGER }

    data class Verdict(val kind: Kind, val level: Level, val reasons: List<String>)

    /** How many bytes [sniff] wants: the head, plus enough to find a zip's file names. */
    const val HEAD_BYTES = 64 * 1024

    fun kindOf(head: ByteArray): Kind {
        fun at(i: Int, vararg b: Int) = head.size >= i + b.size && b.indices.all { head[i + it].toInt() and 0xFF == b[it] }
        fun ascii(i: Int, s: String) = head.size >= i + s.length && s.indices.all { head[i + it].toInt().toChar() == s[it] }
        return when {
            at(0, 0xFF, 0xD8, 0xFF) -> Kind.JPEG
            at(0, 0x89, 0x50, 0x4E, 0x47) -> Kind.PNG
            ascii(0, "GIF8") -> Kind.GIF
            ascii(0, "RIFF") && ascii(8, "WEBP") -> Kind.WEBP
            ascii(0, "RIFF") && ascii(8, "AVI ") -> Kind.AVI
            ascii(0, "RIFF") && ascii(8, "WAVE") -> Kind.WAV
            ascii(4, "ftyp") -> ftyp(head)
            ascii(0, "BM") && head.size > 14 -> Kind.BMP
            pdfStart(head) -> Kind.PDF
            at(0, 0x1A, 0x45, 0xDF, 0xA3) -> Kind.MKV
            ascii(0, "ID3") || at(0, 0xFF, 0xFB) || at(0, 0xFF, 0xF3) || at(0, 0xFF, 0xF2) -> Kind.MP3
            ascii(0, "OggS") -> Kind.OGG
            at(0, 0x50, 0x4B, 0x03, 0x04) || at(0, 0x50, 0x4B, 0x05, 0x06) -> zipKind(head)
            ascii(0, "dex\n") -> Kind.DEX
            at(0, 0x7F, 0x45, 0x4C, 0x46) -> Kind.ELF
            ascii(0, "MZ") -> Kind.EXE
            ascii(0, "Rar!") -> Kind.RAR
            at(0, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C) -> Kind.SEVEN_ZIP
            at(0, 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1) -> Kind.OLD_OFFICE
            ascii(0, "#!") -> Kind.SCRIPT
            else -> textKind(head)
        }
    }

    private fun ftyp(head: ByteArray): Kind {
        val brand = String(head.copyOfRange(8, minOf(12, head.size)), Charsets.ISO_8859_1)
        return when (brand) {
            "heic", "heix", "heim", "heis", "hevc", "hevx", "mif1", "msf1", "avif" -> Kind.HEIC
            else -> Kind.MP4 // isom, mp41, mp42, qt, 3gp4, M4V ...
        }
    }

    /** PDF readers accept "%PDF-" anywhere in the first 1024 bytes, so a file can hide a PDF after junk. */
    private fun pdfStart(head: ByteArray): Boolean {
        val n = minOf(head.size, 1024)
        val s = String(head, 0, n, Charsets.ISO_8859_1)
        return s.indexOf("%PDF-") in 0..1018
    }

    private fun zipKind(head: ByteArray): Kind {
        val s = String(head, Charsets.ISO_8859_1)
        return when {
            "AndroidManifest.xml" in s || "classes.dex" in s || "META-INF/MANIFEST.MF" in s && ".dex" in s -> Kind.APK
            "word/" in s -> Kind.WORD
            "xl/" in s -> Kind.EXCEL
            "ppt/" in s -> Kind.POWERPOINT
            else -> Kind.ZIP
        }
    }

    private fun textKind(head: ByteArray): Kind {
        if (head.isEmpty()) return Kind.UNKNOWN
        val n = minOf(head.size, 4096)
        var control = 0
        for (i in 0 until n) {
            val b = head[i].toInt() and 0xFF
            if (b == 0) return Kind.UNKNOWN
            if (b < 0x09 || b in 0x0E..0x1F) control++
        }
        if (control > n / 50) return Kind.UNKNOWN
        val s = String(head, 0, n, Charsets.UTF_8).trimStart('\uFEFF', ' ', '\n', '\r', '\t').lowercase()
        return when {
            s.startsWith("<svg") || (s.startsWith("<?xml") && "<svg" in s) -> Kind.SVG
            s.startsWith("<!doctype html") || s.startsWith("<html") || "<script" in s || "<iframe" in s ||
                "<body" in s || "<form" in s -> Kind.HTML
            else -> Kind.TEXT
        }
    }

    /** The kind a name like "invoice.pdf" claims to be, or null. */
    fun claimedGroup(name: String?, mime: String?): Group? {
        val ext = name?.substringAfterLast('.', "")?.lowercase().orEmpty()
        byExt[ext]?.let { return it }
        val m = mime?.lowercase().orEmpty()
        return when {
            m.startsWith("image/svg") -> Group.WEB
            m.startsWith("image/") -> Group.IMAGE
            m == "application/pdf" -> Group.PDF
            m.startsWith("video/") -> Group.VIDEO
            m.startsWith("audio/") -> Group.AUDIO
            m == "application/vnd.android.package-archive" -> Group.APP
            m.startsWith("text/html") -> Group.WEB
            m.startsWith("text/") -> Group.TEXT
            else -> null
        }
    }

    private val byExt = mapOf(
        "jpg" to Group.IMAGE, "jpeg" to Group.IMAGE, "png" to Group.IMAGE, "gif" to Group.IMAGE, "webp" to Group.IMAGE,
        "heic" to Group.IMAGE, "heif" to Group.IMAGE, "bmp" to Group.IMAGE, "avif" to Group.IMAGE,
        "pdf" to Group.PDF,
        "mp4" to Group.VIDEO, "mkv" to Group.VIDEO, "webm" to Group.VIDEO, "mov" to Group.VIDEO, "3gp" to Group.VIDEO,
        "avi" to Group.VIDEO, "m4v" to Group.VIDEO,
        "mp3" to Group.AUDIO, "ogg" to Group.AUDIO, "opus" to Group.AUDIO, "wav" to Group.AUDIO, "m4a" to Group.AUDIO,
        "aac" to Group.AUDIO,
        "apk" to Group.APP, "apks" to Group.APP, "xapk" to Group.APP, "dex" to Group.APP, "exe" to Group.APP,
        "sh" to Group.APP, "bat" to Group.APP, "js" to Group.APP, "jar" to Group.APP,
        "html" to Group.WEB, "htm" to Group.WEB, "svg" to Group.WEB, "mht" to Group.WEB,
        "doc" to Group.OFFICE, "docx" to Group.OFFICE, "xls" to Group.OFFICE, "xlsx" to Group.OFFICE,
        "ppt" to Group.OFFICE, "pptx" to Group.OFFICE, "docm" to Group.OFFICE, "xlsm" to Group.OFFICE,
        "zip" to Group.ARCHIVE, "rar" to Group.ARCHIVE, "7z" to Group.ARCHIVE,
        "txt" to Group.TEXT, "csv" to Group.TEXT, "json" to Group.TEXT, "log" to Group.TEXT,
    )

    /** Names like "wedding card.pdf.apk" or "photo.jpg      .apk": made to look like something else. */
    fun hasDoubleExtension(name: String?): Boolean {
        val n = name?.lowercase()?.trim() ?: return false
        val parts = n.split('.')
        if (parts.size < 3) return false
        val last = parts.last().trim()
        val before = parts[parts.size - 2].trim()
        return byExt[last] == Group.APP && byExt[before] != null && byExt[before] != Group.APP
    }

    fun sniff(head: ByteArray, name: String?, mime: String?): Verdict {
        val kind = kindOf(head)
        val claimed = claimedGroup(name, mime)
        val reasons = mutableListOf<String>()
        var level = Level.OK
        if (kind.group == Group.APP) {
            level = Level.DANGER
            reasons += if (claimed != null && claimed != Group.APP) {
                "It says it is a ${groupWord(claimed)}, but it is really a program (${kind.title}). This is a common trick: " +
                    "opening it would install spy or banking malware."
            } else {
                "It is a program (${kind.title}). Apps sent in chats are the most common way phones get spy and banking malware."
            }
        } else if (hasDoubleExtension(name)) {
            level = Level.DANGER
            reasons += "Its name hides an app behind a document name (\"$name\")."
        } else if (claimed != null && kind != Kind.UNKNOWN && kind.group != claimed &&
            !(claimed == Group.TEXT && kind.group == Group.WEB)
        ) {
            level = Level.CAUTION
            reasons += "It says it is a ${groupWord(claimed)}, but it is really a ${kind.title}."
        }
        when (kind.group) {
            Group.WEB -> {
                if (level == Level.OK) level = Level.CAUTION
                reasons += "Web pages and SVG pictures can run scripts and show fake login forms. We show only the text."
            }
            Group.OFFICE -> {
                if (level == Level.OK) level = Level.CAUTION
                reasons += if (kind == Kind.OLD_OFFICE) {
                    "Old Office files can hold macros (small programs). Ask the sender for a PDF instead."
                } else {
                    "We can't show Office files safely yet. Ask the sender for a PDF, or open it in the vault."
                }
            }
            Group.ARCHIVE -> {
                if (level == Level.OK) level = Level.CAUTION
                reasons += "Archives can hide apps inside. Open it in the vault only if you expected it."
            }
            else -> Unit
        }
        return Verdict(kind, level, reasons)
    }

    private fun groupWord(g: Group) = when (g) {
        Group.IMAGE -> "picture"; Group.PDF -> "PDF"; Group.VIDEO -> "video"; Group.AUDIO -> "sound file"
        Group.APP -> "app"; Group.WEB -> "web page"; Group.OFFICE -> "Office document"; Group.ARCHIVE -> "archive"
        Group.TEXT -> "text file"; Group.OTHER -> "file"
    }
}
