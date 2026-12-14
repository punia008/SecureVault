package com.securevault.app.safe

import com.securevault.app.safe.FileSniffer.Group
import com.securevault.app.safe.FileSniffer.Kind
import com.securevault.app.safe.FileSniffer.Level
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FileSnifferTest {
    private fun bytes(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }
    private fun ascii(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    private fun zip(vararg names: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(out).use { z ->
            for (n in names) {
                z.putNextEntry(java.util.zip.ZipEntry(n))
                z.write(ByteArray(10))
                z.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test fun picturesAndDocuments() {
        assertEquals(Kind.JPEG, FileSniffer.kindOf(bytes(0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10)))
        assertEquals(Kind.PNG, FileSniffer.kindOf(bytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)))
        assertEquals(Kind.GIF, FileSniffer.kindOf(ascii("GIF89a....")))
        assertEquals(Kind.WEBP, FileSniffer.kindOf(ascii("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ")))
        assertEquals(Kind.HEIC, FileSniffer.kindOf(ascii("\u0000\u0000\u0000\u0018ftypheic")))
        assertEquals(Kind.MP4, FileSniffer.kindOf(ascii("\u0000\u0000\u0000\u0018ftypisom")))
        assertEquals(Kind.PDF, FileSniffer.kindOf(ascii("%PDF-1.7\n")))
        assertEquals(Kind.MKV, FileSniffer.kindOf(bytes(0x1A, 0x45, 0xDF, 0xA3, 1)))
        assertEquals(Kind.MP3, FileSniffer.kindOf(ascii("ID3\u0004")))
        assertEquals(Kind.OGG, FileSniffer.kindOf(ascii("OggS")))
    }

    @Test fun pdfAfterJunkIsStillPdf() {
        // PDF readers accept a PDF with junk in front of it; we must call it a PDF too.
        assertEquals(Kind.PDF, FileSniffer.kindOf(ascii("x".repeat(300) + "%PDF-1.4")))
    }

    @Test fun programs() {
        assertEquals(Kind.APK, FileSniffer.kindOf(zip("AndroidManifest.xml", "classes.dex")))
        assertEquals(Kind.DEX, FileSniffer.kindOf(ascii("dex\n035\u0000")))
        assertEquals(Kind.ELF, FileSniffer.kindOf(bytes(0x7F, 0x45, 0x4C, 0x46, 2)))
        assertEquals(Kind.EXE, FileSniffer.kindOf(ascii("MZ\u0090\u0000")))
        assertEquals(Kind.SCRIPT, FileSniffer.kindOf(ascii("#!/system/bin/sh\n")))
    }

    @Test fun officeAndArchives() {
        assertEquals(Kind.WORD, FileSniffer.kindOf(zip("[Content_Types].xml", "word/document.xml")))
        assertEquals(Kind.EXCEL, FileSniffer.kindOf(zip("[Content_Types].xml", "xl/workbook.xml")))
        assertEquals(Kind.ZIP, FileSniffer.kindOf(zip("a.txt")))
        assertEquals(Kind.OLD_OFFICE, FileSniffer.kindOf(bytes(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)))
        assertEquals(Kind.RAR, FileSniffer.kindOf(ascii("Rar!\u001A\u0007")))
    }

    @Test fun textWebAndUnknown() {
        assertEquals(Kind.TEXT, FileSniffer.kindOf(ascii("Hello, here is the list\nitem 1\n")))
        assertEquals(Kind.HTML, FileSniffer.kindOf(ascii("<!DOCTYPE html><html><body>")))
        assertEquals(Kind.HTML, FileSniffer.kindOf(ascii("Dear user <form action=x>")))
        assertEquals(Kind.SVG, FileSniffer.kindOf(ascii("<?xml version=\"1.0\"?>\n<svg xmlns=")))
        assertEquals(Kind.UNKNOWN, FileSniffer.kindOf(bytes(1, 2, 0, 4, 5)))
        assertEquals(Kind.UNKNOWN, FileSniffer.kindOf(ByteArray(0)))
    }

    @Test fun apkDisguisedAsPdfIsDanger() {
        val v = FileSniffer.sniff(zip("AndroidManifest.xml", "classes.dex"), "Invoice.pdf", "application/pdf")
        assertEquals(Level.DANGER, v.level)
        assertTrue(v.reasons.first(), v.reasons.first().contains("says it is a PDF"))
    }

    @Test fun plainApkIsDanger() {
        val v = FileSniffer.sniff(zip("AndroidManifest.xml", "classes.dex"), "wedding card.apk", null)
        assertEquals(Level.DANGER, v.level)
    }

    @Test fun doubleExtension() {
        assertTrue(FileSniffer.hasDoubleExtension("wedding card.pdf.apk"))
        assertTrue(FileSniffer.hasDoubleExtension("photo.jpg .apk"))
        assertFalse(FileSniffer.hasDoubleExtension("app.apk"))
        assertFalse(FileSniffer.hasDoubleExtension("my.holiday.jpg"))
        // Even if the bytes look harmless, a name built to fool is dangerous.
        assertEquals(Level.DANGER, FileSniffer.sniff(ascii("hello"), "bill.pdf.apk", null).level)
    }

    @Test fun matchingFilesAreOk() {
        assertEquals(Level.OK, FileSniffer.sniff(bytes(0xFF, 0xD8, 0xFF, 0xE0), "IMG_1.jpg", "image/jpeg").level)
        assertEquals(Level.OK, FileSniffer.sniff(ascii("%PDF-1.7"), "bill.pdf", "application/pdf").level)
        assertEquals(Level.OK, FileSniffer.sniff(ascii("hello"), "notes.txt", "text/plain").level)
        // A PNG named .jpg is common and harmless.
        assertEquals(Level.OK, FileSniffer.sniff(bytes(0x89, 0x50, 0x4E, 0x47), "pic.jpg", null).level)
    }

    @Test fun mismatchIsCaution() {
        val v = FileSniffer.sniff(ascii("<html><script>"), "photo.jpg", "image/jpeg")
        assertEquals(Level.CAUTION, v.level)
        assertTrue(v.reasons.any { it.contains("really a Web page") })
    }

    @Test fun claimedGroups() {
        assertEquals(Group.PDF, FileSniffer.claimedGroup("A.PDF", null))
        assertEquals(Group.IMAGE, FileSniffer.claimedGroup(null, "image/png"))
        assertEquals(Group.WEB, FileSniffer.claimedGroup(null, "image/svg+xml"))
        assertEquals(null, FileSniffer.claimedGroup("noext", "application/octet-stream"))
    }
}
