package com.securevault.app.safe

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The only thing the sealed viewer hands back: a 12-byte header ("SVPX", width, height) and then
 * width * height * 4 bytes of pixels (Android's ARGB_8888 memory layout). Nothing in it is parsed
 * except two numbers, so a harmful file can't reach the app through it.
 */
object SafePixels {
    const val HEADER = 12
    const val MAX_SIDE = 4096
    private val MAGIC = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'P'.code.toByte(), 'X'.code.toByte())

    fun header(width: Int, height: Int): ByteArray =
        ByteBuffer.allocate(HEADER).order(ByteOrder.BIG_ENDIAN).put(MAGIC).putInt(width).putInt(height).array()

    /** Width and height, or null if the header is wrong or doesn't match the data length. */
    fun parse(header: ByteArray, totalLength: Long): Pair<Int, Int>? {
        if (header.size < HEADER) return null
        for (i in 0 until 4) if (header[i] != MAGIC[i]) return null
        val b = ByteBuffer.wrap(header, 4, 8).order(ByteOrder.BIG_ENDIAN)
        val w = b.int
        val h = b.int
        if (w !in 1..MAX_SIDE || h !in 1..MAX_SIDE) return null
        if (totalLength != HEADER + w.toLong() * h * 4) return null
        return w to h
    }

    /** The size to draw at: no side over [maxSide], never upscaled. */
    fun fit(width: Int, height: Int, maxSide: Int): Pair<Int, Int> {
        val big = maxOf(width, height)
        if (big <= maxSide) return width to height
        val s = maxSide.toDouble() / big
        return maxOf(1, (width * s).toInt()) to maxOf(1, (height * s).toInt())
    }
}
