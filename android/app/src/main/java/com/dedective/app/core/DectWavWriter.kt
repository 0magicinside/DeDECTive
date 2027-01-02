package com.dedective.app.core

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Standard RIFF/WAV writer for decoded 8 kHz, 16-bit mono DECT PCM voice.
 * Patches RIFF and data chunk sizes cleanly on close() so any media player can open it.
 */
class DectWavWriter(val file: File, private val sampleRateHz: Int = 8_000) : AutoCloseable {
    private val raf: RandomAccessFile
    private var dataBytesWritten: Long = 0L
    var framesWritten: Long = 0L
        private set
    private var closed = false

    init {
        file.parentFile?.mkdirs()
        raf = RandomAccessFile(file, "rw")
        raf.setLength(0L)
        raf.write(buildHeader(0L))
    }

    @Synchronized
    fun writePcm(samples: ShortArray) {
        if (closed || samples.isEmpty()) return
        val bb = ByteBuffer.allocate(samples.size * 2).order(ByteOrder.LITTLE_ENDIAN)
        for (s in samples) {
            bb.putShort(s)
        }
        val bytes = bb.array()
        raf.write(bytes)
        dataBytesWritten += bytes.size.toLong()
        framesWritten++
    }

    @Synchronized
    fun flushHeader() {
        if (closed) return
        runCatching {
            val pos = raf.filePointer
            raf.seek(0L)
            raf.write(buildHeader(dataBytesWritten))
            raf.seek(pos)
        }
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        runCatching {
            raf.seek(0L)
            raf.write(buildHeader(dataBytesWritten))
        }
        runCatching { raf.close() }
    }

    private fun buildHeader(dataLen: Long): ByteArray {
        val safeDataLen = dataLen.coerceAtMost(0x7FFFFFFFL).toInt()
        val riffChunkSize = 36 + safeDataLen
        val byteRate = sampleRateHz * 2 // 16-bit mono
        val hdr = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN)
        hdr.put("RIFF".toByteArray(Charsets.US_ASCII))
        hdr.putInt(riffChunkSize)
        hdr.put("WAVE".toByteArray(Charsets.US_ASCII))
        hdr.put("fmt ".toByteArray(Charsets.US_ASCII))
        hdr.putInt(16)             // PCM subchunk size
        hdr.putShort(1)            // PCM format
        hdr.putShort(1)            // Mono
        hdr.putInt(sampleRateHz)   // Sample rate
        hdr.putInt(byteRate)       // Byte rate
        hdr.putShort(2)            // Block align
        hdr.putShort(16)           // Bits per sample
        hdr.put("data".toByteArray(Charsets.US_ASCII))
        hdr.putInt(safeDataLen)
        return hdr.array()
    }
}
