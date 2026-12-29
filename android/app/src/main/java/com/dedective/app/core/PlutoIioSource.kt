package com.dedective.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Analog Devices PlutoSDR client speaking the standard libiio network protocol (iiod)
 * over TCP port 30431 (default 192.168.2.1:30431 via USB RNDIS/NCM or LAN/Wi-Fi).
 *
 * Uses `ad9361-phy` for LO frequency, sample rate, RF bandwidth, and hardware gain,
 * and `cf-ad9361-lpc` (channels voltage0 + voltage1, mask 0x03) for 16-bit signed
 * little-endian interleaved I/Q streaming.
 */
class PlutoIioSource {
    @Volatile
    private var socket: Socket? = null
    @Volatile
    private var input: BufferedInputStream? = null
    @Volatile
    private var output: OutputStream? = null
    private val streaming = AtomicBoolean(false)

    @Volatile
    var lastError: String? = null
        private set

    suspend fun connect(host: String, port: Int = DEFAULT_PORT): Boolean = withContext(Dispatchers.IO) {
        close()
        lastError = null
        try {
            val sock = Socket()
            sock.tcpNoDelay = true
            sock.soTimeout = IO_TIMEOUT_MS
            sock.connect(InetSocketAddress(host.trim(), port), CONNECT_TIMEOUT_MS)

            val bis = BufferedInputStream(sock.getInputStream(), 65_536)
            val out = sock.getOutputStream()
            socket = sock
            input = bis
            output = out

            // Verify PlutoSDR IIO context via PRINT
            val xml = sendPrintCommand()
            if (xml == null || !xml.contains(PHY_DEVICE) || !xml.contains(RX_DEVICE)) {
                lastError = "Connected to $host:$port, but PlutoSDR IIO devices ($PHY_DEVICE / $RX_DEVICE) were not found."
                close()
                return@withContext false
            }
            true
        } catch (t: Throwable) {
            lastError = "PlutoSDR iiod connect failed ($host:$port): ${t.message ?: t.javaClass.simpleName}. Connect PlutoSDR via USB RNDIS or Wi-Fi."
            close()
            false
        }
    }

    private fun readLineAscii(bis: BufferedInputStream): String? {
        val baos = ByteArrayOutputStream(64)
        while (true) {
            val b = bis.read()
            if (b == -1) {
                return if (baos.size() == 0) null else baos.toString("US-ASCII")
            }
            if (b == '\n'.code) break
            if (b != '\r'.code) baos.write(b)
        }
        return baos.toString("US-ASCII")
    }

    private fun readFully(bis: BufferedInputStream, dst: ByteArray, offset: Int, len: Int): Boolean {
        var read = 0
        while (read < len) {
            val n = bis.read(dst, offset + read, len - read)
            if (n < 0) return false
            read += n
        }
        return true
    }

    @Synchronized
    private fun sendPrintCommand(): String? {
        val out = output ?: return null
        val bis = input ?: return null
        return try {
            out.write("PRINT\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            val lenLine = readLineAscii(bis) ?: return null
            val len = lenLine.trim().toIntOrNull() ?: return null
            if (len <= 0 || len > 2_000_000) return null
            val data = ByteArray(len)
            if (!readFully(bis, data, 0, len)) return null
            // Consume optional trailing newline after XML payload
            bis.mark(1)
            val next = bis.read()
            if (next != '\n'.code && next != -1) bis.reset()
            String(data, Charsets.UTF_8)
        } catch (t: Throwable) {
            lastError = "PlutoSDR PRINT failed: ${t.message}"
            null
        }
    }

    @Synchronized
    private fun writeChannelAttr(device: String, isOutput: Boolean, channel: String, attr: String, value: String): Boolean {
        val out = output ?: return false
        val bis = input ?: return false
        return try {
            val dir = if (isOutput) "OUTPUT" else "INPUT"
            val valBytes = value.toByteArray(Charsets.US_ASCII)
            val cmd = "WRITE $device $dir $channel $attr ${valBytes.size}\n$value\n"
            out.write(cmd.toByteArray(Charsets.US_ASCII))
            out.flush()
            val rcLine = readLineAscii(bis) ?: return false
            val rc = rcLine.trim().toIntOrNull() ?: -1
            if (rc < 0) {
                lastError = "PlutoSDR WRITE $channel.$attr=$value failed ($rc)"
                false
            } else {
                true
            }
        } catch (t: Throwable) {
            lastError = "PlutoSDR WRITE $channel.$attr failed: ${t.message}"
            false
        }
    }

    fun setFrequency(freqHz: Long): Boolean =
        writeChannelAttr(PHY_DEVICE, true, "altvoltage0", "frequency", freqHz.toString())

    fun setSampleRate(sampleRateHz: Long): Boolean {
        val okRate = writeChannelAttr(PHY_DEVICE, false, "voltage0", "sampling_frequency", sampleRateHz.toString())
        val rfBw = minOf(sampleRateHz, NARROWBAND_RF_BW)
        writeChannelAttr(PHY_DEVICE, false, "voltage0", "rf_bandwidth", rfBw.toString())
        return okRate
    }

    fun setManualGain(gainDb: Int): Boolean {
        val clamped = gainDb.coerceIn(0, 71)
        writeChannelAttr(PHY_DEVICE, false, "voltage0", "gain_control_mode", "manual")
        return writeChannelAttr(PHY_DEVICE, false, "voltage0", "hardwaregain", clamped.toString())
    }

    @Synchronized
    private fun openBuffer(sampleCount: Int): Boolean {
        val out = output ?: return false
        val bis = input ?: return false
        return try {
            // Mask 00000003 enables voltage0 (I) + voltage1 (Q)
            out.write("OPEN $RX_DEVICE $sampleCount 00000003\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            val rcLine = readLineAscii(bis) ?: return false
            val rc = rcLine.trim().toIntOrNull() ?: -1
            if (rc < 0) {
                lastError = "PlutoSDR OPEN buffer failed ($rc)"
                false
            } else {
                true
            }
        } catch (t: Throwable) {
            lastError = "PlutoSDR OPEN failed: ${t.message}"
            false
        }
    }

    @Synchronized
    private fun closeBuffer() {
        val out = output ?: return
        val bis = input ?: return
        runCatching {
            out.write("CLOSE $RX_DEVICE\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            readLineAscii(bis)
        }
    }

    /**
     * Streams signed 8-bit interleaved I/Q (.cs8) converted from PlutoSDR's
     * 12-bit-in-16-bit signed little-endian I/Q samples.
     */
    suspend fun streamReceiveLoop(
        bufferSamples: Int = DEFAULT_BUFFER_SAMPLES,
        onSamples: (ByteArray, Int) -> Unit
    ) = withContext(Dispatchers.IO) {
        val out = output ?: return@withContext
        val bis = input ?: return@withContext
        if (!openBuffer(bufferSamples)) return@withContext

        val reqBytes = bufferSamples * 4 // 2 channels x 2 bytes (int16)
        val rawBuf = ByteArray(reqBytes)
        val cs8Buf = ByteArray(bufferSamples * 2)
        val readCmd = "READBUF $RX_DEVICE $reqBytes\n".toByteArray(Charsets.US_ASCII)

        streaming.set(true)
        try {
            while (streaming.get()) {
                val actualBytes: Int
                synchronized(this@PlutoIioSource) {
                    if (!streaming.get()) return@withContext
                    out.write(readCmd)
                    out.flush()
                    val lenLine = readLineAscii(bis) ?: throw IllegalStateException("iiod EOF")
                    actualBytes = lenLine.trim().toIntOrNull() ?: -1
                    if (actualBytes < 0) {
                        throw IllegalStateException("iiod READBUF error $actualBytes")
                    }
                    // iiod sends a hex mask line when actualBytes > 0
                    if (actualBytes > 0) {
                        readLineAscii(bis) ?: throw IllegalStateException("iiod missing mask")
                        val toRead = minOf(actualBytes, rawBuf.size)
                        if (!readFully(bis, rawBuf, 0, toRead)) {
                            throw IllegalStateException("iiod truncated payload")
                        }
                        var rem = actualBytes - toRead
                        while (rem > 0) {
                            val skipped = bis.skip(rem.toLong()).toInt()
                            if (skipped <= 0) break
                            rem -= skipped
                        }
                    }
                }
                if (actualBytes > 0) {
                    val samplesRead = minOf(actualBytes, rawBuf.size) / 4
                    val cs8Len = int16LeToCs8(rawBuf, samplesRead, cs8Buf)
                    if (cs8Len > 0) {
                        onSamples(cs8Buf, cs8Len)
                    }
                }
            }
        } catch (t: Throwable) {
            if (streaming.get()) {
                lastError = "PlutoSDR stream error: ${t.message ?: t.javaClass.simpleName}"
            }
        } finally {
            streaming.set(false)
            closeBuffer()
        }
    }

    fun stop() {
        streaming.set(false)
        runCatching { socket?.close() }
    }

    fun close() {
        streaming.set(false)
        runCatching { output?.close() }
        runCatching { input?.close() }
        runCatching { socket?.close() }
        output = null
        input = null
        socket = null
    }

    companion object {
        const val DEFAULT_HOST = "192.168.2.1"
        const val DEFAULT_PORT = 30431
        const val DEFAULT_BUFFER_SAMPLES = 16_384
        private const val CONNECT_TIMEOUT_MS = 3_000
        private const val IO_TIMEOUT_MS = 3_000
        private const val PHY_DEVICE = "ad9361-phy"
        private const val RX_DEVICE = "cf-ad9361-lpc"
        private const val NARROWBAND_RF_BW = 1_800_000L

        /** Converts 12-bit-in-16-bit signed LE I/Q to signed 8-bit I/Q (.cs8). */
        fun int16LeToCs8(raw: ByteArray, complexSamples: Int, outCs8: ByteArray): Int {
            var outPos = 0
            for (k in 0 until complexSamples) {
                val base = k * 4
                val i16 = (raw[base].toInt() and 0xFF) or (raw[base + 1].toInt() shl 8)
                val q16 = (raw[base + 2].toInt() and 0xFF) or (raw[base + 3].toInt() shl 8)
                outCs8[outPos++] = (i16 shr 4).coerceIn(-128, 127).toByte()
                outCs8[outPos++] = (q16 shr 4).coerceIn(-128, 127).toByte()
            }
            return outPos
        }

        /** Computes DC-removed (AC) mean RF power in dBFS from a .cs8 buffer. */
        fun measureCs8PowerDb(cs8: ByteArray, length: Int): Float {
            val pairs = length / 2
            if (pairs <= 0) return -120f
            var sumI = 0.0
            var sumQ = 0.0
            for (k in 0 until pairs) {
                sumI += cs8[k * 2].toDouble() / 128.0
                sumQ += cs8[k * 2 + 1].toDouble() / 128.0
            }
            val meanI = sumI / pairs
            val meanQ = sumQ / pairs
            var sumSq = 0.0
            for (k in 0 until pairs) {
                val di = cs8[k * 2].toDouble() / 128.0 - meanI
                val dq = cs8[k * 2 + 1].toDouble() / 128.0 - meanQ
                sumSq += di * di + dq * dq
            }
            val meanPower = (sumSq / pairs).coerceAtLeast(1e-12)
            // Offset time-domain dBFS (+45 dB) to align with WidebandDsp UI range (-13..+40 dB)
            return (10.0 * kotlin.math.log10(meanPower) + 45.0).toFloat()
        }
    }
}
