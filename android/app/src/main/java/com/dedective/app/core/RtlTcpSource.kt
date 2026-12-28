package com.dedective.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Standard osmocom rtl_tcp client for Android.
 *
 * Works with the Android "RTL2832U Driver" app (loopback 127.0.0.1:1234) or any
 * LAN rtl_tcp server. Supports RTL2832U dongles with Elonics E4000 tuner
 * (~52-2200 MHz, covering DECT EU 1880-1900 MHz and DECT US 1920-1930 MHz).
 *
 * Sample rate: 2,304,000 Hz (2x DECT symbol rate). For narrowband demodulation,
 * [cu8ToCs8Upsample2x] converts 2.304 MSPS unsigned 8-bit I/Q (.cu8) to
 * 4.608 MSPS signed 8-bit I/Q (.cs8) expected by [DectPacketReceiver].
 */
class RtlTcpSource {
    @Volatile
    private var socket: Socket? = null
    @Volatile
    private var output: OutputStream? = null
    private val streaming = AtomicBoolean(false)

    @Volatile
    var lastError: String? = null
        private set

    @Volatile
    var tunerType: Int = 0
        private set

    @Volatile
    var tunerGainCount: Int = 0
        private set

    val tunerName: String
        get() = when (tunerType) {
            1 -> "Elonics E4000"
            2 -> "Fitipower FC0012"
            3 -> "Fitipower FC0013"
            4 -> "FCI FC2580"
            5 -> "Rafael Micro R820T"
            6 -> "Rafael Micro R828D"
            else -> "Unknown ($tunerType)"
        }

    val isE4000: Boolean
        get() = tunerType == 1

    val tunerWarning: String?
        get() = when (tunerType) {
            1, 0 -> null
            else -> "Detected $tunerName tuner (may not tune 1.88-1.93 GHz DECT; E4000 recommended)."
        }

    suspend fun connect(host: String, port: Int): Boolean = withContext(Dispatchers.IO) {
        close()
        lastError = null
        try {
            val sock = Socket()
            sock.tcpNoDelay = true
            sock.soTimeout = READ_TIMEOUT_MS
            sock.connect(InetSocketAddress(host.trim(), port), CONNECT_TIMEOUT_MS)

            val dis = DataInputStream(sock.getInputStream())
            val header = ByteArray(12)
            dis.readFully(header)
            if (header[0] != 'R'.code.toByte() ||
                header[1] != 'T'.code.toByte() ||
                header[2] != 'L'.code.toByte() ||
                header[3] != '0'.code.toByte()
            ) {
                sock.close()
                lastError = "Invalid rtl_tcp header from $host:$port (expected RTL0)"
                return@withContext false
            }
            tunerType = ((header[4].toInt() and 0xFF) shl 24) or
                ((header[5].toInt() and 0xFF) shl 16) or
                ((header[6].toInt() and 0xFF) shl 8) or
                (header[7].toInt() and 0xFF)
            tunerGainCount = ((header[8].toInt() and 0xFF) shl 24) or
                ((header[9].toInt() and 0xFF) shl 16) or
                ((header[10].toInt() and 0xFF) shl 8) or
                (header[11].toInt() and 0xFF)

            socket = sock
            output = sock.getOutputStream()
            true
        } catch (t: Throwable) {
            lastError = "rtl_tcp connect failed ($host:$port): ${t.message ?: t.javaClass.simpleName}. Start the Android RTL2832U Driver app first."
            close()
            false
        }
    }

    @Synchronized
    private fun sendCommand(cmd: Int, param: Int): Boolean {
        val out = output ?: return false
        return try {
            val pkt = byteArrayOf(
                (cmd and 0xFF).toByte(),
                ((param ushr 24) and 0xFF).toByte(),
                ((param ushr 16) and 0xFF).toByte(),
                ((param ushr 8) and 0xFF).toByte(),
                (param and 0xFF).toByte()
            )
            out.write(pkt)
            out.flush()
            true
        } catch (t: Throwable) {
            lastError = "rtl_tcp command 0x${cmd.toString(16)} failed: ${t.message}"
            false
        }
    }

    fun setFrequency(freqHz: Long): Boolean = sendCommand(CMD_SET_FREQ, freqHz.toInt())

    fun setSampleRate(sampleRateHz: Long): Boolean = sendCommand(CMD_SET_SAMPLE_RATE, sampleRateHz.toInt())

    fun setGainMode(manual: Boolean): Boolean = sendCommand(CMD_SET_GAIN_MODE, if (manual) 1 else 0)

    fun setGainTenthsDb(gainTenthsDb: Int): Boolean = sendCommand(CMD_SET_GAIN, gainTenthsDb.coerceIn(0, 496))

    fun setAgcMode(enabled: Boolean): Boolean = sendCommand(CMD_SET_AGC_MODE, if (enabled) 1 else 0)

    suspend fun streamReceiveLoop(
        bufferSizeBytes: Int = 32_768,
        onSamples: (ByteArray, Int) -> Unit
    ) = withContext(Dispatchers.IO) {
        val sock = socket ?: return@withContext
        val input = sock.getInputStream()
        streaming.set(true)
        val buf = ByteArray(bufferSizeBytes)
        try {
            while (streaming.get()) {
                val n = input.read(buf, 0, buf.size)
                if (n > 0) {
                    onSamples(buf, n)
                } else if (n < 0) {
                    lastError = "rtl_tcp server closed connection"
                    break
                }
            }
        } catch (t: Throwable) {
            if (streaming.get()) {
                lastError = "rtl_tcp stream error: ${t.message ?: t.javaClass.simpleName}"
            }
        } finally {
            streaming.set(false)
        }
    }

    fun stop() {
        streaming.set(false)
        runCatching { socket?.close() }
    }

    fun close() {
        streaming.set(false)
        runCatching { output?.close() }
        runCatching { socket?.close() }
        output = null
        socket = null
    }

    companion object {
        const val RTL_DECT_SAMPLE_RATE: Long = 2_304_000L // 2x DECT_SYMBOL_RATE (1,152,000 Hz)
        private const val CONNECT_TIMEOUT_MS = 3_000
        private const val READ_TIMEOUT_MS = 2_000

        private const val CMD_SET_FREQ = 0x01
        private const val CMD_SET_SAMPLE_RATE = 0x02
        private const val CMD_SET_GAIN_MODE = 0x03
        private const val CMD_SET_GAIN = 0x04
        private const val CMD_SET_AGC_MODE = 0x08

        /**
         * Converts unsigned 8-bit I/Q (.cu8) at 2.304 MSPS to signed 8-bit I/Q (.cs8)
         * at 4.608 MSPS using 2x linear interpolation.
         * Returns the number of bytes written to [outCs8] (= evenBytes * 2).
         */
        fun cu8ToCs8Upsample2x(
            cu8: ByteArray,
            length: Int,
            outCs8: ByteArray
        ): Int {
            val pairs = length / 2
            if (pairs <= 0) return 0
            var outPos = 0
            for (k in 0 until pairs) {
                val i0 = (cu8[k * 2].toInt() and 0xFF) - 128
                val q0 = (cu8[k * 2 + 1].toInt() and 0xFF) - 128
                val nextK = if (k + 1 < pairs) k + 1 else k
                val i1 = (cu8[nextK * 2].toInt() and 0xFF) - 128
                val q1 = (cu8[nextK * 2 + 1].toInt() and 0xFF) - 128
                val iMid = (i0 + i1) shr 1
                val qMid = (q0 + q1) shr 1

                outCs8[outPos++] = i0.toByte()
                outCs8[outPos++] = q0.toByte()
                outCs8[outPos++] = iMid.toByte()
                outCs8[outPos++] = qMid.toByte()
            }
            return outPos
        }

        /** Computes DC-removed (AC) mean RF power in dBFS from a .cu8 buffer. */
        fun measureCu8PowerDb(cu8: ByteArray, length: Int): Float {
            val pairs = length / 2
            if (pairs <= 0) return -120f
            var sumI = 0.0
            var sumQ = 0.0
            for (k in 0 until pairs) {
                sumI += ((cu8[k * 2].toInt() and 0xFF) - 127.5) / 127.5
                sumQ += ((cu8[k * 2 + 1].toInt() and 0xFF) - 127.5) / 127.5
            }
            val meanI = sumI / pairs
            val meanQ = sumQ / pairs
            var sumSq = 0.0
            for (k in 0 until pairs) {
                val di = ((cu8[k * 2].toInt() and 0xFF) - 127.5) / 127.5 - meanI
                val dq = ((cu8[k * 2 + 1].toInt() and 0xFF) - 127.5) / 127.5 - meanQ
                sumSq += di * di + dq * dq
            }
            val meanPower = (sumSq / pairs).coerceAtLeast(1e-12)
            return (10.0 * kotlin.math.log10(meanPower)).toFloat()
        }
    }
}
