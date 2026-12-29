package com.dedective.app.core

import android.content.Context
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Integrated Android USB-OTG driver for RTL2832U dongles (including Elonics E4000)
 * backed by official libusb v1.0.27 + osmocom/rtl-sdr v2.0.2 compiled into
 * `libdedective_native.so`. No external driver app or rtl_tcp required.
 */
class RtlSdrUsbSource(private val context: Context) {
    private val ioLock = Any()

    @Volatile
    private var connection: UsbDeviceConnection? = null
    @Volatile
    private var nativeHandle: Long = 0L
    private val streaming = AtomicBoolean(false)

    @Volatile
    var lastError: String? = null
        private set

    @Volatile
    var tunerType: Int = 0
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

    val tunerWarning: String?
        get() = when (tunerType) {
            1, 0 -> null
            else -> "Detected $tunerName tuner (may not tune 1.88-1.93 GHz DECT; E4000 recommended)."
        }

    fun openFirstRtlSdr(): Boolean {
        close()
        lastError = null
        if (!NativeCryptoAttack.isLoaded || !nativeIsSupported()) {
            lastError = "Native RTL-SDR USB driver not loaded."
            return false
        }
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        if (manager == null) {
            lastError = "Android UsbManager unavailable."
            return false
        }
        val dev = manager.deviceList?.values?.firstOrNull { d ->
            d.vendorId == 0x0BDA && (d.productId == 0x2838 || d.productId == 0x2832)
        }
        if (dev == null) {
            lastError = "No RTL2832U USB dongle found."
            return false
        }
        if (!manager.hasPermission(dev)) {
            lastError = "USB permission required for RTL2832U — tap Request Permission in Settings."
            return false
        }
        val conn = manager.openDevice(dev)
        if (conn == null) {
            lastError = "UsbManager.openDevice() failed for RTL2832U."
            return false
        }
        val fd = conn.fileDescriptor
        if (fd < 0) {
            conn.close()
            lastError = "Invalid USB file descriptor for RTL2832U."
            return false
        }
        synchronized(ioLock) {
            val handle = nativeOpenFd(fd)
            if (handle == 0L) {
                conn.close()
                lastError = "librtlsdr failed to initialize RTL2832U (fd=$fd)."
                return false
            }
            connection = conn
            nativeHandle = handle
            tunerType = nativeGetTunerType(handle)
        }
        return true
    }

    fun setSampleRate(sampleRateHz: Long): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        nativeSetSampleRate(h, sampleRateHz.toInt()) == 0
    }

    fun setFrequency(freqHz: Long): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        val ok = nativeSetFrequency(h, freqHz.toInt()) == 0
        if (ok) {
            nativeResetBuffer(h)
        }
        ok
    }

    fun setGainMode(manual: Boolean): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        nativeSetGainMode(h, manual) == 0
    }

    fun setGainTenthsDb(gainTenthsDb: Int): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        nativeSetGain(h, gainTenthsDb.coerceIn(0, 496)) == 0
    }

    fun setFreqCorrection(ppm: Int): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        nativeSetFreqCorrection(h, ppm.coerceIn(-200, 200)) == 0
    }

    fun setTunerBandwidth(bwHz: Long): Boolean = synchronized(ioLock) {
        val h = nativeHandle
        if (h == 0L) return false
        nativeSetTunerBandwidth(h, bwHz.toInt()) == 0
    }

    suspend fun streamReceiveLoop(
        bufferSizeBytes: Int = 32_768,
        onSamples: (ByteArray, Int) -> Unit
    ) = withContext(Dispatchers.IO) {
        val h = synchronized(ioLock) {
            val cur = nativeHandle
            if (cur != 0L) nativeResetBuffer(cur)
            cur
        }
        if (h == 0L) return@withContext
        streaming.set(true)
        val buf = ByteArray(bufferSizeBytes)
        var consecutiveErrors = 0
        try {
            while (streaming.get()) {
                val n = synchronized(ioLock) {
                    if (!streaming.get() || nativeHandle != h) {
                        return@synchronized Int.MIN_VALUE
                    }
                    nativeReadSync(h, buf, buf.size)
                }
                if (n == Int.MIN_VALUE) break
                if (n > 0) {
                    consecutiveErrors = 0
                    onSamples(buf, n)
                } else {
                    consecutiveErrors++
                    synchronized(ioLock) {
                        if (streaming.get() && nativeHandle == h) {
                            nativeResetBuffer(h)
                        }
                    }
                    if (n == -4 || consecutiveErrors >= 20) { // -4 = LIBUSB_ERROR_NO_DEVICE
                        lastError = "RTL2832U USB read failed ($n)"
                        break
                    }
                }
            }
        } finally {
            streaming.set(false)
        }
    }

    fun stop() {
        streaming.set(false)
    }

    fun close() {
        streaming.set(false)
        synchronized(ioLock) {
            val h = nativeHandle
            nativeHandle = 0L
            if (h != 0L) {
                runCatching { nativeClose(h) }
            }
            val conn = connection
            connection = null
            if (conn != null) {
                runCatching { conn.close() }
            }
        }
    }

    companion object {
        const val DECT_TUNER_BW_HZ: Long = 1_800_000L

        @JvmStatic external fun nativeIsSupported(): Boolean
        @JvmStatic external fun nativeOpenFd(fd: Int): Long
        @JvmStatic external fun nativeGetTunerType(handle: Long): Int
        @JvmStatic external fun nativeSetSampleRate(handle: Long, rateHz: Int): Int
        @JvmStatic external fun nativeSetFrequency(handle: Long, freqHz: Int): Int
        @JvmStatic external fun nativeSetGainMode(handle: Long, manual: Boolean): Int
        @JvmStatic external fun nativeSetGain(handle: Long, gainTenthsDb: Int): Int
        @JvmStatic external fun nativeSetFreqCorrection(handle: Long, ppm: Int): Int
        @JvmStatic external fun nativeSetTunerBandwidth(handle: Long, bwHz: Int): Int
        @JvmStatic external fun nativeResetBuffer(handle: Long): Int
        @JvmStatic external fun nativeReadSync(handle: Long, buf: ByteArray, len: Int): Int
        @JvmStatic external fun nativeClose(handle: Long)
    }
}
