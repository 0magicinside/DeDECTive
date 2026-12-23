package com.dedective.app.core

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure-Kotlin HackRF One USB OTG driver using Android UsbDeviceConnection
 * controlTransfer() and bulkTransfer() — no native libhackrf .so required.
 *
 * Implements standard Great Scott Gadgets HackRF USB vendor requests.
 */
class HackRfUsbSource(private val context: Context) {
    private var device: UsbDevice? = null
    private var connection: UsbDeviceConnection? = null
    private var usbInterface: UsbInterface? = null
    private var bulkInEndpoint: UsbEndpoint? = null
    private val streaming = AtomicBoolean(false)

    var lastError: String? = null
        private set
    var boardId: Int = -1
        private set
    var firmwareVersion: String = "unknown"
        private set

    fun isOpen(): Boolean = connection != null
    fun isStreaming(): Boolean = streaming.get()

    fun openFirstHackRf(): Boolean {
        close()
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        if (manager == null) {
            lastError = "Android UsbManager unavailable."
            return false
        }
        val target = manager.deviceList?.values?.firstOrNull { dev ->
            dev.vendorId == VID_HACKRF &&
                (dev.productId == PID_HACKRF_ONE || dev.productId == PID_HACKRF_JAWBREAKER || dev.productId == PID_RAD1O)
        }
        if (target == null) {
            lastError = "No HackRF USB device connected via OTG."
            return false
        }
        if (!manager.hasPermission(target)) {
            lastError = "USB permission required for ${target.productName ?: "HackRF"}. Grant permission in Settings."
            return false
        }

        val conn = manager.openDevice(target)
        if (conn == null) {
            lastError = "UsbManager.openDevice() failed for HackRF."
            return false
        }

        if (target.interfaceCount <= 0) {
            conn.close()
            lastError = "HackRF USB device reported no interfaces."
            return false
        }

        val iface = target.getInterface(0)
        if (!conn.claimInterface(iface, true)) {
            conn.close()
            lastError = "Failed to claim HackRF USB interface 0."
            return false
        }

        val inEp = (0 until iface.endpointCount)
            .map { iface.getEndpoint(it) }
            .firstOrNull {
                it.direction == UsbConstants.USB_DIR_IN &&
                    it.type == UsbConstants.USB_ENDPOINT_XFER_BULK
            }
        if (inEp == null) {
            conn.releaseInterface(iface)
            conn.close()
            lastError = "No BULK IN endpoint found on HackRF interface 0."
            return false
        }

        device = target
        connection = conn
        usbInterface = iface
        bulkInEndpoint = inEp

        boardId = readBoardId()
        firmwareVersion = readVersionString()
        lastError = null
        return true
    }

    fun setFrequency(freqHz: Long): Boolean {
        val conn = connection ?: return false
        val mhz = (freqHz / 1_000_000L).toInt()
        val remHz = (freqHz % 1_000_000L).toInt()
        val payload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(mhz)
            .putInt(remHz)
            .array()
        val rc = conn.controlTransfer(
            REQ_OUT,
            HACKRF_VENDOR_REQUEST_SET_FREQ,
            0,
            0,
            payload,
            payload.size,
            CONTROL_TIMEOUT_MS
        )
        if (rc < 0) lastError = "HackRF SET_FREQ($freqHz) failed ($rc)"
        return rc >= 0
    }

    fun setSampleRate(sampleRateHz: Long): Boolean {
        val conn = connection ?: return false
        val payload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(sampleRateHz.toInt())
            .putInt(1)
            .array()
        val rc = conn.controlTransfer(
            REQ_OUT,
            HACKRF_VENDOR_REQUEST_SAMPLE_RATE_SET,
            0,
            0,
            payload,
            payload.size,
            CONTROL_TIMEOUT_MS
        )
        if (rc < 0) {
            lastError = "HackRF SAMPLE_RATE_SET($sampleRateHz) failed ($rc)"
            return false
        }
        val bw = computeBasebandFilterBw((sampleRateHz * 0.75).toInt())
        return setBasebandFilterBandwidth(bw)
    }

    fun setBasebandFilterBandwidth(bwHz: Int): Boolean {
        val conn = connection ?: return false
        val value = bwHz and 0xFFFF
        val index = (bwHz ushr 16) and 0xFFFF
        val rc = conn.controlTransfer(
            REQ_OUT,
            HACKRF_VENDOR_REQUEST_SET_BASEBAND_FILTER_BANDWIDTH,
            value,
            index,
            null,
            0,
            CONTROL_TIMEOUT_MS
        )
        if (rc < 0) lastError = "HackRF SET_BB_BW($bwHz) failed ($rc)"
        return rc >= 0
    }

    fun setLnaGain(gainDb: Int): Boolean {
        val conn = connection ?: return false
        val stepped = gainDb.coerceIn(0, 40) and 0x38 // steps of 8 dB
        val reply = ByteArray(1)
        val rc = conn.controlTransfer(
            REQ_IN,
            HACKRF_VENDOR_REQUEST_SET_LNA_GAIN,
            0,
            stepped,
            reply,
            1,
            CONTROL_TIMEOUT_MS
        )
        return rc == 1 && reply[0].toInt() != 0
    }

    fun setVgaGain(gainDb: Int): Boolean {
        val conn = connection ?: return false
        val stepped = gainDb.coerceIn(0, 62) and 0x3E // steps of 2 dB
        val reply = ByteArray(1)
        val rc = conn.controlTransfer(
            REQ_IN,
            HACKRF_VENDOR_REQUEST_SET_VGA_GAIN,
            0,
            stepped,
            reply,
            1,
            CONTROL_TIMEOUT_MS
        )
        return rc == 1 && reply[0].toInt() != 0
    }

    fun setAmpEnable(enabled: Boolean): Boolean {
        val conn = connection ?: return false
        val rc = conn.controlTransfer(
            REQ_OUT,
            HACKRF_VENDOR_REQUEST_AMP_ENABLE,
            if (enabled) 1 else 0,
            0,
            null,
            0,
            CONTROL_TIMEOUT_MS
        )
        return rc >= 0
    }

    private fun setTransceiverMode(mode: Int): Boolean {
        val conn = connection ?: return false
        val rc = conn.controlTransfer(
            REQ_OUT,
            HACKRF_VENDOR_REQUEST_SET_TRANSCEIVER_MODE,
            mode,
            0,
            null,
            0,
            CONTROL_TIMEOUT_MS
        )
        if (rc < 0) lastError = "HackRF SET_TRANSCEIVER_MODE($mode) failed ($rc)"
        return rc >= 0
    }

    private fun readBoardId(): Int {
        val conn = connection ?: return -1
        val buf = ByteArray(1)
        val rc = conn.controlTransfer(REQ_IN, HACKRF_VENDOR_REQUEST_BOARD_ID_READ, 0, 0, buf, 1, CONTROL_TIMEOUT_MS)
        return if (rc == 1) buf[0].toInt() and 0xFF else -1
    }

    private fun readVersionString(): String {
        val conn = connection ?: return "unknown"
        val buf = ByteArray(128)
        val rc = conn.controlTransfer(REQ_IN, HACKRF_VENDOR_REQUEST_VERSION_STRING_READ, 0, 0, buf, buf.size, CONTROL_TIMEOUT_MS)
        return if (rc > 0) String(buf, 0, rc, Charsets.US_ASCII).trim() else "unknown"
    }

    /**
     * Enters RECEIVE mode and streams raw signed 8-bit interleaved I/Q (.cs8) buffers
     * until stop() is called or a fatal USB transfer error occurs.
     */
    suspend fun streamReceiveLoop(
        bufferSizeBytes: Int = 65_536,
        onSamples: (ByteArray, Int) -> Unit
    ) = withContext(Dispatchers.IO) {
        val conn = connection ?: return@withContext
        val ep = bulkInEndpoint ?: return@withContext
        if (!setTransceiverMode(TRANSCEIVER_MODE_RECEIVE)) return@withContext

        streaming.set(true)
        val buf = ByteArray(bufferSizeBytes)
        var consecutiveErrors = 0
        try {
            while (streaming.get()) {
                val n = conn.bulkTransfer(ep, buf, buf.size, BULK_TIMEOUT_MS)
                if (n > 0) {
                    consecutiveErrors = 0
                    onSamples(buf, n)
                } else {
                    consecutiveErrors++
                    if (consecutiveErrors > 10) {
                        lastError = "HackRF bulk USB transfer stopped (code $n)."
                        break
                    }
                }
            }
        } finally {
            streaming.set(false)
            runCatching { setTransceiverMode(TRANSCEIVER_MODE_OFF) }
        }
    }

    fun stop() {
        streaming.set(false)
    }

    fun close() {
        streaming.set(false)
        val conn = connection
        val iface = usbInterface
        if (conn != null) {
            runCatching { setTransceiverMode(TRANSCEIVER_MODE_OFF) }
            if (iface != null) {
                runCatching { conn.releaseInterface(iface) }
            }
            runCatching { conn.close() }
        }
        connection = null
        usbInterface = null
        bulkInEndpoint = null
        device = null
    }

    companion object {
        const val VID_HACKRF = 0x1D50
        const val PID_HACKRF_ONE = 0x6089
        const val PID_HACKRF_JAWBREAKER = 0x604B
        const val PID_RAD1O = 0xCC15

        private const val USB_RECIP_DEVICE = 0x00
        private const val REQ_OUT = 0x40 // USB_TYPE_VENDOR | USB_RECIP_DEVICE | USB_DIR_OUT
        private const val REQ_IN = 0xC0  // USB_TYPE_VENDOR | USB_RECIP_DEVICE | USB_DIR_IN

        private const val HACKRF_VENDOR_REQUEST_SET_TRANSCEIVER_MODE = 1
        private const val HACKRF_VENDOR_REQUEST_SAMPLE_RATE_SET = 6
        private const val HACKRF_VENDOR_REQUEST_SET_BASEBAND_FILTER_BANDWIDTH = 7
        private const val HACKRF_VENDOR_REQUEST_BOARD_ID_READ = 14
        private const val HACKRF_VENDOR_REQUEST_VERSION_STRING_READ = 15
        private const val HACKRF_VENDOR_REQUEST_SET_FREQ = 16
        private const val HACKRF_VENDOR_REQUEST_AMP_ENABLE = 17
        private const val HACKRF_VENDOR_REQUEST_SET_LNA_GAIN = 19
        private const val HACKRF_VENDOR_REQUEST_SET_VGA_GAIN = 20

        private const val TRANSCEIVER_MODE_OFF = 0
        private const val TRANSCEIVER_MODE_RECEIVE = 1

        private const val CONTROL_TIMEOUT_MS = 1_500
        private const val BULK_TIMEOUT_MS = 1_000

        private val MAX2837_BW_HZ = intArrayOf(
            1_750_000, 2_500_000, 3_500_000, 5_000_000, 5_500_000, 6_000_000,
            7_000_000, 8_000_000, 9_000_000, 10_000_000, 12_000_000, 14_000_000,
            15_000_000, 20_000_000, 24_000_000, 28_000_000
        )

        fun computeBasebandFilterBw(maxBwHz: Int): Int {
            var selected = MAX2837_BW_HZ.first()
            for (bw in MAX2837_BW_HZ) {
                if (bw <= maxBwHz) selected = bw else break
            }
            return selected
        }
    }
}
