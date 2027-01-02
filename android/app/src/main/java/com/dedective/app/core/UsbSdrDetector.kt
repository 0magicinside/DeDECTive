package com.dedective.app.core

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build

data class UsbEndpointDiagnostic(
    val addressHex: String,
    val direction: String,
    val typeName: String,
    val maxPacketSize: Int
)

data class UsbInterfaceDiagnostic(
    val interfaceId: Int,
    val interfaceClass: Int,
    val endpoints: List<UsbEndpointDiagnostic>
)

data class UsbDeviceDiagnostic(
    val deviceName: String,
    val productName: String,
    val manufacturerName: String,
    val vendorId: Int,
    val productId: Int,
    val sourceType: SourceType,
    val hasPermission: Boolean,
    val connectionOpened: Boolean,
    val usbFdAvailable: Boolean,
    val interfaces: List<UsbInterfaceDiagnostic>,
    val statusNote: String
) {
    val vidPidHex: String get() = "%04X:%04X".format(vendorId, productId)
}

/**
 * Real Android UsbManager host scaffolding for HackRF, SDRplay, and PlutoSDR over USB OTG.
 * Supports scanning, runtime USB permission requests, UsbDeviceConnection open verification,
 * and interface/endpoint diagnostics.
 */
object UsbSdrDetector {
    const val ACTION_USB_PERMISSION = "com.dedective.app.USB_PERMISSION"

    private const val VID_HACKRF = 0x1D50
    private const val PID_HACKRF_ONE = 0x6089
    private const val PID_HACKRF_JAWBREAKER = 0x604B
    private const val PID_RAD1O = 0xCC15

    private const val VID_SDRPLAY = 0x1DF7

    private const val VID_ANALOG_DEVICES = 0x0456
    private const val PID_PLUTO_SDR = 0xB673

    fun scanConnectedSdrs(context: Context): List<DetectedUsbSdr> {
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        val devices = manager.deviceList ?: return emptyList()
        return devices.values.mapNotNull { dev ->
            val matchedType = classify(dev.vendorId, dev.productId) ?: return@mapNotNull null
            DetectedUsbSdr(
                deviceName = dev.deviceName,
                productName = dev.productName ?: matchedType.displayName,
                vendorId = dev.vendorId,
                productId = dev.productId,
                sourceType = matchedType
            )
        }
    }

    fun inspectConnectedSdrs(context: Context, probeOpen: Boolean = true): List<UsbDeviceDiagnostic> {
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        val devices = manager.deviceList ?: return emptyList()
        return devices.values.mapNotNull { dev ->
            val matchedType = classify(dev.vendorId, dev.productId) ?: return@mapNotNull null
            buildDiagnostic(manager, dev, matchedType, probeOpen)
        }
    }

    fun requestPermission(context: Context, deviceName: String): Boolean {
        val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return false
        val device = manager.deviceList?.get(deviceName) ?: return false
        if (manager.hasPermission(device)) return true
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE
        } else {
            0
        }
        val intent = Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)
        val pendingIntent = PendingIntent.getBroadcast(context, 0, intent, flags)
        manager.requestPermission(device, pendingIntent)
        return true
    }

    private fun buildDiagnostic(
        manager: UsbManager,
        dev: UsbDevice,
        type: SourceType,
        probeOpen: Boolean
    ): UsbDeviceDiagnostic {
        val hasPerm = manager.hasPermission(dev)
        var opened = false
        var fdOk = false
        var note = "USB permission required — tap Request Permission."

        if (hasPerm && !probeOpen) {
            opened = true
            fdOk = true
            note = "USB-OTG SDR session currently active (skipping duplicate FD probe)."
        } else if (hasPerm) {
            runCatching {
                val conn = manager.openDevice(dev)
                if (conn != null) {
                    opened = true
                    fdOk = conn.fileDescriptor >= 0
                    conn.close()
                    note = if (fdOk) {
                        "UsbDeviceConnection opened (FD ready for native libusb/NDK handoff)."
                    } else {
                        "Opened connection, but file descriptor unavailable."
                    }
                } else {
                    note = "UsbManager.openDevice() returned null."
                }
            }.onFailure { err ->
                note = "Open failed: ${err.message}"
            }
        }

        val ifaces = (0 until dev.interfaceCount).map { i ->
            val iface = dev.getInterface(i)
            val eps = (0 until iface.endpointCount).map { e ->
                val ep = iface.getEndpoint(e)
                val dir = if (ep.direction == UsbConstants.USB_DIR_IN) "IN" else "OUT"
                val epType = when (ep.type) {
                    UsbConstants.USB_ENDPOINT_XFER_BULK -> "BULK"
                    UsbConstants.USB_ENDPOINT_XFER_INT -> "INT"
                    UsbConstants.USB_ENDPOINT_XFER_ISOC -> "ISO"
                    else -> "CTRL"
                }
                UsbEndpointDiagnostic(
                    addressHex = "0x%02X".format(ep.address),
                    direction = dir,
                    typeName = epType,
                    maxPacketSize = ep.maxPacketSize
                )
            }
            UsbInterfaceDiagnostic(
                interfaceId = iface.id,
                interfaceClass = iface.interfaceClass,
                endpoints = eps
            )
        }

        return UsbDeviceDiagnostic(
            deviceName = dev.deviceName,
            productName = dev.productName ?: type.displayName,
            manufacturerName = dev.manufacturerName ?: "Unknown",
            vendorId = dev.vendorId,
            productId = dev.productId,
            sourceType = type,
            hasPermission = hasPerm,
            connectionOpened = opened,
            usbFdAvailable = fdOk,
            interfaces = ifaces,
            statusNote = note
        )
    }

    fun isRtlSdr(vid: Int, pid: Int): Boolean = when (vid) {
        0x0BDA -> pid == 0x2838 || pid == 0x2832
        0x0CCD -> pid == 0x00A9 || pid == 0x00B3 || pid == 0x00B4 || pid == 0x00B7 || pid == 0x00D3 || pid == 0x00D7 || pid == 0x00E0
        0x1D19 -> pid == 0x1101 || pid == 0x1102 || pid == 0x1103 || pid == 0x1104
        0x185B -> pid == 0x0620 || pid == 0x0650 || pid == 0x0680
        0x0458 -> pid == 0x707F
        0x1B80 -> pid == 0xD393 || pid == 0xD394 || pid == 0xD395 || pid == 0xD397 || pid == 0xD398 || pid == 0xD39D || pid == 0xD3A4 || pid == 0xD3A8 || pid == 0xD3AF || pid == 0xD3B0
        0x1F4D -> pid == 0xB803 || pid == 0xC803 || pid == 0xD286 || pid == 0xD803
        else -> false
    }

    fun isSupportedSdr(vid: Int, pid: Int): Boolean = classify(vid, pid) != null

    private fun classify(vid: Int, pid: Int): SourceType? = when {
        vid == VID_HACKRF && (pid == PID_HACKRF_ONE || pid == PID_HACKRF_JAWBREAKER || pid == PID_RAD1O) ->
            SourceType.HACKRF
        isRtlSdr(vid, pid) -> SourceType.RTL_SDR
        vid == VID_SDRPLAY -> SourceType.SDRPLAY
        vid == VID_ANALOG_DEVICES && pid == PID_PLUTO_SDR -> SourceType.PLUTO
        else -> null
    }
}
