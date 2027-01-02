package com.dedective.app.core

enum class CaptureMode {
    IDLE,
    WIDEBAND,
    NARROWBAND
}

enum class SourceType(val displayName: String) {
    AUTO("Auto (USB OTG)"),
    HACKRF("HackRF One"),
    RTL_SDR("RTL2832U / E4000 (USB / rtl_tcp)"),
    SDRPLAY("SDRplay RSP"),
    PLUTO("PlutoSDR (libiio)")
}

enum class BFieldFormat(val code: Int, val displayName: String) {
    UNPROTECTED(0, "Unprotected"),
    SINGLE_SUBFIELD(1, "Single-subfield"),
    MULTI_SUBFIELD(2, "Multi-subfield")
}

enum class PartType(val label: String) {
    RFP("RFP"),
    PP("PP")
}

enum class IqSampleFormat(val displayName: String) {
    CS8("Signed 8-bit I/Q (.cs8 / HackRF)"),
    CU8("Unsigned 8-bit I/Q (.cu8 / RTL)"),
    CF32("Float32 I/Q (.cf32 / GNU Radio)")
}

data class PartInfo(
    val rxId: Int,
    val type: PartType,
    val partIdHex: String,
    val partIdValid: Boolean,
    val voicePresent: Boolean,
    val qtSynced: Boolean,
    val slot: Int,
    val cipherActive: Boolean = false,
    val cipherAlgo: Int = 0,
    val dscSupported: Boolean = false,
    val dsaa2Supported: Boolean = false,
    val dsc2Supported: Boolean = false,
    val multiframeNum: Int = 0,
    val mfnSynced: Boolean = false,
    val packetsOk: Long = 0,
    val packetsBadCrc: Long = 0,
    val voiceFramesOk: Long = 0,
    val voiceXcrcFail: Long = 0,
    val voiceSkipped: Long = 0,
    val securityLevel: Int = 0,
    val ivReuseCount: Int = 0,
    val lateEncryption: Boolean = false
) {
    fun formatCaps(): String {
        val sb = StringBuilder()
        if (dsc2Supported) sb.append("DSC2")
        else if (dscSupported) sb.append("DSC")
        if (dsaa2Supported) {
            if (sb.isNotEmpty()) sb.append("+")
            sb.append("DSAA2")
        }
        if (cipherActive) {
            if (sb.isNotEmpty()) sb.append("/")
            sb.append("ENC")
        }
        return if (sb.isEmpty()) "-" else sb.toString()
    }

    fun formatMfn(): String = if (mfnSynced) "0x%06X".format(multiframeNum and 0xFFFFFF) else "---"
}

data class WidebandChannelView(
    val channelNumber: Int,
    val freqHz: Long,
    val smoothedPowerDb: Float = 0f,
    val relativePowerDb: Float = 0f,
    val active: Boolean = false,
    val voiceDetected: Boolean = false,
    val qtSynced: Boolean = false,
    val activeParts: Int = 0,
    val packetsSeen: Long = 0L,
    val voiceFramesOk: Long = 0L,
    val voiceXcrcFail: Long = 0L,
    val voiceSkipped: Long = 0L
) {
    val freqMhzText: String get() = "%.3f".format(freqHz / 1_000_000.0)
    val relDbText: String get() = "%+.1f".format(relativePowerDb)
}

data class WidebandSnapshot(
    val ready: Boolean = false,
    val bufferedSamples: Int = 0,
    val noiseFloorDb: Float = 0f,
    val fftDb: FloatArray = FloatArray(0),
    val waterfallRows: List<FloatArray> = emptyList(),
    val slotState: List<ByteArray> = List(DectConstants.NUM_DECT_CHANNELS) { ByteArray(DectConstants.DECT_SLOT_COUNT) },
    val channels: List<WidebandChannelView> = DectBand.EU.channels().map {
        WidebandChannelView(channelNumber = it.number, freqHz = it.freqHz)
    },
    val sourceLabel: String = "No file / hardware"
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WidebandSnapshot) return false
        val slotsEqual = slotState.size == other.slotState.size &&
            slotState.indices.all { i -> slotState[i].contentEquals(other.slotState[i]) }
        return ready == other.ready &&
            bufferedSamples == other.bufferedSamples &&
            noiseFloorDb == other.noiseFloorDb &&
            fftDb.contentEquals(other.fftDb) &&
            waterfallRows == other.waterfallRows &&
            slotsEqual &&
            channels == other.channels &&
            sourceLabel == other.sourceLabel
    }

    override fun hashCode(): Int {
        var result = ready.hashCode()
        result = 31 * result + bufferedSamples
        result = 31 * result + noiseFloorDb.hashCode()
        result = 31 * result + fftDb.contentHashCode()
        for (row in slotState) {
            result = 31 * result + row.contentHashCode()
        }
        result = 31 * result + channels.hashCode()
        result = 31 * result + sourceLabel.hashCode()
        return result
    }
}

data class DetectedUsbSdr(
    val deviceName: String,
    val productName: String,
    val vendorId: Int,
    val productId: Int,
    val sourceType: SourceType
) {
    val vidPidHex: String get() = "%04X:%04X".format(vendorId, productId)
}

data class AuditLogEntry(
    val timestampMs: Long,
    val severity: AuditSeverity,
    val message: String
)

enum class AuditSeverity {
    INFO,
    WARN,
    ALERT
}

enum class FrameCategory(val label: String) {
    VOICE("Voice"),
    MAC("MAC")
}

data class DecodedFrameEntry(
    val id: Long,
    val timestampMs: Long,
    val category: FrameCategory,
    val label: String,
    val detail: String,
    val channel: Int,
    val slot: Int,
    val cipherActive: Boolean,
    val aFieldHex: String,
    val bFieldHex: String
)

enum class FindingSeverity(val label: String) {
    CRITICAL("CRITICAL"),
    HIGH("HIGH"),
    MEDIUM("MEDIUM")
}

data class SecurityFinding(
    val id: String,
    val severity: FindingSeverity,
    val title: String,
    val target: String,
    val description: String,
    val remediation: String,
    val verified: Boolean = false
)
