package com.dedective.app.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import android.os.PowerManager
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.dedective.app.core.AppLogCollector
import com.dedective.app.core.AuditLogEntry
import com.dedective.app.core.AuditLogWriter
import com.dedective.app.core.AuditSeverity
import com.dedective.app.core.BFieldFormat
import com.dedective.app.core.CaptureMode
import com.dedective.app.core.DecodedFrameEntry
import com.dedective.app.core.DectAudioTrack
import com.dedective.app.core.DectBand
import com.dedective.app.core.DectConstants
import com.dedective.app.core.DectCrc
import com.dedective.app.core.DectKeyParser
import com.dedective.app.core.DectPacketReceiver
import com.dedective.app.core.DectPcapReader
import com.dedective.app.core.DectPcapWriter
import com.dedective.app.core.DectWavWriter
import com.dedective.app.core.DetectedUsbSdr
import com.dedective.app.core.Dsc2Decryptor
import com.dedective.app.core.DscCipher
import com.dedective.app.core.ExportSaver
import com.dedective.app.core.FindingSeverity
import com.dedective.app.core.FrameCategory
import com.dedective.app.core.G721Decoder
import com.dedective.app.core.G722Decoder
import com.dedective.app.core.HackRfUsbSource
import com.dedective.app.core.IqSampleFormat
import com.dedective.app.core.NativeCryptoAttack
import com.dedective.app.core.PartInfo
import com.dedective.app.core.PartType
import com.dedective.app.core.PcapAuditSummary
import com.dedective.app.core.PlutoIioSource
import com.dedective.app.core.RtlSdrUsbSource
import com.dedective.app.core.RtlTcpSource
import com.dedective.app.core.SdrCaptureService
import com.dedective.app.core.SecurityFinding
import com.dedective.app.core.SourceType
import com.dedective.app.core.UsbDeviceDiagnostic
import com.dedective.app.core.UsbSdrDetector
import com.dedective.app.core.VoiceAudioProcessor
import com.dedective.app.core.WidebandChannelView
import com.dedective.app.core.WidebandDsp
import com.dedective.app.core.WidebandSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

enum class AppTab {
    SCANNER,
    CHANNEL,
    RECOVERY,
    SETTINGS
}

data class DeDectiveUiState(
    val disclaimerAccepted: Boolean = false,
    val showDisclaimerDialog: Boolean = true,
    val currentTab: AppTab = AppTab.SCANNER,
    val mode: CaptureMode = CaptureMode.IDLE,
    val activeBand: DectBand = DectBand.EU,
    val selectedSource: SourceType = SourceType.AUTO,
    val connectedSdrs: List<DetectedUsbSdr> = emptyList(),
    val usbDiagnostics: List<UsbDeviceDiagnostic> = emptyList(),
    val lnaGain: Int = 32,
    val vgaGain: Int = 20,
    val ampEnabled: Boolean = false,
    val dcBlockEnabled: Boolean = true,
    val fftMinDb: Float = -13f,
    val fftMaxDb: Float = 40f,
    val waterfallMinDb: Float = 4f,
    val waterfallMaxDb: Float = 35f,
    val snapshot: WidebandSnapshot = WidebandSnapshot(),
    val tunedChannelIndex: Int = 0,
    val packetsSeen: Long = 0L,
    val parts: List<PartInfo> = emptyList(),
    val audioEnabled: Boolean = true,
    val audioMuted: Boolean = false,
    val audioVolume: Float = 0.8f,
    val isAudioPlaying: Boolean = false,
    val audioFramesPlayed: Long = 0L,
    val followCall: Boolean = false,
    val iqFormat: IqSampleFormat = IqSampleFormat.CS8,
    val isProcessingFile: Boolean = false,
    val dscKeyHex: String = "",
    val dscKeyIsDck: Boolean = false,
    val dscKeyStatus: String = "No cipher key configured",
    val dscKeyBytesLen: Int = 0,
    val d80Enabled: Boolean = false,
    val bfieldFormat: BFieldFormat = BFieldFormat.UNPROTECTED,
    val pcapFileName: String = "capture.pcap",
    val pcapActive: Boolean = false,
    val pcapPacketsWritten: Long = 0L,
    val auditLogFileName: String = "audit.txt",
    val auditLogActive: Boolean = false,
    val auditEntries: List<AuditLogEntry> = emptyList(),
    val pcapSummary: PcapAuditSummary? = null,
    val loadedPcapName: String? = null,
    val lastError: String? = null,
    val statusMessage: String? = null,
    val exportedShareFile: File? = null,
    val recoveryBusy: Boolean = false,
    val recoveryStatus: String = "Idle",
    val recoveryOutput: String = "",
    val recoveredCkHex: String = "",
    val recoveryBenchText: String = "",
    val liveKsSamplesCount: Long = 0L,
    val recoveryRsPairHex: String = "",
    val recoveryRsAuthHex: String = "",
    val recoveryRandFHex: String = "",
    val recoveryRes1Hex: String = "",
    val recoveryPinOrAc: String = "0000",
    val recoveryPinStart: String = "0",
    val recoveryPinEnd: String = "9999",
    val rtlTcpHost: String = "127.0.0.1",
    val rtlTcpPort: String = "1234",
    val rtlPpm: Int = 0,
    val plutoHost: String = PlutoIioSource.DEFAULT_HOST,
    val plutoPort: String = PlutoIioSource.DEFAULT_PORT.toString(),
    val wakeLockEnabled: Boolean = true,
    val decodedFrames: List<DecodedFrameEntry> = emptyList(),
    val findings: List<SecurityFinding> = emptyList(),
    val debugLogText: String = "",
    val lastCrashText: String = "",
    val wavFileName: String = "voice.wav",
    val wavActive: Boolean = false,
    val voiceFilterEnabled: Boolean = true,
    val selectedSlotPair: Int? = null,
    val ppmCalibrating: Boolean = false,
    val ppmCalibrationStatus: String = ""
)

class DeDectiveViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("dedective_prefs", Context.MODE_PRIVATE)
    private val _uiState = MutableStateFlow(DeDectiveUiState())
    val uiState: StateFlow<DeDectiveUiState> = _uiState.asStateFlow()

    private val dsp = WidebandDsp()
    private val hackRf = HackRfUsbSource(application)
    private val rtlUsb = RtlSdrUsbSource(application)
    private val rtlTcp = RtlTcpSource()
    private val pluto = PlutoIioSource()
    private val audioTrack = DectAudioTrack()
    private val voiceProcessor = VoiceAudioProcessor(DectAudioTrack.SAMPLE_RATE_HZ)
    private var wakeLock: PowerManager.WakeLock? = null
    private var frameSeq: Long = 0L
    private var playbackJob: Job? = null
    private var audioJob: Job? = null
    private var sdrJob: Job? = null
    private var sdrCleanupJob: Job? = null
    private var recoveryJob: Job? = null
    private var ppmJob: Job? = null
    private var pcapWriter: DectPcapWriter? = null
    private var auditWriter: AuditLogWriter? = null
    private var wavWriter: DectWavWriter? = null
    private var activeKeyBytes: ByteArray? = null
    @Volatile private var activeReceiver: DectPacketReceiver? = null
    @Volatile private var activeIsRtl: Boolean = false
    @Volatile private var activeIsUsb: Boolean = false
    private var mixAccumFrame: ShortArray? = null
    private var mixSlotMask: Int = 0
    private val followCooldownLock = Any()
    private val followCooldownUntilMs = HashMap<Int, Long>()

    private fun recordFollowCooldown(channelIndex: Int, nowMs: Long, durationMs: Long) {
        synchronized(followCooldownLock) {
            followCooldownUntilMs[channelIndex] = nowMs + durationMs
        }
    }

    private fun snapshotFollowCooldowns(): Map<Int, Long> = synchronized(followCooldownLock) {
        HashMap(followCooldownUntilMs)
    }

    private fun clearFollowCooldowns() {
        synchronized(followCooldownLock) {
            followCooldownUntilMs.clear()
        }
    }

    private fun resetAudioMixer() {
        mixAccumFrame = null
        mixSlotMask = 0
    }

    /**
     * Sums all active DECT TDMA slots (0..23) arriving within the same 10 ms frame into a single
     * 80-sample 8 kHz PCM block so multi-call ("All") and duplex (RFP+PP) playback always runs at 1x real-time.
     */
    private fun mixTdmaVoiceBurst(slotNum: Int, frame: ShortArray): ShortArray? {
        val bit = 1 shl (slotNum.coerceIn(0, 23))
        val cur = mixAccumFrame
        return if (cur == null) {
            mixAccumFrame = frame
            mixSlotMask = bit
            null
        } else if ((mixSlotMask and bit) == 0) {
            mixAccumFrame = G721Decoder.mixPcm(cur, frame)
            mixSlotMask = mixSlotMask or bit
            null
        } else {
            // Same slot arrived for the next 10 ms frame -> flush completed mixed 10 ms frame
            mixAccumFrame = frame
            mixSlotMask = bit
            cur
        }
    }

    companion object {
        private const val FOLLOW_VOICE_TIMEOUT_MS = 2_500L
        private const val FOLLOW_IDLE_BEACON_DWELL_MS = 1_800L
        private const val FOLLOW_VOICE_COOLDOWN_MS = 2_500L
        private const val FOLLOW_IDLE_COOLDOWN_MS = 8_000L

        internal fun computeHoppingNoiseFloor(chPowers: FloatArray): Float {
            val measured = chPowers.filter { it > -99f }.sorted()
            if (measured.isEmpty()) return -60f
            return measured[measured.size / 4]
        }

        internal fun buildHoppingSpectrumRow(
            band: DectBand,
            chPowers: FloatArray,
            noiseFloor: Float
        ): FloatArray {
            val bins = DectConstants.FFT_PLOT_BINS
            val row = FloatArray(bins) { noiseFloor.coerceIn(-80f, 35f) - 4f }
            val center = band.centerFreqHz().toDouble()
            val bw = DectConstants.WIDEBAND_SAMPLE_RATE.toDouble()
            val channels = band.channels()
            for (i in channels.indices) {
                if (i >= chPowers.size) break
                val v = chPowers[i]
                if (v <= -99f) continue
                val norm = 0.5 + (channels[i].freqHz.toDouble() - center) / bw
                val bin = kotlin.math.round(norm * bins).toInt().coerceIn(0, bins - 1)
                row[bin] = maxOf(row[bin], v)
                if (bin > 0) row[bin - 1] = maxOf(row[bin - 1], v - 5f)
                if (bin + 1 < bins) row[bin + 1] = maxOf(row[bin + 1], v - 5f)
                if (bin > 1) row[bin - 2] = maxOf(row[bin - 2], v - 11f)
                if (bin + 2 < bins) row[bin + 2] = maxOf(row[bin + 2], v - 11f)
            }
            return row
        }

        internal fun pickFollowChannel(
            snapshot: WidebandSnapshot,
            nowMs: Long,
            cooldownUntilMs: Map<Int, Long>
        ): Int? {
            if (!snapshot.ready || snapshot.channels.isEmpty()) return null

            var bestVoiceIdx = -1
            var bestVoiceRelDb = Float.NEGATIVE_INFINITY
            snapshot.channels.forEachIndexed { idx, ch ->
                val inCooldown = nowMs < (cooldownUntilMs[idx] ?: 0L)
                if (ch.voiceDetected && !inCooldown && ch.relativePowerDb > bestVoiceRelDb) {
                    bestVoiceRelDb = ch.relativePowerDb
                    bestVoiceIdx = idx
                }
            }
            if (bestVoiceIdx >= 0) return bestVoiceIdx

            val anyVoiceIdx = snapshot.channels.indexOfFirst { it.voiceDetected }
            if (anyVoiceIdx >= 0) return anyVoiceIdx

            var bestIdx = -1
            var bestRelDb = Float.NEGATIVE_INFINITY
            snapshot.channels.forEachIndexed { idx, ch ->
                if (!ch.active) return@forEachIndexed
                if (nowMs < (cooldownUntilMs[idx] ?: 0L)) return@forEachIndexed
                if (ch.relativePowerDb > bestRelDb) {
                    bestRelDb = ch.relativePowerDb
                    bestIdx = idx
                }
            }
            return if (bestIdx >= 0) bestIdx else null
        }
    }

    init {
        loadSavedPrefs()
        refreshUsbDevices()
        val existingKs = File(exportsDir(), "live_ks.bin")
        if (existingKs.exists() && existingKs.length() >= 50L) {
            _uiState.update { it.copy(liveKsSamplesCount = existingKs.length() / 50L) }
        }
        val crash = AppLogCollector.readLastCrash(getApplication())
        if (crash.isNotBlank()) {
            _uiState.update { it.copy(lastCrashText = crash) }
        }
    }

    private fun loadSavedPrefs() {
        val bandName = prefs.getString("activeBand", DectBand.EU.name) ?: DectBand.EU.name
        val band = runCatching { DectBand.valueOf(bandName) }.getOrDefault(DectBand.EU)
        val srcName = prefs.getString("selectedSource", SourceType.AUTO.name) ?: SourceType.AUTO.name
        val src = runCatching { SourceType.valueOf(srcName) }.getOrDefault(SourceType.AUTO)
        val bfName = prefs.getString("bfieldFormat", BFieldFormat.UNPROTECTED.name) ?: BFieldFormat.UNPROTECTED.name
        val bf = runCatching { BFieldFormat.valueOf(bfName) }.getOrDefault(BFieldFormat.UNPROTECTED)
        val savedDisclaimer = prefs.getBoolean("disclaimerAccepted", false)
        val savedAudioEnabled = prefs.getBoolean("audioEnabled", true)
        val savedAudioVolume = prefs.getFloat("audioVolume", 0.8f).coerceIn(0f, 1f)
        audioTrack.applyGain(savedAudioEnabled, false, savedAudioVolume)
        _uiState.update { st ->
            st.copy(
                disclaimerAccepted = savedDisclaimer,
                showDisclaimerDialog = !savedDisclaimer,
                activeBand = band,
                selectedSource = src,
                rtlPpm = prefs.getInt("rtlPpm", 0).coerceIn(-120, 120),
                lnaGain = prefs.getInt("lnaGain", 32).coerceIn(0, 40),
                vgaGain = prefs.getInt("vgaGain", 20).coerceIn(0, 62),
                ampEnabled = prefs.getBoolean("ampEnabled", false),
                dcBlockEnabled = prefs.getBoolean("dcBlockEnabled", true),
                wakeLockEnabled = prefs.getBoolean("wakeLockEnabled", true),
                rtlTcpHost = prefs.getString("rtlTcpHost", "127.0.0.1") ?: "127.0.0.1",
                rtlTcpPort = prefs.getString("rtlTcpPort", "1234") ?: "1234",
                plutoHost = prefs.getString("plutoHost", PlutoIioSource.DEFAULT_HOST) ?: PlutoIioSource.DEFAULT_HOST,
                plutoPort = prefs.getString("plutoPort", PlutoIioSource.DEFAULT_PORT.toString()) ?: PlutoIioSource.DEFAULT_PORT.toString(),
                audioEnabled = savedAudioEnabled,
                audioVolume = savedAudioVolume,
                voiceFilterEnabled = prefs.getBoolean("voiceFilterEnabled", true),
                d80Enabled = prefs.getBoolean("d80Enabled", false),
                bfieldFormat = bf,
                followCall = prefs.getBoolean("followCall", false),
                snapshot = st.snapshot.copy(
                    channels = band.channels().map { ch ->
                        WidebandChannelView(channelNumber = ch.number, freqHz = ch.freqHz)
                    }
                )
            )
        }
    }

    private fun savePrefs() {
        val st = _uiState.value
        prefs.edit()
            .putBoolean("disclaimerAccepted", st.disclaimerAccepted)
            .putString("activeBand", st.activeBand.name)
            .putString("selectedSource", st.selectedSource.name)
            .putInt("rtlPpm", st.rtlPpm)
            .putInt("lnaGain", st.lnaGain)
            .putInt("vgaGain", st.vgaGain)
            .putBoolean("ampEnabled", st.ampEnabled)
            .putBoolean("dcBlockEnabled", st.dcBlockEnabled)
            .putBoolean("wakeLockEnabled", st.wakeLockEnabled)
            .putString("rtlTcpHost", st.rtlTcpHost)
            .putString("rtlTcpPort", st.rtlTcpPort)
            .putString("plutoHost", st.plutoHost)
            .putString("plutoPort", st.plutoPort)
            .putBoolean("audioEnabled", st.audioEnabled)
            .putFloat("audioVolume", st.audioVolume)
            .putBoolean("voiceFilterEnabled", st.voiceFilterEnabled)
            .putBoolean("d80Enabled", st.d80Enabled)
            .putString("bfieldFormat", st.bfieldFormat.name)
            .putBoolean("followCall", st.followCall)
            .apply()
    }

    fun refreshDebugLogs() {
        viewModelScope.launch {
            val ctx = getApplication<Application>()
            val (logs, crash) = withContext(Dispatchers.IO) {
                Pair(AppLogCollector.captureAppLogcat(250), AppLogCollector.readLastCrash(ctx))
            }
            _uiState.update { it.copy(debugLogText = logs, lastCrashText = crash) }
        }
    }

    fun clearDebugLogs() {
        AppLogCollector.clearLastCrash(getApplication())
        _uiState.update { it.copy(debugLogText = "", lastCrashText = "") }
    }

    fun buildDebugLogClipboardText(): String {
        val st = _uiState.value
        return buildString {
            if (st.lastCrashText.isNotBlank()) {
                appendLine(st.lastCrashText.trimEnd())
                appendLine()
            }
            if (st.debugLogText.isNotBlank()) {
                append(st.debugLogText)
            }
        }.ifBlank { "No debug logs captured yet." }
    }

    fun exportDebugReportFile(): File? {
        val st = _uiState.value
        return AppLogCollector.buildAndSaveDebugReport(getApplication(), st.debugLogText, st.lastCrashText)
    }

    fun acceptDisclaimer() {
        _uiState.update { it.copy(disclaimerAccepted = true, showDisclaimerDialog = false) }
        savePrefs()
    }

    fun reopenDisclaimer() {
        _uiState.update { it.copy(showDisclaimerDialog = true) }
    }

    fun selectTab(tab: AppTab) {
        _uiState.update { it.copy(currentTab = tab) }
    }

    fun refreshUsbDevices() {
        val canProbeFd = _uiState.value.mode == CaptureMode.IDLE || !activeIsUsb
        val found = UsbSdrDetector.scanConnectedSdrs(getApplication())
        val diagnostics = UsbSdrDetector.inspectConnectedSdrs(getApplication(), probeOpen = canProbeFd)
        _uiState.update { state ->
            state.copy(
                connectedSdrs = found,
                usbDiagnostics = diagnostics,
                statusMessage = if (found.isEmpty()) {
                    "No USB OTG SDR detected. Load an IQ file or Wireshark DECT PCAP to analyze offline."
                } else {
                    "Detected ${found.size} USB SDR device(s): ${found.joinToString { it.productName }}"
                }
            )
        }
    }

    fun requestUsbPermission(deviceName: String) {
        val ok = UsbSdrDetector.requestPermission(getApplication(), deviceName)
        if (!ok) {
            _uiState.update { it.copy(lastError = "Unable to request USB permission for $deviceName") }
        }
    }

    fun onUsbPermissionResult(deviceName: String?, granted: Boolean) {
        refreshUsbDevices()
        val msg = if (granted) {
            "USB permission granted for ${deviceName ?: "device"}."
        } else {
            "USB permission denied for ${deviceName ?: "device"}."
        }
        appendAudit(if (granted) AuditSeverity.INFO else AuditSeverity.WARN, msg)
        _uiState.update { it.copy(statusMessage = msg) }
    }

    fun onUsbDeviceAttached(deviceName: String?) {
        refreshUsbDevices()
        val diags = _uiState.value.usbDiagnostics
        val target = if (deviceName != null) diags.firstOrNull { it.deviceName == deviceName } else diags.firstOrNull()
        if (target != null) {
            appendAudit(AuditSeverity.INFO, "USB SDR attached: ${target.productName} (${target.vidPidHex})")
            if (!target.hasPermission) {
                requestUsbPermission(target.deviceName)
            }
        }
    }

    fun onUsbDeviceDetached(deviceName: String?) {
        val stopLiveUsb = _uiState.value.mode != CaptureMode.IDLE &&
            !_uiState.value.isProcessingFile &&
            activeIsUsb
        if (stopLiveUsb) {
            stopCapture()
        }
        refreshUsbDevices()
        val msg = "USB SDR detached (${deviceName ?: "device"})${if (stopLiveUsb) " — capture stopped cleanly" else ""}."
        appendAudit(AuditSeverity.WARN, msg)
        _uiState.update { it.copy(statusMessage = msg) }
    }

    fun setVoiceFilterEnabled(enabled: Boolean) {
        if (!enabled) voiceProcessor.reset()
        _uiState.update { it.copy(voiceFilterEnabled = enabled) }
        savePrefs()
    }

    fun selectSlotPair(slotPair: Int?) {
        val normalized = slotPair?.let { it % 12 }
        resetAudioMixer()
        _uiState.update { it.copy(selectedSlotPair = normalized) }
    }

    fun saveExportToDownloads(fileName: String, mimeType: String): String? {
        val src = getExportFile(fileName) ?: return null
        val savedPath = ExportSaver.saveToDownloads(getApplication(), src, mimeType)
        if (savedPath != null) {
            appendAudit(AuditSeverity.INFO, "Saved export to $savedPath")
            _uiState.update { it.copy(statusMessage = "Saved to $savedPath") }
        }
        return savedPath
    }

    fun autoCalibrateRtlPpm() {
        val recv = activeReceiver
        if (_uiState.value.mode != CaptureMode.NARROWBAND || recv == null || !activeIsRtl) {
            _uiState.update {
                it.copy(ppmCalibrationStatus = "Tune to an active DECT channel with RTL2832U first.")
            }
            return
        }
        if (_uiState.value.ppmCalibrating) return

        val origPpm = _uiState.value.rtlPpm
        ppmJob?.cancel()
        ppmJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    ppmCalibrating = true,
                    ppmCalibrationStatus = "Auto-PPM: coarse sweep (-80..+80 ppm)..."
                )
            }
            try {
                var bestPpm = origPpm
                var bestHits = 0L

                // 1. Coarse sweep: -80..+80 ppm in steps of 10 ppm
                for (ppm in -80..80 step 10) {
                    if (!isActive || activeReceiver !== recv) break
                    withContext(Dispatchers.IO) {
                        rtlUsb.setFreqCorrection(ppm)
                        rtlTcp.setFreqCorrection(ppm)
                    }
                    _uiState.update {
                        it.copy(
                            rtlPpm = ppm,
                            ppmCalibrationStatus = "Auto-PPM coarse: $ppm ppm (best: $bestPpm ppm, $bestHits pkts)"
                        )
                    }
                    delay(60L) // PLL + FIFO settle
                    val before = recv.totalValidPackets
                    delay(200L)
                    val delta = recv.totalValidPackets - before
                    if (delta > bestHits) {
                        bestHits = delta
                        bestPpm = ppm
                    }
                }

                // 2. Fine sweep around best coarse PPM (steps of 2 ppm, equal 220ms windows)
                if (bestHits > 0L && isActive && activeReceiver === recv) {
                    val fineMin = (bestPpm - 8).coerceAtLeast(-120)
                    val fineMax = (bestPpm + 8).coerceAtMost(120)
                    var fineBestPpm = bestPpm
                    var fineBestHits = -1L
                    for (ppm in fineMin..fineMax step 2) {
                        if (!isActive || activeReceiver !== recv) break
                        withContext(Dispatchers.IO) {
                            rtlUsb.setFreqCorrection(ppm)
                            rtlTcp.setFreqCorrection(ppm)
                        }
                        _uiState.update {
                            it.copy(
                                rtlPpm = ppm,
                                ppmCalibrationStatus = "Auto-PPM fine: $ppm ppm (best: $fineBestPpm ppm, ${maxOf(0L, fineBestHits)} pkts)"
                            )
                        }
                        delay(60L)
                        val before = recv.totalValidPackets
                        delay(220L)
                        val delta = recv.totalValidPackets - before
                        if (delta > fineBestHits) {
                            fineBestHits = delta
                            fineBestPpm = ppm
                        }
                    }
                    if (fineBestHits > 0L) {
                        bestPpm = fineBestPpm
                        bestHits = fineBestHits
                    }
                }

                if (bestHits > 0L) {
                    setRtlPpm(bestPpm)
                    val msg = "Auto-PPM locked: $bestPpm ppm ($bestHits valid DECT pkts)"
                    appendAudit(AuditSeverity.INFO, msg)
                    _uiState.update {
                        it.copy(
                            ppmCalibrating = false,
                            ppmCalibrationStatus = msg,
                            statusMessage = msg
                        )
                    }
                } else {
                    setRtlPpm(origPpm)
                    _uiState.update {
                        it.copy(
                            ppmCalibrating = false,
                            ppmCalibrationStatus = "No valid DECT RCRC packets found (-80..+80 ppm). Restored $origPpm ppm."
                        )
                    }
                }
            } finally {
                _uiState.update { it.copy(ppmCalibrating = false) }
            }
        }
    }

    fun setBand(band: DectBand) {
        val current = _uiState.value
        if (current.mode != CaptureMode.IDLE) return
        dsp.reset()
        _uiState.update {
            it.copy(
                activeBand = band,
                tunedChannelIndex = 0,
                snapshot = WidebandSnapshot(
                    channels = band.channels().map { ch ->
                        WidebandChannelView(channelNumber = ch.number, freqHz = ch.freqHz)
                    },
                    sourceLabel = it.snapshot.sourceLabel
                )
            )
        }
        savePrefs()
    }

    fun setSourceType(source: SourceType) {
        if (_uiState.value.mode != CaptureMode.IDLE) return
        _uiState.update { it.copy(selectedSource = source) }
        savePrefs()
    }

    fun setRtlTcpHost(host: String) {
        _uiState.update { it.copy(rtlTcpHost = host) }
        savePrefs()
    }

    fun setRtlTcpPort(port: String) {
        _uiState.update { it.copy(rtlTcpPort = port.filter { ch -> ch.isDigit() }.take(5)) }
        savePrefs()
    }

    fun setRtlPpm(ppm: Int) {
        val clamped = ppm.coerceIn(-120, 120)
        _uiState.update { it.copy(rtlPpm = clamped) }
        savePrefs()
        if (_uiState.value.mode != CaptureMode.IDLE) {
            viewModelScope.launch(Dispatchers.IO) {
                rtlUsb.setFreqCorrection(clamped)
                rtlTcp.setFreqCorrection(clamped)
            }
        }
    }

    fun setPlutoHost(host: String) {
        _uiState.update { it.copy(plutoHost = host) }
        savePrefs()
    }

    fun setPlutoPort(port: String) {
        _uiState.update { it.copy(plutoPort = port.filter { ch -> ch.isDigit() }.take(5)) }
        savePrefs()
    }

    fun setLnaGain(value: Int) {
        val clamped = value.coerceIn(0, 40)
        _uiState.update { it.copy(lnaGain = clamped) }
        savePrefs()
        if (_uiState.value.mode != CaptureMode.IDLE) {
            viewModelScope.launch(Dispatchers.IO) {
                hackRf.setLnaGain(clamped)
                if (clamped <= 0) {
                    rtlUsb.setGainMode(false)
                    rtlTcp.setGainMode(false)
                } else {
                    rtlUsb.setGainMode(true)
                    rtlUsb.setGainTenthsDb(clamped * 10)
                    rtlTcp.setGainMode(true)
                    rtlTcp.setGainTenthsDb(clamped * 10)
                }
                pluto.setManualGain(clamped)
            }
        }
    }

    fun setVgaGain(value: Int) {
        val clamped = value.coerceIn(0, 62)
        _uiState.update { it.copy(vgaGain = clamped) }
        savePrefs()
        if (_uiState.value.mode != CaptureMode.IDLE) {
            viewModelScope.launch(Dispatchers.IO) { hackRf.setVgaGain(clamped) }
        }
    }

    fun setAmpEnabled(enabled: Boolean) {
        _uiState.update { it.copy(ampEnabled = enabled) }
        savePrefs()
        if (_uiState.value.mode != CaptureMode.IDLE) {
            viewModelScope.launch(Dispatchers.IO) { hackRf.setAmpEnable(enabled) }
        }
    }

    fun setDcBlockEnabled(enabled: Boolean) {
        _uiState.update { it.copy(dcBlockEnabled = enabled) }
        savePrefs()
    }

    fun setWakeLockEnabled(enabled: Boolean) {
        _uiState.update { it.copy(wakeLockEnabled = enabled) }
        savePrefs()
        if (enabled && _uiState.value.mode != CaptureMode.IDLE) {
            acquireWakeLock()
        } else if (!enabled) {
            releaseWakeLock()
        }
    }

    private fun acquireWakeLock() {
        if (!_uiState.value.wakeLockEnabled) return
        SdrCaptureService.start(getApplication(), "Live DECT SDR capture active")
        runCatching {
            val pm = getApplication<Application>().getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            val wl = wakeLock ?: pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DeDECTive:SdrCapture").also {
                it.setReferenceCounted(false)
                wakeLock = it
            }
            if (!wl.isHeld) {
                wl.acquire(60L * 60L * 1000L) // 60-minute safety timeout
            }
        }
    }

    private fun releaseWakeLock() {
        SdrCaptureService.stop(getApplication())
        runCatching {
            val wl = wakeLock
            if (wl != null && wl.isHeld) {
                wl.release()
            }
        }
    }

    fun clearDecodedFrames() {
        _uiState.update { it.copy(decodedFrames = emptyList()) }
    }

    fun formatFramesSummary(): String {
        val frames = _uiState.value.decodedFrames
        if (frames.isEmpty()) return "No decoded DECT frames captured yet."
        return frames.joinToString("\n") { f ->
            "[Ch ${f.channel} Slot ${f.slot}] ${f.label} (${if (f.cipherActive) "ENC" else "CLEAR"}) | A:${f.aFieldHex} | B:${f.bFieldHex}"
        }
    }

    fun toggleFindingVerified(id: String) {
        _uiState.update { st ->
            st.copy(
                findings = st.findings.map { f ->
                    if (f.id == id) f.copy(verified = !f.verified) else f
                }
            )
        }
    }

    fun exportFindingsJson(): String {
        val list = _uiState.value.findings
        val sb = StringBuilder()
        sb.append("{\n  \"tool\": \"DeDECTive\",\n  \"band\": \"${_uiState.value.activeBand.displayName}\",\n  \"findings\": [\n")
        list.forEachIndexed { idx, f ->
            fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
            sb.append("    {\n")
            sb.append("      \"id\": \"${esc(f.id)}\",\n")
            sb.append("      \"severity\": \"${f.severity.label}\",\n")
            sb.append("      \"title\": \"${esc(f.title)}\",\n")
            sb.append("      \"target\": \"${esc(f.target)}\",\n")
            sb.append("      \"description\": \"${esc(f.description)}\",\n")
            sb.append("      \"remediation\": \"${esc(f.remediation)}\",\n")
            sb.append("      \"verified\": ${f.verified}\n")
            sb.append("    }${if (idx + 1 < list.size) "," else ""}\n")
        }
        sb.append("  ]\n}")
        return sb.toString()
    }

    fun exportFindingsMarkdown(): String {
        val list = _uiState.value.findings
        val sb = StringBuilder()
        sb.append("# DeDECTive Security Findings Report\n\n")
        sb.append("- **Band**: ${_uiState.value.activeBand.displayName}\n")
        sb.append("- **Total Findings**: ${list.size} (Critical: ${list.count { it.severity == FindingSeverity.CRITICAL }}, High: ${list.count { it.severity == FindingSeverity.HIGH }}, Verified: ${list.count { it.verified }})\n\n")
        if (list.isEmpty()) {
            sb.append("_No security findings recorded yet._\n")
            return sb.toString()
        }
        for (f in list) {
            sb.append("## [${f.severity.label}] ${f.title}\n")
            sb.append("- **Target**: `${f.target}`\n")
            sb.append("- **Status**: ${if (f.verified) "Verified" else "Open"}\n")
            sb.append("- **Details**: ${f.description}\n")
            sb.append("- **Remediation**: ${f.remediation}\n\n")
        }
        return sb.toString()
    }

    private fun upsertFinding(finding: SecurityFinding) {
        _uiState.update { st ->
            if (st.findings.any { it.id == finding.id }) st
            else st.copy(findings = (listOf(finding) + st.findings).take(50))
        }
    }

    private fun inspectPartForFindings(part: PartInfo, channelNumber: Int) {
        val target = "${part.type.label} ${part.partIdHex} (Ch $channelNumber, Slot ${part.slot})"
        if (part.voicePresent && !part.cipherActive) {
            upsertFinding(
                SecurityFinding(
                    id = "unenc_voice_${part.partIdHex}_ch$channelNumber",
                    severity = FindingSeverity.CRITICAL,
                    title = "Unencrypted Voice Bearer",
                    target = target,
                    description = "Ch $channelNumber operates without DECT encryption, exposing voice payload in cleartext.",
                    remediation = "Enable DSC2 AES-128 ciphering and require Early Encryption before call setup."
                )
            )
        }
        if (part.cipherActive && !part.dsc2Supported && part.dscSupported) {
            upsertFinding(
                SecurityFinding(
                    id = "legacy_dsc1_${part.partIdHex}",
                    severity = FindingSeverity.HIGH,
                    title = "Legacy 64-bit DSC1 Stream Cipher",
                    target = target,
                    description = "Device uses deprecated 64-bit DSC1 encryption without DSC2 AES-128 capability.",
                    remediation = "Upgrade base/handset firmware and enforce DSC2 (AES-128) + DSAA2."
                )
            )
        }
        if (part.lateEncryption) {
            upsertFinding(
                SecurityFinding(
                    id = "late_enc_${part.partIdHex}",
                    severity = FindingSeverity.HIGH,
                    title = "Late Encryption Activation",
                    target = target,
                    description = "Voice/signaling bearer began unencrypted before MAC cipher activation.",
                    remediation = "Enable Early Encryption so CC-SETUP and initial voice frames are ciphered."
                )
            )
        }
        if (part.ivReuseCount > 0) {
            upsertFinding(
                SecurityFinding(
                    id = "iv_reuse_${part.partIdHex}",
                    severity = FindingSeverity.CRITICAL,
                    title = "DSC Keystream / IV Reuse Detected",
                    target = target,
                    description = "Observed ${part.ivReuseCount} repeated IV/multiframe keystream event(s), weakening stream cipher confidentiality.",
                    remediation = "Enable periodic re-keying and migrate to DSC2 AES-128."
                )
            )
        }
    }

    fun setFftRange(minDb: Float, maxDb: Float) {
        val safeMin = minDb.coerceIn(-140f, 35f)
        val safeMax = maxDb.coerceIn(safeMin + 5f, 40f)
        _uiState.update { it.copy(fftMinDb = safeMin, fftMaxDb = safeMax) }
    }

    fun setWaterfallRange(minDb: Float, maxDb: Float) {
        val safeMin = minDb.coerceIn(-140f, 35f)
        val safeMax = maxDb.coerceIn(safeMin + 5f, 40f)
        _uiState.update { it.copy(waterfallMinDb = safeMin, waterfallMaxDb = safeMax) }
    }

    fun setIqFormat(format: IqSampleFormat) {
        _uiState.update { it.copy(iqFormat = format) }
    }

    private fun buildHoppingChannelViews(
        bandChannels: List<com.dedective.app.core.DectChannel>,
        chPowers: FloatArray,
        chActive: BooleanArray,
        noiseFloor: Float,
        measuredCount: Int
    ): List<WidebandChannelView> = bandChannels.mapIndexed { idx, ch ->
        val p = chPowers[idx]
        val visited = p > -99f
        val rel = if (visited) p - noiseFloor else 0f
        if (!visited || measuredCount < 4) {
            chActive[idx] = false
        } else {
            chActive[idx] = if (chActive[idx]) rel >= 4.0f else rel >= 7.0f
        }
        WidebandChannelView(
            channelNumber = ch.number,
            freqHz = ch.freqHz,
            smoothedPowerDb = if (visited) p else noiseFloor,
            relativePowerDb = rel,
            active = chActive[idx]
        )
    }

    private fun buildHoppingSlotGrid(
        views: List<WidebandChannelView>,
        prevSlots: List<ByteArray>
    ): List<ByteArray> = List(views.size) { chIdx ->
        val prevRow = prevSlots.getOrNull(chIdx)
        ByteArray(DectConstants.DECT_SLOT_COUNT) { slotIdx ->
            if (!views[chIdx].active) {
                0
            } else {
                val prevVal = prevRow?.getOrNull(slotIdx) ?: 0
                if (prevVal >= 2) prevVal
                else if (slotIdx == 0 || slotIdx == 12) 1
                else 0
            }
        }
    }

    fun startWidebandScan() {
        clearFollowCooldowns()
        startWidebandScanInternal(fromFollowHop = false)
    }

    private fun startWidebandScanInternal(fromFollowHop: Boolean) {
        val prevJob = stopHardwareStreams(stopPcapPlayback = !fromFollowHop)
        val sdrs = UsbSdrDetector.scanConnectedSdrs(getApplication())
        _uiState.update { it.copy(connectedSdrs = sdrs) }

        if (_uiState.value.selectedSource == SourceType.SDRPLAY) {
            releaseWakeLock()
            _uiState.update {
                it.copy(
                    lastError = "SDRplay RSP requires SDRplay's proprietary desktop sdrplay_api daemon (not available on Android). Select Auto, RTL2832U / E4000, HackRF One, or PlutoSDR.",
                    mode = CaptureMode.IDLE
                )
            }
            return
        }

        val hackRfConnected = sdrs.any { it.sourceType == SourceType.HACKRF }
        val rtlUsbConnected = sdrs.any { it.sourceType == SourceType.RTL_SDR }
        val plutoUsbConnected = sdrs.any { it.sourceType == SourceType.PLUTO }
        val usePluto = _uiState.value.selectedSource == SourceType.PLUTO ||
            (_uiState.value.selectedSource == SourceType.AUTO && !hackRfConnected && !rtlUsbConnected && plutoUsbConnected)
        val useRtlTcp = _uiState.value.selectedSource == SourceType.RTL_SDR ||
            (_uiState.value.selectedSource == SourceType.AUTO && !hackRfConnected && rtlUsbConnected)

        if (usePluto) {
            acquireWakeLock()
            activeIsRtl = false
            activeIsUsb = plutoUsbConnected
            startPlutoHoppingScan(prevJob)
            return
        }
        if (useRtlTcp) {
            acquireWakeLock()
            activeIsRtl = true
            if (rtlUsbConnected) {
                activeIsUsb = true
                startRtlUsbHoppingScan(prevJob)
            } else {
                activeIsUsb = false
                startRtlTcpHoppingScan(prevJob)
            }
            return
        }

        if (!hackRfConnected) {
            releaseWakeLock()
            _uiState.update {
                it.copy(
                    lastError = "No HackRF One detected via USB OTG. Connect a HackRF One, select RTL2832U / E4000 or PlutoSDR in Settings, or use \"Load IQ File\" / \"Open PCAP\".",
                    mode = CaptureMode.IDLE
                )
            }
            return
        }

        acquireWakeLock()
        activeIsRtl = false
        activeIsUsb = true
        val band = _uiState.value.activeBand
        val centerFreq = band.centerFreqHz()
        val state = _uiState.value
        val pendingCleanup = sdrCleanupJob

        dsp.reset()
        _uiState.update {
            it.copy(
                mode = CaptureMode.WIDEBAND,
                lastError = null,
                statusMessage = "Opening HackRF One @ ${"%.3f".format(centerFreq / 1e6)} MHz..."
            )
        }

        sdrJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            pendingCleanup?.join()
            prevJob?.join()

            if (!hackRf.openFirstHackRf()) {
                if (sdrJob === myJob) {
                    sdrJob = null
                    releaseWakeLock()
                    _uiState.update { it.copy(lastError = hackRf.lastError, mode = CaptureMode.IDLE) }
                }
                return@launch
            }
            val configured = hackRf.setSampleRate(DectConstants.WIDEBAND_SAMPLE_RATE) &&
                hackRf.setFrequency(centerFreq) &&
                hackRf.setLnaGain(state.lnaGain) &&
                hackRf.setVgaGain(state.vgaGain) &&
                hackRf.setAmpEnable(state.ampEnabled)

            if (!configured) {
                val err = hackRf.lastError ?: "Failed to configure HackRF parameters."
                hackRf.close()
                if (sdrJob === myJob) {
                    sdrJob = null
                    releaseWakeLock()
                    _uiState.update { it.copy(lastError = err, mode = CaptureMode.IDLE) }
                }
                return@launch
            }

            _uiState.update {
                it.copy(
                    mode = CaptureMode.WIDEBAND,
                    lastError = null,
                    statusMessage = "HackRF One streaming ${band.shortName} @ ${"%.3f".format(centerFreq / 1e6)} MHz (FW: ${hackRf.firmwareVersion})"
                )
            }
            appendAudit(AuditSeverity.INFO, "HackRF One wideband RX started: ${band.displayName} (FW ${hackRf.firmwareVersion})")

            var prevWaterfall: List<FloatArray> = emptyList()
            var lastUiUpdateMs = 0L
            var autoTuneTarget: Int? = null
            hackRf.streamReceiveLoop(bufferSizeBytes = DectConstants.FFT_SIZE * 2) { buf, n ->
                if (n < 256) return@streamReceiveLoop
                val now = System.currentTimeMillis()
                if (now - lastUiUpdateMs < 50L) return@streamReceiveLoop
                lastUiUpdateMs = now
                val slice = if (n == buf.size) buf else buf.copyOf(n)
                val snap = dsp.processIqBlock(
                    rawBytes = slice,
                    format = IqSampleFormat.CS8,
                    band = _uiState.value.activeBand,
                    dcBlockEnabled = _uiState.value.dcBlockEnabled,
                    previousWaterfall = prevWaterfall,
                    sourceLabel = "HackRF One (Live)"
                )
                prevWaterfall = snap.waterfallRows
                _uiState.update { it.copy(snapshot = snap) }

                if (_uiState.value.followCall && autoTuneTarget == null) {
                    val candidate = pickFollowChannel(
                        snapshot = snap,
                        nowMs = now,
                        cooldownUntilMs = snapshotFollowCooldowns()
                    )
                    if (candidate != null) {
                        autoTuneTarget = candidate
                        hackRf.stop()
                    }
                }
            }
            val err = hackRf.lastError
            hackRf.close()
            val targetIdx = autoTuneTarget
            if (targetIdx != null && _uiState.value.followCall && sdrJob === myJob) {
                val chNum = _uiState.value.activeBand.channels().getOrNull(targetIdx)?.number ?: targetIdx
                appendAudit(AuditSeverity.INFO, "Follow call: auto-tuning to Ch $chNum")
                sdrJob = null
                tuneChannelInternal(targetIdx, fromFollowHop = true)
                return@launch
            }
            if (sdrJob === myJob) {
                sdrJob = null
                releaseWakeLock()
                _uiState.update {
                    it.copy(
                        mode = CaptureMode.IDLE,
                        lastError = err,
                        statusMessage = if (err == null) "HackRF wideband scan stopped" else err
                    )
                }
            }
        }
    }

    private fun startRtlUsbHoppingScan(prevJob: Job?) {
        val state = _uiState.value
        val band = state.activeBand
        val bandChannels = band.channels()

        _uiState.update {
            it.copy(
                mode = CaptureMode.WIDEBAND,
                lastError = null,
                statusMessage = "Opening RTL2832U via integrated USB-OTG driver..."
            )
        }

        val pendingCleanup = sdrCleanupJob
        sdrJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            pendingCleanup?.join()
            prevJob?.join()
            val opened = withContext(Dispatchers.IO) { rtlUsb.openFirstRtlSdr() }
            if (!opened) {
                if (sdrJob === myJob) {
                    sdrJob = null
                    releaseWakeLock()
                    _uiState.update {
                        it.copy(
                            mode = CaptureMode.IDLE,
                            lastError = rtlUsb.lastError
                        )
                    }
                }
                return@launch
            }

            var autoTuneTarget: Int? = null
            try {
                withContext(Dispatchers.IO) {
                    rtlUsb.setSampleRate(RtlTcpSource.RTL_DECT_SAMPLE_RATE)
                    rtlUsb.setTunerBandwidth(RtlSdrUsbSource.DECT_TUNER_BW_HZ)
                    if (state.rtlPpm != 0) rtlUsb.setFreqCorrection(state.rtlPpm)
                    if (state.lnaGain <= 0) {
                        rtlUsb.setGainMode(false)
                    } else {
                        rtlUsb.setGainMode(true)
                        rtlUsb.setGainTenthsDb(state.lnaGain * 10)
                    }
                    rtlUsb.setFrequency(bandChannels[0].freqHz)
                }

                val tunerInfo = rtlUsb.tunerName
                rtlUsb.tunerWarning?.let { warn -> appendAudit(AuditSeverity.WARN, warn) }
                appendAudit(AuditSeverity.INFO, "RTL2832U USB-OTG hopping scan started (tuner=$tunerInfo, ${band.displayName})")
                _uiState.update {
                    it.copy(statusMessage = "RTL2832U ($tunerInfo, USB) hopping ${band.shortName}")
                }

                val chPowers = FloatArray(bandChannels.size) { -100f }
                val chActive = BooleanArray(bandChannels.size) { false }
                var wfRows = emptyList<FloatArray>()
                var currentIdx = 0
                var hopsDone = 0
                var buffersOnHop = 0
                var hopPeakDb = -100f
                var hopStartMs = System.currentTimeMillis()

                rtlUsb.streamReceiveLoop(bufferSizeBytes = 32_768) { buf, n ->
                    if (n < 256) return@streamReceiveLoop
                    // Discard first post-tune buffer (stale RTL2832U FIFO + E4000 PLL transient)
                    if (buffersOnHop == 0) {
                        buffersOnHop = 1
                        hopStartMs = System.currentTimeMillis()
                        return@streamReceiveLoop
                    }
                    buffersOnHop++
                    val now = System.currentTimeMillis()
                    val pDb = RtlTcpSource.measureCu8PowerDb(buf, n)
                    if (pDb > hopPeakDb) hopPeakDb = pDb

                    val elapsedMs = now - hopStartMs
                    val estFloor = if (hopsDone >= 4) computeHoppingNoiseFloor(chPowers) else -100f
                    val prevOrCur = maxOf(chPowers[currentIdx], hopPeakDb)
                    val isQuiet = hopsDone >= 4 && (prevOrCur - estFloor) < 5.0f
                    val targetDwellMs = if (isQuiet) 55L else 140L

                    if (elapsedMs >= targetDwellMs && buffersOnHop >= 3) {
                        chPowers[currentIdx] = if (chPowers[currentIdx] <= -99f) hopPeakDb else (chPowers[currentIdx] * 0.45f + hopPeakDb * 0.55f)
                        hopsDone++
                        val measuredCount = chPowers.count { it > -99f }
                        val noiseFloor = computeHoppingNoiseFloor(chPowers)
                        val views = buildHoppingChannelViews(bandChannels, chPowers, chActive, noiseFloor, measuredCount)
                        val slotGrid = buildHoppingSlotGrid(views, _uiState.value.snapshot.slotState)
                        val specRow = buildHoppingSpectrumRow(band, chPowers, noiseFloor)
                        wfRows = (listOf(specRow) + wfRows).take(64)
                        val snap = WidebandSnapshot(
                            ready = true,
                            bufferedSamples = n / 2,
                            noiseFloorDb = noiseFloor,
                            fftDb = specRow,
                            waterfallRows = wfRows,
                            slotState = slotGrid,
                            channels = views,
                            sourceLabel = "RTL2832U ($tunerInfo, USB)"
                        )
                        _uiState.update { it.copy(snapshot = snap) }

                        if (_uiState.value.followCall && autoTuneTarget == null && hopsDone >= bandChannels.size) {
                            val candidate = pickFollowChannel(
                                snapshot = snap,
                                nowMs = now,
                                cooldownUntilMs = snapshotFollowCooldowns()
                            )
                            if (candidate != null) {
                                autoTuneTarget = candidate
                                rtlUsb.stop()
                                return@streamReceiveLoop
                            }
                        }

                        currentIdx = (currentIdx + 1) % bandChannels.size
                        rtlUsb.setFrequency(bandChannels[currentIdx].freqHz)
                        buffersOnHop = 0
                        hopPeakDb = -100f
                        hopStartMs = System.currentTimeMillis()
                    }
                }
            } finally {
                withContext(NonCancellable + Dispatchers.IO) {
                    rtlUsb.close()
                }
            }

            val err = rtlUsb.lastError
            val targetIdx = autoTuneTarget
            if (targetIdx != null && _uiState.value.followCall && sdrJob === myJob) {
                val chNum = bandChannels.getOrNull(targetIdx)?.number ?: targetIdx
                appendAudit(AuditSeverity.INFO, "Follow call: auto-tuning RTL2832U (USB) to Ch $chNum")
                sdrJob = null
                tuneChannelInternal(targetIdx, fromFollowHop = true)
                return@launch
            }
            if (sdrJob === myJob) {
                sdrJob = null
                releaseWakeLock()
                _uiState.update {
                    it.copy(
                        mode = CaptureMode.IDLE,
                        lastError = err,
                        statusMessage = if (err == null) "RTL2832U USB scan stopped" else err
                    )
                }
            }
        }
    }

    private fun startRtlTcpHoppingScan(prevJob: Job?) {
        val state = _uiState.value
        val band = state.activeBand
        val bandChannels = band.channels()
        val host = state.rtlTcpHost.ifBlank { "127.0.0.1" }
        val port = state.rtlTcpPort.toIntOrNull()?.coerceIn(1, 65535) ?: 1234

        _uiState.update {
            it.copy(
                mode = CaptureMode.WIDEBAND,
                lastError = null,
                statusMessage = "Connecting to rtl_tcp ($host:$port)..."
            )
        }

        val pendingCleanup = sdrCleanupJob
        sdrJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            pendingCleanup?.join()
            prevJob?.join()
            if (!rtlTcp.connect(host, port)) {
                if (sdrJob === myJob) {
                    sdrJob = null
                    releaseWakeLock()
                    _uiState.update {
                        it.copy(
                            mode = CaptureMode.IDLE,
                            lastError = rtlTcp.lastError
                        )
                    }
                }
                return@launch
            }

            withContext(Dispatchers.IO) {
                rtlTcp.setSampleRate(RtlTcpSource.RTL_DECT_SAMPLE_RATE)
                if (state.rtlPpm != 0) rtlTcp.setFreqCorrection(state.rtlPpm)
                if (state.lnaGain <= 0) {
                    rtlTcp.setGainMode(false)
                } else {
                    rtlTcp.setGainMode(true)
                    rtlTcp.setGainTenthsDb(state.lnaGain * 10)
                }
                rtlTcp.setAgcMode(false)
                rtlTcp.setFrequency(bandChannels[0].freqHz)
            }

            val tunerInfo = rtlTcp.tunerName
            rtlTcp.tunerWarning?.let { warn ->
                appendAudit(AuditSeverity.WARN, warn)
            }
            appendAudit(AuditSeverity.INFO, "RTL-TCP hopping scan started ($host:$port, tuner=$tunerInfo, ${band.displayName})")
            _uiState.update {
                it.copy(
                    statusMessage = "RTL2832U ($tunerInfo) hopping ${band.shortName} @ $host:$port"
                )
            }

            val chPowers = FloatArray(bandChannels.size) { -100f }
            val chActive = BooleanArray(bandChannels.size) { false }
            var wfRows = emptyList<FloatArray>()
            var currentIdx = 0
            var hopsDone = 0
            var buffersOnHop = 0
            var hopPeakDb = -100f
            var hopStartMs = System.currentTimeMillis()
            var autoTuneTarget: Int? = null

            rtlTcp.streamReceiveLoop(bufferSizeBytes = 32_768) { buf, n ->
                if (n < 256) return@streamReceiveLoop
                if (buffersOnHop == 0) {
                    buffersOnHop = 1
                    hopStartMs = System.currentTimeMillis()
                    return@streamReceiveLoop
                }
                buffersOnHop++
                val now = System.currentTimeMillis()
                val pDb = RtlTcpSource.measureCu8PowerDb(buf, n)
                if (pDb > hopPeakDb) hopPeakDb = pDb

                val elapsedMs = now - hopStartMs
                val estFloor = if (hopsDone >= 4) computeHoppingNoiseFloor(chPowers) else -100f
                val prevOrCur = maxOf(chPowers[currentIdx], hopPeakDb)
                val isQuiet = hopsDone >= 4 && (prevOrCur - estFloor) < 5.0f
                val targetDwellMs = if (isQuiet) 55L else 140L

                if (elapsedMs >= targetDwellMs && buffersOnHop >= 3) {
                    chPowers[currentIdx] = if (chPowers[currentIdx] <= -99f) hopPeakDb else (chPowers[currentIdx] * 0.45f + hopPeakDb * 0.55f)
                    hopsDone++
                    val measuredCount = chPowers.count { it > -99f }
                    val noiseFloor = computeHoppingNoiseFloor(chPowers)
                    val views = buildHoppingChannelViews(bandChannels, chPowers, chActive, noiseFloor, measuredCount)
                    val slotGrid = buildHoppingSlotGrid(views, _uiState.value.snapshot.slotState)
                    val specRow = buildHoppingSpectrumRow(band, chPowers, noiseFloor)
                    wfRows = (listOf(specRow) + wfRows).take(64)
                    val snap = WidebandSnapshot(
                        ready = true,
                        bufferedSamples = n / 2,
                        noiseFloorDb = noiseFloor,
                        fftDb = specRow,
                        waterfallRows = wfRows,
                        slotState = slotGrid,
                        channels = views,
                        sourceLabel = "RTL2832U ($tunerInfo)"
                    )
                    _uiState.update { it.copy(snapshot = snap) }

                    if (_uiState.value.followCall && autoTuneTarget == null && hopsDone >= bandChannels.size) {
                        val candidate = pickFollowChannel(
                            snapshot = snap,
                            nowMs = now,
                            cooldownUntilMs = snapshotFollowCooldowns()
                        )
                        if (candidate != null) {
                            autoTuneTarget = candidate
                            rtlTcp.stop()
                            return@streamReceiveLoop
                        }
                    }

                    currentIdx = (currentIdx + 1) % bandChannels.size
                    rtlTcp.setFrequency(bandChannels[currentIdx].freqHz)
                    buffersOnHop = 0
                    hopPeakDb = -100f
                    hopStartMs = System.currentTimeMillis()
                }
            }

            val err = rtlTcp.lastError
            rtlTcp.close()
            val targetIdx = autoTuneTarget
            if (targetIdx != null && _uiState.value.followCall && sdrJob === myJob) {
                val chNum = bandChannels.getOrNull(targetIdx)?.number ?: targetIdx
                appendAudit(AuditSeverity.INFO, "Follow call: auto-tuning RTL2832U to Ch $chNum")
                sdrJob = null
                tuneChannelInternal(targetIdx, fromFollowHop = true)
                return@launch
            }
            if (sdrJob === myJob) {
                sdrJob = null
                releaseWakeLock()
                _uiState.update {
                    it.copy(
                        mode = CaptureMode.IDLE,
                        lastError = err,
                        statusMessage = if (err == null) "RTL-TCP scan stopped" else err
                    )
                }
            }
        }
    }

    private fun startPlutoHoppingScan(prevJob: Job?) {
        val state = _uiState.value
        val band = state.activeBand
        val bandChannels = band.channels()
        val host = state.plutoHost.ifBlank { PlutoIioSource.DEFAULT_HOST }
        val port = state.plutoPort.toIntOrNull()?.coerceIn(1, 65535) ?: PlutoIioSource.DEFAULT_PORT

        _uiState.update {
            it.copy(
                mode = CaptureMode.WIDEBAND,
                lastError = null,
                statusMessage = "Connecting to PlutoSDR ($host:$port)..."
            )
        }

        val pendingCleanup = sdrCleanupJob
        sdrJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            pendingCleanup?.join()
            prevJob?.join()
            if (!pluto.connect(host, port)) {
                if (sdrJob === myJob) {
                    sdrJob = null
                    releaseWakeLock()
                    _uiState.update {
                        it.copy(
                            mode = CaptureMode.IDLE,
                            lastError = pluto.lastError
                        )
                    }
                }
                return@launch
            }

            withContext(Dispatchers.IO) {
                pluto.setSampleRate(DectConstants.SAMPLE_RATE)
                pluto.setManualGain(state.lnaGain)
                pluto.setFrequency(bandChannels[0].freqHz)
            }

            appendAudit(AuditSeverity.INFO, "PlutoSDR hopping scan started ($host:$port, ${band.displayName})")
            _uiState.update {
                it.copy(
                    statusMessage = "PlutoSDR hopping ${band.shortName} @ $host:$port"
                )
            }

            val chPowers = FloatArray(bandChannels.size) { -100f }
            val chActive = BooleanArray(bandChannels.size) { false }
            var wfRows = emptyList<FloatArray>()
            var currentIdx = 0
            var hopsDone = 0
            var buffersOnHop = 0
            var hopPeakDb = -100f
            var hopStartMs = System.currentTimeMillis()
            var autoTuneTarget: Int? = null

            pluto.streamReceiveLoop(bufferSamples = PlutoIioSource.DEFAULT_BUFFER_SAMPLES) { buf, n ->
                if (n < 256) return@streamReceiveLoop
                if (buffersOnHop == 0) {
                    buffersOnHop = 1
                    hopStartMs = System.currentTimeMillis()
                    return@streamReceiveLoop
                }
                buffersOnHop++
                val now = System.currentTimeMillis()
                val pDb = PlutoIioSource.measureCs8PowerDb(buf, n)
                if (pDb > hopPeakDb) hopPeakDb = pDb

                val elapsedMs = now - hopStartMs
                val estFloor = if (hopsDone >= 4) computeHoppingNoiseFloor(chPowers) else -100f
                val prevOrCur = maxOf(chPowers[currentIdx], hopPeakDb)
                val isQuiet = hopsDone >= 4 && (prevOrCur - estFloor) < 5.0f
                val targetDwellMs = if (isQuiet) 55L else 140L

                if (elapsedMs >= targetDwellMs && buffersOnHop >= 3) {
                    chPowers[currentIdx] = if (chPowers[currentIdx] <= -99f) hopPeakDb else (chPowers[currentIdx] * 0.45f + hopPeakDb * 0.55f)
                    hopsDone++
                    val measuredCount = chPowers.count { it > -99f }
                    val noiseFloor = computeHoppingNoiseFloor(chPowers)
                    val views = buildHoppingChannelViews(bandChannels, chPowers, chActive, noiseFloor, measuredCount)
                    val slotGrid = buildHoppingSlotGrid(views, _uiState.value.snapshot.slotState)
                    val specRow = buildHoppingSpectrumRow(band, chPowers, noiseFloor)
                    wfRows = (listOf(specRow) + wfRows).take(64)
                    val snap = WidebandSnapshot(
                        ready = true,
                        bufferedSamples = n / 2,
                        noiseFloorDb = noiseFloor,
                        fftDb = specRow,
                        waterfallRows = wfRows,
                        slotState = slotGrid,
                        channels = views,
                        sourceLabel = "PlutoSDR ($host)"
                    )
                    _uiState.update { it.copy(snapshot = snap) }

                    if (_uiState.value.followCall && autoTuneTarget == null && hopsDone >= bandChannels.size) {
                        val candidate = pickFollowChannel(
                            snapshot = snap,
                            nowMs = now,
                            cooldownUntilMs = snapshotFollowCooldowns()
                        )
                        if (candidate != null) {
                            autoTuneTarget = candidate
                            pluto.stop()
                            return@streamReceiveLoop
                        }
                    }

                    currentIdx = (currentIdx + 1) % bandChannels.size
                    pluto.setFrequency(bandChannels[currentIdx].freqHz)
                    buffersOnHop = 0
                    hopPeakDb = -100f
                    hopStartMs = System.currentTimeMillis()
                }
            }

            val err = pluto.lastError
            pluto.close()
            val targetIdx = autoTuneTarget
            if (targetIdx != null && _uiState.value.followCall && sdrJob === myJob) {
                val chNum = bandChannels.getOrNull(targetIdx)?.number ?: targetIdx
                appendAudit(AuditSeverity.INFO, "Follow call: auto-tuning PlutoSDR to Ch $chNum")
                sdrJob = null
                tuneChannelInternal(targetIdx, fromFollowHop = true)
                return@launch
            }
            if (sdrJob === myJob) {
                sdrJob = null
                releaseWakeLock()
                _uiState.update {
                    it.copy(
                        mode = CaptureMode.IDLE,
                        lastError = err,
                        statusMessage = if (err == null) "PlutoSDR scan stopped" else err
                    )
                }
            }
        }
    }

    private fun stopHardwareStreams(stopPcapPlayback: Boolean): Job? {
        ppmJob?.cancel()
        ppmJob = null
        playbackJob?.cancel()
        playbackJob = null
        activeReceiver = null
        activeIsRtl = false
        activeIsUsb = false
        val prevJob = sdrJob
        sdrJob = null
        val prevCleanup = sdrCleanupJob
        hackRf.stop()
        hackRf.close()
        rtlUsb.stop()
        rtlTcp.stop()
        rtlTcp.close()
        pluto.stop()
        pluto.close()
        prevJob?.cancel()
        sdrCleanupJob = viewModelScope.launch(Dispatchers.IO) {
            prevCleanup?.join()
            prevJob?.join()
            rtlUsb.close()
        }
        if (stopPcapPlayback) {
            stopPcapAudio()
        } else {
            audioTrack.stop()
        }
        return prevJob
    }

    fun stopCapture() {
        clearFollowCooldowns()
        stopHardwareStreams(stopPcapPlayback = true)
        releaseWakeLock()
        _uiState.update {
            it.copy(
                mode = CaptureMode.IDLE,
                isProcessingFile = false,
                isAudioPlaying = false,
                ppmCalibrating = false,
                statusMessage = "Capture stopped"
            )
        }
    }

    fun tuneChannel(channelIndex: Int) {
        tuneChannelInternal(channelIndex, fromFollowHop = false)
    }

    private fun tuneChannelInternal(channelIndex: Int, fromFollowHop: Boolean) {
        val band = _uiState.value.activeBand
        val bandChannels = band.channels()
        if (channelIndex !in bandChannels.indices) return
        val ch = bandChannels[channelIndex]

        val prevJob = stopHardwareStreams(stopPcapPlayback = !fromFollowHop)
        val pendingCleanup = sdrCleanupJob

        if (_uiState.value.selectedSource == SourceType.SDRPLAY) {
            releaseWakeLock()
            _uiState.update {
                it.copy(
                    tunedChannelIndex = channelIndex,
                    mode = CaptureMode.IDLE,
                    currentTab = AppTab.CHANNEL,
                    isAudioPlaying = false,
                    ppmCalibrating = false,
                    lastError = "SDRplay RSP requires SDRplay's proprietary desktop sdrplay_api daemon (not available on Android). Select Auto, RTL2832U / E4000, HackRF One, or PlutoSDR."
                )
            }
            return
        }

        val sdrs = UsbSdrDetector.scanConnectedSdrs(getApplication())
        val hasHackRf = sdrs.any { it.sourceType == SourceType.HACKRF }
        val hasRtlUsb = sdrs.any { it.sourceType == SourceType.RTL_SDR }
        val hasPlutoUsb = sdrs.any { it.sourceType == SourceType.PLUTO }
        val usePluto = _uiState.value.selectedSource == SourceType.PLUTO ||
            (_uiState.value.selectedSource == SourceType.AUTO && !hasHackRf && !hasRtlUsb && hasPlutoUsb)
        val useRtlTcp = _uiState.value.selectedSource == SourceType.RTL_SDR ||
            (_uiState.value.selectedSource == SourceType.AUTO && !hasHackRf && hasRtlUsb)

        val hasHardware = usePluto || useRtlTcp || hasHackRf
        if (!hasHardware) {
            releaseWakeLock()
            _uiState.update {
                it.copy(
                    tunedChannelIndex = channelIndex,
                    mode = CaptureMode.IDLE,
                    currentTab = AppTab.CHANNEL,
                    selectedSlotPair = null,
                    isAudioPlaying = false,
                    ppmCalibrating = false,
                    statusMessage = "Viewing Ch ${ch.number} (${ch.formattedMhz} MHz) — connect an SDR for live RX"
                )
            }
            return
        }

        acquireWakeLock()
        activeIsRtl = useRtlTcp
        activeIsUsb = when {
            usePluto -> hasPlutoUsb
            useRtlTcp -> hasRtlUsb
            else -> hasHackRf
        }
        val state = _uiState.value
        _uiState.update {
            it.copy(
                tunedChannelIndex = channelIndex,
                mode = CaptureMode.NARROWBAND,
                currentTab = AppTab.CHANNEL,
                selectedSlotPair = null,
                ppmCalibrating = false,
                packetsSeen = 0L,
                parts = emptyList(),
                audioFramesPlayed = 0L,
                lastError = null,
                statusMessage = when {
                    usePluto -> "Connecting PlutoSDR on Ch ${ch.number} (${ch.formattedMhz} MHz)..."
                    useRtlTcp -> "Connecting RTL2832U on Ch ${ch.number} (${ch.formattedMhz} MHz)..."
                    else -> "Opening HackRF One on Ch ${ch.number} (${ch.formattedMhz} MHz)..."
                }
            )
        }
        appendAudit(AuditSeverity.INFO, "Tuned monitor to Ch ${ch.number} (${ch.formattedMhz} MHz)")

        var livePktCount = 0L
        var liveAudioFrames = 0L
        var followHadVoice = false
        var lastVoiceSeenMs = 0L
        var returnToWideband = false
        var followTimeoutReason: String? = null

        fun checkFollowTimeout(now: Long, streamStartedAtMs: Long, stopSource: () -> Unit): Boolean {
            if (!_uiState.value.followCall || returnToWideband) return false
            if (followHadVoice && (now - lastVoiceSeenMs > FOLLOW_VOICE_TIMEOUT_MS)) {
                returnToWideband = true
                followTimeoutReason = "voice ended"
                recordFollowCooldown(channelIndex, now, FOLLOW_VOICE_COOLDOWN_MS)
                stopSource()
                return true
            }
            if (!followHadVoice && (now - streamStartedAtMs > FOLLOW_IDLE_BEACON_DWELL_MS)) {
                returnToWideband = true
                followTimeoutReason = "idle carrier (no voice)"
                recordFollowCooldown(channelIndex, now, FOLLOW_IDLE_COOLDOWN_MS)
                stopSource()
                return true
            }
            return false
        }

        fun emitMixedAudio(slotNum: Int, frame: ShortArray) {
            val selPair = _uiState.value.selectedSlotPair
            if (selPair != null && (slotNum % 12) != selPair) return
            if (!_uiState.value.audioEnabled && wavWriter == null) return
            val outFrame = mixTdmaVoiceBurst(slotNum, frame) ?: return
            val processed = if (_uiState.value.voiceFilterEnabled) {
                voiceProcessor.process(outFrame)
            } else {
                outFrame
            }
            if (_uiState.value.audioEnabled) audioTrack.writePcm(processed)
            runCatching { wavWriter?.writePcm(processed) }
            liveAudioFrames++
        }

        val receiver = DectPacketReceiver(
            onPacket = { pkt ->
                livePktCount++
                if (pkt.partSnapshot.voicePresent || pkt.pcm80 != null) {
                    followHadVoice = true
                    lastVoiceSeenMs = System.currentTimeMillis()
                }

                // If user isolated a slot pair that handed over / ended, release isolation so audio doesn't stay muted
                val curSel = _uiState.value.selectedSlotPair
                if (curSel != null && pkt.activeParts.isNotEmpty() && pkt.activeParts.none { (it.slot % 12) == curSel }) {
                    resetAudioMixer()
                    _uiState.update { it.copy(selectedSlotPair = null) }
                }

                // Optional live PCAP write (includes signaling/idle & decrypted B-field when key active)
                runCatching {
                    pcapWriter?.writePacket(
                        isPp = pkt.isPp,
                        channel = ch.number,
                        slot = pkt.slot,
                        frameNum = pkt.frameNum,
                        afield = pkt.afield,
                        bfield = pkt.bfieldForPcap,
                        xcrc = pkt.xcrc
                    )
                }

                val pcm = pkt.pcm80
                if (pcm != null) {
                    emitMixedAudio(pkt.slot, pcm)
                }

                if (livePktCount % 10L == 0L || livePktCount <= 5L) {
                    inspectPartForFindings(pkt.partSnapshot, ch.number)
                    val aHex = pkt.afield.joinToString(" ") { "%02X".format(it) }
                    val bHex = pkt.bfieldForPcap.take(12).joinToString(" ") { "%02X".format(it) }
                    val isVoice = pkt.pcm80 != null || pkt.partSnapshot.voicePresent
                    val d80Now = _uiState.value.d80Enabled
                    val frameEntry = DecodedFrameEntry(
                        id = ++frameSeq,
                        timestampMs = System.currentTimeMillis(),
                        category = if (isVoice) FrameCategory.VOICE else FrameCategory.MAC,
                        label = if (isVoice) {
                            if (d80Now) "B-FIELD G.722" else "B-FIELD G.721"
                        } else {
                            if (pkt.isPp) "PP A-FIELD" else "RFP A-FIELD"
                        },
                        detail = "${pkt.partSnapshot.type.label} ${pkt.partSnapshot.partIdHex} • Slot ${pkt.slot} • ${if (pkt.partSnapshot.cipherActive) "Encrypted" else "Cleartext"}",
                        channel = ch.number,
                        slot = pkt.slot,
                        cipherActive = pkt.partSnapshot.cipherActive,
                        aFieldHex = aHex,
                        bFieldHex = bHex
                    )
                    val newSlotRow = ByteArray(DectConstants.DECT_SLOT_COUNT)
                    var anyVoice = false
                    var anyQt = false
                    var vOk = 0L
                    var vFail = 0L
                    var vSkip = 0L
                    for (part in pkt.activeParts) {
                        if (part.voicePresent) anyVoice = true
                        if (part.qtSynced) anyQt = true
                        vOk += part.voiceFramesOk
                        vFail += part.voiceXcrcFail
                        vSkip += part.voiceSkipped
                        if (part.slot in 0 until DectConstants.DECT_SLOT_COUNT) {
                            val code: Byte = when {
                                part.voicePresent && part.type == PartType.PP -> 5
                                part.voicePresent -> 4
                                part.qtSynced && part.type == PartType.PP -> 3
                                part.qtSynced -> 2
                                else -> 1
                            }
                            if (code > newSlotRow[part.slot]) newSlotRow[part.slot] = code
                        }
                    }
                    _uiState.update { cur ->
                        val updatedSlots = cur.snapshot.slotState.mapIndexed { idx, row ->
                            if (idx == channelIndex) newSlotRow else row
                        }
                        val updatedChannels = cur.snapshot.channels.mapIndexed { idx, cv ->
                            if (idx == channelIndex) {
                                cv.copy(
                                    active = true,
                                    voiceDetected = anyVoice,
                                    qtSynced = anyQt,
                                    activeParts = pkt.activeParts.size,
                                    packetsSeen = livePktCount,
                                    voiceFramesOk = vOk,
                                    voiceXcrcFail = vFail,
                                    voiceSkipped = vSkip
                                )
                            } else cv
                        }
                        cur.copy(
                            packetsSeen = livePktCount,
                            parts = pkt.activeParts,
                            isAudioPlaying = audioTrack.isRunning(),
                            audioFramesPlayed = liveAudioFrames,
                            pcapPacketsWritten = pcapWriter?.packetCount ?: cur.pcapPacketsWritten,
                            decodedFrames = (listOf(frameEntry) + cur.decodedFrames).take(50),
                            snapshot = cur.snapshot.copy(
                                ready = true,
                                slotState = updatedSlots,
                                channels = updatedChannels
                            )
                        )
                    }
                }
            },
            onAuditEntry = { entry ->
                appendAudit(entry.severity, entry.message)
            },
            onAuthEvent = { ev ->
                _uiState.update { st ->
                    st.copy(
                        recoveryRsPairHex = ev.rsPairHex ?: st.recoveryRsPairHex,
                        recoveryRsAuthHex = ev.rsAuthHex ?: st.recoveryRsAuthHex,
                        recoveryRandFHex = ev.randFHex ?: st.recoveryRandFHex,
                        recoveryRes1Hex = ev.res1Hex ?: st.recoveryRes1Hex
                    )
                }
                appendAudit(
                    AuditSeverity.INFO,
                    "Captured DSAA auth field: " +
                        listOfNotNull(
                            ev.rsPairHex?.let { "RS_pair=$it" },
                            ev.rsAuthHex?.let { "RS=$it" },
                            ev.randFHex?.let { "RAND_F=$it" },
                            ev.res1Hex?.let { "RES1=$it" }
                        ).joinToString(" ")
                )
            },
            onCipheredBfield = { iv, isPp, bfield ->
                if (NativeCryptoAttack.isLoaded) {
                    val liveKs = File(exportsDir(), "live_ks.bin")
                    if (NativeCryptoAttack.nativeAppendSilenceSample(liveKs.absolutePath, iv, isPp, bfield)) {
                        _uiState.update { it.copy(liveKsSamplesCount = it.liveKsSamplesCount + 1L) }
                    }
                }
            },
            onComfortPcm = { slotNum, _, pcm ->
                emitMixedAudio(slotNum, pcm)
            }
        )

        sdrJob = viewModelScope.launch {
            val myJob = coroutineContext[Job]
            pendingCleanup?.join()
            prevJob?.join()
            if (sdrJob !== myJob) return@launch

            val curState = _uiState.value
            receiver.d80Enabled = curState.d80Enabled
            receiver.bfieldFormat = curState.bfieldFormat
            receiver.setCipherKey(activeKeyBytes)
            activeReceiver = receiver

            voiceProcessor.reset()
            resetAudioMixer()
            audioTrack.applyGain(curState.audioEnabled, curState.audioMuted, curState.audioVolume)
            if (curState.audioEnabled) audioTrack.start()
            _uiState.update { it.copy(isAudioPlaying = audioTrack.isRunning()) }

            fun teardownChannelSession(err: String?) {
                if (activeReceiver === receiver) {
                    activeReceiver = null
                }
                if (sdrJob === myJob) {
                    sdrJob = null
                    audioTrack.stop()
                    releaseWakeLock()
                    _uiState.update {
                        it.copy(
                            mode = CaptureMode.IDLE,
                            isAudioPlaying = false,
                            lastError = err ?: it.lastError
                        )
                    }
                }
            }

            if (usePluto) {
                val host = curState.plutoHost.ifBlank { PlutoIioSource.DEFAULT_HOST }
                val port = curState.plutoPort.toIntOrNull()?.coerceIn(1, 65535) ?: PlutoIioSource.DEFAULT_PORT
                if (!pluto.connect(host, port)) {
                    teardownChannelSession(pluto.lastError)
                    return@launch
                }
                withContext(Dispatchers.IO) {
                    pluto.setSampleRate(DectConstants.SAMPLE_RATE)
                    pluto.setManualGain(curState.lnaGain)
                    pluto.setFrequency(ch.freqHz)
                }
                _uiState.update {
                    it.copy(
                        statusMessage = "PlutoSDR RX on Ch ${ch.number} (${ch.formattedMhz} MHz, ${if (_uiState.value.d80Enabled) "D80/G.722" else "P32/G.721"})"
                    )
                }
                val streamStartedAtMs = System.currentTimeMillis()
                pluto.streamReceiveLoop(bufferSamples = PlutoIioSource.DEFAULT_BUFFER_SAMPLES) { buf, n ->
                    receiver.processCs8Buffer(buf, n, _uiState.value.dcBlockEnabled)
                    checkFollowTimeout(System.currentTimeMillis(), streamStartedAtMs) { pluto.stop() }
                }
                val err = pluto.lastError
                pluto.close()
                if (activeReceiver === receiver) activeReceiver = null
                audioTrack.stop()
                if (returnToWideband && _uiState.value.followCall && sdrJob === myJob) {
                    appendAudit(AuditSeverity.INFO, "Follow call: ${followTimeoutReason ?: "timeout"} on Ch ${ch.number}, returning to PlutoSDR scan")
                    sdrJob = null
                    startWidebandScanInternal(fromFollowHop = true)
                    return@launch
                }
                teardownChannelSession(err)
                return@launch
            }

            if (useRtlTcp && hasRtlUsb) {
                val opened = withContext(Dispatchers.IO) { rtlUsb.openFirstRtlSdr() }
                if (!opened) {
                    teardownChannelSession(rtlUsb.lastError)
                    return@launch
                }
                try {
                    withContext(Dispatchers.IO) {
                        rtlUsb.setSampleRate(RtlTcpSource.RTL_DECT_SAMPLE_RATE)
                        rtlUsb.setTunerBandwidth(RtlSdrUsbSource.DECT_TUNER_BW_HZ)
                        if (curState.rtlPpm != 0) rtlUsb.setFreqCorrection(curState.rtlPpm)
                        if (curState.lnaGain <= 0) {
                            rtlUsb.setGainMode(false)
                        } else {
                            rtlUsb.setGainMode(true)
                            rtlUsb.setGainTenthsDb(curState.lnaGain * 10)
                        }
                        rtlUsb.setFrequency(ch.freqHz)
                    }
                    val tunerInfo = rtlUsb.tunerName
                    rtlUsb.tunerWarning?.let { warn -> appendAudit(AuditSeverity.WARN, warn) }
                    _uiState.update {
                        it.copy(
                            statusMessage = "RTL2832U ($tunerInfo, USB) RX on Ch ${ch.number} (${ch.formattedMhz} MHz, ${if (_uiState.value.d80Enabled) "D80/G.722" else "P32/G.721"})"
                        )
                    }
                    val streamStartedAtMs = System.currentTimeMillis()
                    val rxQueue = Channel<ByteArray>(capacity = 8, onBufferOverflow = BufferOverflow.DROP_OLDEST)
                    val dspJob = viewModelScope.launch(Dispatchers.Default) {
                        val upsampler = RtlTcpSource.Cu8Upsampler2x()
                        val cs8Buf = ByteArray(65_536)
                        for (chunk in rxQueue) {
                            val cs8Len = upsampler.process(chunk, chunk.size, cs8Buf)
                            if (cs8Len > 0) {
                                receiver.processCs8Buffer(cs8Buf, cs8Len, _uiState.value.dcBlockEnabled)
                            }
                            if (checkFollowTimeout(System.currentTimeMillis(), streamStartedAtMs) { rtlUsb.stop() }) {
                                break
                            }
                        }
                    }
                    try {
                        rtlUsb.streamReceiveLoop(bufferSizeBytes = 32_768) { buf, n ->
                            rxQueue.trySend(if (n == buf.size) buf.copyOf() else buf.copyOf(n))
                        }
                    } finally {
                        rxQueue.close()
                        dspJob.join()
                    }
                } finally {
                    if (activeReceiver === receiver) activeReceiver = null
                    if (sdrJob === myJob) audioTrack.stop()
                    withContext(NonCancellable + Dispatchers.IO) {
                        rtlUsb.close()
                    }
                }
                val err = rtlUsb.lastError
                if (returnToWideband && _uiState.value.followCall && sdrJob === myJob) {
                    appendAudit(AuditSeverity.INFO, "Follow call: ${followTimeoutReason ?: "timeout"} on Ch ${ch.number}, returning to RTL2832U USB scan")
                    sdrJob = null
                    startWidebandScanInternal(fromFollowHop = true)
                    return@launch
                }
                teardownChannelSession(err)
                return@launch
            }

            if (useRtlTcp) {
                val host = curState.rtlTcpHost.ifBlank { "127.0.0.1" }
                val port = curState.rtlTcpPort.toIntOrNull()?.coerceIn(1, 65535) ?: 1234
                if (!rtlTcp.connect(host, port)) {
                    teardownChannelSession(rtlTcp.lastError)
                    return@launch
                }
                withContext(Dispatchers.IO) {
                    rtlTcp.setSampleRate(RtlTcpSource.RTL_DECT_SAMPLE_RATE)
                    if (curState.rtlPpm != 0) rtlTcp.setFreqCorrection(curState.rtlPpm)
                    if (curState.lnaGain <= 0) {
                        rtlTcp.setGainMode(false)
                    } else {
                        rtlTcp.setGainMode(true)
                        rtlTcp.setGainTenthsDb(curState.lnaGain * 10)
                    }
                    rtlTcp.setAgcMode(false)
                    rtlTcp.setFrequency(ch.freqHz)
                }
                val tunerInfo = rtlTcp.tunerName
                rtlTcp.tunerWarning?.let { warn -> appendAudit(AuditSeverity.WARN, warn) }
                _uiState.update {
                    it.copy(
                        statusMessage = "RTL2832U ($tunerInfo) RX on Ch ${ch.number} (${ch.formattedMhz} MHz, ${if (_uiState.value.d80Enabled) "D80/G.722" else "P32/G.721"})"
                    )
                }
                val streamStartedAtMs = System.currentTimeMillis()
                val rxQueue = Channel<ByteArray>(capacity = 8, onBufferOverflow = BufferOverflow.DROP_OLDEST)
                val dspJob = viewModelScope.launch(Dispatchers.Default) {
                    val upsampler = RtlTcpSource.Cu8Upsampler2x()
                    val cs8Buf = ByteArray(65_536)
                    for (chunk in rxQueue) {
                        val cs8Len = upsampler.process(chunk, chunk.size, cs8Buf)
                        if (cs8Len > 0) {
                            receiver.processCs8Buffer(cs8Buf, cs8Len, _uiState.value.dcBlockEnabled)
                        }
                        if (checkFollowTimeout(System.currentTimeMillis(), streamStartedAtMs) { rtlTcp.stop() }) {
                            break
                        }
                    }
                }
                try {
                    rtlTcp.streamReceiveLoop(bufferSizeBytes = 32_768) { buf, n ->
                        rxQueue.trySend(if (n == buf.size) buf.copyOf() else buf.copyOf(n))
                    }
                } finally {
                    rxQueue.close()
                    dspJob.join()
                }
                val err = rtlTcp.lastError
                rtlTcp.close()
                if (activeReceiver === receiver) activeReceiver = null
                if (sdrJob === myJob) audioTrack.stop()
                if (returnToWideband && _uiState.value.followCall && sdrJob === myJob) {
                    appendAudit(AuditSeverity.INFO, "Follow call: ${followTimeoutReason ?: "timeout"} on Ch ${ch.number}, returning to RTL-TCP scan")
                    sdrJob = null
                    startWidebandScanInternal(fromFollowHop = true)
                    return@launch
                }
                teardownChannelSession(err)
                return@launch
            }

            if (!hackRf.openFirstHackRf()) {
                teardownChannelSession(hackRf.lastError)
                return@launch
            }
            val ok = hackRf.setSampleRate(DectConstants.SAMPLE_RATE) &&
                hackRf.setFrequency(ch.freqHz) &&
                hackRf.setLnaGain(curState.lnaGain) &&
                hackRf.setVgaGain(curState.vgaGain) &&
                hackRf.setAmpEnable(curState.ampEnabled)
            if (!ok) {
                val err = hackRf.lastError ?: "Failed to tune HackRF to ${ch.formattedMhz} MHz"
                hackRf.close()
                teardownChannelSession(err)
                return@launch
            }
            _uiState.update {
                it.copy(
                    statusMessage = "HackRF live RX on Ch ${ch.number} (${ch.formattedMhz} MHz, ${if (_uiState.value.d80Enabled) "D80/G.722" else "P32/G.721"})"
                )
            }
            val streamStartedAtMs = System.currentTimeMillis()
            hackRf.streamReceiveLoop(bufferSizeBytes = 65_536) { buf, n ->
                receiver.processCs8Buffer(buf, n, _uiState.value.dcBlockEnabled)
                checkFollowTimeout(System.currentTimeMillis(), streamStartedAtMs) { hackRf.stop() }
            }
            val err = hackRf.lastError
            hackRf.close()
            if (activeReceiver === receiver) activeReceiver = null
            if (sdrJob === myJob) audioTrack.stop()
            if (returnToWideband && _uiState.value.followCall && sdrJob === myJob) {
                appendAudit(AuditSeverity.INFO, "Follow call: ${followTimeoutReason ?: "timeout"} on Ch ${ch.number}, returning to wideband scan")
                sdrJob = null
                startWidebandScanInternal(fromFollowHop = true)
                return@launch
            }
            teardownChannelSession(err)
        }
    }

    fun backToScan() {
        clearFollowCooldowns()
        stopHardwareStreams(stopPcapPlayback = true)
        releaseWakeLock()
        _uiState.update {
            it.copy(
                mode = if (it.isProcessingFile) CaptureMode.WIDEBAND else CaptureMode.IDLE,
                isAudioPlaying = false,
                ppmCalibrating = false,
                currentTab = AppTab.SCANNER
            )
        }
    }

    fun setAudioEnabled(enabled: Boolean) {
        audioTrack.applyGain(enabled, _uiState.value.audioMuted, _uiState.value.audioVolume)
        if (enabled && _uiState.value.mode == CaptureMode.NARROWBAND && activeReceiver != null && !audioTrack.isRunning()) {
            audioTrack.start()
        }
        _uiState.update {
            it.copy(
                audioEnabled = enabled,
                isAudioPlaying = audioTrack.isRunning()
            )
        }
        savePrefs()
    }

    fun setAudioMuted(muted: Boolean) {
        audioTrack.applyGain(_uiState.value.audioEnabled, muted, _uiState.value.audioVolume)
        _uiState.update { it.copy(audioMuted = muted) }
    }

    fun setAudioVolume(volume: Float) {
        val clamped = volume.coerceIn(0f, 1f)
        audioTrack.applyGain(_uiState.value.audioEnabled, _uiState.value.audioMuted, clamped)
        _uiState.update { it.copy(audioVolume = clamped) }
        savePrefs()
    }

    fun playPcapAudio() {
        val summary = _uiState.value.pcapSummary ?: return
        val selPair = _uiState.value.selectedSlotPair
        val key = activeKeyBytes?.takeIf { it.size == 8 || it.size == 16 }
        val bfFormat = _uiState.value.bfieldFormat

        fun decryptPcapBfield(pkt: com.dedective.app.core.PcapDectPacket, ck: ByteArray): ByteArray {
            val isD80 = pkt.bfield.size >= 100
            val ks = if (ck.size == 16) {
                if (isD80) Dsc2Decryptor.keystreamD80(ck, pkt.frameNum, pkt.mfn)
                else Dsc2Decryptor.keystreamD32(ck, pkt.frameNum, pkt.mfn)
            } else {
                val iv = DscCipher.buildIvBasic(pkt.frameNum, pkt.mfn)
                val len = if (isD80) DscCipher.D80_KEYSTREAM_BYTES else DscCipher.P32_KEYSTREAM_BYTES
                DscCipher.keystream(ck, iv, len)
            }
            return DscCipher.decryptBfield(ks, isD80, pkt.isPp, bfFormat, pkt.bfield)
        }

        val slotVoice = summary.packets.filter { pkt ->
            pkt.hasVoiceHint && pkt.bfield.size >= 40 &&
                (selPair == null || (pkt.slot % 12) == selPair)
        }
        val cipheredFrames = slotVoice.filter { it.isCipheredHint }
        val alreadyPreDecrypted = if (cipheredFrames.isEmpty()) {
            false
        } else {
            val hasRealXcrc = cipheredFrames.any { it.xcrc != 0 }
            if (!hasRealXcrc) {
                false
            } else {
                val sample = cipheredFrames.take(64)
                val rawMatches = sample.count { pkt ->
                    val calc = if (pkt.bfield.size >= 100) DectCrc.calcXcrcD80(pkt.bfield) else DectCrc.calcXcrcP32(pkt.bfield)
                    calc == (pkt.xcrc and 0x0F)
                }
                if (key != null) {
                    val syncedSample = sample.filter { it.mfnSynced }
                    val decMatches = syncedSample.count { pkt ->
                        val dec = decryptPcapBfield(pkt, key)
                        val calc = if (dec.size >= 100) DectCrc.calcXcrcD80(dec) else DectCrc.calcXcrcP32(dec)
                        calc == (pkt.xcrc and 0x0F)
                    }
                    syncedSample.isNotEmpty() && decMatches > rawMatches
                } else {
                    sample.size >= 8 && rawMatches * 4 < sample.size
                }
            }
        }

        val playableVoice = slotVoice.filter { pkt ->
            !pkt.isCipheredHint || alreadyPreDecrypted || (key != null && pkt.mfnSynced)
        }
        if (playableVoice.isEmpty()) {
            val msg = when {
                cipheredFrames.isNotEmpty() && key == null ->
                    "PCAP voice frames are encrypted — run Auto Recover / Solve PCAP or apply a DSC/DSC2 key first."
                cipheredFrames.isNotEmpty() && key != null ->
                    "Encrypted PCAP lacks Qt multiframe (MFN) sync packets required to reconstruct DSC/DSC2 IVs."
                else ->
                    "No voice B-fields (P32 G.721 / D80 G.722) found for current slot filter."
            }
            _uiState.update { it.copy(lastError = msg) }
            return
        }

        stopPcapAudio()
        voiceProcessor.reset()
        val state = _uiState.value
        audioTrack.applyGain(true, state.audioMuted, state.audioVolume)
        audioTrack.start()
        val codecLabel = if (playableVoice.any { it.bfield.size >= 100 }) "G.721/G.722" else "G.721"
        val decLabel = if (cipheredFrames.isNotEmpty() && !alreadyPreDecrypted && key != null) "decrypted " else ""
        _uiState.update {
            it.copy(
                isAudioPlaying = true,
                audioFramesPlayed = 0L,
                lastError = null,
                statusMessage = "Playing ${playableVoice.size} ${decLabel}$codecLabel frame(s) via AudioTrack…"
            )
        }

        audioJob = viewModelScope.launch(Dispatchers.Default) {
            val g721Decoders = HashMap<Int, G721Decoder>()
            val g722Decoders = HashMap<Int, G722Decoder>()
            var accumPcm: ShortArray? = null
            var slotMask = 0
            var framesPlayed = 0L
            try {
                for (pkt in playableVoice) {
                    if (!isActive) break
                    val isD80 = pkt.bfield.size >= 100
                    val plainScrambled = if (pkt.isCipheredHint && !alreadyPreDecrypted && key != null) {
                        decryptPcapBfield(pkt, key)
                    } else {
                        pkt.bfield.copyOf(if (isD80) 100 else 40)
                    }
                    val descrambled = DectCrc.descrambleBfield(plainScrambled, pkt.frameNum)
                    val decKey = (if (pkt.isPp) 0x100 else 0) or (pkt.slot and 0xFF)
                    val pcm = if (isD80) {
                        val g722Bytes = ByteArray(80)
                        if (bfFormat == BFieldFormat.MULTI_SUBFIELD) {
                            for (sf in 0 until 10) {
                                System.arraycopy(descrambled, sf * 10, g722Bytes, sf * 8, 8)
                            }
                        } else {
                            System.arraycopy(descrambled, 0, g722Bytes, 0, 80)
                        }
                        val dec = g722Decoders.getOrPut(decKey) { G722Decoder(64000, eightK = true) }
                        dec.decode(g722Bytes, 80)
                    } else {
                        val dec = g721Decoders.getOrPut(decKey) { G721Decoder() }
                        dec.decodeBfield(descrambled)
                    }
                    val bit = 1 shl (pkt.slot.coerceIn(0, 23))
                    val cur = accumPcm
                    if (cur == null) {
                        accumPcm = pcm
                        slotMask = bit
                    } else if ((slotMask and bit) == 0) {
                        accumPcm = G721Decoder.mixPcm(cur, pcm)
                        slotMask = slotMask or bit
                    } else {
                        val out = if (_uiState.value.voiceFilterEnabled) voiceProcessor.process(cur) else cur
                        audioTrack.writePcmPaced(out)
                        framesPlayed++
                        accumPcm = pcm
                        slotMask = bit
                    }
                    if (framesPlayed % 5L == 0L && framesPlayed > 0L) {
                        _uiState.update { it.copy(audioFramesPlayed = framesPlayed) }
                    }
                }
                accumPcm?.let { last ->
                    val out = if (_uiState.value.voiceFilterEnabled) voiceProcessor.process(last) else last
                    audioTrack.writePcmPaced(out)
                    framesPlayed++
                }
            } finally {
                audioTrack.stop()
                audioTrack.applyGain(_uiState.value.audioEnabled, _uiState.value.audioMuted, _uiState.value.audioVolume)
                _uiState.update {
                    it.copy(
                        isAudioPlaying = false,
                        audioFramesPlayed = framesPlayed,
                        statusMessage = "Finished $codecLabel playback ($framesPlayed audio frames)"
                    )
                }
            }
        }
    }

    fun stopPcapAudio() {
        audioJob?.cancel()
        audioJob = null
        audioTrack.stop()
        _uiState.update { it.copy(isAudioPlaying = false) }
    }

    fun setFollowCall(enabled: Boolean) {
        clearFollowCooldowns()
        _uiState.update { it.copy(followCall = enabled) }
        savePrefs()
    }

    fun setD80Enabled(enabled: Boolean) {
        activeReceiver?.d80Enabled = enabled
        _uiState.update { it.copy(d80Enabled = enabled) }
        savePrefs()
    }

    fun setBFieldFormat(format: BFieldFormat) {
        activeReceiver?.bfieldFormat = format
        _uiState.update { it.copy(bfieldFormat = format) }
        savePrefs()
    }

    fun updateDscKeyHex(value: String) {
        _uiState.update { it.copy(dscKeyHex = value) }
    }

    fun updateDscKeyIsDck(value: Boolean) {
        _uiState.update { it.copy(dscKeyIsDck = value) }
    }

    fun applyCipherKey() {
        val state = _uiState.value
        val parsed = DectKeyParser.parseHexKey(state.dscKeyHex, state.dscKeyIsDck)
        if (parsed == null) {
            _uiState.update {
                it.copy(
                    dscKeyStatus = "Invalid key: enter 16 hex (DSC) or 32 hex (DSC2)",
                    dscKeyBytesLen = 0
                )
            }
            return
        }
        activeKeyBytes = parsed
        activeReceiver?.setCipherKey(parsed)
        val msg = if (parsed.size == 16) {
            "DSC2 128-bit key active (AES-128-CTR Annex M)"
        } else {
            "DSC 64-bit key active"
        }
        _uiState.update {
            it.copy(
                dscKeyStatus = msg,
                dscKeyBytesLen = parsed.size
            )
        }
        appendAudit(AuditSeverity.INFO, "$msg (DCK byte-swap=${state.dscKeyIsDck})")
    }

    fun clearCipherKey() {
        activeKeyBytes = null
        activeReceiver?.setCipherKey(null)
        _uiState.update {
            it.copy(
                dscKeyHex = "",
                dscKeyStatus = "Key cleared",
                dscKeyBytesLen = 0
            )
        }
        appendAudit(AuditSeverity.INFO, "Cipher key cleared")
    }

    fun updatePcapFileName(name: String) {
        _uiState.update { it.copy(pcapFileName = sanitizeFileName(name, "capture.pcap")) }
    }

    fun togglePcapCapture() {
        val state = _uiState.value
        if (state.pcapActive) {
            val count = pcapWriter?.packetCount ?: 0L
            pcapWriter?.close()
            pcapWriter = null
            _uiState.update {
                it.copy(
                    pcapActive = false,
                    statusMessage = "PCAP closed ($count packets)"
                )
            }
            appendAudit(AuditSeverity.INFO, "PCAP recording stopped: ${state.pcapFileName} ($count packets)")
        } else {
            runCatching {
                val file = File(exportsDir(), ensureExtension(state.pcapFileName, ".pcap"))
                pcapWriter = DectPcapWriter(file, append = false)
                _uiState.update {
                    it.copy(
                        pcapActive = true,
                        pcapFileName = file.name,
                        pcapPacketsWritten = 0L,
                        lastError = null,
                        exportedShareFile = file,
                        statusMessage = "PCAP initialized: ${file.name} (DLT_EN10MB 0x2323)"
                    )
                }
                appendAudit(AuditSeverity.INFO, "PCAP capture opened: ${file.name} (Wireshark DECT format)")
            }.onFailure { err ->
                _uiState.update { it.copy(lastError = "Failed to open PCAP: ${err.message}") }
            }
        }
    }

    fun updateAuditFileName(name: String) {
        _uiState.update { it.copy(auditLogFileName = sanitizeFileName(name, "audit.txt")) }
    }

    fun toggleAuditLog() {
        val state = _uiState.value
        if (state.auditLogActive) {
            auditWriter?.close()
            auditWriter = null
            _uiState.update {
                it.copy(
                    auditLogActive = false,
                    statusMessage = "Audit log closed"
                )
            }
            appendAudit(AuditSeverity.INFO, "Audit log stopped: ${state.auditLogFileName}")
        } else {
            runCatching {
                val file = File(exportsDir(), ensureExtension(state.auditLogFileName, ".txt"))
                auditWriter = AuditLogWriter(file, append = false).also {
                    it.writeLine("# DeDECTive Passive Security Audit Log — Band: ${state.activeBand.displayName}")
                }
                _uiState.update {
                    it.copy(
                        auditLogActive = true,
                        auditLogFileName = file.name,
                        lastError = null,
                        exportedShareFile = file,
                        statusMessage = "Audit log started: ${file.name}"
                    )
                }
                appendAudit(AuditSeverity.INFO, "Audit log recording started: ${file.name}")
            }.onFailure { err ->
                _uiState.update { it.copy(lastError = "Failed to open audit log: ${err.message}") }
            }
        }
    }

    fun updateWavFileName(name: String) {
        _uiState.update { it.copy(wavFileName = sanitizeFileName(name, "voice.wav")) }
    }

    fun toggleWavRecording() {
        val state = _uiState.value
        if (state.wavActive) {
            val frames = wavWriter?.framesWritten ?: 0L
            wavWriter?.close()
            wavWriter = null
            _uiState.update {
                it.copy(
                    wavActive = false,
                    statusMessage = "WAV saved ($frames frames)"
                )
            }
            appendAudit(AuditSeverity.INFO, "WAV recording stopped: ${state.wavFileName} ($frames frames)")
        } else {
            runCatching {
                val file = File(exportsDir(), ensureExtension(state.wavFileName, ".wav"))
                wavWriter = DectWavWriter(file, DectAudioTrack.SAMPLE_RATE_HZ)
                _uiState.update {
                    it.copy(
                        wavActive = true,
                        wavFileName = file.name,
                        lastError = null,
                        exportedShareFile = file,
                        statusMessage = "WAV recording started: ${file.name} (8 kHz 16-bit mono)"
                    )
                }
                appendAudit(AuditSeverity.INFO, "WAV recording started: ${file.name}")
            }.onFailure { err ->
                _uiState.update { it.copy(lastError = "Failed to open WAV file: ${err.message}") }
            }
        }
    }

    fun loadIqFile(uri: Uri) {
        playbackJob?.cancel()
        val format = _uiState.value.iqFormat
        val band = _uiState.value.activeBand
        val bytesPerSample = if (format == IqSampleFormat.CF32) 8 else 2
        val chunkBytes = DectConstants.FFT_SIZE * bytesPerSample
        val displayName = resolveDisplayName(uri) ?: "capture.iq"

        dsp.reset()
        _uiState.update {
            it.copy(
                mode = CaptureMode.WIDEBAND,
                currentTab = AppTab.SCANNER,
                isProcessingFile = true,
                lastError = null,
                statusMessage = "Analyzing IQ file: $displayName"
            )
        }
        appendAudit(AuditSeverity.INFO, "Loaded offline IQ capture: $displayName (${format.displayName})")

        playbackJob = viewModelScope.launch {
            var blocksProcessed = 0
            try {
                withContext(Dispatchers.IO) {
                    getApplication<Application>().contentResolver.openInputStream(uri)?.use { stream ->
                        val buffer = ByteArray(chunkBytes)
                        var prevWaterfall: List<FloatArray> = emptyList()
                        while (isActive) {
                            var offset = 0
                            while (offset < chunkBytes) {
                                val read = stream.read(buffer, offset, chunkBytes - offset)
                                if (read <= 0) break
                                offset += read
                            }
                            if (offset < bytesPerSample * 64) break
                            val slice = if (offset == chunkBytes) buffer else buffer.copyOf(offset)
                            val snap = dsp.processIqBlock(
                                rawBytes = slice,
                                format = format,
                                band = band,
                                dcBlockEnabled = _uiState.value.dcBlockEnabled,
                                previousWaterfall = prevWaterfall,
                                sourceLabel = displayName
                            )
                            prevWaterfall = snap.waterfallRows
                            blocksProcessed++
                            _uiState.update {
                                it.copy(
                                    snapshot = snap,
                                    statusMessage = "Analyzed $blocksProcessed FFT block(s) from $displayName"
                                )
                            }
                            delay(65L)
                        }
                    } ?: error("Unable to open selected file stream")
                }
                _uiState.update {
                    it.copy(
                        isProcessingFile = false,
                        mode = CaptureMode.IDLE,
                        statusMessage = if (blocksProcessed > 0) {
                            "Finished $displayName ($blocksProcessed FFT blocks)"
                        } else {
                            "File contained insufficient IQ samples for FFT"
                        }
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isProcessingFile = false,
                        mode = CaptureMode.IDLE,
                        lastError = "IQ read error: ${e.message}"
                    )
                }
            }
        }
    }

    @Volatile private var importedPcapCacheFile: File? = null

    fun loadPcapFile(uri: Uri) {
        val displayName = resolveDisplayName(uri) ?: "capture.pcap"
        val explicitKey = activeKeyBytes?.takeIf { it.size == 8 || it.size == 16 }
        _uiState.update {
            it.copy(
                lastError = null,
                statusMessage = "Parsing Wireshark DECT PCAP: $displayName"
            )
        }

        viewModelScope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    val staged = File(getApplication<Application>().cacheDir, "imported_inspector.pcap")
                    getApplication<Application>().contentResolver.openInputStream(uri)?.use { input ->
                        staged.outputStream().use { out -> input.copyTo(out) }
                    } ?: error("Unable to open selected PCAP file")
                    importedPcapCacheFile = staged
                    staged.inputStream().use { stream ->
                        DectPcapReader.parse(stream, explicitKey)
                    }
                }

                // Project PCAP packet statistics onto channel list and 10x24 slot grid
                val band = _uiState.value.activeBand
                val pktsByCh = summary.packets.groupBy { it.channel }
                val updatedChannels = band.channels().map { ch ->
                    val list = pktsByCh[ch.number].orEmpty()
                    WidebandChannelView(
                        channelNumber = ch.number,
                        freqHz = ch.freqHz,
                        active = list.isNotEmpty(),
                        voiceDetected = list.any { it.hasVoiceHint },
                        qtSynced = summary.parts.any { it.qtSynced },
                        activeParts = list.map { "${it.directionLabel}:${it.rfpiHex}" }.distinct().size,
                        packetsSeen = list.size.toLong(),
                        voiceFramesOk = list.count { it.hasVoiceHint }.toLong()
                    )
                }

                summary.auditEvents.forEach { ev ->
                    runCatching { auditWriter?.writeLine("[${ev.severity.name}] ${ev.message}") }
                }

                _uiState.update { state ->
                    val infoEntry = AuditLogEntry(
                        timestampMs = System.currentTimeMillis(),
                        severity = AuditSeverity.INFO,
                        message = "Parsed PCAP $displayName: ${summary.dectPackets} DECT pkts (${summary.rcrcPassCount} RCRC OK / ${summary.rcrcFailCount} fail), ${summary.parts.size} parts"
                    )
                    state.copy(
                        pcapSummary = summary,
                        loadedPcapName = displayName,
                        selectedSlotPair = null,
                        parts = summary.parts,
                        packetsSeen = summary.dectPackets.toLong(),
                        snapshot = state.snapshot.copy(
                            ready = true,
                            slotState = summary.slotState,
                            channels = updatedChannels,
                            sourceLabel = displayName
                        ),
                        auditEntries = (listOf(infoEntry) + summary.auditEvents.reversed() + state.auditEntries).take(150),
                        currentTab = AppTab.CHANNEL,
                        lastError = null,
                        statusMessage = "Loaded $displayName: ${summary.dectPackets} DECT packet(s), ${summary.auditEvents.size} audit alert(s)"
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(lastError = "PCAP parse error: ${e.message}")
                }
            }
        }
    }

    fun clearPcapInspector() {
        runCatching { importedPcapCacheFile?.delete() }
        importedPcapCacheFile = null
        _uiState.update {
            it.copy(
                pcapSummary = null,
                loadedPcapName = null,
                selectedSlotPair = null,
                parts = emptyList(),
                packetsSeen = 0L,
                statusMessage = "PCAP inspector cleared"
            )
        }
    }

    private fun resolvePcapForSolver(): File? =
        getExportFile(_uiState.value.pcapFileName)
            ?: importedPcapCacheFile?.takeIf { it.exists() && it.length() > 24L }

    fun getExportFile(fileName: String): File? {
        if (wavWriter?.file?.name == fileName) {
            wavWriter?.flushHeader()
        }
        val f = File(exportsDir(), fileName)
        return if (f.exists() && f.length() > 0L) f else null
    }

    private fun exportsDir(): File = File(getApplication<Application>().filesDir, "exports").apply {
        mkdirs()
    }

    private fun appendAudit(severity: AuditSeverity, message: String) {
        val entry = AuditLogEntry(System.currentTimeMillis(), severity, message)
        runCatching { auditWriter?.writeLine("[${severity.name}] $message") }
        _uiState.update { state ->
            state.copy(auditEntries = (listOf(entry) + state.auditEntries).take(120))
        }
    }

    private fun resolveDisplayName(uri: Uri): String? = runCatching {
        getApplication<Application>().contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }.getOrNull()

    private fun sanitizeFileName(raw: String, fallback: String): String {
        val cleaned = raw.trim().substringAfterLast('/').substringAfterLast('\\')
            .replace("..", "")
            .filter { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' }
        return cleaned.ifEmpty { fallback }
    }

    private fun ensureExtension(name: String, ext: String): String {
        val safe = sanitizeFileName(name, "export$ext")
        return if (safe.endsWith(ext, ignoreCase = true)) safe else "$safe$ext"
    }

    fun updateRecoveryRsPair(v: String) = _uiState.update { it.copy(recoveryRsPairHex = v) }
    fun updateRecoveryRsAuth(v: String) = _uiState.update { it.copy(recoveryRsAuthHex = v) }
    fun updateRecoveryRandF(v: String) = _uiState.update { it.copy(recoveryRandFHex = v) }
    fun updateRecoveryRes1(v: String) = _uiState.update { it.copy(recoveryRes1Hex = v) }
    fun updateRecoveryPinOrAc(v: String) = _uiState.update { it.copy(recoveryPinOrAc = v) }
    fun updateRecoveryPinStart(v: String) = _uiState.update { it.copy(recoveryPinStart = v.filter(Char::isDigit)) }
    fun updateRecoveryPinEnd(v: String) = _uiState.update { it.copy(recoveryPinEnd = v.filter(Char::isDigit)) }

    private suspend fun prepareNativeRecovery(prevJob: Job?) {
        prevJob?.join()
        if (NativeCryptoAttack.isLoaded) {
            NativeCryptoAttack.nativeResetCancel()
        }
    }

    fun cancelRecoveryTask() {
        if (NativeCryptoAttack.isLoaded) {
            NativeCryptoAttack.nativeRequestCancel()
        }
        recoveryJob?.cancel()
        recoveryJob = null
        _uiState.update { it.copy(recoveryBusy = false, recoveryStatus = "Cancelled") }
    }

    fun applyRecoveredKey() {
        val ck = _uiState.value.recoveredCkHex.trim()
        if (ck.length != 16) return
        _uiState.update { it.copy(dscKeyHex = ck, dscKeyIsDck = false) }
        applyCipherKey()
    }

    fun runCryptoBenchmark() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update { it.copy(recoveryBusy = true, recoveryStatus = "Running 2^22 DSC + 100k DSAA benchmark...") }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val res = withContext(Dispatchers.Default) {
                NativeCryptoAttack.nativeBenchmark(22)
            }
            if (!isActive) return@launch
            _uiState.update {
                it.copy(
                    recoveryBusy = false,
                    recoveryStatus = "Benchmark finished",
                    recoveryBenchText = res
                )
            }
        }
    }

    fun runDscSolveFromKsUri(uri: Uri) {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val name = resolveDisplayName(uri) ?: "capture_ks.bin"
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Copying $name and running JRC-2015 + bit-sliced solver..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val ck = withContext(Dispatchers.IO) {
                val tmp = File(getApplication<Application>().cacheDir, "active_ks.bin")
                getApplication<Application>().contentResolver.openInputStream(uri)?.use { input ->
                    tmp.outputStream().use { output -> input.copyTo(output) }
                } ?: return@withContext null
                NativeCryptoAttack.nativeSolveKs(tmp.absolutePath)
            }
            if (!isActive) return@launch
            _uiState.update {
                if (ck != null) {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "Key recovered from $name",
                        recoveryOutput = "CK: $ck",
                        recoveredCkHex = ck
                    )
                } else {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "No matching key found in $name"
                    )
                }
            }
        }
    }

    fun runDscSolveFromLive() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val liveKs = File(exportsDir(), "live_ks.bin")
        if (!liveKs.exists() || liveKs.length() < 49L) {
            _uiState.update { it.copy(recoveryStatus = "No live keystream samples collected yet. Tune to an encrypted channel first.") }
            return
        }
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Running JRC-2015 + bit-sliced solver on live_ks.bin..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val ck = withContext(Dispatchers.Default) {
                NativeCryptoAttack.nativeSolveKs(liveKs.absolutePath)
            }
            if (!isActive) return@launch
            _uiState.update {
                if (ck != null) {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "Live key recovered",
                        recoveryOutput = "CK: $ck",
                        recoveredCkHex = ck
                    )
                } else {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "No key found yet (${it.liveKsSamplesCount} samples; ≥16 silence frames needed for non-default CK)"
                    )
                }
            }
        }
    }

    fun clearLiveKsBuffer() {
        File(exportsDir(), "live_ks.bin").delete()
        _uiState.update { it.copy(liveKsSamplesCount = 0L, recoveryStatus = "Live keystream buffer cleared") }
    }

    fun runDscSolveFromCapturePcap() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val pcapFile = resolvePcapForSolver()
        if (pcapFile == null) {
            _uiState.update {
                it.copy(recoveryStatus = "No recorded or opened PCAP found. Record or open a PCAP first.")
            }
            return
        }
        val labelName = if (pcapFile === importedPcapCacheFile) {
            _uiState.value.loadedPcapName ?: pcapFile.name
        } else {
            pcapFile.name
        }
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Extracting B-silence samples from $labelName & solving..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val result = withContext(Dispatchers.Default) {
                val tmpKs = File(getApplication<Application>().cacheDir, "pcap_extracted_ks.bin")
                val count = NativeCryptoAttack.nativeExtractSilenceKsFromPcap(
                    pcapFile.absolutePath,
                    tmpKs.absolutePath
                )
                if (count <= 0) {
                    Pair(count, null as String?)
                } else {
                    val ck = NativeCryptoAttack.nativeSolveKs(tmpKs.absolutePath)
                    Pair(count, ck)
                }
            }
            if (!isActive) return@launch
            val count = result.first
            val ck = result.second
            _uiState.update {
                when {
                    count <= 0 -> it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "No encrypted voice B-field samples with Qt MFN sync found in $labelName"
                    )
                    ck != null -> it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "Recovered key from $count PCAP samples ($labelName)",
                        recoveryOutput = "CK: $ck",
                        recoveredCkHex = ck
                    )
                    else -> it.copy(
                        recoveryBusy = false,
                        recoveryStatus = "Extracted $count silence samples from $labelName, but no key matched (need more known-plaintext)"
                    )
                }
            }
        }
    }

    fun runPinSweep() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val s = _uiState.value
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Sweeping 4-digit PINs (0000..9999)..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val res = withContext(Dispatchers.Default) {
                NativeCryptoAttack.nativePinSweep(
                    s.recoveryRsPairHex,
                    s.recoveryRsAuthHex,
                    s.recoveryRandFHex,
                    s.recoveryRes1Hex
                )
            }
            if (!isActive) return@launch
            val ck = res?.substringAfter("CK:", "")?.takeIf { it.length == 16 } ?: ""
            _uiState.update {
                it.copy(
                    recoveryBusy = false,
                    recoveryStatus = if (res != null) "PIN sweep matched" else "No 4-digit PIN matched (check hex inputs)",
                    recoveryOutput = res ?: "",
                    recoveredCkHex = ck
                )
            }
        }
    }

    fun runPrngSweep() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val s = _uiState.value
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Running OpenMP vendor_A_PRNG sweep (2^24)..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val res = withContext(Dispatchers.Default) {
                NativeCryptoAttack.nativePrngSweep(
                    s.recoveryPinOrAc,
                    s.recoveryRsAuthHex,
                    s.recoveryRandFHex,
                    s.recoveryRes1Hex
                )
            }
            if (!isActive) return@launch
            val ck = res?.substringAfter("CK:", "")?.takeIf { it.length == 16 } ?: ""
            _uiState.update {
                it.copy(
                    recoveryBusy = false,
                    recoveryStatus = if (res != null) "vendor_A_PRNG match found" else "No vendor_A_PRNG match found",
                    recoveryOutput = res ?: "",
                    recoveredCkHex = ck
                )
            }
        }
    }

    fun runComboSweep() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val s = _uiState.value
        val start = s.recoveryPinStart.toIntOrNull()?.coerceIn(0, 9999) ?: 0
        val end = s.recoveryPinEnd.toIntOrNull()?.coerceIn(start, 9999) ?: 9999
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Running OpenMP Combo Sweep (PIN $start..$end x 2^24)..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val res = withContext(Dispatchers.Default) {
                NativeCryptoAttack.nativeComboSweep(
                    s.recoveryRsAuthHex,
                    s.recoveryRandFHex,
                    s.recoveryRes1Hex,
                    start,
                    end
                )
            }
            if (!isActive) return@launch
            val ck = res?.substringAfter("CK:", "")?.takeIf { it.length == 16 } ?: ""
            _uiState.update {
                it.copy(
                    recoveryBusy = false,
                    recoveryStatus = if (res != null) "Combo sweep matched" else "No combo match found",
                    recoveryOutput = res ?: "",
                    recoveredCkHex = ck
                )
            }
        }
    }

    fun runAutoRecover() {
        if (!NativeCryptoAttack.isLoaded || _uiState.value.recoveryBusy) return
        val s = _uiState.value
        val prev = recoveryJob
        prev?.cancel()
        _uiState.update {
            it.copy(
                recoveryBusy = true,
                recoveredCkHex = "",
                recoveryOutput = "",
                recoveryStatus = "Auto Recover: checking available inputs..."
            )
        }
        recoveryJob = viewModelScope.launch {
            prepareNativeRecovery(prev)
            val tried = mutableListOf<String>()
            var matchedStatus: String? = null
            var matchedOutput = ""
            var matchedCk = ""

            val hasAuth = s.recoveryRsAuthHex.trim().length == 16 &&
                s.recoveryRandFHex.trim().length == 16 &&
                s.recoveryRes1Hex.trim().length == 8

            // 1. Fast 4-digit PIN sweep (if RS_pairing + auth fields present)
            if (isActive && hasAuth && s.recoveryRsPairHex.trim().length == 16) {
                tried += "PIN Sweep"
                _uiState.update { it.copy(recoveryStatus = "Auto Recover [1/4]: 4-digit PIN sweep...") }
                val res = withContext(Dispatchers.Default) {
                    NativeCryptoAttack.nativePinSweep(
                        s.recoveryRsPairHex,
                        s.recoveryRsAuthHex,
                        s.recoveryRandFHex,
                        s.recoveryRes1Hex
                    )
                }
                val ck = res?.substringAfter("CK:", "")?.takeIf { it.length == 16 } ?: ""
                if (res != null && ck.isNotEmpty()) {
                    matchedStatus = "Auto Recover: PIN sweep matched & key applied"
                    matchedOutput = res
                    matchedCk = ck
                }
            }

            // 2. OpenMP vendor_A_PRNG sweep (user PIN/AC first, then top DECT default PINs)
            if (isActive && matchedCk.isEmpty() && hasAuth) {
                val topDefaultPins = listOf(
                    "0000", "1234", "1111", "9999", "0001",
                    "2222", "3333", "4444", "5555", "6666",
                    "7777", "8888", "2580", "0852", "1212", "4321"
                )
                val pinsToTry = buildList {
                    val custom = s.recoveryPinOrAc.trim()
                    if (custom.isNotEmpty()) add(custom)
                    for (p in topDefaultPins) {
                        if (p != custom) add(p)
                    }
                }
                tried += "PRNG Sweep (${pinsToTry.size} top PINs)"
                for ((idx, pin) in pinsToTry.withIndex()) {
                    if (!isActive || matchedCk.isNotEmpty()) break
                    _uiState.update {
                        it.copy(
                            recoveryStatus = "Auto Recover [2/4]: vendor_A_PRNG sweep (PIN $pin, ${idx + 1}/${pinsToTry.size})..."
                        )
                    }
                    val res = withContext(Dispatchers.Default) {
                        NativeCryptoAttack.nativePrngSweep(
                            pin,
                            s.recoveryRsAuthHex,
                            s.recoveryRandFHex,
                            s.recoveryRes1Hex
                        )
                    }
                    val ck = res?.substringAfter("CK:", "")?.takeIf { it.length == 16 } ?: ""
                    if (res != null && ck.isNotEmpty()) {
                        matchedStatus = "Auto Recover: vendor_A_PRNG matched (PIN $pin) & key applied"
                        matchedOutput = "PIN:$pin|$res"
                        matchedCk = ck
                        break
                    }
                }
            }

            // 3. DSC Keystream solver on live captured B-fields
            val liveKs = File(exportsDir(), "live_ks.bin")
            if (isActive && matchedCk.isEmpty() && liveKs.exists() && liveKs.length() >= 49L) {
                tried += "Live DSC Solver"
                _uiState.update { it.copy(recoveryStatus = "Auto Recover [3/4]: DSC solver on live buffer...") }
                val res = withContext(Dispatchers.Default) {
                    NativeCryptoAttack.nativeSolveKs(liveKs.absolutePath)
                }
                if (res != null && res.length == 16) {
                    matchedStatus = "Auto Recover: Live DSC key recovered & applied"
                    matchedOutput = "CK:$res (live_ks.bin)"
                    matchedCk = res
                }
            }

            // 4. DSC Keystream solver on recorded or opened PCAP
            val pcapFile = resolvePcapForSolver()
            if (isActive && matchedCk.isEmpty() && pcapFile != null && pcapFile.length() > 24L) {
                val labelName = if (pcapFile === importedPcapCacheFile) {
                    s.loadedPcapName ?: pcapFile.name
                } else {
                    pcapFile.name
                }
                tried += "PCAP DSC Solver"
                _uiState.update { it.copy(recoveryStatus = "Auto Recover [4/4]: extracting & solving from $labelName...") }
                val tmpKs = File(getApplication<Application>().cacheDir, "auto_pcap_ks.bin")
                val res = withContext(Dispatchers.Default) {
                    val count = NativeCryptoAttack.nativeExtractSilenceKsFromPcap(
                        pcapFile.absolutePath,
                        tmpKs.absolutePath
                    )
                    if (count > 0) NativeCryptoAttack.nativeSolveKs(tmpKs.absolutePath) else null
                }
                if (res != null && res.length == 16) {
                    matchedStatus = "Auto Recover: PCAP DSC key recovered & applied"
                    matchedOutput = "CK:$res ($labelName)"
                    matchedCk = res
                }
            }

            if (!isActive) return@launch
            if (matchedCk.isNotEmpty()) {
                _uiState.update {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = matchedStatus ?: "Auto Recover: key found & applied",
                        recoveryOutput = matchedOutput,
                        recoveredCkHex = matchedCk
                    )
                }
                applyRecoveredKey()
            } else {
                val summary = if (tried.isEmpty()) {
                    "Auto Recover: no inputs available (capture encrypted B-fields, record/open PCAP, or enter auth fields)"
                } else {
                    "Auto Recover: no key found (tried: ${tried.joinToString(", ")})"
                }
                _uiState.update {
                    it.copy(
                        recoveryBusy = false,
                        recoveryStatus = summary,
                        recoveryOutput = "",
                        recoveredCkHex = ""
                    )
                }
            }
        }
    }

    override fun onCleared() {
        if (NativeCryptoAttack.isLoaded) {
            NativeCryptoAttack.nativeRequestCancel()
        }
        ppmJob?.cancel()
        recoveryJob?.cancel()
        playbackJob?.cancel()
        audioJob?.cancel()
        sdrJob?.cancel()
        hackRf.close()
        rtlUsb.stop()
        rtlTcp.close()
        pluto.close()
        audioTrack.stop()
        releaseWakeLock()
        pcapWriter?.close()
        auditWriter?.close()
        wavWriter?.close()
        super.onCleared()
    }
}
