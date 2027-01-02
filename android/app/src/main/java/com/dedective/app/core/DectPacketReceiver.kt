package com.dedective.app.core

/**
 * Pure-Kotlin narrowband DECT GFSK packet receiver & decoder for live HackRF streams
 * (sampled at 4 * 1.152 Msps = 4.608 Msps), matching src/packet_receiver.cpp & src/packet_decoder.cpp.
 *
 * Features:
 * - 4-phase interleaved sync detection for RFP (0xAAAAE98A) & PP (0x55551675)
 * - Full P32 (388-bit, G.721) and D80 Double-Slot (868-bit, G.722 8-kHz) support
 * - Full A-field parsing: Qt (DSC/DSAA2/DSC2 capabilities + 24-bit MFN), Ident, MT encryption control,
 *   and Ct C-channel reassembly (with optional decryption)
 * - Known-key DSC (64-bit) & DSC2 (128-bit Annex M) decryption with Unprotected/Single/Multi B-field formats
 * - Passive Security Audit (Security Level 0..3, Cleartext CC, Late Encryption, IV-Reuse)
 */
data class DsaaAuthEvent(
    val rsPairHex: String? = null,
    val rsAuthHex: String? = null,
    val randFHex: String? = null,
    val res1Hex: String? = null
)

data class DecodedLivePacket(
    val isPp: Boolean,
    val isD80: Boolean,
    val slot: Int,
    val frameNum: Int,
    val afield: ByteArray,
    val bfieldForPcap: ByteArray,
    val xcrc: Int,
    val rcrcValid: Boolean,
    val partSnapshot: PartInfo,
    val activeParts: List<PartInfo>,
    val pcm80: ShortArray?
)

class DectPacketReceiver(
    private val onPacket: (DecodedLivePacket) -> Unit,
    private val onAuditEntry: ((AuditLogEntry) -> Unit)? = null,
    private val onAuthEvent: ((DsaaAuthEvent) -> Unit)? = null,
    private val onCipheredBfield: ((iv: Long, isPp: Boolean, bfield: ByteArray) -> Unit)? = null,
    private val onComfortPcm: ((slot: Int, isPp: Boolean, pcm80: ShortArray) -> Unit)? = null
) {
    private val dcBlocker = DcBlocker(0.9999f)
    private val phaseDiff = PhaseDiff()

    private enum class SyncState { WAIT_BEGIN, WAIT_END, POST_WAIT }

    // 4-phase interleaved shift registers & energy window (matching src/packet_receiver.cpp)
    private val syncShifts = IntArray(4)
    private val smplBuf = FloatArray(SMPL_BUF_LEN)
    private var smplBufIdx = 0
    private var syncState = SyncState.WAIT_BEGIN
    private var beginPos = 0
    private var endPos = 0
    private var smplCnt = 0
    private var sampleIndex = 0L
    private var captureSyncSample = 0L
    private var captureIsPp = false
    private var captureTargetBits = P32_BITS
    private val captureBits = ByteArray(D80_BITS)
    private var captureBitCount = 0
    private var hasFrameOrigin = false
    private var frameOriginSample = 0L

    // Runtime configuration (updated safely from UI thread via @Volatile)
    @Volatile var d80Enabled: Boolean = false
    @Volatile var bfieldFormat: BFieldFormat = BFieldFormat.UNPROTECTED
    @Volatile private var defaultKey: ByteArray? = null
    @Volatile var totalValidPackets: Long = 0L
        private set

    private class LivePartState(val rxId: Int, var type: PartType) {
        var active = false
        var partIdHex = "??????????"
        var partIdValid = false
        var voicePresent = false
        var qtSynced = false
        var slot = 0
        var frameNumber = 0
        var multiframeNum = 0
        var mfnSynced = false
        var hasLastSample = false
        var lastPacketSample = 0L
        var cipherActive = false
        var sawMtCipher = false
        var mtCipherActive = false
        var cipherAlgo = 0
        var dscSupported = false
        var dsaa2Supported = false
        var dsc2Supported = false
        var packetsOk = 0L
        var packetsBadCrc = 0L
        var voiceFramesOk = 0L
        var voiceXcrcFail = 0L
        var voiceSkipped = 0L
        val g721 = G721Decoder()
        val g722 = G722Decoder(64000, eightK = true)
        val audit = DectAuditPartState()
        val cBuf = ByteArray(64)
        var cLen = 0

        fun toPartInfo(): PartInfo = PartInfo(
            rxId = rxId,
            type = type,
            partIdHex = partIdHex,
            partIdValid = partIdValid,
            voicePresent = voicePresent,
            qtSynced = qtSynced,
            slot = slot,
            cipherActive = cipherActive,
            cipherAlgo = cipherAlgo,
            dscSupported = dscSupported,
            dsaa2Supported = dsaa2Supported,
            dsc2Supported = dsc2Supported,
            multiframeNum = multiframeNum,
            mfnSynced = mfnSynced,
            packetsOk = packetsOk,
            packetsBadCrc = packetsBadCrc,
            voiceFramesOk = voiceFramesOk,
            voiceXcrcFail = voiceXcrcFail,
            voiceSkipped = voiceSkipped,
            securityLevel = audit.securityLevel(),
            ivReuseCount = audit.ivReuseCount,
            lateEncryption = audit.lateEncryptionWarned
        )
    }

    private val parts = Array(MAX_PARTS) { idx -> LivePartState(idx, PartType.RFP) }

    fun setCipherKey(key: ByteArray?) {
        defaultKey = key?.copyOf()
        if (key != null && (key.size == 8 || key.size == 16)) {
            val algo = if (key.size == 16) 0x02 else 0x01
            for (p in parts) {
                if (!p.active) continue
                if (p.cipherAlgo == 0) p.cipherAlgo = algo
                // Match C++ set_default_cipher_key(..., enable_decrypt = true):
                // enable decryption immediately even if tuned mid-call after MT START
                if (!p.sawMtCipher || p.mtCipherActive) {
                    p.cipherActive = true
                }
            }
        } else {
            for (p in parts) {
                if (p.active) {
                    p.cipherActive = if (p.sawMtCipher) p.mtCipherActive else false
                }
            }
        }
    }

    fun reset() {
        dcBlocker.reset()
        phaseDiff.reset()
        syncShifts.fill(0)
        smplBuf.fill(0f)
        smplBufIdx = 0
        syncState = SyncState.WAIT_BEGIN
        beginPos = 0
        endPos = 0
        smplCnt = 0
        sampleIndex = 0L
        captureSyncSample = 0L
        captureBitCount = 0
        hasFrameOrigin = false
        frameOriginSample = 0L
        totalValidPackets = 0L
        for (p in parts) resetPart(p)
    }

    private fun resetPart(ps: LivePartState) {
        ps.active = false
        ps.partIdHex = "??????????"
        ps.partIdValid = false
        ps.voicePresent = false
        ps.qtSynced = false
        ps.slot = 0
        ps.frameNumber = 0
        ps.multiframeNum = 0
        ps.mfnSynced = false
        ps.hasLastSample = false
        ps.lastPacketSample = 0L
        ps.cipherActive = false
        ps.sawMtCipher = false
        ps.mtCipherActive = false
        ps.cipherAlgo = 0
        ps.dscSupported = false
        ps.dsaa2Supported = false
        ps.dsc2Supported = false
        ps.packetsOk = 0L
        ps.packetsBadCrc = 0L
        ps.voiceFramesOk = 0L
        ps.voiceXcrcFail = 0L
        ps.voiceSkipped = 0L
        ps.g721.reset()
        ps.g722.reset()
        ps.audit.reset()
        ps.cBuf.fill(0)
        ps.cLen = 0
    }

    private fun findBestSmplPoint(): Int {
        if (beginPos == endPos) return 0
        var maxVal = 0f
        var maxIndex = beginPos
        var pos = beginPos
        while (true) {
            var acc = 0f
            var index = pos
            for (j in 0 until 32) {
                acc += kotlin.math.abs(smplBuf[index])
                index = (index - 4) and (SMPL_BUF_LEN - 1)
            }
            if (acc > maxVal) {
                maxVal = acc
                maxIndex = pos
            }
            if (pos == endPos) break
            pos = (pos + 1) and (SMPL_BUF_LEN - 1)
        }
        return (endPos - maxIndex) and (SMPL_BUF_LEN - 1)
    }

    /**
     * Ingests raw interleaved signed 8-bit I/Q (.cs8) samples at 4.608 Msps.
     */
    fun processCs8Buffer(buf: ByteArray, length: Int, dcBlockEnabled: Boolean) {
        val samplePairs = length / 2
        for (i in 0 until samplePairs) {
            var re = buf[i * 2].toFloat() / 128f
            var im = buf[i * 2 + 1].toFloat() / 128f
            if (dcBlockEnabled) {
                dcBlocker.process(re, im)
                re = dcBlocker.lastRe
                im = dcBlocker.lastIm
            }
            val pd = phaseDiff.process(re, im)
            // Bit decision matching src/packet_receiver.cpp: positive phase -> 0, negative -> 1
            val bit = if (pd >= 0f) 0 else 1
            val phase = (sampleIndex and 3L).toInt()
            val shift = (syncShifts[phase] shl 1) or bit
            syncShifts[phase] = shift
            smplBuf[smplBufIdx] = pd

            when (syncState) {
                SyncState.WAIT_BEGIN -> {
                    if (shift == RFP_SYNC_WORD || shift == PP_SYNC_WORD) {
                        captureIsPp = (shift == PP_SYNC_WORD)
                        beginPos = smplBufIdx
                        syncState = SyncState.WAIT_END
                    }
                }
                SyncState.WAIT_END -> {
                    val expected = if (captureIsPp) PP_SYNC_WORD else RFP_SYNC_WORD
                    if (shift != expected) {
                        endPos = (smplBufIdx - 1) and (SMPL_BUF_LEN - 1)
                        smplCnt = (1 + findBestSmplPoint()) and 3
                        captureSyncSample = sampleIndex
                        captureTargetBits = if (d80Enabled) D80_BITS else P32_BITS
                        captureBitCount = 0
                        syncState = SyncState.POST_WAIT
                    }
                }
                SyncState.POST_WAIT -> {
                    if (smplCnt == 0) {
                        captureBits[captureBitCount++] = bit.toByte()
                        if (captureBitCount >= captureTargetBits) {
                            syncState = SyncState.WAIT_BEGIN
                            finalizePacket(captureIsPp, captureTargetBits, captureSyncSample)
                        }
                    }
                }
            }

            smplBufIdx = (smplBufIdx + 1) and (SMPL_BUF_LEN - 1)
            smplCnt = (smplCnt + 1) and 3
            sampleIndex++
        }
    }

    private fun generateKeystream(key: ByteArray, algo: Int, isD80: Boolean, fn: Int, mfn: Int): ByteArray {
        val useDsc2 = (algo == 0x02) || (algo == 0 && key.size == 16)
        return if (useDsc2) {
            val k128 = if (key.size == 16) key else Dsc2Decryptor.extendKey64(key)
            if (isD80) Dsc2Decryptor.keystreamD80(k128, fn, mfn)
            else Dsc2Decryptor.keystreamD32(k128, fn, mfn)
        } else {
            val iv = DscCipher.buildIvBasic(fn, mfn)
            val len = if (isD80) DscCipher.D80_KEYSTREAM_BYTES else DscCipher.P32_KEYSTREAM_BYTES
            DscCipher.keystream(key, iv, len)
        }
    }

    private fun matchExistingPartByTiming(targetType: PartType, pktSample: Long): LivePartState? {
        for (p in parts) {
            if (!p.active || p.type != targetType || !p.hasLastSample) continue
            val elapsed = pktSample - p.lastPacketSample
            if (elapsed < 0L) continue
            val delta = elapsed % INTER_FRAME_SAMPLES
            if (delta <= TIME_TOL || (INTER_FRAME_SAMPLES - delta) <= TIME_TOL) {
                return p
            }
        }
        return null
    }

    private fun pruneStaleParts(pktSample: Long) {
        for (p in parts) {
            if (p.active && p.hasLastSample && (pktSample - p.lastPacketSample) > PART_TIMEOUT_SAMPLES) {
                resetPart(p)
            }
        }
        if (hasFrameOrigin && parts.none { it.active }) {
            hasFrameOrigin = false
        }
    }

    private fun computeDriftLockedSlot(isPp: Boolean, pktSample: Long): Int {
        if (!hasFrameOrigin) {
            val anchorSlot = if (isPp) 12 else 0
            frameOriginSample = pktSample - anchorSlot * INTER_SLOT_SAMPLES - (INTER_SLOT_SAMPLES / 2L)
            hasFrameOrigin = true
            return anchorSlot
        }
        val rel = ((pktSample - frameOriginSample) % INTER_FRAME_SAMPLES + INTER_FRAME_SAMPLES) % INTER_FRAME_SAMPLES
        return (rel / INTER_SLOT_SAMPLES).toInt().coerceIn(0, 23)
    }

    private fun findOrAllocateValidPart(isPp: Boolean, pktSample: Long): LivePartState {
        val targetType = if (isPp) PartType.PP else PartType.RFP
        // 1. Frame-period timing match (immune to slot-boundary jitter & crystal drift)
        val timedMatch = matchExistingPartByTiming(targetType, pktSample)
        if (timedMatch != null) {
            frameOriginSample = pktSample - timedMatch.slot * INTER_SLOT_SAMPLES - (INTER_SLOT_SAMPLES / 2L)
            hasFrameOrigin = true
            return timedMatch
        }

        val slot = computeDriftLockedSlot(isPp, pktSample)
        // 2. Fallback exact (type, slot) match if active
        for (p in parts) {
            if (p.active && p.type == targetType && p.slot == slot) return p
        }

        // 3. Allocate free slot or evict stalest part
        var free: LivePartState? = null
        var stalest = parts[0]
        var maxAge = -1L
        for (p in parts) {
            if (!p.active) {
                free = p
                break
            }
            val age = pktSample - p.lastPacketSample
            if (age > maxAge) {
                maxAge = age
                stalest = p
            }
        }
        val chosen = free ?: stalest
        resetPart(chosen)
        chosen.active = true
        chosen.type = targetType
        chosen.slot = slot
        val key = defaultKey
        if (key != null && (key.size == 8 || key.size == 16)) {
            chosen.cipherAlgo = if (key.size == 16) 0x02 else 0x01
            chosen.cipherActive = true
        }
        return chosen
    }

    private fun findPairedPart(ps: LivePartState): LivePartState? {
        val oppType = if (ps.type == PartType.PP) PartType.RFP else PartType.PP
        val duplexSlot = (ps.slot + 12) % 24
        // 1. Prefer exact duplex slot (+12 mod 24)
        for (p in parts) {
            if (p.active && p.type == oppType && p.slot == duplexSlot) return p
        }
        // 2. Match by identical RFPI/IPUI
        if (ps.partIdValid) {
            for (p in parts) {
                if (p.active && p.type == oppType && p.partIdValid && p.partIdHex == ps.partIdHex) return p
            }
        }
        // 3. Fallback: first qtSynced RFP (for PP timing/MFN sync)
        if (ps.type == PartType.PP) {
            for (p in parts) {
                if (p.active && p.type == PartType.RFP && p.qtSynced) return p
            }
        }
        return null
    }

    private fun finalizePacket(isPp: Boolean, bitLen: Int, pktSample: Long) {
        val afield = ByteArray(8)
        for (i in 0 until 64) {
            afield[i ushr 3] = ((afield[i ushr 3].toInt() shl 1) or (captureBits[i].toInt() and 1)).toByte()
        }

        // Verify A-field RCRC-16 BEFORE allocating/evicting parts so noise false-syncs never spawn ghost slots
        if (!DectCrc.verifyAfieldRcrc(afield)) {
            val targetType = if (isPp) PartType.PP else PartType.RFP
            matchExistingPartByTiming(targetType, pktSample)?.let { it.packetsBadCrc++ }
            return
        }

        pruneStaleParts(pktSample)
        val ps = findOrAllocateValidPart(isPp, pktSample)
        val paired = findPairedPart(ps)
        val auth = if (isPp && paired != null && paired.qtSynced) paired else ps
        val isD80 = bitLen >= D80_BITS

        ps.packetsOk++
        totalValidPackets++

        // Sample-accurate missed-frame tracking (46,080 samples = 10 ms DECT frame)
        val seqDiff = if (!ps.hasLastSample) {
            ps.hasLastSample = true
            ps.lastPacketSample = pktSample
            1
        } else {
            val elapsed = (pktSample - ps.lastPacketSample).coerceAtLeast(0L)
            ps.lastPacketSample = pktSample
            val rem = elapsed % INTER_FRAME_SAMPLES
            when {
                rem <= TIME_TOL -> (elapsed / INTER_FRAME_SAMPLES).toInt().coerceIn(1, 32)
                INTER_FRAME_SAMPLES - rem <= TIME_TOL -> (1L + elapsed / INTER_FRAME_SAMPLES).toInt().coerceIn(1, 32)
                else -> 1
            }
        }

        // Sequence gap filling with G.721 zero-input continuation (matching src/packet_decoder.cpp)
        if (!isD80 && seqDiff in 2..8 && ps.qtSynced && ps.voicePresent) {
            val emitFill = onComfortPcm != null && (!isPp || paired == null || !paired.voicePresent)
            repeat(seqDiff - 1) {
                val fill = ShortArray(80) { ps.g721.decodeCodeword(0) }
                if (emitFill) {
                    onComfortPcm?.invoke(ps.slot, isPp, fill)
                }
            }
        }

        // Advance frame counter across elapsed 10ms frames on RFP packets
        if (!isPp && ps.qtSynced) {
            val nextFn = ps.frameNumber + seqDiff
            if (ps.mfnSynced && nextFn >= 16) {
                ps.multiframeNum = (ps.multiframeNum + (nextFn ushr 4)) and 0xFFFFFF
            }
            ps.frameNumber = nextFn and 0x0F
            paired?.let { pp ->
                pp.frameNumber = ps.frameNumber
                pp.multiframeNum = ps.multiframeNum
                pp.mfnSynced = ps.mfnSynced
            }
        }

        val header = afield[0].toInt() and 0xFF
        val ta = (header ushr 5) and 0x07
        val key = defaultKey

        when (ta) {
            0, 1 -> { // Ct C-channel segment
                var cSeg = afield.copyOfRange(1, 6)
                if (ps.cipherActive && key != null && auth.mfnSynced) {
                    val ks = generateKeystream(key, auth.cipherAlgo, isD80, auth.frameNumber, auth.multiframeNum)
                    cSeg = DscCipher.decryptAfieldCt(ks, isD80, isPp, cSeg)
                    ps.audit.sawSigEnc = true
                }
                if (!ps.cipherActive || key != null) {
                    feedCchannelSegment(ps, paired, cSeg)
                }
            }
            2 -> { // MT MAC control (Encryption control)
                val mtHdr = (afield[1].toInt() ushr 4) and 0x0F
                val mtCmd = afield[1].toInt() and 0x0F
                if (mtHdr == 5) {
                    val parsedCmd: Boolean? = when (mtCmd) {
                        0x1, 0x9, 0x2, 0xA -> true
                        0x5, 0x6, 0xB -> false
                        else -> null
                    }
                    if (parsedCmd != null) {
                        ps.sawMtCipher = true
                        ps.mtCipherActive = parsedCmd
                        paired?.sawMtCipher = true
                        paired?.mtCipherActive = parsedCmd
                        if (parsedCmd != ps.cipherActive) {
                            ps.cipherActive = parsedCmd
                            paired?.cipherActive = parsedCmd
                            if (parsedCmd) {
                                ps.audit.onCipherEnabled(ps.rxId, onAuditEntry)
                            }
                        }
                    }
                }
            }
            3 -> { // Identification (RFPI / IPUI)
                ps.partIdHex = afield.copyOfRange(1, 6).joinToString("") { "%02X".format(it) }
                ps.partIdValid = true
            }
            4 -> { // Qt multiframe sync & system info (frame 8 of 16)
                ps.frameNumber = 8
                if (!ps.qtSynced) {
                    ps.qtSynced = true
                    ps.g721.reset()
                    ps.g722.reset()
                    ps.audit.reset()
                }
                if (!isPp) {
                    paired?.let { pp ->
                        pp.qtSynced = true
                        pp.frameNumber = 8
                    }
                }
                val qh = (afield[1].toInt() ushr 4) and 0x0F
                when (qh) {
                    3 -> ps.dscSupported = (captureBits[37].toInt() and 1) != 0
                    6 -> {
                        val mfn = ((afield[3].toInt() and 0xFF) shl 16) or
                            ((afield[4].toInt() and 0xFF) shl 8) or
                            (afield[5].toInt() and 0xFF)
                        ps.multiframeNum = mfn
                        ps.mfnSynced = true
                        if (!isPp) {
                            paired?.let { pp ->
                                pp.multiframeNum = mfn
                                pp.mfnSynced = true
                            }
                        }
                    }
                    11 -> {
                        ps.dsaa2Supported = (captureBits[43].toInt() and 1) != 0
                        ps.dsc2Supported = (captureBits[44].toInt() and 1) != 0
                    }
                }
            }
        }

        ps.voicePresent = ((header ushr 1) and 0x07) == 0

        val bLen = if (isD80) 100 else 40
        val bRaw = ByteArray(bLen)
        for (i in 0 until bLen * 8) {
            bRaw[i ushr 3] = ((bRaw[i ushr 3].toInt() shl 1) or (captureBits[64 + i].toInt() and 1)).toByte()
        }
        val xOff = if (isD80) 864 else 384
        val xReceived = ((captureBits[xOff].toInt() and 1) shl 3) or
            ((captureBits[xOff + 1].toInt() and 1) shl 2) or
            ((captureBits[xOff + 2].toInt() and 1) shl 1) or
            (captureBits[xOff + 3].toInt() and 1)

        var bForPcap = bRaw
        var pcm: ShortArray? = null
        val fn = auth.frameNumber

        if ((isD80 || ps.voicePresent) && ps.qtSynced) {
            val xCalc = if (isD80) DectCrc.calcXcrcD80(bRaw) else DectCrc.calcXcrcP32(bRaw)
            if (xCalc == xReceived) {
                // Live IV-Reuse audit check on encrypted P32 & D80 frames
                if (auth.cipherActive && auth.mfnSynced) {
                    val ivAud = DscCipher.buildIvBasic(fn, auth.multiframeNum)
                    ps.audit.checkIv(ivAud, if (isPp) 1 else 0, ps.rxId, onAuditEntry)
                }

                // Forward P32 B-field to live keystream collector when no key is loaded
                // (includes mid-call joins where MT START occurred before tuning, matching dedective_jni.c)
                val activeKey = defaultKey
                if (!isD80 && activeKey == null && ps.voicePresent && auth.mfnSynced &&
                    (auth.cipherActive || !auth.sawMtCipher)) {
                    val ivKs = DscCipher.buildIvBasic(fn, auth.multiframeNum)
                    onCipheredBfield?.invoke(ivKs, isPp, bRaw)
                }

                // Optional decryption with explicit user-supplied key
                val bForDescramble = if (activeKey != null && auth.cipherActive && auth.mfnSynced) {
                    val ks = generateKeystream(activeKey, auth.cipherAlgo, isD80, fn, auth.multiframeNum)
                    DscCipher.decryptBfield(ks, isD80, isPp, bfieldFormat, bRaw)
                } else {
                    bRaw
                }
                bForPcap = bForDescramble

                val bDescrambled = DectCrc.descrambleBfield(bForDescramble, fn)
                ps.voiceFramesOk++

                if (isD80 && ps.voicePresent) {
                    val g722Bytes = ByteArray(80)
                    if (bfieldFormat == BFieldFormat.MULTI_SUBFIELD) {
                        for (sf in 0 until 10) {
                            System.arraycopy(bDescrambled, sf * 10, g722Bytes, sf * 8, 8)
                        }
                    } else {
                        System.arraycopy(bDescrambled, 0, g722Bytes, 0, 80)
                    }
                    pcm = ps.g722.decode(g722Bytes, 80)
                } else if (!isD80 && ps.voicePresent) {
                    pcm = ps.g721.decodeBfield(bDescrambled)
                }
            } else {
                ps.voiceXcrcFail++
            }
        } else if (ps.voicePresent && !ps.qtSynced) {
            ps.voiceSkipped++
        }

        onPacket(
            DecodedLivePacket(
                isPp = isPp,
                isD80 = isD80,
                slot = ps.slot,
                frameNum = fn,
                afield = afield,
                bfieldForPcap = bForPcap,
                xcrc = xReceived,
                rcrcValid = true,
                partSnapshot = ps.toPartInfo(),
                activeParts = parts.filter { it.active }.map { it.toPartInfo() },
                pcm80 = pcm
            )
        )
    }

    private fun feedCchannelSegment(ps: LivePartState, paired: LivePartState?, seg: ByteArray) {
        if (ps.cLen + 5 > ps.cBuf.size) {
            System.arraycopy(ps.cBuf, 5, ps.cBuf, 0, ps.cBuf.size - 5)
            ps.cLen = ps.cBuf.size - 5
        }
        System.arraycopy(seg, 0, ps.cBuf, ps.cLen, 5)
        ps.cLen += 5

        var off = 0
        while (off + 7 <= ps.cLen) {
            val lenOct = ps.cBuf[off + 2].toInt() and 0xFF
            if ((lenOct and 0x01) == 0) { off++; continue }
            val nwkLen = lenOct ushr 2
            if (nwkLen < 4 || nwkLen > 58 || off + 3 + nwkLen > ps.cLen) { off++; continue }

            val nwk = ps.cBuf.copyOfRange(off + 3, off + 3 + nwkLen)
            val pd = nwk[0].toInt() and 0x0F
            if (pd == 0x03) {
                ps.audit.inspectCcNwk(nwk, ps.cipherActive, ps.rxId, onAuditEntry)
                ps.cLen = 0
                return
            }
            if (pd == 0x05) {
                val msgType = nwk[1].toInt() and 0xFF
                when (msgType) {
                    0x4C, 0x4E -> { // {CIPHER-REQUEST} / {CIPHER-SUGGEST}
                        if (nwk.size > 4 && (nwk[2].toInt() and 0xFF) == 0x19 && (nwk[3].toInt() and 0xFF) >= 2) {
                            val info = DectKeyParser.parseCipherInfoOctet3(nwk[4].toInt() and 0xFF)
                            ps.cipherAlgo = info.algoId
                            paired?.cipherAlgo = info.algoId
                            if (msgType == 0x4C) {
                                val nextEnc = info.enabled
                                ps.cipherActive = nextEnc
                                paired?.cipherActive = nextEnc
                            }
                            ps.cLen = 0
                            return
                        }
                    }
                    0x42, 0x44 -> { // {KEY-ALLOCATE} (0x42): extract <<RS>> (0x0E) -> RS_pairing
                        var pos = 2
                        while (pos + 2 < nwkLen) {
                            val ei = nwk[pos].toInt() and 0xFF
                            if ((ei and 0x80) != 0) { pos++; continue }
                            val ieLen = nwk[pos + 1].toInt() and 0xFF
                            if (pos + 2 + ieLen > nwkLen) break
                            if (ei == 0x0E && ieLen >= 8) {
                                val rsPair = nwk.copyOfRange(pos + 2, pos + 10)
                                    .joinToString("") { "%02X".format(it) }
                                onAuthEvent?.invoke(DsaaAuthEvent(rsPairHex = rsPair))
                                ps.cLen = 0
                                return
                            }
                            pos += 2 + ieLen
                        }
                    }
                    0x40 -> { // {AUTHENTICATION-REQUEST}: extract <<RAND>> (0x0C) & <<RS>> (0x0E)
                        var rsAuth: String? = null
                        var randF: String? = null
                        var pos = 2
                        while (pos + 2 < nwkLen) {
                            val ei = nwk[pos].toInt() and 0xFF
                            if ((ei and 0x80) != 0) { pos++; continue }
                            val ieLen = nwk[pos + 1].toInt() and 0xFF
                            if (pos + 2 + ieLen > nwkLen) break
                            if (ei == 0x0E && ieLen == 8) {
                                rsAuth = nwk.copyOfRange(pos + 2, pos + 10)
                                    .joinToString("") { "%02X".format(it) }
                            } else if (ei == 0x0C && ieLen == 8) {
                                randF = nwk.copyOfRange(pos + 2, pos + 10)
                                    .joinToString("") { "%02X".format(it) }
                            }
                            pos += 2 + ieLen
                        }
                        if (rsAuth != null || randF != null) {
                            onAuthEvent?.invoke(DsaaAuthEvent(rsAuthHex = rsAuth, randFHex = randF))
                            ps.cLen = 0
                            return
                        }
                    }
                    0x41 -> { // {AUTHENTICATION-REPLY}: extract <<RES>> (0x0D) -> RES1
                        ps.audit.sawPtAuth = true
                        paired?.audit?.sawPtAuth = true
                        var pos = 2
                        while (pos + 2 < nwkLen) {
                            val ei = nwk[pos].toInt() and 0xFF
                            if ((ei and 0x80) != 0) { pos++; continue }
                            val ieLen = nwk[pos + 1].toInt() and 0xFF
                            if (pos + 2 + ieLen > nwkLen) break
                            if (ei == 0x0D && ieLen >= 4) {
                                val res1 = nwk.copyOfRange(pos + 2, pos + 6)
                                    .joinToString("") { "%02X".format(it) }
                                onAuthEvent?.invoke(DsaaAuthEvent(res1Hex = res1))
                                break
                            }
                            pos += 2 + ieLen
                        }
                        ps.cLen = 0
                        return
                    }
                }
            }
            off++
        }
    }

    companion object {
        const val MAX_PARTS = 8
        const val P32_BITS = 388
        const val D80_BITS = 868
        private const val SMPL_BUF_LEN = 128
        private const val INTER_SLOT_SAMPLES = 480L * 4L
        private const val INTER_FRAME_SAMPLES = INTER_SLOT_SAMPLES * 24L
        private const val TIME_TOL = 48L
        private const val PART_TIMEOUT_SAMPLES = 48L * INTER_FRAME_SAMPLES
        private const val RFP_SYNC_WORD = 0xAAAAE98A.toInt()
        private const val PP_SYNC_WORD = 0x55551675

        fun descrambleBfield(bfieldIn: ByteArray, frameNumber: Int): ByteArray =
            DectCrc.descrambleBfield(bfieldIn, frameNumber)
    }
}
