package com.dedective.app.core

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class PcapDectPacket(
    val index: Int,
    val tsSec: Long,
    val tsUsec: Long,
    val isPp: Boolean,
    val channel: Int,
    val slot: Int,
    val frameNum: Int,
    val rssiRaw: Int,
    val afield: ByteArray,
    val bfield: ByteArray,
    val xcrc: Int,
    val rcrcValid: Boolean,
    val rfpiHex: String,
    val hasVoiceHint: Boolean,
    val isCipheredHint: Boolean,
    val isCleartextCc: Boolean,
    val decryptedBfieldPreviewHex: String? = null,
    val mfn: Int = 0,
    val mfnSynced: Boolean = false
) {
    val directionLabel: String get() = if (isPp) "PP" else "RFP"
    val afieldHex: String get() = afield.joinToString("") { "%02X".format(it) }
    val bfieldPreviewHex: String
        get() = bfield.take(12).joinToString(" ") { "%02X".format(it) }
}

data class PcapAuditSummary(
    val totalPackets: Int,
    val dectPackets: Int,
    val rcrcPassCount: Int,
    val rcrcFailCount: Int,
    val rfpCount: Int,
    val ppCount: Int,
    val uniqueChannels: List<Int>,
    val parts: List<PartInfo>,
    val packets: List<PcapDectPacket>,
    val slotState: List<ByteArray>,
    val auditEvents: List<AuditLogEntry>,
    val skippedNonDect: Int
)

/**
 * Standard libpcap reader for Wireshark DECT captures (DLT_EN10MB = 1, EtherType 0x2323).
 * Matches the wire format produced by DectPcapWriter and src/dect_pcap.c.
 * Runs passive DectAuditPartState analysis (Security Level 0..3, Late Encryption, IV Reuse).
 */
object DectPcapReader {
    private const val MAGIC_LE = 0xA1B2C3D4.toInt()
    private const val MAGIC_BE = 0xD4C3B2A1.toInt()
    private const val MAX_PACKETS = 5_000
    private const val MAX_PKT_LEN = 65_535

    fun parse(
        stream: InputStream,
        explicitDsc2Key128: ByteArray? = null
    ): PcapAuditSummary {
        val globalHdr = ByteArray(24)
        if (!readFully(stream, globalHdr)) {
            throw IllegalArgumentException("File is smaller than a 24-byte libpcap header.")
        }

        val magicLe = ByteBuffer.wrap(globalHdr, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val order = when (magicLe) {
            MAGIC_LE -> ByteOrder.LITTLE_ENDIAN
            MAGIC_BE -> ByteOrder.BIG_ENDIAN
            else -> throw IllegalArgumentException("Unsupported PCAP magic header (expected standard libpcap).")
        }

        val network = ByteBuffer.wrap(globalHdr, 20, 4).order(order).int
        if (network != 1) {
            throw IllegalArgumentException("Unsupported link type $network (expected DLT_EN10MB = 1 for DECT 0x2323).")
        }

        val recHdr = ByteArray(16)
        var totalPackets = 0
        var dectPackets = 0
        var skippedNonDect = 0
        var rcrcPass = 0
        var rcrcFail = 0
        var rfpCount = 0
        var ppCount = 0

        val packets = mutableListOf<PcapDectPacket>()
        val auditEvents = mutableListOf<AuditLogEntry>()
        val slotState = List(DectConstants.NUM_DECT_CHANNELS) { ByteArray(DectConstants.DECT_SLOT_COUNT) }
        val uniqueChannels = sortedSetOf<Int>()

        // Track per-(partKey) audit & packet counters
        class MutablePart(
            val rxId: Int,
            val type: PartType,
            var partIdHex: String,
            var slot: Int
        ) {
            val audit = DectAuditPartState()
            var packetsOk = 0L
            var packetsBadCrc = 0L
            var voicePresent = false
            var qtSynced = false
            var cipherActive = false
            var cipherAlgo = 0
            var dscSupported = false
            var dsaa2Supported = false
            var dsc2Supported = false
            var mfn = 0
            var mfnSynced = false
            var lastFn = -1
            var voiceFramesOk = 0L
            var voiceXcrcFail = 0L
            val cBuf = ByteArray(64)
            var cLen = 0
        }

        val partsMap = linkedMapOf<String, MutablePart>()

        fun findPairedPart(mp: MutablePart): MutablePart? {
            val oppType = if (mp.type == PartType.PP) PartType.RFP else PartType.PP
            val duplexKey = "${oppType.label}:S${(mp.slot + 12) % 24}"
            partsMap[duplexKey]?.let { return it }
            if (mp.partIdHex != "??????????") {
                partsMap.values.firstOrNull {
                    it.type == oppType && it.partIdHex == mp.partIdHex
                }?.let { return it }
            }
            if (mp.type == PartType.PP) {
                partsMap.values.firstOrNull { it.type == PartType.RFP && it.mfnSynced }?.let { return it }
            }
            return null
        }

        while (totalPackets < MAX_PACKETS && readFully(stream, recHdr)) {
            val hb = ByteBuffer.wrap(recHdr).order(order)
            val tsSec = hb.int.toLong() and 0xFFFFFFFFL
            val tsUsec = hb.int.toLong() and 0xFFFFFFFFL
            val inclLen = hb.int
            hb.int // origLen

            if (inclLen <= 0 || inclLen > MAX_PKT_LEN) {
                throw IllegalArgumentException("Invalid PCAP packet length: $inclLen bytes.")
            }

            val payload = ByteArray(inclLen)
            if (!readFully(stream, payload)) break
            totalPackets++

            // Must fit Ethernet II (14B) + pseudo-header (5B) + preamble/sync (5B) + A-field (8B)
            if (payload.size < 32) {
                skippedNonDect++
                continue
            }
            val etherType = ((payload[12].toInt() and 0xFF) shl 8) or (payload[13].toInt() and 0xFF)
            if (etherType != 0x2323) {
                skippedNonDect++
                continue
            }

            val channel = (payload[15].toInt() and 0xFF).coerceIn(0, DectConstants.NUM_DECT_CHANNELS - 1)
            val slot = (payload[16].toInt() and 0xFF).coerceIn(0, DectConstants.DECT_SLOT_COUNT - 1)
            val frameNum = payload[17].toInt() and 0x0F
            val rssi = payload[18].toInt() and 0xFF

            val syncHi = payload[22].toInt() and 0xFF
            val syncLo = payload[23].toInt() and 0xFF
            val isPp = (syncHi == 0x16 && syncLo == 0x75)

            val afield = payload.copyOfRange(24, 32)
            val bfieldLen = (payload.size - 33).coerceAtLeast(0).coerceAtMost(100)
            val bfield = if (bfieldLen > 0) payload.copyOfRange(32, 32 + bfieldLen) else ByteArray(0)
            val xcrc = if (payload.size > 32 + bfieldLen) payload[32 + bfieldLen].toInt() and 0xFF else 0

            val rcrcOk = DectCrc.verifyAfieldRcrc(afield)
            if (rcrcOk) rcrcPass++ else rcrcFail++
            if (isPp) ppCount++ else rfpCount++

            val tailHeader = (afield[0].toInt() and 0xE0) ushr 5
            val aFieldBa = (afield[0].toInt() and 0x0E) ushr 1
            val isMt = (tailHeader == 2) // MAC layer control Mt header
            val isNt = (tailHeader == 3) // Identities Nt header (RFPI / IPUI)
            val isQt = (tailHeader == 4) // System info / MFN Qt header
            val isCt = (tailHeader == 0 || tailHeader == 1) // C-channel signalling
            val hasVoice = (aFieldBa == 0x00 || aFieldBa == 0x01) && bfield.size >= 40

            val type = if (isPp) PartType.PP else PartType.RFP
            val partKey = "${type.label}:S$slot"
            val mp = partsMap.getOrPut(partKey) {
                MutablePart(partsMap.size, type, "??????????", slot)
            }
            val paired = findPairedPart(mp)
            if (isPp && !mp.mfnSynced && paired != null && paired.mfnSynced) {
                mp.mfn = paired.mfn
                mp.mfnSynced = true
            }
            if (!isPp && rcrcOk) {
                if (mp.lastFn >= 0 && frameNum < mp.lastFn && mp.mfnSynced) {
                    mp.mfn = (mp.mfn + 1) and 0xFFFFFF
                    paired?.let {
                        it.mfn = mp.mfn
                        it.mfnSynced = true
                    }
                }
                mp.lastFn = frameNum
            }

            if (rcrcOk && isNt) {
                val idBytes = afield.copyOfRange(1, 6)
                mp.partIdHex = idBytes.joinToString("") { "%02X".format(it) }
            }
            val idHex = mp.partIdHex
            mp.slot = slot
            if (rcrcOk) mp.packetsOk++ else mp.packetsBadCrc++
            if (rcrcOk && hasVoice) {
                mp.voicePresent = true
                mp.voiceFramesOk++
            }
            if (rcrcOk && isQt) {
                mp.qtSynced = true
                paired?.qtSynced = true
                val qh = (afield[1].toInt() and 0xF0) ushr 4
                if (qh == 3) {
                    // EN 300 175-5 Annex F: bit a37 -> afield[4] bit 2 (0x04)
                    mp.dscSupported = (afield[4].toInt() and 0x04) != 0
                } else if (qh == 6) {
                    mp.mfn = ((afield[3].toInt() and 0xFF) shl 16) or
                        ((afield[4].toInt() and 0xFF) shl 8) or
                        (afield[5].toInt() and 0xFF)
                    mp.mfnSynced = true
                    paired?.let {
                        it.mfn = mp.mfn
                        it.mfnSynced = true
                    }
                } else if (qh == 11) {
                    // TS 102 527-1 Table 22: a43 = DSAA2 (0x10), a44 = DSC2 (0x08)
                    mp.dsaa2Supported = (afield[5].toInt() and 0x10) != 0
                    mp.dsc2Supported = (afield[5].toInt() and 0x08) != 0
                }
            }

            // Passive MT encryption control inspection (EN 300 175-3: mtHdr == 5)
            if (rcrcOk && isMt && afield.size >= 6) {
                val mtHdr = (afield[1].toInt() ushr 4) and 0x0F
                val mtCmd = afield[1].toInt() and 0x0F
                if (mtHdr == 5) {
                    when (mtCmd) {
                        0x1, 0x9, 0x2, 0xA -> if (!mp.cipherActive) {
                            mp.cipherActive = true
                            paired?.cipherActive = true
                            mp.audit.sawPtAuth = true
                            paired?.audit?.sawPtAuth = true
                            mp.audit.onCipherEnabled(mp.rxId) { auditEvents += it }
                        }
                        0x5, 0x6, 0xB -> {
                            mp.cipherActive = false
                            paired?.cipherActive = false
                        }
                    }
                }
            }
            val authPart = if (isPp && paired != null && paired.mfnSynced) paired else mp
            val isCipheredHint = mp.cipherActive || (paired?.cipherActive == true)

            // Passive IV-reuse observation using standard DSC IV (FN + MFN)
            if (rcrcOk && isCipheredHint && authPart.mfnSynced) {
                val iv35 = DscCipher.buildIvBasic(frameNum, authPart.mfn)
                mp.audit.checkIv(iv35, if (isPp) 1 else 0, mp.rxId) { auditEvents += it }
            }

            // Reassemble 5-byte Ct segments and inspect real LAPC Call Control (PD=0x03) NWK frames
            var isCleartextCc = false
            if (rcrcOk && isCt && afield.size >= 6 && !isCipheredHint) {
                val seg = afield.copyOfRange(1, 6)
                if (mp.cLen + 5 > mp.cBuf.size) {
                    System.arraycopy(mp.cBuf, 5, mp.cBuf, 0, mp.cBuf.size - 5)
                    mp.cLen = mp.cBuf.size - 5
                }
                System.arraycopy(seg, 0, mp.cBuf, mp.cLen, 5)
                mp.cLen += 5
                var off = 0
                while (off + 7 <= mp.cLen) {
                    val lenOct = mp.cBuf[off + 2].toInt() and 0xFF
                    if ((lenOct and 0x01) == 0) { off++; continue }
                    val nwkLen = lenOct ushr 2
                    if (nwkLen < 4 || nwkLen > 58 || off + 3 + nwkLen > mp.cLen) { off++; continue }
                    val nwk = mp.cBuf.copyOfRange(off + 3, off + 3 + nwkLen)
                    if ((nwk[0].toInt() and 0x0F) == 0x03) {
                        isCleartextCc = true
                        mp.audit.inspectCcNwk(nwk, false, mp.rxId) { auditEvents += it }
                        mp.cLen = 0
                        break
                    }
                    off++
                }
            }

            // Optional explicit-key DSC / DSC2 decryption preview
            val decryptedPreview = if (explicitDsc2Key128 != null &&
                (explicitDsc2Key128.size == 16 || explicitDsc2Key128.size == 8) &&
                bfield.size >= 40 && isCipheredHint && authPart.mfnSynced) {
                val isD80 = bfield.size >= 100
                val ks = if (explicitDsc2Key128.size == 16) {
                    if (isD80) Dsc2Decryptor.keystreamD80(explicitDsc2Key128, frameNum, authPart.mfn)
                    else Dsc2Decryptor.keystreamD32(explicitDsc2Key128, frameNum, authPart.mfn)
                } else {
                    val iv = DscCipher.buildIvBasic(frameNum, authPart.mfn)
                    val len = if (isD80) DscCipher.D80_KEYSTREAM_BYTES else DscCipher.P32_KEYSTREAM_BYTES
                    DscCipher.keystream(explicitDsc2Key128, iv, len)
                }
                DscCipher.decryptBfield(ks, isD80, isPp, BFieldFormat.UNPROTECTED, bfield)
                    .take(12)
                    .joinToString(" ") { "%02X".format(it) }
            } else {
                null
            }

            // Slot state coloring matching gui_main.cpp
            val stateVal: Byte = when {
                hasVoice && isPp -> 5
                hasVoice && !isPp -> 4
                isPp -> 3
                else -> 2
            }
            if (stateVal > slotState[channel][slot]) {
                slotState[channel][slot] = stateVal
            }

            uniqueChannels += channel
            dectPackets++

            packets += PcapDectPacket(
                index = dectPackets,
                tsSec = tsSec,
                tsUsec = tsUsec,
                isPp = isPp,
                channel = channel,
                slot = slot,
                frameNum = frameNum,
                rssiRaw = rssi,
                afield = afield,
                bfield = bfield,
                xcrc = xcrc,
                rcrcValid = rcrcOk,
                rfpiHex = idHex,
                hasVoiceHint = hasVoice,
                isCipheredHint = isCipheredHint,
                isCleartextCc = isCleartextCc,
                decryptedBfieldPreviewHex = decryptedPreview,
                mfn = authPart.mfn,
                mfnSynced = authPart.mfnSynced
            )
        }

        val partInfos = partsMap.values.map { mp ->
            PartInfo(
                rxId = mp.rxId,
                type = mp.type,
                partIdHex = mp.partIdHex,
                partIdValid = mp.partIdHex != "??????????",
                voicePresent = mp.voicePresent,
                qtSynced = mp.qtSynced,
                slot = mp.slot,
                cipherActive = mp.cipherActive,
                cipherAlgo = mp.cipherAlgo,
                dscSupported = mp.dscSupported,
                dsaa2Supported = mp.dsaa2Supported,
                dsc2Supported = mp.dsc2Supported,
                multiframeNum = mp.mfn,
                mfnSynced = mp.mfnSynced,
                packetsOk = mp.packetsOk,
                packetsBadCrc = mp.packetsBadCrc,
                voiceFramesOk = mp.voiceFramesOk,
                voiceXcrcFail = mp.voiceXcrcFail,
                securityLevel = mp.audit.securityLevel(),
                ivReuseCount = mp.audit.ivReuseCount,
                lateEncryption = mp.audit.lateEncryptionWarned
            )
        }

        return PcapAuditSummary(
            totalPackets = totalPackets,
            dectPackets = dectPackets,
            rcrcPassCount = rcrcPass,
            rcrcFailCount = rcrcFail,
            rfpCount = rfpCount,
            ppCount = ppCount,
            uniqueChannels = uniqueChannels.toList(),
            parts = partInfos,
            packets = packets,
            slotState = slotState,
            auditEvents = auditEvents,
            skippedNonDect = skippedNonDect
        )
    }

    private fun readFully(stream: InputStream, buf: ByteArray): Boolean {
        var offset = 0
        while (offset < buf.size) {
            val n = stream.read(buf, offset, buf.size - offset)
            if (n <= 0) return false
            offset += n
        }
        return true
    }
}
