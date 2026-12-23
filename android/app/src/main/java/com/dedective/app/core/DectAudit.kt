package com.dedective.app.core

import java.io.BufferedWriter
import java.io.File
import java.io.FileWriter

/**
 * Passive DECT security audit module ported from src/dect_audit.h / src/dect_audit.c.
 * Tracks PT authentication, voice/signalling encryption, Late Encryption,
 * IV-reuse detection (64-entry ring buffer per direction), and cleartext CC keypad digits.
 */
class DectAuditPartState {
    var sawPtAuth: Boolean = false
    var sawVoiceEnc: Boolean = false
    var sawSigEnc: Boolean = false
    var sawUnencCc: Boolean = false
    var lateEncryptionWarned: Boolean = false
    var ivReuseCount: Int = 0
    var lastDialedDigits: String = ""
        private set

    private val ivHist = LongArray(IV_HIST_SIZE)
    private val dirHist = ByteArray(IV_HIST_SIZE)
    private var ivHistCount = 0
    private var ivHistPos = 0

    fun reset() {
        sawPtAuth = false
        sawVoiceEnc = false
        sawSigEnc = false
        sawUnencCc = false
        lateEncryptionWarned = false
        ivReuseCount = 0
        lastDialedDigits = ""
        ivHist.fill(0L)
        dirHist.fill(0)
        ivHistCount = 0
        ivHistPos = 0
    }

    /**
     * Security Level 0..3 per residential DECT classification:
     * 0 = open / no PT authentication
     * 1 = PT auth observed, no voice encryption
     * 2 = voice encryption active, missing signalling encryption or cleartext CC seen
     * 3 = PT auth + voice encryption + signalling encryption
     */
    fun securityLevel(): Int {
        if (!sawPtAuth) return 0
        if (!sawVoiceEnc) return 1
        if (!sawSigEnc || sawUnencCc) return 2
        return 3
    }

    /**
     * Record a 35-bit encryption IV observation. Returns true on IV reuse.
     */
    fun checkIv(iv: Long, dir: Int, rxId: Int, logger: ((AuditLogEntry) -> Unit)? = null): Boolean {
        val iv35 = iv and 0x7FFFFFFFFL
        val d = (dir and 0xFF).toByte()
        var reused = false
        val count = minOf(ivHistCount, IV_HIST_SIZE)
        for (i in 0 until count) {
            if (ivHist[i] == iv35 && dirHist[i] == d) {
                reused = true
                break
            }
        }
        ivHist[ivHistPos] = iv35
        dirHist[ivHistPos] = d
        ivHistPos = (ivHistPos + 1) % IV_HIST_SIZE
        if (ivHistCount < IV_HIST_SIZE) ivHistCount++

        if (reused) {
            ivReuseCount++
            logger?.invoke(
                AuditLogEntry(
                    timestampMs = System.currentTimeMillis(),
                    severity = AuditSeverity.ALERT,
                    message = "[AUDIT rx$rxId] IV-REUSE detected! IV=0x%09X dir=$dir (total=$ivReuseCount)".format(iv35)
                )
            )
        }
        return reused
    }

    /**
     * Notify audit when ciphering becomes active. Returns true if Late Encryption occurred.
     */
    fun onCipherEnabled(rxId: Int, logger: ((AuditLogEntry) -> Unit)? = null): Boolean {
        sawVoiceEnc = true
        if (sawUnencCc && !lateEncryptionWarned) {
            lateEncryptionWarned = true
            val detail = lastDialedDigits.ifEmpty { "CC-SETUP/CC-INFO" }
            logger?.invoke(
                AuditLogEntry(
                    timestampMs = System.currentTimeMillis(),
                    severity = AuditSeverity.WARN,
                    message = "[AUDIT rx$rxId] LATE-ENCRYPTION: Cleartext CC signalling ($detail) observed before ciphering started!"
                )
            )
            return true
        }
        return false
    }

    /**
     * Inspect Call Control (PD = 0x03) NWK payload for {CC-SETUP} (0x05) / {CC-INFO} (0x7B)
     * and <<MULTI-KEYPAD>> (0x2C) IEs.
     */
    fun inspectCcNwk(
        nwk: ByteArray,
        isCiphered: Boolean,
        rxId: Int,
        logger: ((AuditLogEntry) -> Unit)? = null
    ) {
        if (nwk.size < 2) return
        if ((nwk[0].toInt() and 0x0F) != 0x03) return

        if (isCiphered) {
            sawSigEnc = true
            return
        }

        val msgType = nwk[1].toInt() and 0xFF
        if (msgType != 0x05 && msgType != 0x7B) return

        sawUnencCc = true
        val msgName = if (msgType == 0x05) "{CC-SETUP}" else "{CC-INFO}"
        logger?.invoke(
            AuditLogEntry(
                timestampMs = System.currentTimeMillis(),
                severity = AuditSeverity.WARN,
                message = "[AUDIT rx$rxId] CLEARTEXT $msgName (PD=0x03, len=${nwk.size})"
            )
        )

        var pos = 2
        while (pos + 2 <= nwk.size) {
            val ei = nwk[pos].toInt() and 0xFF
            if ((ei and 0x80) != 0) {
                pos += 1
                continue
            }
            val ieLen = nwk[pos + 1].toInt() and 0xFF
            if (pos + 2 + ieLen > nwk.size) break

            if (ei == 0x2C && ieLen > 0) {
                val digits = buildString {
                    for (i in 0 until ieLen) {
                        val ch = nwk[pos + 2 + i].toInt() and 0xFF
                        if (ch in 0x20..0x7E) append(ch.toChar())
                    }
                }
                if (digits.isNotEmpty()) {
                    if (lastDialedDigits.length + digits.length < 64) {
                        lastDialedDigits += digits
                    }
                    logger?.invoke(
                        AuditLogEntry(
                            timestampMs = System.currentTimeMillis(),
                            severity = AuditSeverity.ALERT,
                            message = "[AUDIT rx$rxId] CLEARTEXT KEYPAD DIGITS: \"$digits\" (buffer=\"$lastDialedDigits\")"
                        )
                    )
                }
            }
            pos += 2 + ieLen
        }
    }

    companion object {
        const val IV_HIST_SIZE = 64
    }
}

class AuditLogWriter(private val file: File, append: Boolean = false) : AutoCloseable {
    private val writer = BufferedWriter(FileWriter(file, append))

    @Synchronized
    fun writeLine(line: String) {
        writer.write(line)
        writer.newLine()
        writer.flush()
    }

    @Synchronized
    override fun close() {
        runCatching { writer.flush() }
        runCatching { writer.close() }
    }
}
