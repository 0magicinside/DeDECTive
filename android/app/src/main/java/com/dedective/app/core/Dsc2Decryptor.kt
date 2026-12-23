package com.dedective.app.core

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Standard AES-128-CTR decryption utility for DSC2 (ETSI EN 300 175-7 Annex M)
 * matching src/dsc2_cipher.c, using ONLY an explicitly user-supplied key.
 */
object Dsc2Decryptor {
    const val KEY_BYTES = 16

    fun extendKey64(ck64: ByteArray): ByteArray {
        val out = ByteArray(KEY_BYTES)
        System.arraycopy(ck64, 0, out, 0, minOf(8, ck64.size))
        return out
    }

    fun buildIvBasic(frameNum: Int, multiframeNum: Int): Long {
        return ((multiframeNum.toLong() and 0xFFFFFFL) shl 4) or (frameNum.toLong() and 0x0FL)
    }

    /**
     * Generates ETSI EN 300 175-7 Annex M AES-128-CTR keystream:
     * counter block = big-endian iv64 (bytes 0..7) || big-endian block counter j (bytes 8..15).
     */
    fun keystream(ck128: ByteArray, iv64: Long, lenBytes: Int): ByteArray {
        val out = ByteArray(lenBytes)
        if (ck128.size != KEY_BYTES || lenBytes <= 0) return out
        return runCatching {
            val cipher = Cipher.getInstance("AES/ECB/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ck128, "AES"))
            val ctrBlock = ByteArray(16)
            for (i in 0 until 8) {
                ctrBlock[i] = ((iv64 ushr ((7 - i) * 8)) and 0xFFL).toByte()
            }
            var offset = 0
            var j = 0L
            while (offset < lenBytes) {
                for (i in 0 until 8) {
                    ctrBlock[8 + i] = ((j ushr ((7 - i) * 8)) and 0xFFL).toByte()
                }
                val block = cipher.doFinal(ctrBlock)
                val chunk = minOf(16, lenBytes - offset)
                System.arraycopy(block, 0, out, offset, chunk)
                offset += chunk
                j++
            }
            out
        }.getOrElse { out }
    }

    fun keystreamD32(ck128: ByteArray, frameNum: Int, multiframeNum: Int): ByteArray =
        keystream(ck128, buildIvBasic(frameNum, multiframeNum), DscCipher.P32_KEYSTREAM_BYTES)

    fun keystreamD80(ck128: ByteArray, frameNum: Int, multiframeNum: Int): ByteArray =
        keystream(ck128, buildIvBasic(frameNum, multiframeNum), DscCipher.D80_KEYSTREAM_BYTES)
}
