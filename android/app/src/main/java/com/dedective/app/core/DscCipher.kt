package com.dedective.app.core

/**
 * Classic DECT Standard Cipher (DSC, 64-bit) keystream generator and B-field/Ct decryptor
 * ported from src/dsc_cipher.c (ETSI EN 300 175-7).
 * Uses ONLY an explicitly user-supplied 64-bit Cipher Key (CK).
 */
object DscCipher {
    const val KEY_BYTES = 8
    const val AFIELD_TAIL_BYTES = 5
    const val P32_BFIELD_BYTES = 40
    const val P32_SEG_BYTES = 45
    const val P32_KEYSTREAM_BYTES = 90
    const val D80_BFIELD_BYTES = 100
    const val D80_SEG_BYTES = 105
    const val D80_KEYSTREAM_BYTES = 210

    private const val R1_LEN = 17
    private const val R2_LEN = 19
    private const val R3_LEN = 21
    private const val R4_LEN = 23

    private const val R1_MASK = 0x010020
    private const val R2_MASK = 0x04100C
    private const val R3_MASK = 0x100002
    private const val R4_MASK = 0x400100

    private const val R1_CLKBIT = 8
    private const val R2_CLKBIT = 9
    private const val R3_CLKBIT = 10
    private const val R1_R4_CLKBIT = 0
    private const val R2_R4_CLKBIT = 1
    private const val R3_R4_CLKBIT = 2

    fun buildIvBasic(frameNum: Int, multiframeNum: Int): Long {
        val iv = (frameNum.toLong() and 0x0FL) or ((multiframeNum.toLong() and 0xFFFFFFL) shl 4)
        return iv and 0x7FFFFFFFFL
    }

    private fun clock(lfsr: Int, mask: Int): Int {
        return (lfsr ushr 1) xor (-(lfsr and 1) and mask)
    }

    private fun testBit(r: Int, n: Int): Int = if (((r ushr n) and 1) != 0) 1 else 0

    private fun combine(c: Int, r1: Int, r2: Int, r3: Int): Int {
        val x10 = r1 and 1
        val x11 = (r1 ushr 1) and 1
        val x20 = r2 and 1
        val x21 = (r2 ushr 1) and 1
        val x30 = r3 and 1
        val x31 = (r3 ushr 1) and 1

        return (x11 and x10 and c) xor (x20 and x11 and x10) xor (x21 and x10 and c) xor
            (x21 and x20 and x10) xor (x30 and x10 and c) xor (x30 and x20 and x10) xor
            (x11 and c) xor (x11 and x10) xor (x20 and x11) xor (x30 and c) xor
            (x31 and c) xor (x31 and x10) xor x21 xor x31
    }

    fun keystream(ck: ByteArray, iv: Long, lenBytes: Int): ByteArray {
        val out = ByteArray(lenBytes)
        if (ck.size < KEY_BYTES || lenBytes <= 0) return out

        val input = IntArray(16)
        val iv35 = iv and 0x7FFFFFFFFL
        for (i in 0 until 8) {
            input[i] = ((iv35 ushr (i * 8)) and 0xFFL).toInt()
            input[i + 8] = ck[i].toInt() and 0xFF
        }

        var r1 = 0
        var r2 = 0
        var r3 = 0
        var r4 = 0
        var comb = 0

        for (i in 0 until 128) {
            val keybit = (input[i ushr 3] ushr (i and 7)) and 1
            r1 = clock(r1, R1_MASK) xor (keybit shl (R1_LEN - 1))
            r2 = clock(r2, R2_MASK) xor (keybit shl (R2_LEN - 1))
            r3 = clock(r3, R3_MASK) xor (keybit shl (R3_LEN - 1))
            r4 = clock(r4, R4_MASK) xor (keybit shl (R4_LEN - 1))
        }

        val totalBits = 40 + lenBytes * 8
        for (i in 0 until totalBits) {
            if (i == 11) {
                if (r1 == 0) r1 = r1 xor (1 shl (R1_LEN - 1))
                if (r2 == 0) r2 = r2 xor (1 shl (R2_LEN - 1))
                if (r3 == 0) r3 = r3 xor (1 shl (R3_LEN - 1))
                if (r4 == 0) r4 = r4 xor (1 shl (R4_LEN - 1))
            }

            var n1 = r1
            var n2 = r2
            var n3 = r3

            comb = combine(comb, r1, r2, r3)

            if ((testBit(r2, R2_CLKBIT) xor testBit(r3, R3_CLKBIT) xor testBit(r4, R1_R4_CLKBIT)) != 0)
                n1 = clock(r1, R1_MASK)
            if ((testBit(r1, R1_CLKBIT) xor testBit(r3, R3_CLKBIT) xor testBit(r4, R2_R4_CLKBIT)) != 0)
                n2 = clock(r2, R2_MASK)
            if ((testBit(r1, R1_CLKBIT) xor testBit(r2, R2_CLKBIT) xor testBit(r4, R3_R4_CLKBIT)) != 0)
                n3 = clock(r3, R3_MASK)

            r1 = clock(clock(n1, R1_MASK), R1_MASK)
            r2 = clock(clock(n2, R2_MASK), R2_MASK)
            r3 = clock(clock(n3, R3_MASK), R3_MASK)
            r4 = clock(clock(clock(r4, R4_MASK), R4_MASK), R4_MASK)

            if (i >= 40) {
                val b = i - 40
                out[b ushr 3] = ((out[b ushr 3].toInt() and 0xFF) or (comb shl (7 - (b and 7)))).toByte()
            }
        }
        return out
    }

    fun decryptAfieldCt(keystream: ByteArray, isD80: Boolean, isPp: Boolean, cipherT: ByteArray): ByteArray {
        val segBytes = if (isD80) D80_SEG_BYTES else P32_SEG_BYTES
        val offset = if (isPp) segBytes else 0
        val out = ByteArray(AFIELD_TAIL_BYTES)
        for (i in 0 until AFIELD_TAIL_BYTES) {
            out[i] = ((cipherT[i].toInt() and 0xFF) xor (keystream[offset + i].toInt() and 0xFF)).toByte()
        }
        return out
    }

    fun decryptBfield(
        keystream: ByteArray,
        isD80: Boolean,
        isPp: Boolean,
        format: BFieldFormat,
        cipherB: ByteArray
    ): ByteArray {
        val segBytes = if (isD80) D80_SEG_BYTES else P32_SEG_BYTES
        val bLen = if (isD80) D80_BFIELD_BYTES else P32_BFIELD_BYTES
        val base = (if (isPp) segBytes else 0) + AFIELD_TAIL_BYTES
        val out = cipherB.copyOf(bLen)

        when (format) {
            BFieldFormat.UNPROTECTED -> {
                for (i in 0 until bLen) {
                    out[i] = ((cipherB[i].toInt() and 0xFF) xor (keystream[base + i].toInt() and 0xFF)).toByte()
                }
            }
            BFieldFormat.SINGLE_SUBFIELD -> {
                val dataLen = if (isD80) 96 else 38
                for (i in 0 until dataLen) {
                    out[i] = ((cipherB[i].toInt() and 0xFF) xor (keystream[base + i].toInt() and 0xFF)).toByte()
                }
            }
            BFieldFormat.MULTI_SUBFIELD -> {
                val sfCount = if (isD80) 10 else 4
                for (sf in 0 until sfCount) {
                    val pos = sf * 10
                    for (i in 0 until 8) {
                        out[pos + i] = ((cipherB[pos + i].toInt() and 0xFF) xor (keystream[base + pos + i].toInt() and 0xFF)).toByte()
                    }
                }
            }
        }
        return out
    }
}
