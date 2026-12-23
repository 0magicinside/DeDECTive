package com.dedective.app.core

/**
 * Pure Kotlin DECT checksum & descrambler utilities matching src/packet_decoder.cpp:
 * - A-field RCRC-16 (ETSI EN 300 175-3, CCITT-like CRC-16 with final XOR 0x0001)
 * - B-field X-CRC (5-bit cyclic check over ETSI test bits for P32 [80 bits] and D80 [160 bits])
 * - B-field descrambling using the standard 8x31 DECT scramble table
 */
object DectCrc {
    // Standard DECT scrambling table (matching src/packet_decoder.cpp scrt[8][31])
    private val SCRT: Array<IntArray> = arrayOf(
        intArrayOf(
            0x3B, 0xCD, 0x21, 0x5D, 0x88, 0x65, 0xBD, 0x44, 0xEF, 0x34, 0x85, 0x76, 0x21, 0x96, 0xF5,
            0x13, 0xBC, 0xD2, 0x15, 0xD8, 0x86, 0x5B, 0xD4, 0x4E, 0xF3, 0x48, 0x57, 0x62, 0x19, 0x6F, 0x51
        ),
        intArrayOf(
            0x32, 0xDE, 0xA2, 0x77, 0x9A, 0x42, 0xBB, 0x10, 0xCB, 0x7A, 0x89, 0xDE, 0x69, 0x0A, 0xEC,
            0x43, 0x2D, 0xEA, 0x27, 0x79, 0xA4, 0x2B, 0xB1, 0x0C, 0xB7, 0xA8, 0x9D, 0xE6, 0x90, 0xAE, 0xC4
        ),
        intArrayOf(
            0x2D, 0xEA, 0x27, 0x79, 0xA4, 0x2B, 0xB1, 0x0C, 0xB7, 0xA8, 0x9D, 0xE6, 0x90, 0xAE, 0xC4,
            0x32, 0xDE, 0xA2, 0x77, 0x9A, 0x42, 0xBB, 0x10, 0xCB, 0x7A, 0x89, 0xDE, 0x69, 0x0A, 0xEC, 0x43
        ),
        intArrayOf(
            0x27, 0x79, 0xA4, 0x2B, 0xB1, 0x0C, 0xB7, 0xA8, 0x9D, 0xE6, 0x90, 0xAE, 0xC4, 0x32, 0xDE,
            0xA2, 0x77, 0x9A, 0x42, 0xBB, 0x10, 0xCB, 0x7A, 0x89, 0xDE, 0x69, 0x0A, 0xEC, 0x43, 0x2D, 0xEA
        ),
        intArrayOf(
            0x19, 0x6F, 0x51, 0x3B, 0xCD, 0x21, 0x5D, 0x88, 0x65, 0xBD, 0x44, 0xEF, 0x34, 0x85, 0x76,
            0x21, 0x96, 0xF5, 0x13, 0xBC, 0xD2, 0x15, 0xD8, 0x86, 0x5B, 0xD4, 0x4E, 0xF3, 0x48, 0x57, 0x62
        ),
        intArrayOf(
            0x13, 0xBC, 0xD2, 0x15, 0xD8, 0x86, 0x5B, 0xD4, 0x4E, 0xF3, 0x48, 0x57, 0x62, 0x19, 0x6F,
            0x51, 0x3B, 0xCD, 0x21, 0x5D, 0x88, 0x65, 0xBD, 0x44, 0xEF, 0x34, 0x85, 0x76, 0x21, 0x96, 0xF5
        ),
        intArrayOf(
            0x0C, 0xB7, 0xA8, 0x9D, 0xE6, 0x90, 0xAE, 0xC4, 0x32, 0xDE, 0xA2, 0x77, 0x9A, 0x42, 0xBB,
            0x10, 0xCB, 0x7A, 0x89, 0xDE, 0x69, 0x0A, 0xEC, 0x43, 0x2D, 0xEA, 0x27, 0x79, 0xA4, 0x2B, 0xB1
        ),
        intArrayOf(
            0x79, 0xA4, 0x2B, 0xB1, 0x0C, 0xB7, 0xA8, 0x9D, 0xE6, 0x90, 0xAE, 0xC4, 0x32, 0xDE, 0xA2,
            0x77, 0x9A, 0x42, 0xBB, 0x10, 0xCB, 0x7A, 0x89, 0xDE, 0x69, 0x0A, 0xEC, 0x43, 0x2D, 0xEA, 0x27
        )
    )

    /**
     * Computes DECT A-field RCRC-16 over the first 6 bytes (48 bits).
     */
    fun calcRcrc16(data: ByteArray, length: Int = minOf(6, data.size)): Int {
        var crc = 0x0000
        val poly = 0x0589
        for (i in 0 until length) {
            val b = data[i].toInt() and 0xFF
            for (bit in 7 downTo 0) {
                val msb = ((crc ushr 15) and 1) xor ((b ushr bit) and 1)
                crc = (crc shl 1) and 0xFFFF
                if (msb != 0) {
                    crc = crc xor poly
                }
            }
        }
        return crc xor 0x0001
    }

    /**
     * Checks whether an 8-byte A-field matches its trailing 16-bit RCRC.
     */
    fun verifyAfieldRcrc(afield: ByteArray): Boolean {
        if (afield.size < 8) return false
        val expected = ((afield[6].toInt() and 0xFF) shl 8) or (afield[7].toInt() and 0xFF)
        return calcRcrc16(afield, 6) == expected
    }

    /**
     * Exact ETSI EN 300 175-3 X-CRC for P32 full-slot B-field (40 bytes -> 80 test bits -> 4-bit CRC).
     */
    fun calcXcrcP32(bfield: ByteArray): Int {
        if (bfield.size < 40) return 0
        val rbits = IntArray(10)
        var rbitCnt = 0
        var rbyteCnt = 0
        var rbyte = 0

        for (i in 0..79) {
            val bi = i + 48 * (1 + (i ushr 4))
            val nb = bi ushr 3
            val bw = bfield[nb].toInt() and 0xFF
            rbyte = ((rbyte shl 1) or ((bw ushr (7 - (bi - (nb shl 3)))) and 1)) and 0xFF
            if (++rbitCnt == 8) {
                rbits[rbyteCnt++] = rbyte
                rbitCnt = 0
            }
        }
        return computeXcrcPoly(rbits)
    }

    /**
     * Exact ETSI EN 300 175-3 Clause 6.2.5.4 X-CRC for D80 double-slot B-field (100 bytes -> 160 test bits -> 4-bit CRC).
     */
    fun calcXcrcD80(bfield: ByteArray): Int {
        if (bfield.size < 100) return 0
        val rbits = IntArray(20)
        var rbitCnt = 0
        var rbyteCnt = 0
        var rbyte = 0

        for (i in 0..159) {
            val bi = i + 64 * (1 + (i ushr 4))
            val nb = bi ushr 3
            val bw = bfield[nb].toInt() and 0xFF
            rbyte = ((rbyte shl 1) or ((bw ushr (7 - (bi - (nb shl 3)))) and 1)) and 0xFF
            if (++rbitCnt == 8) {
                rbits[rbyteCnt++] = rbyte
                rbitCnt = 0
            }
        }
        return computeXcrcPoly(rbits)
    }

    private fun computeXcrcPoly(rbits: IntArray): Int {
        val gp = 0x10
        var crc = rbits[0] and 0xFF
        var i = 0
        while (i < rbits.size) {
            var next = if (i < rbits.size - 1) rbits[i + 1] and 0xFF else 0
            i++
            var j = 0
            while (j < 8) {
                var doneByte = false
                while ((crc and 0x80) == 0) {
                    crc = ((crc shl 1) or (if ((next and 0x80) != 0) 1 else 0)) and 0xFF
                    next = (next shl 1) and 0xFF
                    j++
                    if (j > 7) {
                        doneByte = true
                        break
                    }
                }
                if (doneByte || j > 7) break
                crc = ((crc shl 1) or (if ((next and 0x80) != 0) 1 else 0)) and 0xFF
                next = (next shl 1) and 0xFF
                j++
                crc = (crc xor gp) and 0xFF
            }
        }
        return (crc ushr 4) and 0x0F
    }

    /**
     * Exact DECT B-field descrambler using the 8x31 scramble table (works for both 40B P32 and 100B D80).
     */
    fun descrambleBfield(bfieldIn: ByteArray, frameNumber: Int): ByteArray {
        val tbl = SCRT[frameNumber and 0x07]
        val out = ByteArray(bfieldIn.size)
        for (i in bfieldIn.indices) {
            out[i] = ((bfieldIn[i].toInt() and 0xFF) xor tbl[i % 31]).toByte()
        }
        return out
    }
}
