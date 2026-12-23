package com.dedective.app.core

/**
 * Pure-Kotlin ITU-T G.721 (32 kbps ADPCM -> 8 kHz 16-bit linear PCM) decoder
 * implementing the standard Sun Microsystems / ITU-T reference algorithm.
 *
 * Each 40-byte unencrypted DECT P32 B-field contains 80 4-bit ADPCM nibbles,
 * producing exactly 80 PCM samples (10 ms @ 8 kHz).
 */
class G721Decoder {
    private var yl: Long = 34816L
    private var yu: Int = 544
    private var dms: Int = 0
    private var dml: Int = 0
    private var ap: Int = 0
    private val a = IntArray(2)
    private val b = IntArray(6)
    private val pk = IntArray(2)
    private val dq = IntArray(6) { 32 }
    private val sr = IntArray(2) { 32 }
    private var td: Int = 0

    fun reset() {
        yl = 34816L
        yu = 544
        dms = 0
        dml = 0
        ap = 0
        a.fill(0)
        b.fill(0)
        pk.fill(0)
        dq.fill(32)
        sr.fill(32)
        td = 0
    }

    /**
     * Decodes a single 4-bit G.721 codeword into a signed 16-bit PCM sample.
     */
    fun decodeCodeword(codeIn: Int): Short {
        val i = codeIn and 0x0F
        val sezi = predictorZero()
        val sez = sezi shr 1
        val sei = sezi + predictorPole()
        val se = sei shr 1

        val y = stepSize()
        val dqVal = reconstruct(i and 0x08, dqlnTab[i], y)
        val srVal = if (dqVal < 0) se - (dqVal and 0x3FFF) else se + dqVal

        update(y, wiTab[i], fiTab[i], dqVal, srVal, dqVal)

        val pcm = (srVal shl 2).coerceIn(-32768, 32767)
        return pcm.toShort()
    }

    /**
     * Decodes a 40-byte DECT B-field (80 nibbles, high nibble first) into 80 PCM samples.
     */
    fun decodeBfield(bfield: ByteArray, out: ShortArray = ShortArray(minOf(80, bfield.size * 2))): ShortArray {
        var idx = 0
        for (byte in bfield) {
            if (idx >= out.size) break
            val v = byte.toInt() and 0xFF
            out[idx++] = decodeCodeword((v ushr 4) and 0x0F)
            if (idx >= out.size) break
            out[idx++] = decodeCodeword(v and 0x0F)
        }
        return out
    }

    /**
     * Decodes 80 4-bit nibbles (values 0..15) into 80 PCM samples.
     */
    fun decodeNibbles(nibbles: ByteArray, out: ShortArray = ShortArray(nibbles.size)): ShortArray {
        for (k in nibbles.indices) {
            if (k >= out.size) break
            out[k] = decodeCodeword(nibbles[k].toInt() and 0x0F)
        }
        return out
    }

    private fun fmult(anIn: Int, srn: Int): Int {
        val anMag = if (anIn > 0) anIn else (-anIn and 0x1FFF)
        val anExp = quan(anMag, power2) - 6
        val anMant = if (anMag == 0) {
            32
        } else if (anExp >= 0) {
            anMag ushr anExp
        } else {
            anMag shl (-anExp)
        }
        val wanExp = anExp + ((srn ushr 6) and 0xF) - 13
        val wanMant = (anMant * (srn and 0x3F) + 0x30) ushr 4
        val retval = if (wanExp >= 0) {
            (wanMant shl wanExp) and 0x7FFF
        } else {
            wanMant ushr (-wanExp)
        }
        return if ((anIn xor srn) < 0) -retval else retval
    }

    private fun predictorZero(): Int {
        var sezi = fmult(b[0] shr 2, dq[0])
        for (i in 1 until 6) {
            sezi += fmult(b[i] shr 2, dq[i])
        }
        return sezi
    }

    private fun predictorPole(): Int =
        fmult(a[1] shr 2, sr[1]) + fmult(a[0] shr 2, sr[0])

    private fun stepSize(): Int {
        return if (ap >= 256) {
            yu
        } else {
            var y = (yl shr 6).toInt()
            var dif = yu - y
            val al = ap shr 2
            dif = if (dif > 0) (dif * al) shr 6 else (dif * al + 0x3F) shr 6
            y + dif
        }
    }

    private fun reconstruct(sign: Int, dqln: Int, y: Int): Int {
        var dql = dqln + (y shr 2)
        if (dql < 0) {
            return if (sign != 0) -0x8000 else 0
        }
        val dex = (dql shr 7) and 0x0F
        val dqt = 128 + (dql and 0x7F)
        val dqMag = (dqt shl 7) ushr (14 - dex)
        return if (sign != 0) dqMag - 0x8000 else dqMag
    }

    private fun update(y: Int, wi: Int, fi: Int, dqIn: Int, srIn: Int, dqsez: Int) {
        val tr = if (td == 1 && (if (dqIn < 0) dqIn and 0x7FFF else dqIn) > 24576) 1 else 0
        val pk0 = if (dqsez < 0) 1 else 0
        val mag = dqIn and 0x7FFF
        val ylint = (yl shr 15).toInt()
        val ylfrac = ((yl shr 10) and 0x1F).toInt()
        val thr1 = (32 + ylfrac) shl ylint
        val thr2 = if (ylint > 9) 31 shl 10 else thr1
        val dqthr = (thr2 + (thr2 shr 1)) shr 1

        val a2p: Int
        if (tr == 1) {
            a[0] = 0; a[1] = 0
            b.fill(0)
        } else {
            val pks1 = pk0 xor pk[0]
            var a2t = a[1] - (a[1] shr 7)
            if (dqsez != 0) {
                val fa1 = if (pks1 != 0) a[0] else -a[0]
                a2t += when {
                    fa1 < -8191 -> -0x100
                    fa1 > 8191 -> 0xFF
                    else -> fa1 shr 5
                }
                if ((pk0 xor pk[1]) != 0) {
                    a2t += when {
                        a2t <= -12160 -> -128
                        a2t >= 12416 -> 127
                        dqsez < 0 -> -128
                        else -> 127
                    }
                }
            }
            a2p = a2t.coerceIn(-12288, 12288)
            a[1] = a2p
            a[0] -= a[0] shr 8
            if (dqsez != 0) {
                a[0] += if (pks1 == 0) 192 else -192
            }
            val a1ul = 15360 - a2p
            a[0] = a[0].coerceIn(-a1ul, a1ul)

            for (cnt in 0 until 6) {
                b[cnt] -= b[cnt] shr 8
                if ((dqIn and 0x7FFF) != 0) {
                    if ((dqIn xor dq[cnt]) >= 0) b[cnt] += 128 else b[cnt] -= 128
                }
            }
        }

        // Update floating-point dq[] and sr[] histories
        for (cnt in 5 downTo 1) dq[cnt] = dq[cnt - 1]
        val dqExp = if (mag == 0) 0 else quan(mag, power2) + 1
        dq[0] = if (dqIn >= 0) {
            (dqExp shl 6) + ((mag shl 6) ushr dqExp)
        } else {
            (dqExp shl 6) + ((mag shl 6) ushr dqExp) - 0x400
        }

        sr[1] = sr[0]
        val srMag = if (srIn < 0) -srIn else srIn
        val srExp = if (srMag == 0) 0 else quan(srMag, power2) + 1
        sr[0] = if (srIn >= 0) {
            (srExp shl 6) + ((srMag shl 6) ushr srExp)
        } else {
            (srExp shl 6) + ((srMag shl 6) ushr srExp) - 0x400
        }

        pk[1] = pk[0]
        pk[0] = pk0

        td = if (tr == 1) 0 else if (a[1] < -11776) 1 else 0

        dms += (fi - dms) shr 5
        dml += (((fi shl 2) - dml) shr 7)

        if (tr == 1) {
            ap = 256
        } else if (y < 1536) {
            ap += (0x200 - ap) shr 4
        } else if (td == 1) {
            ap += (0x200 - ap) shr 4
        } else if (kotlin.math.abs((dms shl 2) - dml) >= (dml shr 3)) {
            ap += (0x200 - ap) shr 4
        } else {
            ap += (-ap) shr 4
        }

        yu = (y + ((wi - y) shr 5)).coerceIn(544, 5120)
        yl += yu.toLong() + ((-yl) shr 6)
        if (mag > dqthr && tr == 1) {
            td = 0
        }
    }

    private fun quan(value: Int, table: IntArray): Int {
        for (i in table.indices) {
            if (value <= table[i]) return i
        }
        return table.size
    }

    companion object {
        private val dqlnTab = intArrayOf(
            -2048, 4, 135, 213, 273, 323, 373, 425,
            425, 373, 323, 273, 213, 135, 4, -2048
        )
        private val wiTab = intArrayOf(
            -12, 18, 41, 64, 112, 198, 355, 1122,
            1122, 355, 198, 112, 64, 41, 18, -12
        )
        private val fiTab = intArrayOf(
            0, 0, 0, 0x200, 0x200, 0x200, 0x600, 0xE00,
            0xE00, 0x600, 0x200, 0x200, 0x200, 0, 0, 0
        )
        private val power2 = intArrayOf(
            1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80,
            0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000
        )

        /**
         * Saturating mix of two 16-bit PCM frames (e.g. RFP + PP).
         */
        fun mixPcm(a: ShortArray, b: ShortArray): ShortArray {
            val len = maxOf(a.size, b.size)
            return ShortArray(len) { i ->
                val sum = (if (i < a.size) a[i].toInt() else 0) + (if (i < b.size) b[i].toInt() else 0)
                sum.coerceIn(-32768, 32767).toShort()
            }
        }
    }
}
