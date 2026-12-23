package com.dedective.app.core

/**
 * Public-domain ITU-T G.722 8-kHz wideband audio decoder ported from src/g722_decode.c
 * (SpanDSP / Steve Underwood) for DECT D80 (Double-Slot) voice decoding.
 */
class G722Decoder(
    rate: Int = 64000,
    private val eightK: Boolean = true
) {
    private class Band {
        var s = 0
        var sp = 0
        var sz = 0
        val r = IntArray(3)
        val a = IntArray(3)
        val ap = IntArray(3)
        val p = IntArray(3)
        val d = IntArray(7)
        val b = IntArray(7)
        val bp = IntArray(7)
        val sg = IntArray(7)
        var nb = 0
        var det = 0

        fun reset(initDet: Int) {
            s = 0; sp = 0; sz = 0
            r.fill(0); a.fill(0); ap.fill(0); p.fill(0)
            d.fill(0); b.fill(0); bp.fill(0); sg.fill(0)
            nb = 0
            det = initDet
        }
    }

    private val bitsPerSample: Int = when (rate) {
        48000 -> 6
        56000 -> 7
        else -> 8
    }
    private val band0 = Band()
    private val band1 = Band()
    private val x = IntArray(24)

    init {
        reset()
    }

    fun reset() {
        band0.reset(32)
        band1.reset(8)
        x.fill(0)
    }

    /**
     * Decodes [length] bytes of 64 kbit/s G.722 data into PCM samples
     * (80 samples for 80 bytes in 8 kHz mode, 160 samples in 16 kHz mode).
     */
    fun decode(g722Data: ByteArray, length: Int = g722Data.size): ShortArray {
        val out = ShortArray(if (eightK) length else length * 2)
        var outLen = 0
        var rhigh = 0

        for (j in 0 until length) {
            val code = g722Data[j].toInt() and 0xFF
            var wd1: Int
            var wd2: Int
            val ihigh: Int

            when (bitsPerSample) {
                7 -> {
                    wd1 = code and 0x1F
                    ihigh = (code ushr 5) and 0x03
                    wd2 = QM5[wd1]
                    wd1 = wd1 ushr 1
                }
                6 -> {
                    wd1 = code and 0x0F
                    ihigh = (code ushr 4) and 0x03
                    wd2 = QM4[wd1]
                }
                else -> {
                    wd1 = code and 0x3F
                    ihigh = (code ushr 6) and 0x03
                    wd2 = QM6[wd1]
                    wd1 = wd1 ushr 2
                }
            }

            // Block 5L, LOW BAND INVQBL + RECONS + LIMIT
            wd2 = (band0.det * wd2) shr 15
            var rlow = band0.s + wd2
            if (rlow > 16383) rlow = 16383 else if (rlow < -16384) rlow = -16384

            // Block 2L, INVQAL
            wd2 = QM4[wd1]
            val dlowt = (band0.det * wd2) shr 15

            // Block 3L, LOGSCL
            wd2 = RL42[wd1]
            wd1 = ((band0.nb * 127) shr 7) + WL[wd2]
            if (wd1 < 0) wd1 = 0 else if (wd1 > 18432) wd1 = 18432
            band0.nb = wd1

            // Block 3L, SCALEL
            wd1 = (band0.nb shr 6) and 31
            wd2 = 8 - (band0.nb shr 11)
            val wd3 = if (wd2 < 0) ILB[wd1] shl -wd2 else ILB[wd1] shr wd2
            band0.det = wd3 shl 2

            block4(band0, dlowt)

            if (!eightK) {
                wd2 = QM2[ihigh]
                val dhigh = (band1.det * wd2) shr 15
                rhigh = dhigh + band1.s
                if (rhigh > 16383) rhigh = 16383 else if (rhigh < -16384) rhigh = -16384

                wd2 = RH2[ihigh]
                wd1 = ((band1.nb * 127) shr 7) + WH[wd2]
                if (wd1 < 0) wd1 = 0 else if (wd1 > 22528) wd1 = 22528
                band1.nb = wd1

                wd1 = (band1.nb shr 6) and 31
                wd2 = 10 - (band1.nb shr 11)
                val wd3h = if (wd2 < 0) ILB[wd1] shl -wd2 else ILB[wd1] shr wd2
                band1.det = wd3h shl 2

                block4(band1, dhigh)
            }

            if (eightK) {
                out[outLen++] = (rlow * 2).toShort()
            } else {
                for (i in 0 until 22) x[i] = x[i + 2]
                x[22] = rlow + rhigh
                x[23] = rlow - rhigh

                var xout1 = 0
                var xout2 = 0
                for (i in 0 until 12) {
                    xout2 += x[2 * i] * QMF_COEFFS[i]
                    xout1 += x[2 * i + 1] * QMF_COEFFS[11 - i]
                }
                out[outLen++] = saturate(xout1 shr 11).toShort()
                out[outLen++] = saturate(xout2 shr 11).toShort()
            }
        }
        return out
    }

    private fun saturate(amp: Int): Int = when {
        amp > 32767 -> 32767
        amp < -32768 -> -32768
        else -> amp
    }

    private fun block4(band: Band, d: Int) {
        band.d[0] = d
        band.r[0] = saturate(band.s + d)
        band.p[0] = saturate(band.sz + d)

        for (i in 0 until 3) band.sg[i] = band.p[i] shr 15
        var wd1 = saturate(band.a[1] * 4)
        var wd2 = if (band.sg[0] == band.sg[1]) -wd1 else wd1
        if (wd2 > 32767) wd2 = 32767
        var wd3 = (wd2 shr 7) + (if (band.sg[0] == band.sg[2]) 128 else -128)
        wd3 += (band.a[2] * 32512) shr 15
        if (wd3 > 12288) wd3 = 12288 else if (wd3 < -12288) wd3 = -12288
        band.ap[2] = wd3

        band.sg[0] = band.p[0] shr 15
        band.sg[1] = band.p[1] shr 15
        wd1 = if (band.sg[0] == band.sg[1]) 192 else -192
        wd2 = (band.a[1] * 32640) shr 15
        band.ap[1] = saturate(wd1 + wd2)
        wd3 = saturate(15360 - band.ap[2])
        if (band.ap[1] > wd3) band.ap[1] = wd3 else if (band.ap[1] < -wd3) band.ap[1] = -wd3

        wd1 = if (d == 0) 0 else 128
        band.sg[0] = d shr 15
        for (i in 1 until 7) {
            band.sg[i] = band.d[i] shr 15
            wd2 = if (band.sg[i] == band.sg[0]) wd1 else -wd1
            wd3 = (band.b[i] * 32640) shr 15
            band.bp[i] = saturate(wd2 + wd3)
        }

        for (i in 6 downTo 1) {
            band.d[i] = band.d[i - 1]
            band.b[i] = band.bp[i]
        }
        for (i in 2 downTo 1) {
            band.r[i] = band.r[i - 1]
            band.p[i] = band.p[i - 1]
            band.a[i] = band.ap[i]
        }

        wd1 = saturate(band.r[1] + band.r[1])
        wd1 = (band.a[1] * wd1) shr 15
        wd2 = saturate(band.r[2] + band.r[2])
        wd2 = (band.a[2] * wd2) shr 15
        band.sp = saturate(wd1 + wd2)

        band.sz = 0
        for (i in 6 downTo 1) {
            wd1 = saturate(band.d[i] + band.d[i])
            band.sz += (band.b[i] * wd1) shr 15
        }
        band.sz = saturate(band.sz)
        band.s = saturate(band.sp + band.sz)
    }

    companion object {
        private val WL = intArrayOf(-60, -30, 58, 172, 334, 538, 1198, 3042)
        private val RL42 = intArrayOf(0, 7, 6, 5, 4, 3, 2, 1, 7, 6, 5, 4, 3, 2, 1, 0)
        private val ILB = intArrayOf(
            2048, 2093, 2139, 2186, 2233, 2282, 2332, 2383,
            2435, 2489, 2543, 2599, 2656, 2714, 2774, 2834,
            2896, 2960, 3025, 3091, 3158, 3228, 3298, 3371,
            3444, 3520, 3597, 3676, 3756, 3838, 3922, 4008
        )
        private val WH = intArrayOf(0, -214, 798)
        private val RH2 = intArrayOf(2, 1, 2, 1)
        private val QM2 = intArrayOf(-7408, -1616, 7408, 1616)
        private val QM4 = intArrayOf(
            0, -20456, -12896, -8968, -6288, -4240, -2584, -1200,
            20456, 12896, 8968, 6288, 4240, 2584, 1200, 0
        )
        private val QM5 = intArrayOf(
            -280, -280, -23352, -17560, -14120, -11664, -9752, -8184,
            -6864, -5712, -4696, -3784, -2960, -2208, -1520, -880,
            23352, 17560, 14120, 11664, 9752, 8184, 6864, 5712,
            4696, 3784, 2960, 2208, 1520, 880, 280, -280
        )
        private val QM6 = intArrayOf(
            -136, -136, -136, -136, -24808, -21904, -19008, -16704,
            -14984, -13512, -12280, -11192, -10232, -9360, -8576, -7856,
            -7192, -6576, -6000, -5456, -4944, -4464, -4008, -3576,
            -3168, -2776, -2400, -2032, -1688, -1360, -1040, -728,
            24808, 21904, 19008, 16704, 14984, 13512, 12280, 11192,
            10232, 9360, 8576, 7856, 7192, 6576, 6000, 5456,
            4944, 4464, 4008, 3576, 3168, 2776, 2400, 2032,
            1688, 1360, 1040, 728, 432, 136, -432, -136
        )
        private val QMF_COEFFS = intArrayOf(
            3, -11, 12, 32, -210, 951, 3876, -805, 362, -156, 53, -11
        )
    }
}
