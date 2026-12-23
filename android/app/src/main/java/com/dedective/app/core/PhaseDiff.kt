package com.dedective.app.core

import kotlin.math.atan2

/**
 * GFSK phase-differential demodulator for DECT (4 samples/symbol).
 * Computes: ph_diff = s[t-3] * conj(s[t]), output = atan2(imag, real).
 * Ported from src/phase_diff.h.
 */
class PhaseDiff {
    private val histRe = FloatArray(4)
    private val histIm = FloatArray(4)
    private var head = 0

    fun process(re: Float, im: Float): Float {
        histRe[head] = re
        histIm[head] = im
        val prev = (head + 4 - 3) and 3
        val pRe = histRe[prev]
        val pIm = histIm[prev]
        // s[t-3] * conj(s[t]) = (pRe + j*pIm) * (re - j*im)
        val diffRe = pRe * re + pIm * im
        val diffIm = pIm * re - pRe * im
        head = (head + 1) and 3
        return atan2(diffIm.toDouble(), diffRe.toDouble()).toFloat()
    }

    fun reset() {
        histRe.fill(0f)
        histIm.fill(0f)
        head = 0
    }
}
