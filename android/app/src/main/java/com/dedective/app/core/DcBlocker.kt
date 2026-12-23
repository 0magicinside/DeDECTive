package com.dedective.app.core

/**
 * IIR DC-removal filter for complex IQ samples.
 * Transfer function: H(z) = (1 - z^-1) / (1 - alpha * z^-1)
 * Ported from src/dc_blocker.h.
 */
class DcBlocker(private val alpha: Float = 0.9999f) {
    private var prevXRe = 0f
    private var prevXIm = 0f
    private var prevYRe = 0f
    private var prevYIm = 0f

    var lastRe: Float = 0f
        private set
    var lastIm: Float = 0f
        private set

    fun process(re: Float, im: Float) {
        val yRe = re - prevXRe + alpha * prevYRe
        val yIm = im - prevXIm + alpha * prevYIm
        prevXRe = re
        prevXIm = im
        prevYRe = yRe
        prevYIm = yIm
        lastRe = yRe
        lastIm = yIm
    }

    fun reset() {
        prevXRe = 0f
        prevXIm = 0f
        prevYRe = 0f
        prevYIm = 0f
        lastRe = 0f
        lastIm = 0f
    }
}
