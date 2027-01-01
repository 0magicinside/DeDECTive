package com.dedective.app.core

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Real-time telephony voice conditioner for 8 kHz 16-bit mono DECT PCM:
 * - 2nd-order Butterworth high-pass @ 300 Hz (removes DC, hum, low-end rumble)
 * - 2nd-order Butterworth low-pass @ 3400 Hz (removes ADPCM quantization hiss)
 * - Gentle envelope-following AGC + soft limiter to balance RFP vs PP volume
 */
class VoiceAudioProcessor(sampleRateHz: Int = 8_000) {
    private val hpB0: Float
    private val hpB1: Float
    private val hpB2: Float
    private val hpA1: Float
    private val hpA2: Float

    private val lpB0: Float
    private val lpB1: Float
    private val lpB2: Float
    private val lpA1: Float
    private val lpA2: Float

    private var hpX1 = 0f
    private var hpX2 = 0f
    private var hpY1 = 0f
    private var hpY2 = 0f

    private var lpX1 = 0f
    private var lpX2 = 0f
    private var lpY1 = 0f
    private var lpY2 = 0f

    private var envRms = 2000f

    init {
        val sr = sampleRateHz.toDouble()
        val q = 0.70710678

        // High-pass @ 300 Hz
        val wHp = 2.0 * PI * 300.0 / sr
        val cHp = cos(wHp)
        val aHp = sin(wHp) / (2.0 * q)
        val normHp = 1.0 + aHp
        hpB0 = (((1.0 + cHp) / 2.0) / normHp).toFloat()
        hpB1 = ((-(1.0 + cHp)) / normHp).toFloat()
        hpB2 = (((1.0 + cHp) / 2.0) / normHp).toFloat()
        hpA1 = ((-2.0 * cHp) / normHp).toFloat()
        hpA2 = ((1.0 - aHp) / normHp).toFloat()

        // Low-pass @ 3400 Hz
        val wLp = 2.0 * PI * 3400.0 / sr
        val cLp = cos(wLp)
        val aLp = sin(wLp) / (2.0 * q)
        val normLp = 1.0 + aLp
        lpB0 = (((1.0 - cLp) / 2.0) / normLp).toFloat()
        lpB1 = ((1.0 - cLp) / normLp).toFloat()
        lpB2 = (((1.0 - cLp) / 2.0) / normLp).toFloat()
        lpA1 = ((-2.0 * cLp) / normLp).toFloat()
        lpA2 = ((1.0 - aLp) / normLp).toFloat()
    }

    @Synchronized
    fun reset() {
        hpX1 = 0f; hpX2 = 0f; hpY1 = 0f; hpY2 = 0f
        lpX1 = 0f; lpX2 = 0f; lpY1 = 0f; lpY2 = 0f
        envRms = 2000f
    }

    @Synchronized
    fun process(input: ShortArray): ShortArray {
        if (input.isEmpty()) return input
        val filtered = FloatArray(input.size)
        var sumSq = 0.0

        for (i in input.indices) {
            val x = input[i].toFloat()
            val yHp = hpB0 * x + hpB1 * hpX1 + hpB2 * hpX2 - hpA1 * hpY1 - hpA2 * hpY2
            hpX2 = hpX1; hpX1 = x
            hpY2 = hpY1; hpY1 = yHp

            val yLp = lpB0 * yHp + lpB1 * lpX1 + lpB2 * lpX2 - lpA1 * lpY1 - lpA2 * lpY2
            lpX2 = lpX1; lpX1 = yHp
            lpY2 = lpY1; lpY1 = yLp

            filtered[i] = yLp
            sumSq += (yLp * yLp).toDouble()
        }

        val frameRms = sqrt(sumSq / input.size).toFloat()
        // Smooth envelope: fast attack on loud bursts, gentle release on quiet speech
        val alpha = if (frameRms > envRms) 0.25f else 0.06f
        envRms = envRms * (1f - alpha) + frameRms * alpha

        val gain = if (envRms > 180f) {
            (TARGET_RMS / envRms).coerceIn(0.4f, MAX_AGC_GAIN)
        } else {
            1.0f
        }

        val out = ShortArray(input.size)
        for (i in filtered.indices) {
            var v = filtered[i] * gain
            // Soft knee limiter above 26000 to avoid harsh digital clipping
            val av = abs(v)
            if (av > 26_000f) {
                val excess = (av - 26_000f) / 6_767f
                val limited = 26_000f + 6_000f * (excess / (1f + excess))
                v = if (v >= 0f) limited else -limited
            }
            out[i] = v.toInt().coerceIn(-32768, 32767).toShort()
        }
        return out
    }

    companion object {
        private const val TARGET_RMS = 4_800f
        private const val MAX_AGC_GAIN = 3.5f
    }
}
