package com.dedective.app.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.log10
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Pure Kotlin DSP engine implementing:
 * - Iterative radix-2 Cooley-Tukey FFT
 * - Hann windowing
 * - DC blocker pass (matching DcBlocker)
 * - 256-bin FFT spectrum + waterfall row computation in dB
 * - Per-channel relative power estimation with hysteresis across the 10 US/EU DECT channels
 *
 * Processes real user-imported raw IQ capture files (.cs8, .cu8, .cf32).
 */
class WidebandDsp {
    private val dcBlocker = DcBlocker(0.9999f)
    private val fftSize = DectConstants.FFT_SIZE
    private val plotBins = DectConstants.FFT_PLOT_BINS
    private val hannWindow = FloatArray(fftSize) { i ->
        (0.5 * (1.0 - cos(2.0 * PI * i / (fftSize - 1)))).toFloat()
    }
    private val smoothedPowerDb = FloatArray(DectConstants.NUM_DECT_CHANNELS) { -120f }
    private val smoothedFftDb = FloatArray(plotBins) { -100f }
    private val activeState = BooleanArray(DectConstants.NUM_DECT_CHANNELS)
    private var hasSmoothed = false

    fun reset() {
        dcBlocker.reset()
        smoothedPowerDb.fill(-120f)
        smoothedFftDb.fill(-100f)
        activeState.fill(false)
        hasSmoothed = false
    }

    /**
     * Decodes a raw byte chunk into interleaved complex IQ floats, runs FFT + channel analysis,
     * and returns updated WidebandSnapshot.
     */
    fun processIqBlock(
        rawBytes: ByteArray,
        format: IqSampleFormat,
        band: DectBand,
        dcBlockEnabled: Boolean,
        previousWaterfall: List<FloatArray>,
        sourceLabel: String
    ): WidebandSnapshot {
        val bytesPerSample = when (format) {
            IqSampleFormat.CS8, IqSampleFormat.CU8 -> 2
            IqSampleFormat.CF32 -> 8
        }
        val availableSamples = rawBytes.size / bytesPerSample
        val count = minOf(availableSamples, fftSize)

        val re = FloatArray(fftSize)
        val im = FloatArray(fftSize)

        if (format == IqSampleFormat.CF32) {
            val bb = ByteBuffer.wrap(rawBytes).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until count) {
                var sRe = bb.getFloat(i * 8)
                var sIm = bb.getFloat(i * 8 + 4)
                if (dcBlockEnabled) {
                    dcBlocker.process(sRe, sIm)
                    sRe = dcBlocker.lastRe
                    sIm = dcBlocker.lastIm
                }
                val w = hannWindow[i]
                re[i] = sRe * w
                im[i] = sIm * w
            }
        } else {
            for (i in 0 until count) {
                var sRe = if (format == IqSampleFormat.CS8) {
                    rawBytes[i * 2].toFloat() / 128f
                } else {
                    ((rawBytes[i * 2].toInt() and 0xFF) - 127.5f) / 127.5f
                }
                var sIm = if (format == IqSampleFormat.CS8) {
                    rawBytes[i * 2 + 1].toFloat() / 128f
                } else {
                    ((rawBytes[i * 2 + 1].toInt() and 0xFF) - 127.5f) / 127.5f
                }
                if (dcBlockEnabled) {
                    dcBlocker.process(sRe, sIm)
                    sRe = dcBlocker.lastRe
                    sIm = dcBlocker.lastIm
                }
                val w = hannWindow[i]
                re[i] = sRe * w
                im[i] = sIm * w
            }
        }

        fftInPlace(re, im)

        // FFT-shifted power spectrum grouped into 256 plot bins
        val binsPerPlot = fftSize / plotBins
        val newBins = FloatArray(plotBins)
        val half = fftSize / 2
        val normScale = 1f / fftSize.toFloat()

        for (b in 0 until plotBins) {
            var sumPower = 0.0
            val start = b * binsPerPlot
            for (k in 0 until binsPerPlot) {
                val shiftedIdx = (start + k + half) % fftSize
                val pr = re[shiftedIdx] * normScale
                val pi = im[shiftedIdx] * normScale
                sumPower += (pr * pr + pi * pi).toDouble()
            }
            val avgPower = (sumPower / binsPerPlot).coerceAtLeast(1e-12)
            // Scale to match WidebandMonitor visual dB range (~ -13..+40 dB)
            val db = (10.0 * log10(avgPower) + 90.0).toFloat()
            newBins[b] = db
            smoothedFftDb[b] = if (!hasSmoothed) {
                db
            } else {
                // Fast attack / slow decay matching README
                if (db > smoothedFftDb[b]) {
                    0.7f * db + 0.3f * smoothedFftDb[b]
                } else {
                    0.25f * db + 0.75f * smoothedFftDb[b]
                }
            }
        }
        hasSmoothed = true

        // Noise floor = 25th percentile of smoothed spectrum bins
        val sorted = smoothedFftDb.copyOf().apply { sort() }
        val noiseFloorDb = sorted[sorted.size / 4]

        val waterfallRow = smoothedFftDb.copyOf()
        val updatedWaterfall = buildList {
            add(waterfallRow)
            addAll(previousWaterfall.take(DectConstants.WATERFALL_HISTORY - 1))
        }

        val centerFreq = band.centerFreqHz()
        val bw = DectConstants.WIDEBAND_SAMPLE_RATE.toDouble()
        val chViews = band.channels().mapIndexed { idx, ch ->
            val normPos = 0.5 + ((ch.freqHz - centerFreq).toDouble() / bw)
            val binCenter = (normPos * (plotBins - 1)).toInt().coerceIn(0, plotBins - 1)
            val bStart = (binCenter - 4).coerceAtLeast(0)
            val bEnd = (binCenter + 4).coerceAtMost(plotBins - 1)
            var peak = -120f
            for (k in bStart..bEnd) {
                if (smoothedFftDb[k] > peak) peak = smoothedFftDb[k]
            }
            smoothedPowerDb[idx] = peak
            val relDb = peak - noiseFloorDb
            // Hysteresis thresholds: enter active > +7 dB, stay active > +4 dB
            activeState[idx] = if (activeState[idx]) relDb >= 4.0f else relDb >= 7.0f
            WidebandChannelView(
                channelNumber = ch.number,
                freqHz = ch.freqHz,
                smoothedPowerDb = peak,
                relativePowerDb = relDb,
                active = activeState[idx],
                voiceDetected = false,
                qtSynced = false,
                activeParts = 0,
                packetsSeen = 0L
            )
        }

        val slotState = List(DectConstants.NUM_DECT_CHANNELS) { chIdx ->
            ByteArray(DectConstants.DECT_SLOT_COUNT) { slotIdx ->
                if (chViews[chIdx].active && (slotIdx == 0 || slotIdx == 12)) 1 else 0
            }
        }

        return WidebandSnapshot(
            ready = true,
            bufferedSamples = count,
            noiseFloorDb = noiseFloorDb,
            fftDb = smoothedFftDb.copyOf(),
            waterfallRows = updatedWaterfall,
            slotState = slotState,
            channels = chViews,
            sourceLabel = sourceLabel
        )
    }

    companion object {
        fun fftInPlace(re: FloatArray, im: FloatArray) {
            val n = re.size
            var j = 0
            for (i in 1 until n) {
                var bit = n shr 1
                while ((j and bit) != 0) {
                    j = j xor bit
                    bit = bit shr 1
                }
                j = j xor bit
                if (i < j) {
                    val tr = re[i]; re[i] = re[j]; re[j] = tr
                    val ti = im[i]; im[i] = im[j]; im[j] = ti
                }
            }

            var len = 2
            while (len <= n) {
                val halfLen = len / 2
                val ang = -2.0 * PI / len
                val wStepRe = cos(ang).toFloat()
                val wStepIm = sin(ang).toFloat()
                var i = 0
                while (i < n) {
                    var wRe = 1f
                    var wIm = 0f
                    for (k in 0 until halfLen) {
                        val uRe = re[i + k]
                        val uIm = im[i + k]
                        val vIdx = i + k + halfLen
                        val vRe = re[vIdx] * wRe - im[vIdx] * wIm
                        val vIm = re[vIdx] * wIm + im[vIdx] * wRe
                        re[i + k] = uRe + vRe
                        im[i + k] = uIm + vIm
                        re[vIdx] = uRe - vRe
                        im[vIdx] = uIm - vIm
                        val nextWRe = wRe * wStepRe - wIm * wStepIm
                        wIm = wRe * wStepIm + wIm * wStepRe
                        wRe = nextWRe
                    }
                    i += len
                }
                len = len shl 1
            }
        }
    }
}
