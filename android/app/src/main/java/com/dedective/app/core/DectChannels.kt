package com.dedective.app.core

object DectConstants {
    const val DECT_SYMBOL_RATE: Long = 1_152_000L
    const val SAMPLE_RATE: Long = 4L * DECT_SYMBOL_RATE // 4,608,000 Hz
    const val WIDEBAND_SAMPLE_RATE: Long = 18_432_000L
    const val DECT_CHAN_SPACING_HZ: Double = 1_728_000.0
    const val NUM_DECT_CHANNELS: Int = 10
    const val DECT_SLOT_COUNT: Int = 24
    const val FFT_SIZE: Int = 16_384
    const val FFT_PLOT_BINS: Int = 256
    const val WATERFALL_HISTORY: Int = 160
}

data class DectChannel(
    val number: Int,
    val freqHz: Long,
    val label: String
) {
    val freqMhz: Double get() = freqHz / 1_000_000.0
    val formattedMhz: String get() = "%.3f".format(freqMhz)
}

enum class DectBand(val displayName: String, val shortName: String) {
    US("US Band (1920 MHz)", "US"),
    EU("EU Band (1880 MHz)", "EU");

    fun channels(): List<DectChannel> = when (this) {
        US -> US_DECT_CHANNELS
        EU -> EU_DECT_CHANNELS
    }

    fun centerFreqHz(): Long {
        val ch = channels()
        return (ch.first().freqHz + ch.last().freqHz) / 2L
    }

    fun centerFreqMhz(): Double = centerFreqHz() / 1_000_000.0

    companion object {
        // US DECT 6.0 — FCC Part 15, Subpart D
        val US_DECT_CHANNELS: List<DectChannel> = listOf(
            DectChannel(0, 1_921_536_000L, "US-0  1921.536 MHz"),
            DectChannel(1, 1_923_264_000L, "US-1  1923.264 MHz"),
            DectChannel(2, 1_924_992_000L, "US-2  1924.992 MHz"),
            DectChannel(3, 1_926_720_000L, "US-3  1926.720 MHz"),
            DectChannel(4, 1_928_448_000L, "US-4  1928.448 MHz"),
            DectChannel(5, 1_930_176_000L, "US-5  1930.176 MHz"),
            DectChannel(6, 1_931_904_000L, "US-6  1931.904 MHz"),
            DectChannel(7, 1_933_632_000L, "US-7  1933.632 MHz"),
            DectChannel(8, 1_935_360_000L, "US-8  1935.360 MHz"),
            DectChannel(9, 1_937_088_000L, "US-9  1937.088 MHz")
        )

        // EU DECT — ETSI EN 300 175
        val EU_DECT_CHANNELS: List<DectChannel> = listOf(
            DectChannel(0, 1_897_344_000L, "EU-0  1897.344 MHz"),
            DectChannel(1, 1_895_616_000L, "EU-1  1895.616 MHz"),
            DectChannel(2, 1_893_888_000L, "EU-2  1893.888 MHz"),
            DectChannel(3, 1_892_160_000L, "EU-3  1892.160 MHz"),
            DectChannel(4, 1_890_432_000L, "EU-4  1890.432 MHz"),
            DectChannel(5, 1_888_704_000L, "EU-5  1888.704 MHz"),
            DectChannel(6, 1_886_976_000L, "EU-6  1886.976 MHz"),
            DectChannel(7, 1_885_248_000L, "EU-7  1885.248 MHz"),
            DectChannel(8, 1_883_520_000L, "EU-8  1883.520 MHz"),
            DectChannel(9, 1_881_792_000L, "EU-9  1881.792 MHz")
        )
    }
}
