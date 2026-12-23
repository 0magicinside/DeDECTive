package com.dedective.app.core

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android AudioTrack output engine for decoded 8 kHz, 16-bit mono DECT PCM voice.
 * Directly wired to UI audioEnabled, audioMuted, and audioVolume controls.
 */
class DectAudioTrack {
    private var track: AudioTrack? = null
    private val running = AtomicBoolean(false)
    @Volatile var enabled: Boolean = true
    @Volatile var muted: Boolean = false
    @Volatile var volume: Float = 0.8f

    fun isRunning(): Boolean = running.get()

    @Synchronized
    fun start() {
        if (running.get()) return
        val minBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_OUT_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(1600)

        val audioTrack = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build()
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(SAMPLE_RATE_HZ)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                    .build()
            )
            .setBufferSizeInBytes(minBuf * 2)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()

        audioTrack.setVolume(if (muted) 0f else volume.coerceIn(0f, 1f))
        audioTrack.play()
        track = audioTrack
        running.set(true)
    }

    fun applyGain(isEnabled: Boolean, isMuted: Boolean, vol: Float) {
        enabled = isEnabled
        muted = isMuted
        volume = vol.coerceIn(0f, 1f)
        runCatching {
            track?.setVolume(if (!enabled || muted) 0f else volume)
        }
    }

    fun writePcm(samples: ShortArray) {
        if (!running.get() || !enabled || samples.isEmpty()) return
        val t = track ?: return
        val gain = if (muted) 0f else volume
        if (gain <= 0f) return
        val scaled = if (gain >= 0.99f) {
            samples
        } else {
            ShortArray(samples.size) { i ->
                (samples[i] * gain).toInt().coerceIn(-32768, 32767).toShort()
            }
        }
        runCatching {
            t.write(scaled, 0, scaled.size, AudioTrack.WRITE_BLOCKING)
        }
    }

    @Synchronized
    fun stop() {
        running.set(false)
        track?.let {
            runCatching { it.pause() }
            runCatching { it.flush() }
            runCatching { it.stop() }
            runCatching { it.release() }
        }
        track = null
    }

    companion object {
        const val SAMPLE_RATE_HZ = 8_000
    }
}
