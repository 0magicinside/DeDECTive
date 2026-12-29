package com.dedective.app.core

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.coroutineContext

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

        audioTrack.setVolume(if (!enabled || muted) 0f else volume.coerceIn(0f, 1f))
        audioTrack.play()
        track = audioTrack
        running.set(true)
    }

    @Synchronized
    fun applyGain(isEnabled: Boolean, isMuted: Boolean, vol: Float) {
        enabled = isEnabled
        muted = isMuted
        volume = vol.coerceIn(0f, 1f)
        runCatching {
            track?.setVolume(if (!enabled || muted) 0f else volume)
        }
    }

    @Synchronized
    fun writePcm(samples: ShortArray): Int {
        if (!running.get() || !enabled || muted || volume <= 0f || samples.isEmpty()) return 0
        val t = track ?: return 0
        return runCatching {
            t.write(samples, 0, samples.size, AudioTrack.WRITE_NON_BLOCKING).coerceAtLeast(0)
        }.getOrDefault(0)
    }

    suspend fun writePcmPaced(samples: ShortArray) {
        if (samples.isEmpty()) return
        var offset = 0
        while (offset < samples.size && running.get() && coroutineContext.isActive) {
            val written = synchronized(this) {
                if (!running.get()) return
                val t = track ?: return
                runCatching {
                    t.write(samples, offset, samples.size - offset, AudioTrack.WRITE_NON_BLOCKING)
                }.getOrDefault(-1)
            }
            if (written < 0) break
            if (written == 0) {
                delay(10L)
            } else {
                offset += written
            }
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
