package com.dedective.app.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.dedective.app.MainActivity
import com.dedective.app.R

/**
 * Lightweight Foreground Service keeping live SDR RF capture & DECT audio decoding
 * alive when the screen turns off or the app moves to the background.
 */
class SdrCaptureService : Service() {
    private var inForeground = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        // Fulfill Android's startForegroundService() contract immediately on creation,
        // even if stopService() arrives milliseconds later.
        promoteToForeground("SDR capture & DECT decoder active")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            if (!inForeground) {
                promoteToForeground("Stopping SDR capture...")
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            inForeground = false
            stopSelf()
            return START_NOT_STICKY
        }

        val status = intent?.getStringExtra(EXTRA_STATUS) ?: "SDR capture & DECT decoder active"
        promoteToForeground(status)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        if (inForeground) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            inForeground = false
        }
        super.onDestroy()
    }

    private fun promoteToForeground(status: String) {
        ensureChannel()
        val notification = buildNotification(status)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            inForeground = true
        } catch (t: Throwable) {
            android.util.Log.e("SdrCaptureService", "startForeground failed: ${t.message}", t)
            runCatching { stopSelf() }
        }
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "DeDECTive SDR Capture",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Keeps live SDR scanning and DECT voice decoding active in the background"
                }
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun buildNotification(status: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getActivity(this, 0, openIntent, piFlags)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("DeDECTive Active")
            .setContentText(status)
            .setSmallIcon(R.drawable.ic_stat_sdr)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(pi)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "dedective_sdr_capture"
        private const val NOTIFICATION_ID = 2323
        private const val ACTION_STOP = "com.dedective.app.ACTION_STOP_CAPTURE_SERVICE"
        private const val EXTRA_STATUS = "extra_status"

        fun start(context: Context, status: String) {
            runCatching {
                val intent = Intent(context, SdrCaptureService::class.java).putExtra(EXTRA_STATUS, status)
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, SdrCaptureService::class.java))
            }
        }
    }
}
