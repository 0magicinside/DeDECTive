package com.dedective.app.core

import android.content.Context
import android.os.Build
import android.os.Process
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Zero-permission in-app logcat & crash collector.
 * Captures the app's own PID logcat output and persists uncaught exceptions
 * to filesDir/exports/last_crash.txt so crashes can be inspected on next launch.
 */
object AppLogCollector {
    private val crashHandlerInstalled = AtomicBoolean(false)
    private const val CRASH_FILE_NAME = "last_crash.txt"
    private const val DEBUG_EXPORT_FILE_NAME = "dedective_debug_log.txt"

    private fun exportsDir(context: Context): File =
        File(context.filesDir, "exports").apply { mkdirs() }

    fun installCrashHandler(context: Context) {
        if (!crashHandlerInstalled.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val report = buildString {
                    appendLine("=== DeDECTive Uncaught Crash ===")
                    appendLine("Time: $ts")
                    appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, SDK ${Build.VERSION.SDK_INT})")
                    appendLine("Thread: ${thread.name}")
                    appendLine()
                    append(sw.toString())
                }
                File(exportsDir(appCtx), CRASH_FILE_NAME).writeText(report)
            }
            previous?.uncaughtException(thread, throwable)
        }
    }

    fun readLastCrash(context: Context): String {
        val f = File(exportsDir(context), CRASH_FILE_NAME)
        return if (f.exists()) runCatching { f.readText() }.getOrDefault("") else ""
    }

    fun clearLastCrash(context: Context) {
        runCatching { File(exportsDir(context), CRASH_FILE_NAME).delete() }
    }

    fun captureAppLogcat(maxLines: Int = 250): String {
        val pid = Process.myPid()
        val lines = runLogcat(listOf("logcat", "-d", "-v", "time", "--pid=$pid"))
            ?: runLogcat(listOf("logcat", "-d", "-v", "time", "-t", maxLines.toString()))
            ?: return "Unable to read logcat on this device."
        if (lines.isEmpty()) return "No logcat entries yet for PID $pid."
        return lines.takeLast(maxLines).joinToString("\n")
    }

    private fun runLogcat(cmd: List<String>): List<String>? = runCatching {
        val proc = ProcessBuilder(cmd)
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader().use { it.readLines() }
        val exit = proc.waitFor()
        if (exit == 0) out else null
    }.getOrNull()

    fun buildAndSaveDebugReport(context: Context, logcatText: String, lastCrashText: String): File? {
        return runCatching {
            val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            val content = buildString {
                appendLine("=== DeDECTive Debug Report ===")
                appendLine("Time: $ts")
                appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, SDK ${Build.VERSION.SDK_INT})")
                appendLine("PID: ${Process.myPid()}")
                if (lastCrashText.isNotBlank()) {
                    appendLine()
                    appendLine(lastCrashText.trimEnd())
                }
                appendLine()
                appendLine("=== App Logcat ===")
                appendLine(logcatText.ifBlank { "(empty)" })
            }
            File(exportsDir(context), DEBUG_EXPORT_FILE_NAME).apply {
                writeText(content)
            }
        }.getOrNull()
    }
}
