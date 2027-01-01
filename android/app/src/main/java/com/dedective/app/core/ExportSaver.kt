package com.dedective.app.core

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File

/**
 * Copies exported PCAP / WAV / Audit files into the public Downloads/DeDECTive folder
 * via MediaStore.Downloads (Android 10+, zero storage permission needed) with
 * app-external Downloads fallback on Android 7–9.
 */
object ExportSaver {
    fun saveToDownloads(context: Context, sourceFile: File, mimeType: String): String? {
        if (!sourceFile.exists() || sourceFile.length() <= 0L) return null
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = context.contentResolver
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, sourceFile.name)
                    put(MediaStore.Downloads.MIME_TYPE, mimeType)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/DeDECTive")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: return null
                resolver.openOutputStream(uri)?.use { out ->
                    sourceFile.inputStream().use { input -> input.copyTo(out) }
                } ?: return null
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
                "Downloads/DeDECTive/${sourceFile.name}"
            } else {
                val dir = File(
                    context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS),
                    "DeDECTive"
                ).apply { mkdirs() }
                val dst = File(dir, sourceFile.name)
                sourceFile.copyTo(dst, overwrite = true)
                dst.absolutePath
            }
        }.getOrNull()
    }
}
