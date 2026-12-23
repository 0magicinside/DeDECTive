package com.dedective.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dedective.app.R
import com.dedective.app.core.DectConstants
import com.dedective.app.core.WidebandSnapshot
import com.dedective.app.ui.theme.RfColors
import kotlin.math.max

/**
 * Exact 5-stop heatmap interpolation matching heatmap_color() in src/gui_main.cpp.
 */
fun heatmapColor(tRaw: Float): Color {
    val t = tRaw.coerceIn(0f, 1f)
    fun lerpColor(a: Color, b: Color, x: Float): Color = Color(
        red = a.red + (b.red - a.red) * x,
        green = a.green + (b.green - a.green) * x,
        blue = a.blue + (b.blue - a.blue) * x,
        alpha = 1f
    )
    return when {
        t < 0.25f -> lerpColor(RfColors.Heat0, RfColors.Heat1, t / 0.25f)
        t < 0.50f -> lerpColor(RfColors.Heat1, RfColors.Heat2, (t - 0.25f) / 0.25f)
        t < 0.75f -> lerpColor(RfColors.Heat2, RfColors.Heat3, (t - 0.50f) / 0.25f)
        else -> lerpColor(RfColors.Heat3, RfColors.Heat4, (t - 0.75f) / 0.25f)
    }
}

fun slotStateColor(state: Byte): Color = when (state.toInt()) {
    1 -> RfColors.SlotActive
    2 -> RfColors.SlotRfp
    3 -> RfColors.SlotPp
    4 -> RfColors.SlotVoiceRfp
    5 -> RfColors.SlotVoicePp
    else -> RfColors.SlotEmpty
}

@Composable
fun FftSpectrumPlot(
    snapshot: WidebandSnapshot,
    minDb: Float,
    maxDb: Float,
    centerFreqHz: Long,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(6.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(140.dp)
            .background(RfColors.CanvasBg, shape)
            .border(1.dp, RfColors.Border, shape)
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            val dbSpan = max(5f, maxDb - minDb)

            // Horizontal grid ticks (matching gui_main.cpp)
            for (tick in 1..4) {
                val y = h * tick / 5f
                drawLine(
                    color = RfColors.GridLine,
                    start = Offset(0f, y),
                    end = Offset(w, y),
                    strokeWidth = 1.dp.toPx()
                )
            }

            // Vertical DECT channel markers
            val bw = DectConstants.WIDEBAND_SAMPLE_RATE.toFloat()
            snapshot.channels.forEach { ch ->
                val norm = 0.5f + ((ch.freqHz - centerFreqHz).toFloat() / bw)
                val x = (norm * w).coerceIn(0f, w)
                val color = when {
                    ch.voiceDetected -> RfColors.VoiceRed
                    ch.active -> RfColors.Amber.copy(alpha = 0.85f)
                    else -> RfColors.MutedText.copy(alpha = 0.32f)
                }
                drawLine(
                    color = color,
                    start = Offset(x, 0f),
                    end = Offset(x, h),
                    strokeWidth = 1.dp.toPx()
                )
            }

            // FFT polyline trace in electric cyan
            if (snapshot.ready && snapshot.fftDb.size >= 2) {
                val path = Path()
                val n = snapshot.fftDb.size
                for (i in 0 until n) {
                    val x = (i.toFloat() / (n - 1).toFloat()) * w
                    val norm = ((snapshot.fftDb[i] - minDb) / dbSpan).coerceIn(0f, 1f)
                    val y = h - norm * h
                    if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(
                    path = path,
                    color = RfColors.Cyan,
                    style = Stroke(width = 2.dp.toPx())
                )
            }

            // Min / Max dB scale labels
            val paint = android.graphics.Paint().apply {
                color = RfColors.MutedText.toArgb()
                textSize = 10.sp.toPx()
                isAntiAlias = true
                typeface = android.graphics.Typeface.MONOSPACE
            }
            drawContext.canvas.nativeCanvas.drawText("%.0f dB".format(maxDb), 10f, 16.sp.toPx(), paint)
            drawContext.canvas.nativeCanvas.drawText("%.0f dB".format(minDb), 10f, h - 8.dp.toPx(), paint)
        }

        if (!snapshot.ready || snapshot.fftDb.isEmpty()) {
            Text(
                text = stringResource(R.string.label_waiting_fft),
                style = MaterialTheme.typography.labelSmall,
                color = RfColors.MutedText,
                modifier = Modifier
                    .align(Alignment.Center)
                    .padding(horizontal = 24.dp)
            )
        }
    }
}

@Composable
fun WaterfallHeatmapPlot(
    snapshot: WidebandSnapshot,
    minDb: Float,
    maxDb: Float,
    centerFreqHz: Long,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(6.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(176.dp)
            .background(RfColors.CanvasBg, shape)
            .border(1.dp, RfColors.Border, shape)
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            val dbSpan = max(1f, maxDb - minDb)

            if (snapshot.ready && snapshot.waterfallRows.isNotEmpty()) {
                val rows = snapshot.waterfallRows
                val cols = rows.first().size
                val cellW = w / cols.toFloat()
                val cellH = h / max(1, rows.size).toFloat()
                for (r in rows.indices) {
                    val rowData = rows[r]
                    val y = r * cellH
                    for (c in 0 until cols) {
                        val norm = (rowData[c] - minDb) / dbSpan
                        drawRect(
                            color = heatmapColor(norm),
                            topLeft = Offset(c * cellW, y),
                            size = Size(cellW + 0.8f, cellH + 0.8f)
                        )
                    }
                }
            }

            // Channel guide lines & labels
            val bw = DectConstants.WIDEBAND_SAMPLE_RATE.toFloat()
            val textPaint = android.graphics.Paint().apply {
                textSize = 9.sp.toPx()
                isAntiAlias = true
                typeface = android.graphics.Typeface.MONOSPACE
            }
            snapshot.channels.forEach { ch ->
                val norm = 0.5f + ((ch.freqHz - centerFreqHz).toFloat() / bw)
                val x = (norm * w).coerceIn(0f, w)
                val color = when {
                    ch.voiceDetected -> RfColors.VoiceRed
                    ch.active -> RfColors.Amber.copy(alpha = 0.9f)
                    else -> RfColors.MutedText.copy(alpha = 0.45f)
                }
                drawLine(
                    color = color,
                    start = Offset(x, 0f),
                    end = Offset(x, h),
                    strokeWidth = 1.dp.toPx()
                )
                textPaint.color = color.toArgb()
                drawContext.canvas.nativeCanvas.drawText("Ch${ch.channelNumber}", x + 3f, 13.sp.toPx(), textPaint)
            }
        }

        if (!snapshot.ready || snapshot.waterfallRows.isEmpty()) {
            Text(
                text = stringResource(R.string.label_waiting_waterfall),
                style = MaterialTheme.typography.labelSmall,
                color = RfColors.MutedText,
                modifier = Modifier.align(Alignment.Center)
            )
        }
    }
}

@Composable
fun SlotActivityGrid(
    snapshot: WidebandSnapshot,
    modifier: Modifier = Modifier
) {
    val shape = RoundedCornerShape(6.dp)
    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(142.dp)
            .background(RfColors.CanvasBg, shape)
            .border(1.dp, RfColors.Border, shape)
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .padding(4.dp)
        ) {
            val leftPad = 26.dp.toPx()
            val topPad = 16.dp.toPx()
            val gridW = max(1f, size.width - leftPad)
            val gridH = max(1f, size.height - topPad)
            val cellW = gridW / DectConstants.DECT_SLOT_COUNT.toFloat()
            val cellH = gridH / max(1, snapshot.channels.size).toFloat()

            val paint = android.graphics.Paint().apply {
                textSize = 9.sp.toPx()
                isAntiAlias = true
                typeface = android.graphics.Typeface.MONOSPACE
            }

            // Slot headers: 0, 4, 8, 12, 16, 20, 23
            for (slot in 0 until DectConstants.DECT_SLOT_COUNT) {
                if (slot % 4 == 0 || slot == DectConstants.DECT_SLOT_COUNT - 1) {
                    paint.color = RfColors.MutedText.toArgb()
                    drawContext.canvas.nativeCanvas.drawText(
                        slot.toString(),
                        leftPad + cellW * slot + 2f,
                        11.sp.toPx(),
                        paint
                    )
                }
            }

            snapshot.channels.forEachIndexed { rowIdx, ch ->
                val y = topPad + cellH * rowIdx
                val labelColor = when {
                    ch.voiceDetected -> RfColors.VoiceRed
                    ch.active -> RfColors.Amber
                    else -> RfColors.MutedText
                }
                paint.color = labelColor.toArgb()
                drawContext.canvas.nativeCanvas.drawText(
                    "C${ch.channelNumber}",
                    2f,
                    y + cellH * 0.78f,
                    paint
                )

                val rowStates = snapshot.slotState.getOrNull(rowIdx)
                for (slot in 0 until DectConstants.DECT_SLOT_COUNT) {
                    val stateByte = rowStates?.getOrNull(slot) ?: 0
                    drawRect(
                        color = slotStateColor(stateByte),
                        topLeft = Offset(leftPad + cellW * slot, y),
                        size = Size(max(1f, cellW - 1.5f), max(1f, cellH - 1.5f))
                    )
                }
            }
        }

        if (!snapshot.ready) {
            Text(
                text = stringResource(R.string.label_waiting_slots),
                style = MaterialTheme.typography.labelSmall,
                color = RfColors.MutedText.copy(alpha = 0.8f),
                modifier = Modifier.align(Alignment.Center)
            )
        }
    }
}
