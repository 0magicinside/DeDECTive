package com.dedective.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dedective.app.R
import com.dedective.app.core.CaptureMode
import com.dedective.app.core.DectConstants
import com.dedective.app.core.RtlTcpSource
import com.dedective.app.core.SourceType
import com.dedective.app.core.WidebandChannelView
import com.dedective.app.ui.DeDectiveUiState
import com.dedective.app.ui.components.FftSpectrumPlot
import com.dedective.app.ui.components.SlotActivityGrid
import com.dedective.app.ui.components.WaterfallHeatmapPlot
import com.dedective.app.ui.theme.JetBrainsMonoFontFamily
import com.dedective.app.ui.theme.RfColors

@Composable
fun ScannerScreen(
    state: DeDectiveUiState,
    onStartScan: () -> Unit,
    onStopCapture: () -> Unit,
    onLoadIqFile: () -> Unit,
    onLoadPcapFile: () -> Unit,
    onTuneChannel: (Int) -> Unit,
    onFftRangeChange: (Float, Float) -> Unit,
    onWaterfallRangeChange: (Float, Float) -> Unit,
    modifier: Modifier = Modifier
) {
    var showRangeControls by remember { mutableStateOf(false) }

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val isTabletLandscape = maxWidth >= 720.dp

        if (isTabletLandscape) {
            // Dedicated side-by-side tablet lab layout
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Left pane: FFT + Waterfall + 10x24 Slot Matrix
                Column(
                    modifier = Modifier
                        .weight(1.35f)
                        .fillMaxHeight()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    SpectrumAndWaterfallCard(
                        state = state,
                        showRangeControls = showRangeControls,
                        onToggleRangeControls = { showRangeControls = !showRangeControls },
                        onFftRangeChange = onFftRangeChange,
                        onWaterfallRangeChange = onWaterfallRangeChange
                    )
                    SlotMatrixCard(state = state)
                }

                // Right pane: Capture controls + Channel Details table
                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    item {
                        ScannerControlCard(
                            state = state,
                            onStartScan = onStartScan,
                            onStopCapture = onStopCapture,
                            onLoadIqFile = onLoadIqFile,
                            onLoadPcapFile = onLoadPcapFile
                        )
                    }
                    item {
                        Text(
                            text = stringResource(R.string.label_channel_details),
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.padding(top = 2.dp, start = 2.dp)
                        )
                    }
                    itemsIndexed(
                        items = state.snapshot.channels,
                        key = { _, ch -> ch.channelNumber }
                    ) { idx, channel ->
                        ChannelDetailRowCard(
                            channel = channel,
                            onTune = { onTuneChannel(idx) }
                        )
                    }
                }
            }
        } else {
            // Compact portrait phone layout
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                item {
                    ScannerControlCard(
                        state = state,
                        onStartScan = onStartScan,
                        onStopCapture = onStopCapture,
                        onLoadIqFile = onLoadIqFile,
                        onLoadPcapFile = onLoadPcapFile
                    )
                }
                item {
                    SpectrumAndWaterfallCard(
                        state = state,
                        showRangeControls = showRangeControls,
                        onToggleRangeControls = { showRangeControls = !showRangeControls },
                        onFftRangeChange = onFftRangeChange,
                        onWaterfallRangeChange = onWaterfallRangeChange
                    )
                }
                item { SlotMatrixCard(state = state) }
                item {
                    Text(
                        text = stringResource(R.string.label_channel_details),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.padding(top = 4.dp, start = 2.dp)
                    )
                }
                itemsIndexed(
                    items = state.snapshot.channels,
                    key = { _, ch -> ch.channelNumber }
                ) { idx, channel ->
                    ChannelDetailRowCard(
                        channel = channel,
                        onTune = { onTuneChannel(idx) }
                    )
                }
            }
        }
    }
}

@Composable
private fun ScannerControlCard(
    state: DeDectiveUiState,
    onStartScan: () -> Unit,
    onStopCapture: () -> Unit,
    onLoadIqFile: () -> Unit,
    onLoadPcapFile: () -> Unit
) {
    val isActive = state.mode != CaptureMode.IDLE || state.isProcessingFile

    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.Border)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                val activeSrMsps = when {
                    state.selectedSource == SourceType.RTL_SDR ||
                        (state.selectedSource == SourceType.AUTO &&
                            state.connectedSdrs.any { it.sourceType == com.dedective.app.core.SourceType.RTL_SDR } &&
                            state.connectedSdrs.none { it.sourceType == com.dedective.app.core.SourceType.HACKRF }) ->
                        com.dedective.app.core.RtlTcpSource.RTL_DECT_SAMPLE_RATE / 1e6
                    state.selectedSource == com.dedective.app.core.SourceType.PLUTO ||
                        (state.selectedSource == com.dedective.app.core.SourceType.AUTO &&
                            state.connectedSdrs.any { it.sourceType == com.dedective.app.core.SourceType.PLUTO } &&
                            state.connectedSdrs.none { it.sourceType == com.dedective.app.core.SourceType.HACKRF }) ||
                        state.mode == CaptureMode.NARROWBAND ->
                        DectConstants.SAMPLE_RATE / 1e6
                    else ->
                        DectConstants.WIDEBAND_SAMPLE_RATE / 1e6
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${state.activeBand.displayName} • ${"%.3f".format(state.activeBand.centerFreqMhz())} MHz",
                        style = MaterialTheme.typography.titleSmall,
                        color = RfColors.PrimaryText
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "SR ${"%.3f".format(activeSrMsps)} Msps • ${state.mode.name} • Floor ${"%.1f".format(state.snapshot.noiseFloorDb)} dB",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.Cyan
                    )
                }
                Surface(
                    color = if (state.connectedSdrs.isNotEmpty()) RfColors.SignalGreen.copy(alpha = 0.16f) else RfColors.CardElevated,
                    shape = RoundedCornerShape(6.dp),
                    border = BorderStroke(
                        1.dp,
                        if (state.connectedSdrs.isNotEmpty()) RfColors.SignalGreen else RfColors.Border
                    )
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Usb,
                            contentDescription = null,
                            tint = if (state.connectedSdrs.isNotEmpty()) RfColors.SignalGreen else RfColors.MutedText,
                            modifier = Modifier.size(14.dp)
                        )
                        Text(
                            text = if (state.connectedSdrs.isNotEmpty()) "${state.connectedSdrs.size} SDR" else "No USB SDR",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (state.connectedSdrs.isNotEmpty()) RfColors.SignalGreen else RfColors.MutedText
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (!isActive) {
                    Button(
                        onClick = onStartScan,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = RfColors.SlateBlue,
                            contentColor = RfColors.PrimaryText
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("start_scan_button")
                    ) {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(stringResource(R.string.action_start_scan))
                    }
                } else {
                    Button(
                        onClick = onStopCapture,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = RfColors.VoiceRed,
                            contentColor = RfColors.CanvasBg
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("stop_capture_button")
                    ) {
                        Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(stringResource(R.string.action_stop_capture))
                    }
                }

                OutlinedButton(
                    onClick = onLoadIqFile,
                    border = BorderStroke(1.dp, RfColors.Cyan.copy(alpha = 0.7f)),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("load_iq_button")
                ) {
                    Icon(
                        Icons.Filled.FolderOpen,
                        contentDescription = stringResource(R.string.cd_load_iq),
                        tint = RfColors.Cyan,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.action_load_iq), color = RfColors.Cyan)
                }
            }

            Spacer(modifier = Modifier.height(6.dp))
            OutlinedButton(
                onClick = onLoadPcapFile,
                border = BorderStroke(1.dp, RfColors.Amber.copy(alpha = 0.65f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("load_pcap_scanner_button")
            ) {
                Icon(
                    Icons.Filled.Description,
                    contentDescription = null,
                    tint = RfColors.Amber,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.action_open_pcap), color = RfColors.Amber)
            }

            state.lastError?.let { err ->
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    color = RfColors.VoiceRed.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, RfColors.VoiceRed.copy(alpha = 0.5f)),
                    shape = RoundedCornerShape(6.dp)
                ) {
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = RfColors.VoiceRed,
                        modifier = Modifier.padding(8.dp)
                    )
                }
            }
            if (state.lastError == null && state.statusMessage != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = state.statusMessage,
                    style = MaterialTheme.typography.labelSmall,
                    color = RfColors.MutedText
                )
            }
        }
    }
}

@Composable
private fun SpectrumAndWaterfallCard(
    state: DeDectiveUiState,
    showRangeControls: Boolean,
    onToggleRangeControls: () -> Unit,
    onFftRangeChange: (Float, Float) -> Unit,
    onWaterfallRangeChange: (Float, Float) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.Border)
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.GraphicEq,
                        contentDescription = null,
                        tint = RfColors.Cyan,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = stringResource(R.string.label_wideband_fft),
                        style = MaterialTheme.typography.titleSmall
                    )
                }
                TextButton(
                    onClick = onToggleRangeControls,
                    modifier = Modifier.testTag("toggle_db_range_button")
                ) {
                    Text(
                        text = if (showRangeControls) "Hide dB" else "dB Range",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.Cyan
                    )
                }
            }
            FftSpectrumPlot(
                snapshot = state.snapshot,
                minDb = state.fftMinDb,
                maxDb = state.fftMaxDb,
                centerFreqHz = state.activeBand.centerFreqHz()
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = stringResource(R.string.label_waterfall),
                style = MaterialTheme.typography.titleSmall
            )
            Spacer(modifier = Modifier.height(4.dp))
            WaterfallHeatmapPlot(
                snapshot = state.snapshot,
                minDb = state.waterfallMinDb,
                maxDb = state.waterfallMaxDb,
                centerFreqHz = state.activeBand.centerFreqHz()
            )

            if (showRangeControls) {
                Spacer(modifier = Modifier.height(8.dp))
                HorizontalDivider(color = RfColors.GridLine)
                Spacer(modifier = Modifier.height(6.dp))
                DbRangeSliderRow(
                    label = "FFT Min",
                    value = state.fftMinDb,
                    range = -140f..35f,
                    onChange = { onFftRangeChange(it, state.fftMaxDb) }
                )
                DbRangeSliderRow(
                    label = "FFT Max",
                    value = state.fftMaxDb,
                    range = -135f..40f,
                    onChange = { onFftRangeChange(state.fftMinDb, it) }
                )
                DbRangeSliderRow(
                    label = "WF Min",
                    value = state.waterfallMinDb,
                    range = -140f..35f,
                    onChange = { onWaterfallRangeChange(it, state.waterfallMaxDb) }
                )
                DbRangeSliderRow(
                    label = "WF Max",
                    value = state.waterfallMaxDb,
                    range = -135f..40f,
                    onChange = { onWaterfallRangeChange(state.waterfallMinDb, it) }
                )
            }
        }
    }
}

@Composable
private fun SlotMatrixCard(state: DeDectiveUiState) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.Border)
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(
                text = stringResource(R.string.label_slots_grid),
                style = MaterialTheme.typography.titleSmall
            )
            Spacer(modifier = Modifier.height(4.dp))
            SlotActivityGrid(snapshot = state.snapshot)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.label_slots_legend),
                style = MaterialTheme.typography.labelSmall,
                color = RfColors.SubtleText
            )
        }
    }
}

@Composable
private fun DbRangeSliderRow(
    label: String,
    value: Float,
    range: ClosedFloatingPointRange<Float>,
    onChange: (Float) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = RfColors.MutedText,
            modifier = Modifier.width(56.dp)
        )
        Slider(
            value = value.coerceIn(range),
            onValueChange = onChange,
            valueRange = range,
            colors = SliderDefaults.colors(
                thumbColor = RfColors.Cyan,
                activeTrackColor = RfColors.SlateBlue
            ),
            modifier = Modifier.weight(1f)
        )
        Text(
            text = "${"%.0f".format(value)} dB",
            style = MaterialTheme.typography.labelSmall,
            color = RfColors.PrimaryText,
            modifier = Modifier.width(46.dp)
        )
    }
}

@Composable
private fun ChannelDetailRowCard(
    channel: WidebandChannelView,
    onTune: () -> Unit
) {
    val accentColor = when {
        channel.voiceDetected -> RfColors.VoiceRed
        channel.active -> RfColors.Amber
        else -> RfColors.MutedText
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(
            width = 1.dp,
            color = when {
                channel.voiceDetected -> RfColors.VoiceRed.copy(alpha = 0.6f)
                channel.active -> RfColors.Amber.copy(alpha = 0.5f)
                else -> RfColors.GridLine
            }
        ),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("channel_row_${channel.channelNumber}")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Ch ${channel.channelNumber}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = accentColor
                    )
                    Text(
                        text = "${channel.freqMhzText} MHz",
                        style = MaterialTheme.typography.labelMedium,
                        color = RfColors.PrimaryText
                    )
                    Surface(
                        color = accentColor.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(4.dp)
                    ) {
                        Text(
                            text = when {
                                channel.voiceDetected -> "VOICE"
                                channel.active -> "ACTIVE"
                                else -> "quiet"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = accentColor,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        text = "Rel ${channel.relDbText} dB",
                        fontFamily = JetBrainsMonoFontFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.MutedText
                    )
                    Text(
                        text = "Parts ${channel.activeParts}",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.MutedText
                    )
                    Text(
                        text = "Qt ${if (channel.qtSynced) "YES" else "-"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (channel.qtSynced) RfColors.SignalGreen else RfColors.SubtleText
                    )
                    Text(
                        text = "Pkts ${channel.packetsSeen}",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.MutedText
                    )
                }
            }

            OutlinedButton(
                onClick = onTune,
                border = BorderStroke(1.dp, RfColors.SlateBlue),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                modifier = Modifier.testTag("tune_channel_${channel.channelNumber}")
            ) {
                Text(
                    text = stringResource(R.string.action_tune),
                    style = MaterialTheme.typography.labelLarge,
                    color = RfColors.Cyan
                )
            }
        }
    }
}
