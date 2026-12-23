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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.SwapHoriz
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
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dedective.app.R
import com.dedective.app.core.AuditLogEntry
import com.dedective.app.core.AuditSeverity
import com.dedective.app.core.DectConstants
import com.dedective.app.core.PartInfo
import com.dedective.app.core.PartType
import com.dedective.app.core.PcapAuditSummary
import com.dedective.app.core.PcapDectPacket
import com.dedective.app.ui.DeDectiveUiState
import com.dedective.app.ui.theme.JetBrainsMonoFontFamily
import com.dedective.app.ui.theme.RfColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ChannelScreen(
    state: DeDectiveUiState,
    onBackToScan: () -> Unit,
    onLoadPcapFile: () -> Unit,
    onClearPcap: () -> Unit,
    onAudioEnabledChange: (Boolean) -> Unit,
    onAudioMutedChange: (Boolean) -> Unit,
    onAudioVolumeChange: (Float) -> Unit,
    onPlayPcapAudio: () -> Unit,
    onStopPcapAudio: () -> Unit,
    onFollowCallChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val channels = state.activeBand.channels()
    val tuned = channels.getOrElse(state.tunedChannelIndex) { channels.first() }
    val rfpPart = state.parts.firstOrNull { it.type == PartType.RFP }
    val ppPart = state.parts.firstOrNull { it.type == PartType.PP }

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val isWide = maxWidth >= 720.dp

        if (isWide) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        TunedChannelHeaderCard(
                            state = state,
                            channelNumber = tuned.number,
                            freqMhz = tuned.formattedMhz,
                            onBackToScan = onBackToScan,
                            onLoadPcapFile = onLoadPcapFile,
                            onClearPcap = onClearPcap
                        )
                    }
                    item {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            PartSummaryCard(stringResource(R.string.label_rfp_summary), rfpPart, RfColors.SlotRfp, Modifier.weight(1f))
                            PartSummaryCard(stringResource(R.string.label_pp_summary), ppPart, RfColors.SlotPp, Modifier.weight(1f))
                        }
                    }
                    item { AudioControlsCard(state, onAudioEnabledChange, onAudioMutedChange, onAudioVolumeChange, onPlayPcapAudio, onStopPcapAudio) }
                    item { CallFollowingCard(state, onFollowCallChange) }
                }

                LazyColumn(
                    modifier = Modifier
                        .weight(1.25f)
                        .fillMaxHeight(),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    state.pcapSummary?.let { summary ->
                        item { PcapSummaryCard(state.loadedPcapName ?: "capture.pcap", summary, state.dscKeyBytesLen == 16) }
                        item {
                            Text(
                                text = "Inspected Frames (${minOf(summary.packets.size, 60)} of ${summary.packets.size})",
                                style = MaterialTheme.typography.titleSmall
                            )
                        }
                        items(summary.packets.take(60), key = { it.index }) { pkt ->
                            PcapPacketCard(pkt)
                        }
                    }
                    item {
                        AuditHeaderRow(state.auditEntries.size)
                    }
                    if (state.auditEntries.isEmpty()) {
                        item {
                            Text(
                                text = "No audit events recorded yet.",
                                style = MaterialTheme.typography.bodySmall,
                                color = RfColors.SubtleText,
                                modifier = Modifier.padding(start = 4.dp)
                            )
                        }
                    } else {
                        items(state.auditEntries.take(30)) { entry ->
                            AuditEntryRow(entry)
                        }
                    }
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                item {
                    TunedChannelHeaderCard(
                        state = state,
                        channelNumber = tuned.number,
                        freqMhz = tuned.formattedMhz,
                        onBackToScan = onBackToScan,
                        onLoadPcapFile = onLoadPcapFile,
                        onClearPcap = onClearPcap
                    )
                }

                state.pcapSummary?.let { summary ->
                    item { PcapSummaryCard(state.loadedPcapName ?: "capture.pcap", summary, state.dscKeyBytesLen == 16) }
                }

                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        PartSummaryCard(stringResource(R.string.label_rfp_summary), rfpPart, RfColors.SlotRfp, Modifier.weight(1f))
                        PartSummaryCard(stringResource(R.string.label_pp_summary), ppPart, RfColors.SlotPp, Modifier.weight(1f))
                    }
                }

                state.pcapSummary?.let { summary ->
                    item {
                        Text(
                            text = "Inspected Frames (${minOf(summary.packets.size, 40)} of ${summary.packets.size})",
                            style = MaterialTheme.typography.titleSmall
                        )
                    }
                    items(summary.packets.take(40), key = { it.index }) { pkt ->
                        PcapPacketCard(pkt)
                    }
                }

                item { AudioControlsCard(state, onAudioEnabledChange, onAudioMutedChange, onAudioVolumeChange, onPlayPcapAudio, onStopPcapAudio) }
                item { CallFollowingCard(state, onFollowCallChange) }

                if (state.parts.isEmpty() && state.pcapSummary == null) {
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
                            border = BorderStroke(1.dp, RfColors.GridLine)
                        ) {
                            Text(
                                text = stringResource(R.string.label_no_parts),
                                style = MaterialTheme.typography.bodySmall,
                                color = RfColors.MutedText,
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }
                }

                item { AuditHeaderRow(state.auditEntries.size) }

                if (state.auditEntries.isEmpty()) {
                    item {
                        Text(
                            text = "No audit events recorded yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = RfColors.SubtleText,
                            modifier = Modifier.padding(start = 4.dp)
                        )
                    }
                } else {
                    items(state.auditEntries.take(25)) { entry ->
                        AuditEntryRow(entry)
                    }
                }
            }
        }
    }
}

@Composable
private fun TunedChannelHeaderCard(
    state: DeDectiveUiState,
    channelNumber: Int,
    freqMhz: String,
    onBackToScan: () -> Unit,
    onLoadPcapFile: () -> Unit,
    onClearPcap: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.SignalGreen.copy(alpha = 0.5f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Channel $channelNumber — $freqMhz MHz",
                        style = MaterialTheme.typography.titleMedium,
                        color = RfColors.SignalGreen
                    )
                    Text(
                        text = "Narrowband monitor • SR ${"%.3f".format(DectConstants.SAMPLE_RATE / 1e6)} Msps • ${if (state.d80Enabled) "D80 (G.722)" else "P32 (G.721)"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.MutedText
                    )
                }
                OutlinedButton(
                    onClick = onBackToScan,
                    border = BorderStroke(1.dp, RfColors.Border),
                    modifier = Modifier.testTag("back_to_scan_button")
                ) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.action_back_to_scan))
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Text("Packets: ${state.packetsSeen}", style = MaterialTheme.typography.labelMedium, color = RfColors.PrimaryText)
                Text("Parts: ${state.parts.size}", style = MaterialTheme.typography.labelMedium, color = RfColors.PrimaryText)
            }

            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedButton(
                    onClick = onLoadPcapFile,
                    border = BorderStroke(1.dp, RfColors.Amber.copy(alpha = 0.7f)),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("open_pcap_channel_button")
                ) {
                    Icon(Icons.Filled.Description, contentDescription = null, tint = RfColors.Amber, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.action_open_pcap), color = RfColors.Amber)
                }
                if (state.pcapSummary != null) {
                    TextButton(
                        onClick = onClearPcap,
                        modifier = Modifier.testTag("clear_pcap_button")
                    ) {
                        Icon(Icons.Filled.Close, contentDescription = null, tint = RfColors.MutedText, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(2.dp))
                        Text(stringResource(R.string.action_clear_pcap), color = RfColors.MutedText)
                    }
                }
            }
        }
    }
}

@Composable
private fun PcapSummaryCard(
    fileName: String,
    summary: PcapAuditSummary,
    hasDsc2Key: Boolean
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.Amber.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text("PCAP Audit Summary — $fileName", style = MaterialTheme.typography.titleSmall, color = RfColors.Amber)
            Spacer(modifier = Modifier.height(6.dp))
            HorizontalDivider(color = RfColors.GridLine)
            Spacer(modifier = Modifier.height(6.dp))
            StatLine("DECT packets", "${summary.dectPackets} (skipped ${summary.skippedNonDect})")
            StatLine("A-field RCRC-16", "${summary.rcrcPassCount} OK / ${summary.rcrcFailCount} fail",
                if (summary.rcrcFailCount > 0) RfColors.WarnOrange else RfColors.SignalGreen)
            StatLine("RFP / PP", "${summary.rfpCount} / ${summary.ppCount}")
            StatLine("Channels seen", if (summary.uniqueChannels.isEmpty()) "-" else summary.uniqueChannels.joinToString(", ") { "Ch$it" })
            StatLine("Audit alerts", summary.auditEvents.size.toString(),
                if (summary.auditEvents.isNotEmpty()) RfColors.VoiceRed else RfColors.SignalGreen)
            StatLine("Explicit DSC2 key", if (hasDsc2Key) "AES-128-CTR preview ON" else "Not configured",
                if (hasDsc2Key) RfColors.Cyan else RfColors.MutedText)
        }
    }
}

@Composable
private fun PcapPacketCard(pkt: PcapDectPacket) {
    val accent = if (pkt.isPp) RfColors.SlotPp else RfColors.SlotRfp
    Surface(
        color = RfColors.CardBg,
        shape = RoundedCornerShape(6.dp),
        border = BorderStroke(1.dp, if (pkt.isCleartextCc) RfColors.WarnOrange.copy(alpha = 0.6f) else RfColors.GridLine),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("#${pkt.index}", style = MaterialTheme.typography.labelSmall, color = RfColors.SubtleText)
                    BadgeTag(pkt.directionLabel, accent)
                    Text(
                        text = "Ch${pkt.channel} S${pkt.slot} F${pkt.frameNum}",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.PrimaryText
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (pkt.isCleartextCc) BadgeTag("CLEAR CC", RfColors.WarnOrange)
                    if (pkt.isCipheredHint) BadgeTag("ENC", RfColors.Cyan)
                    BadgeTag(if (pkt.rcrcValid) "RCRC OK" else "BAD CRC", if (pkt.rcrcValid) RfColors.SignalGreen else RfColors.VoiceRed)
                }
            }
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = "A: ${pkt.afieldHex}  ID:${pkt.rfpiHex}  XCRC:0x%02X".format(pkt.xcrc),
                fontFamily = JetBrainsMonoFontFamily,
                style = MaterialTheme.typography.labelSmall,
                color = RfColors.MutedText
            )
            if (pkt.bfield.isNotEmpty()) {
                Text(
                    text = "B: ${pkt.bfieldPreviewHex}${if (pkt.bfield.size > 12) " …" else ""}",
                    fontFamily = JetBrainsMonoFontFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = RfColors.SubtleText
                )
            }
            pkt.decryptedBfieldPreviewHex?.let { dec ->
                Text(
                    text = "DEC(AES-128-CTR): $dec …",
                    fontFamily = JetBrainsMonoFontFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = RfColors.Cyan
                )
            }
        }
    }
}

@Composable
private fun AudioControlsCard(
    state: DeDectiveUiState,
    onAudioEnabledChange: (Boolean) -> Unit,
    onAudioMutedChange: (Boolean) -> Unit,
    onAudioVolumeChange: (Float) -> Unit,
    onPlayPcapAudio: () -> Unit,
    onStopPcapAudio: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, RfColors.Border)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Icon(
                    imageVector = if (state.audioMuted || !state.audioEnabled) Icons.AutoMirrored.Filled.VolumeOff else Icons.AutoMirrored.Filled.VolumeUp,
                    contentDescription = null,
                    tint = RfColors.Cyan,
                    modifier = Modifier.size(18.dp)
                )
                Text(stringResource(R.string.label_audio_output), style = MaterialTheme.typography.titleSmall)
            }
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Enable audio (8 kHz mono G.721)", style = MaterialTheme.typography.bodyMedium)
                Switch(
                    checked = state.audioEnabled,
                    onCheckedChange = onAudioEnabledChange,
                    colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Cyan),
                    modifier = Modifier.testTag("audio_enable_switch")
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Mute output", style = MaterialTheme.typography.bodyMedium)
                Switch(
                    checked = state.audioMuted,
                    onCheckedChange = onAudioMutedChange,
                    colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Amber),
                    modifier = Modifier.testTag("audio_mute_switch")
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Volume", style = MaterialTheme.typography.bodySmall, color = RfColors.MutedText, modifier = Modifier.width(56.dp))
                Slider(
                    value = state.audioVolume,
                    onValueChange = onAudioVolumeChange,
                    colors = SliderDefaults.colors(thumbColor = RfColors.Cyan, activeTrackColor = RfColors.SlateBlue),
                    modifier = Modifier.weight(1f)
                )
                Text("%.0f%%".format(state.audioVolume * 100), style = MaterialTheme.typography.labelSmall, color = RfColors.PrimaryText, modifier = Modifier.width(40.dp))
            }

            if (state.pcapSummary != null || state.isAudioPlaying) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (!state.isAudioPlaying) {
                        Button(
                            onClick = onPlayPcapAudio,
                            colors = ButtonDefaults.buttonColors(containerColor = RfColors.SlateBlue),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("play_pcap_audio_button")
                        ) {
                            Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.action_play_pcap_audio))
                        }
                    } else {
                        Button(
                            onClick = onStopPcapAudio,
                            colors = ButtonDefaults.buttonColors(containerColor = RfColors.VoiceRed, contentColor = RfColors.CanvasBg),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("stop_pcap_audio_button")
                        ) {
                            Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.action_stop_audio))
                        }
                    }
                }
            }
            if (state.isAudioPlaying || state.audioFramesPlayed > 0L) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "AudioTrack: ${if (state.isAudioPlaying) "playing" else "idle"} • ${state.audioFramesPlayed} G.721 frames",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (state.isAudioPlaying) RfColors.SignalGreen else RfColors.MutedText
                )
            }
        }
    }
}

@Composable
private fun CallFollowingCard(
    state: DeDectiveUiState,
    onFollowCallChange: (Boolean) -> Unit
) {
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
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(Icons.Filled.SwapHoriz, contentDescription = null, tint = RfColors.Amber, modifier = Modifier.size(18.dp))
                    Text(stringResource(R.string.label_call_following), style = MaterialTheme.typography.titleSmall)
                }
                Switch(
                    checked = state.followCall,
                    onCheckedChange = onFollowCallChange,
                    colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Amber),
                    modifier = Modifier.testTag("follow_call_switch")
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(stringResource(R.string.label_call_following_hint), style = MaterialTheme.typography.bodySmall, color = RfColors.MutedText)
        }
    }
}

@Composable
private fun AuditHeaderRow(count: Int) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier.padding(top = 4.dp, start = 2.dp)
    ) {
        Icon(Icons.Filled.Security, contentDescription = null, tint = RfColors.Cyan, modifier = Modifier.size(16.dp))
        Text("Passive Audit Log ($count)", style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun PartSummaryCard(
    title: String,
    part: PartInfo?,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = accent)
            Spacer(modifier = Modifier.height(6.dp))
            HorizontalDivider(color = RfColors.GridLine)
            Spacer(modifier = Modifier.height(6.dp))

            if (part == null) {
                Text("Not detected", style = MaterialTheme.typography.labelSmall, color = RfColors.SubtleText)
            } else {
                StatLine("Part ID", if (part.partIdValid) part.partIdHex else "---")
                StatLine("Slot", part.slot.toString())
                StatLine("Qt sync", if (part.qtSynced) "YES" else "no", if (part.qtSynced) RfColors.SignalGreen else RfColors.WarnOrange)
                StatLine("MFN", part.formatMfn())
                StatLine("Sec", "${part.formatCaps()} (Lvl ${part.securityLevel})")
                if (part.lateEncryption) {
                    Spacer(modifier = Modifier.height(3.dp))
                    BadgeTag("[LATE-ENC]", RfColors.WarnOrange)
                }
                if (part.ivReuseCount > 0) {
                    Spacer(modifier = Modifier.height(3.dp))
                    BadgeTag("[IV-REUSE: ${part.ivReuseCount}]", RfColors.VoiceRed)
                }
                Spacer(modifier = Modifier.height(4.dp))
                StatLine("Voice", if (part.voicePresent) "YES" else "no", if (part.voicePresent) RfColors.SignalGreen else RfColors.MutedText)
                StatLine("Decoded", part.voiceFramesOk.toString())
                StatLine("Pkts OK", part.packetsOk.toString())
                StatLine("Bad CRC", part.packetsBadCrc.toString(), if (part.packetsBadCrc > 0) RfColors.VoiceRed else RfColors.MutedText)
                StatLine("XCRC fail", part.voiceXcrcFail.toString(), if (part.voiceXcrcFail > 0) RfColors.WarnOrange else RfColors.MutedText)
                StatLine("Skipped", part.voiceSkipped.toString())
            }
        }
    }
}

@Composable
private fun StatLine(
    label: String,
    value: String,
    valueColor: Color = RfColors.PrimaryText
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 1.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
        Text(value, style = MaterialTheme.typography.labelSmall, color = valueColor, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun BadgeTag(text: String, color: Color) {
    Surface(color = color.copy(alpha = 0.16f), shape = RoundedCornerShape(4.dp)) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun AuditEntryRow(entry: AuditLogEntry) {
    val color = when (entry.severity) {
        AuditSeverity.ALERT -> RfColors.VoiceRed
        AuditSeverity.WARN -> RfColors.WarnOrange
        AuditSeverity.INFO -> RfColors.Cyan
    }
    val timeText = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(entry.timestampMs))
    Surface(
        color = RfColors.CardBg,
        shape = RoundedCornerShape(6.dp),
        border = BorderStroke(1.dp, RfColors.GridLine),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(timeText, style = MaterialTheme.typography.labelSmall, color = RfColors.SubtleText)
            Text(entry.message, style = MaterialTheme.typography.labelSmall, color = color, modifier = Modifier.weight(1f))
        }
    }
}
