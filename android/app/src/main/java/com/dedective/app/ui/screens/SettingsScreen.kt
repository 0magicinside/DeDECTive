package com.dedective.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.dedective.app.R
import com.dedective.app.core.BFieldFormat
import com.dedective.app.core.CaptureMode
import com.dedective.app.core.DectBand
import com.dedective.app.core.IqSampleFormat
import com.dedective.app.core.SourceType
import com.dedective.app.ui.DeDectiveUiState
import com.dedective.app.ui.theme.RfColors

@Composable
fun SettingsScreen(
    state: DeDectiveUiState,
    onRefreshUsb: () -> Unit,
    onRequestUsbPermission: (String) -> Unit,
    onBandChange: (DectBand) -> Unit,
    onSourceChange: (SourceType) -> Unit,
    onRtlTcpHostChange: (String) -> Unit,
    onRtlTcpPortChange: (String) -> Unit,
    onRtlPpmChange: (Int) -> Unit,
    onAutoCalibratePpm: () -> Unit,
    onPlutoHostChange: (String) -> Unit,
    onPlutoPortChange: (String) -> Unit,
    onIqFormatChange: (IqSampleFormat) -> Unit,
    onLnaChange: (Int) -> Unit,
    onVgaChange: (Int) -> Unit,
    onAmpChange: (Boolean) -> Unit,
    onDcBlockChange: (Boolean) -> Unit,
    onWakeLockChange: (Boolean) -> Unit,
    onDscKeyHexChange: (String) -> Unit,
    onDscKeyDckChange: (Boolean) -> Unit,
    onApplyKey: () -> Unit,
    onClearKey: () -> Unit,
    onD80Change: (Boolean) -> Unit,
    onBFieldFormatChange: (BFieldFormat) -> Unit,
    onPcapFileNameChange: (String) -> Unit,
    onTogglePcap: () -> Unit,
    onSharePcap: () -> Unit,
    onSavePcapToDownloads: () -> Unit,
    onAuditFileNameChange: (String) -> Unit,
    onToggleAudit: () -> Unit,
    onShareAudit: () -> Unit,
    onSaveAuditToDownloads: () -> Unit,
    onWavFileNameChange: (String) -> Unit,
    onToggleWav: () -> Unit,
    onShareWav: () -> Unit,
    onSaveWavToDownloads: () -> Unit,
    onRefreshDebugLogs: () -> Unit,
    onCopyDebugLogs: () -> Unit,
    onShareDebugLogs: () -> Unit,
    onClearDebugLogs: () -> Unit,
    onReopenDisclaimer: () -> Unit,
    modifier: Modifier = Modifier
) {
    val locked = state.mode != CaptureMode.IDLE || state.isProcessingFile

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // USB OTG Hardware Detection Card
        item {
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
                            Icon(Icons.Filled.Usb, contentDescription = null, tint = RfColors.Cyan, modifier = Modifier.size(18.dp))
                            Text("USB OTG SDR Hardware", style = MaterialTheme.typography.titleSmall)
                        }
                        IconButton(
                            onClick = onRefreshUsb,
                            modifier = Modifier.testTag("refresh_usb_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Refresh,
                                contentDescription = stringResource(R.string.cd_refresh_usb),
                                tint = RfColors.Cyan
                            )
                        }
                    }

                    if (state.usbDiagnostics.isEmpty()) {
                        Text(
                            text = "No HackRF, RTL2832U / E4000, SDRplay, or PlutoSDR detected via USB OTG. Connect hardware or use Load IQ File / Open PCAP on the Scanner tab.",
                            style = MaterialTheme.typography.bodySmall,
                            color = RfColors.MutedText
                        )
                    } else {
                        state.usbDiagnostics.forEach { dev ->
                            Surface(
                                color = if (dev.hasPermission && dev.usbFdAvailable) {
                                    RfColors.SignalGreen.copy(alpha = 0.1f)
                                } else {
                                    RfColors.Amber.copy(alpha = 0.1f)
                                },
                                border = BorderStroke(
                                    1.dp,
                                    if (dev.hasPermission && dev.usbFdAvailable) {
                                        RfColors.SignalGreen.copy(alpha = 0.45f)
                                    } else {
                                        RfColors.Amber.copy(alpha = 0.45f)
                                    }
                                ),
                                shape = RoundedCornerShape(6.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp)
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(
                                        text = "${dev.productName} (${dev.manufacturerName})",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = if (dev.hasPermission) RfColors.SignalGreen else RfColors.Amber
                                    )
                                    Text(
                                        text = "${dev.sourceType.displayName} • VID:PID ${dev.vidPidHex} • IFs: ${dev.interfaces.size}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = RfColors.MutedText
                                    )
                                    dev.interfaces.forEach { iface ->
                                        val epSummary = iface.endpoints.joinToString(", ") {
                                            "${it.typeName} ${it.direction} ${it.addressHex} (${it.maxPacketSize}B)"
                                        }.ifEmpty { "no endpoints" }
                                        Text(
                                            text = "IF#${iface.interfaceId} cls=0x%02X: $epSummary".format(iface.interfaceClass),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = RfColors.SubtleText
                                        )
                                    }
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(
                                        text = dev.statusNote,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = RfColors.PrimaryText
                                    )
                                    if (!dev.hasPermission) {
                                        Spacer(modifier = Modifier.height(6.dp))
                                        OutlinedButton(
                                            onClick = { onRequestUsbPermission(dev.deviceName) },
                                            border = BorderStroke(1.dp, RfColors.Amber),
                                            modifier = Modifier.testTag("usb_permission_button")
                                        ) {
                                            Text(
                                                text = stringResource(R.string.action_request_usb_permission),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = RfColors.Amber
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Capture Settings Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
                border = BorderStroke(1.dp, RfColors.Border)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Filled.Tune, contentDescription = null, tint = RfColors.Cyan, modifier = Modifier.size(18.dp))
                        Text(stringResource(R.string.label_capture_settings), style = MaterialTheme.typography.titleSmall)
                    }
                    Spacer(modifier = Modifier.height(10.dp))

                    Text("Band", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        DectBand.entries.forEach { band ->
                            FilterChip(
                                selected = state.activeBand == band,
                                enabled = !locked,
                                onClick = { onBandChange(band) },
                                label = { Text(band.displayName, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = RfColors.SlateBlue,
                                    selectedLabelColor = RfColors.PrimaryText
                                ),
                                modifier = Modifier.testTag("band_chip_${band.shortName.lowercase()}")
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text("SDR Backend", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        SourceType.entries.forEach { src ->
                            FilterChip(
                                selected = state.selectedSource == src,
                                enabled = !locked,
                                onClick = { onSourceChange(src) },
                                label = { Text(src.displayName, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                    selectedLabelColor = RfColors.Cyan
                                )
                            )
                        }
                    }

                    if (state.selectedSource == SourceType.RTL_SDR ||
                        (state.selectedSource == SourceType.AUTO && state.connectedSdrs.any { it.sourceType == SourceType.RTL_SDR })) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "RTL2832U / E4000 (Integrated USB-OTG driver or rtl_tcp fallback)",
                            style = MaterialTheme.typography.labelSmall,
                            color = RfColors.MutedText
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = state.rtlTcpHost,
                                onValueChange = onRtlTcpHostChange,
                                enabled = !locked,
                                label = { Text("rtl_tcp Host", style = MaterialTheme.typography.labelSmall) },
                                singleLine = true,
                                modifier = Modifier.weight(2f)
                            )
                            OutlinedTextField(
                                value = state.rtlTcpPort,
                                onValueChange = onRtlTcpPortChange,
                                enabled = !locked,
                                label = { Text("Port", style = MaterialTheme.typography.labelSmall) },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Frequency Correction (PPM)", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                            Text("${state.rtlPpm} ppm", style = MaterialTheme.typography.labelSmall, color = RfColors.Cyan)
                        }
                        Slider(
                            value = state.rtlPpm.toFloat(),
                            onValueChange = { onRtlPpmChange(it.toInt()) },
                            valueRange = -120f..120f,
                            steps = 239,
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedButton(
                            onClick = onAutoCalibratePpm,
                            enabled = !state.ppmCalibrating,
                            border = BorderStroke(1.dp, RfColors.Cyan.copy(alpha = 0.7f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = if (state.ppmCalibrating) "Calibrating PPM..." else "Auto-Calibrate PPM (on tuned channel)",
                                style = MaterialTheme.typography.labelSmall,
                                color = RfColors.Cyan
                            )
                        }
                        if (state.ppmCalibrationStatus.isNotBlank()) {
                            Text(
                                text = state.ppmCalibrationStatus,
                                style = MaterialTheme.typography.labelSmall,
                                color = RfColors.Amber
                            )
                        }
                    }

                    if (state.selectedSource == SourceType.PLUTO) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "PlutoSDR via libiio network daemon (iiod, default 192.168.2.1:30431)",
                            style = MaterialTheme.typography.labelSmall,
                            color = RfColors.MutedText
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = state.plutoHost,
                                onValueChange = onPlutoHostChange,
                                enabled = !locked,
                                label = { Text("PlutoSDR Host", style = MaterialTheme.typography.labelSmall) },
                                singleLine = true,
                                modifier = Modifier.weight(2f)
                            )
                            OutlinedTextField(
                                value = state.plutoPort,
                                onValueChange = onPlutoPortChange,
                                enabled = !locked,
                                label = { Text("Port", style = MaterialTheme.typography.labelSmall) },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Text("Offline IQ File Format", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        IqSampleFormat.entries.forEach { fmt ->
                            FilterChip(
                                selected = state.iqFormat == fmt,
                                onClick = { onIqFormatChange(fmt) },
                                label = { Text(fmt.name, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                    selectedLabelColor = RfColors.Cyan
                                )
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    GainSliderRow(
                        label = "LNA gain",
                        value = state.lnaGain,
                        max = 40,
                        enabled = true,
                        onChange = onLnaChange
                    )
                    GainSliderRow(
                        label = "VGA gain",
                        value = state.vgaGain,
                        max = 62,
                        enabled = true,
                        onChange = onVgaChange
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("RF amp", style = MaterialTheme.typography.bodyMedium)
                        Switch(
                            checked = state.ampEnabled,
                            enabled = true,
                            onCheckedChange = onAmpChange,
                            colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Cyan)
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("DC correction (IIR notch)", style = MaterialTheme.typography.bodyMedium)
                        Switch(
                            checked = state.dcBlockEnabled,
                            onCheckedChange = onDcBlockChange,
                            colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Cyan),
                            modifier = Modifier.testTag("dc_correction_switch")
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Background WakeLock", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Prevent Android Doze RF drops while scanning",
                                style = MaterialTheme.typography.labelSmall,
                                color = RfColors.MutedText
                            )
                        }
                        Switch(
                            checked = state.wakeLockEnabled,
                            onCheckedChange = onWakeLockChange,
                            colors = SwitchDefaults.colors(checkedThumbColor = RfColors.SignalGreen)
                        )
                    }
                }
            }
        }

        // Authorized Lab Cipher Key Card (User-supplied key only — no cracking)
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
                border = BorderStroke(1.dp, RfColors.Border)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Filled.Key, contentDescription = null, tint = RfColors.Amber, modifier = Modifier.size(18.dp))
                        Text(stringResource(R.string.label_cipher_key), style = MaterialTheme.typography.titleSmall)
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.label_cipher_key_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = RfColors.MutedText
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = state.dscKeyHex,
                        onValueChange = onDscKeyHexChange,
                        singleLine = true,
                        placeholder = { Text("16 (DSC) or 32 (DSC2) hex chars", style = MaterialTheme.typography.labelSmall) },
                        textStyle = MaterialTheme.typography.labelMedium.copy(color = RfColors.PrimaryText),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = RfColors.Cyan,
                            unfocusedBorderColor = RfColors.Border
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("dsc_key_input")
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = state.dscKeyIsDck,
                            onCheckedChange = onDscKeyDckChange,
                            colors = CheckboxDefaults.colors(checkedColor = RfColors.Cyan)
                        )
                        Text("DCK (reverse 64-bit bytes)", style = MaterialTheme.typography.bodySmall)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onApplyKey,
                            colors = ButtonDefaults.buttonColors(containerColor = RfColors.SlateBlue),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("apply_key_button")
                        ) {
                            Text(stringResource(R.string.action_apply_key))
                        }
                        OutlinedButton(
                            onClick = onClearKey,
                            border = BorderStroke(1.dp, RfColors.Border),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("clear_key_button")
                        ) {
                            Text(stringResource(R.string.action_clear_key))
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = state.dscKeyStatus,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (state.dscKeyBytesLen > 0) RfColors.SignalGreen else RfColors.MutedText
                    )
                }
            }
        }

        // DECT Options & Passive Audit Export Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
                border = BorderStroke(1.dp, RfColors.Border)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(stringResource(R.string.label_dect_options), style = MaterialTheme.typography.titleSmall)
                    Spacer(modifier = Modifier.height(8.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("D80 Double-Slot (G.722)", style = MaterialTheme.typography.bodyMedium)
                        Switch(
                            checked = state.d80Enabled,
                            onCheckedChange = onD80Change,
                            colors = SwitchDefaults.colors(checkedThumbColor = RfColors.Cyan)
                        )
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                    Text("B-Field Format", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        BFieldFormat.entries.forEach { fmt ->
                            FilterChip(
                                selected = state.bfieldFormat == fmt,
                                onClick = { onBFieldFormatChange(fmt) },
                                label = { Text(fmt.displayName, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = RfColors.PrimaryContainer,
                                    selectedLabelColor = RfColors.Cyan
                                )
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    HorizontalDivider(color = RfColors.GridLine)
                    Spacer(modifier = Modifier.height(10.dp))

                    // PCAP Export
                    Text("Wireshark PCAP Export (DLT_EN10MB / 0x2323)", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedTextField(
                            value = state.pcapFileName,
                            onValueChange = onPcapFileNameChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.labelSmall.copy(color = RfColors.PrimaryText),
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = onTogglePcap,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (state.pcapActive) RfColors.VoiceRed else RfColors.SlateBlue
                            ),
                            modifier = Modifier.testTag("toggle_pcap_button")
                        ) {
                            Text(if (state.pcapActive) "Stop" else "REC", style = MaterialTheme.typography.labelSmall)
                        }
                        IconButton(onClick = onSavePcapToDownloads) {
                            Icon(
                                imageVector = Icons.Filled.Download,
                                contentDescription = "Save PCAP to Downloads",
                                tint = RfColors.SignalGreen
                            )
                        }
                        IconButton(onClick = onSharePcap) {
                            Icon(
                                imageVector = Icons.Filled.Share,
                                contentDescription = stringResource(R.string.cd_export_share),
                                tint = RfColors.Cyan
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Audit Log Export
                    Text("Passive Security Audit Log", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedTextField(
                            value = state.auditLogFileName,
                            onValueChange = onAuditFileNameChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.labelSmall.copy(color = RfColors.PrimaryText),
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = onToggleAudit,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (state.auditLogActive) RfColors.VoiceRed else RfColors.SlateBlue
                            ),
                            modifier = Modifier.testTag("toggle_audit_button")
                        ) {
                            Text(if (state.auditLogActive) "Stop" else "REC", style = MaterialTheme.typography.labelSmall)
                        }
                        IconButton(onClick = onSaveAuditToDownloads) {
                            Icon(
                                imageVector = Icons.Filled.Download,
                                contentDescription = "Save Audit Log to Downloads",
                                tint = RfColors.SignalGreen
                            )
                        }
                        IconButton(onClick = onShareAudit) {
                            Icon(
                                imageVector = Icons.Filled.Share,
                                contentDescription = stringResource(R.string.cd_export_share),
                                tint = RfColors.Cyan
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // WAV Audio Export
                    Text("Voice Audio Recording (8 kHz 16-bit WAV)", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedTextField(
                            value = state.wavFileName,
                            onValueChange = onWavFileNameChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.labelSmall.copy(color = RfColors.PrimaryText),
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = onToggleWav,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (state.wavActive) RfColors.VoiceRed else RfColors.SlateBlue
                            ),
                            modifier = Modifier.testTag("toggle_wav_button")
                        ) {
                            Text(if (state.wavActive) "Stop" else "REC", style = MaterialTheme.typography.labelSmall)
                        }
                        IconButton(onClick = onSaveWavToDownloads) {
                            Icon(
                                imageVector = Icons.Filled.Download,
                                contentDescription = "Save WAV to Downloads",
                                tint = RfColors.SignalGreen
                            )
                        }
                        IconButton(onClick = onShareWav) {
                            Icon(
                                imageVector = Icons.Filled.Share,
                                contentDescription = stringResource(R.string.cd_export_share),
                                tint = RfColors.Cyan
                            )
                        }
                    }
                }
            }
        }

        // In-App Debug Logs & Crash Report Card (zero-permission own-PID logcat)
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = RfColors.CardBg),
                border = BorderStroke(
                    1.dp,
                    if (state.lastCrashText.isNotBlank()) RfColors.VoiceRed.copy(alpha = 0.6f) else RfColors.Border
                )
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Debug Logs & Crash Report", style = MaterialTheme.typography.titleSmall, color = RfColors.Cyan)
                        if (state.lastCrashText.isNotBlank()) {
                            Text("CRASH SAVED", style = MaterialTheme.typography.labelSmall, color = RfColors.VoiceRed)
                        }
                    }
                    Text(
                        text = "Reads this app's own logcat & last uncaught crash directly on-device (no PC, Root, or Shizuku needed).",
                        style = MaterialTheme.typography.labelSmall,
                        color = RfColors.MutedText
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Button(
                            onClick = onRefreshDebugLogs,
                            colors = ButtonDefaults.buttonColors(containerColor = RfColors.SlateBlue),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Refresh", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = onCopyDebugLogs,
                            enabled = state.debugLogText.isNotBlank() || state.lastCrashText.isNotBlank(),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Copy", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = onShareDebugLogs,
                            enabled = state.debugLogText.isNotBlank() || state.lastCrashText.isNotBlank(),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Share", style = MaterialTheme.typography.labelSmall)
                        }
                        TextButton(
                            onClick = onClearDebugLogs,
                            enabled = state.debugLogText.isNotBlank() || state.lastCrashText.isNotBlank()
                        ) {
                            Text("Clear", style = MaterialTheme.typography.labelSmall, color = RfColors.MutedText)
                        }
                    }

                    if (state.lastCrashText.isNotBlank()) {
                        Surface(
                            color = RfColors.VoiceRed.copy(alpha = 0.1f),
                            border = BorderStroke(1.dp, RfColors.VoiceRed.copy(alpha = 0.45f)),
                            shape = RoundedCornerShape(6.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = state.lastCrashText.take(2000),
                                style = MaterialTheme.typography.labelSmall,
                                color = RfColors.VoiceRed,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                    }

                    if (state.debugLogText.isNotBlank()) {
                        Surface(
                            color = RfColors.CanvasBg,
                            border = BorderStroke(1.dp, RfColors.GridLine),
                            shape = RoundedCornerShape(6.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = state.debugLogText.takeLast(3500),
                                style = MaterialTheme.typography.labelSmall,
                                color = RfColors.PrimaryText,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                    }
                }
            }
        }

        // Legal Disclaimer footer action
        item {
            TextButton(
                onClick = onReopenDisclaimer,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("reopen_disclaimer_button")
            ) {
                Icon(Icons.Filled.Info, contentDescription = stringResource(R.string.cd_dect_disclaimer), modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("View Legal Disclaimer & Authorized Use Notice")
            }
        }
    }
}

@Composable
private fun GainSliderRow(
    label: String,
    value: Int,
    max: Int,
    enabled: Boolean,
    onChange: (Int) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = RfColors.MutedText,
            modifier = Modifier.width(66.dp)
        )
        Slider(
            value = value.toFloat(),
            enabled = enabled,
            onValueChange = { onChange(it.toInt()) },
            valueRange = 0f..max.toFloat(),
            colors = SliderDefaults.colors(
                thumbColor = RfColors.Cyan,
                activeTrackColor = RfColors.SlateBlue
            ),
            modifier = Modifier.weight(1f)
        )
        Text(
            text = "$value dB",
            style = MaterialTheme.typography.labelSmall,
            color = RfColors.PrimaryText,
            modifier = Modifier.width(44.dp)
        )
    }
}
