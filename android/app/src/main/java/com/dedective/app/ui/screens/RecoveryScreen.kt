package com.dedective.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.dedective.app.core.NativeCryptoAttack
import com.dedective.app.ui.DeDectiveUiState
import com.dedective.app.ui.theme.RfColors

@Composable
fun RecoveryScreen(
    state: DeDectiveUiState,
    onSolveFromLive: () -> Unit,
    onClearLiveKs: () -> Unit,
    onLoadKsFile: () -> Unit,
    onSolveFromCapturePcap: () -> Unit,
    onUpdateRsPair: (String) -> Unit,
    onUpdateRsAuth: (String) -> Unit,
    onUpdateRandF: (String) -> Unit,
    onUpdateRes1: (String) -> Unit,
    onUpdatePinOrAc: (String) -> Unit,
    onUpdatePinStart: (String) -> Unit,
    onUpdatePinEnd: (String) -> Unit,
    onRunPinSweep: () -> Unit,
    onRunPrngSweep: () -> Unit,
    onRunComboSweep: () -> Unit,
    onAutoRecover: () -> Unit,
    onRunBenchmark: () -> Unit,
    onApplyRecoveredKey: () -> Unit,
    onCancelRecovery: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 0. One-Tap Auto Recover
        Button(
            onClick = onAutoRecover,
            enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
            colors = ButtonDefaults.buttonColors(containerColor = RfColors.SignalGreen),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Auto Recover (Try All & Apply Key)")
        }

        // 1. Native Engine Status & Benchmark
        Card(
            colors = CardDefaults.cardColors(containerColor = RfColors.PanelBg),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Native C/NEON + OpenMP Key Recovery",
                    style = MaterialTheme.typography.titleMedium,
                    color = RfColors.Cyan
                )
                Text(
                    text = if (NativeCryptoAttack.isLoaded) {
                        "Engine ready (libdedective_native.so loaded: JRC-2015 + NTW Bit-Slicing + DSAA)"
                    } else {
                        "Native library not loaded: ${NativeCryptoAttack.loadError ?: "unknown error"}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (NativeCryptoAttack.isLoaded) RfColors.PrimaryText else RfColors.Amber
                )
                if (state.recoveryBenchText.isNotBlank()) {
                    Text(
                        text = state.recoveryBenchText,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = RfColors.Amber
                    )
                }
                OutlinedButton(
                    onClick = onRunBenchmark,
                    enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Run Benchmark (2^22 DSC + 100k DSAA)")
                }
            }
        }

        // 2. DSC Keystream Solver
        Card(
            colors = CardDefaults.cardColors(containerColor = RfColors.PanelBg),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "DSC Keystream Solver (Default-Keys + JRC-2015 + Bit-Slicing)",
                    style = MaterialTheme.typography.titleMedium,
                    color = RfColors.PrimaryText
                )
                Text(
                    text = "Loads a ks.bin capture file or extracts B-field 0xFF silence samples directly from your recorded PCAP.",
                    style = MaterialTheme.typography.bodySmall,
                    color = RfColors.MutedText
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onSolveFromLive,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy && state.liveKsSamplesCount > 0L,
                        colors = ButtonDefaults.buttonColors(containerColor = RfColors.Amber),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Solve Live (${state.liveKsSamplesCount})")
                    }
                    OutlinedButton(
                        onClick = onClearLiveKs,
                        enabled = !state.recoveryBusy && state.liveKsSamplesCount > 0L
                    ) {
                        Text("Clear")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onLoadKsFile,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                        colors = ButtonDefaults.buttonColors(containerColor = RfColors.Cyan),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Load ks.bin & Solve")
                    }
                    OutlinedButton(
                        onClick = onSolveFromCapturePcap,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Solve from PCAP")
                    }
                }
            }
        }

        // 3. DSAA PIN & vendor_A_PRNG Sweeps
        Card(
            colors = CardDefaults.cardColors(containerColor = RfColors.PanelBg),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "DSAA PIN & PRNG Sweeps (A21 -> A11 -> A12)",
                    style = MaterialTheme.typography.titleMedium,
                    color = RfColors.PrimaryText
                )
                OutlinedTextField(
                    value = state.recoveryRsPairHex,
                    onValueChange = onUpdateRsPair,
                    label = { Text("RS_pairing (16 hex, for PIN Sweep)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = state.recoveryRsAuthHex,
                    onValueChange = onUpdateRsAuth,
                    label = { Text("RS_auth (16 hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = state.recoveryRandFHex,
                    onValueChange = onUpdateRandF,
                    label = { Text("RAND_F (16 hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = state.recoveryRes1Hex,
                        onValueChange = onUpdateRes1,
                        label = { Text("RES1 (8 hex)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = state.recoveryPinOrAc,
                        onValueChange = onUpdatePinOrAc,
                        label = { Text("PIN/AC (PRNG)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = state.recoveryPinStart,
                        onValueChange = onUpdatePinStart,
                        label = { Text("Combo PIN Start") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = state.recoveryPinEnd,
                        onValueChange = onUpdatePinEnd,
                        label = { Text("Combo PIN End") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onRunPinSweep,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("PIN Sweep")
                    }
                    Button(
                        onClick = onRunPrngSweep,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("PRNG Sweep")
                    }
                    Button(
                        onClick = onRunComboSweep,
                        enabled = NativeCryptoAttack.isLoaded && !state.recoveryBusy,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Combo")
                    }
                }
            }
        }

        // 4. Status & Recovered Key
        Card(
            colors = CardDefaults.cardColors(containerColor = RfColors.CardElevated),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Recovery Output",
                    style = MaterialTheme.typography.titleSmall,
                    color = RfColors.Cyan
                )
                if (state.recoveryBusy) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                Text(
                    text = state.recoveryStatus,
                    style = MaterialTheme.typography.bodySmall,
                    color = RfColors.PrimaryText
                )
                if (state.recoveryOutput.isNotBlank()) {
                    HorizontalDivider()
                    Text(
                        text = state.recoveryOutput,
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace,
                        color = RfColors.Amber
                    )
                }
                if (state.recoveredCkHex.length == 16) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Button(
                        onClick = onApplyRecoveredKey,
                        colors = ButtonDefaults.buttonColors(containerColor = RfColors.Cyan),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Apply CK (${state.recoveredCkHex}) to Live Decoder")
                    }
                }
                if (state.recoveryBusy) {
                    OutlinedButton(
                        onClick = onCancelRecovery,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Cancel Task")
                    }
                }
            }
        }
    }
}
