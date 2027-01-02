package com.dedective.app

import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Radio
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.GraphicEq
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Radio
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.dedective.app.core.AppLogCollector
import com.dedective.app.core.UsbSdrDetector
import com.dedective.app.ui.AppTab
import com.dedective.app.ui.DeDectiveViewModel
import com.dedective.app.ui.components.LegalDisclaimerDialog
import com.dedective.app.ui.screens.ChannelScreen
import com.dedective.app.ui.screens.RecoveryScreen
import com.dedective.app.ui.screens.ScannerScreen
import com.dedective.app.ui.screens.SettingsScreen
import com.dedective.app.ui.theme.DeDectiveTheme
import com.dedective.app.ui.theme.RfColors
import java.io.File

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppLogCollector.installCrashHandler(applicationContext)
        enableEdgeToEdge()
        setContent {
            DeDectiveTheme {
                DeDectiveApp(
                    onDeclineDisclaimer = { finish() }
                )
            }
        }
    }
}

private data class NavItem(
    val tab: AppTab,
    val labelRes: Int?,
    val labelText: String?,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val tag: String
)

private val navItems = listOf(
    NavItem(AppTab.SCANNER, R.string.tab_scanner, null, Icons.Filled.GraphicEq, Icons.Outlined.GraphicEq, "nav_scanner"),
    NavItem(AppTab.CHANNEL, R.string.tab_channel, null, Icons.Filled.Radio, Icons.Outlined.Radio, "nav_channel"),
    NavItem(AppTab.RECOVERY, null, "Recovery", Icons.Filled.Key, Icons.Outlined.Key, "nav_recovery"),
    NavItem(AppTab.SETTINGS, R.string.tab_settings, null, Icons.Filled.Settings, Icons.Outlined.Settings, "nav_settings")
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeDectiveApp(
    onDeclineDisclaimer: () -> Unit,
    viewModel: DeDectiveViewModel = viewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current

    val iqPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.loadIqFile(uri)
        }
    }

    val pcapPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.loadPcapFile(uri)
        }
    }

    val ksPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.runDscSolveFromKsUri(uri)
        }
    }

    DisposableEffect(context) {
        fun extractUsbDevice(intent: Intent?): UsbDevice? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent?.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent?.getParcelableExtra(UsbManager.EXTRA_DEVICE)
            }

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                val device = extractUsbDevice(intent)
                when (intent?.action) {
                    UsbSdrDetector.ACTION_USB_PERMISSION -> {
                        val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                        viewModel.onUsbPermissionResult(device?.productName ?: device?.deviceName, granted)
                    }
                    UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                        if (device != null && UsbSdrDetector.isSupportedSdr(device.vendorId, device.productId)) {
                            viewModel.onUsbDeviceAttached(device.deviceName)
                        }
                    }
                    UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                        if (device != null && UsbSdrDetector.isSupportedSdr(device.vendorId, device.productId)) {
                            viewModel.onUsbDeviceDetached(device.productName ?: device.deviceName)
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(UsbSdrDetector.ACTION_USB_PERMISSION)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_EXPORTED)

        val activity = context as? ComponentActivity
        activity?.intent?.let { initialIntent ->
            if (initialIntent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
                val dev = extractUsbDevice(initialIntent)
                if (dev == null || UsbSdrDetector.isSupportedSdr(dev.vendorId, dev.productId)) {
                    viewModel.onUsbDeviceAttached(dev?.deviceName)
                }
                initialIntent.action = Intent.ACTION_MAIN
            }
        }
        val newIntentListener = androidx.core.util.Consumer<Intent> { intent ->
            if (intent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
                val dev = extractUsbDevice(intent)
                if (dev == null || UsbSdrDetector.isSupportedSdr(dev.vendorId, dev.productId)) {
                    viewModel.onUsbDeviceAttached(dev?.deviceName)
                }
            }
        }
        activity?.addOnNewIntentListener(newIntentListener)

        onDispose {
            activity?.removeOnNewIntentListener(newIntentListener)
            runCatching { context.unregisterReceiver(receiver) }
        }
    }

    fun shareFile(file: File?, mimeType: String) {
        if (file == null || !file.exists()) {
            Toast.makeText(context, "No exported file yet. Tap REC first.", Toast.LENGTH_SHORT).show()
            return
        }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Share ${file.name}"))
    }

    fun saveToDownloads(fileName: String, mimeType: String) {
        val saved = viewModel.saveExportToDownloads(fileName, mimeType)
        if (saved != null) {
            Toast.makeText(context, "Saved to $saved", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(context, "No exported file yet. Tap REC first.", Toast.LENGTH_SHORT).show()
        }
    }

    // Back gesture from secondary tabs returns to Scanner
    BackHandler(enabled = state.currentTab != AppTab.SCANNER) {
        viewModel.selectTab(AppTab.SCANNER)
    }

    if (state.showDisclaimerDialog) {
        LegalDisclaimerDialog(
            onAccept = viewModel::acceptDisclaimer,
            onDecline = {
                if (state.disclaimerAccepted) {
                    viewModel.acceptDisclaimer()
                } else {
                    onDeclineDisclaimer()
                }
            }
        )
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(RfColors.CanvasBg)
    ) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = RfColors.CanvasBg,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = RfColors.PanelBg,
                        titleContentColor = RfColors.PrimaryText
                    ),
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Filled.GraphicEq,
                                contentDescription = stringResource(R.string.cd_app_icon),
                                tint = RfColors.Cyan,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.app_name),
                                style = MaterialTheme.typography.titleLarge
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Surface(
                                color = RfColors.CardElevated,
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = state.activeBand.shortName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = RfColors.Amber,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                )
            },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(containerColor = RfColors.PanelBg) {
                        navItems.forEach { item ->
                            val selected = state.currentTab == item.tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(item.tab) },
                                icon = {
                                    val lbl = item.labelText ?: stringResource(item.labelRes!!)
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = lbl
                                    )
                                },
                                label = { Text(item.labelText ?: stringResource(item.labelRes!!)) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = RfColors.Cyan,
                                    selectedTextColor = RfColors.Cyan,
                                    indicatorColor = RfColors.PrimaryContainer,
                                    unselectedIconColor = RfColors.MutedText,
                                    unselectedTextColor = RfColors.MutedText
                                ),
                                modifier = Modifier.testTag(item.tag)
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(containerColor = RfColors.PanelBg) {
                        navItems.forEach { item ->
                            val selected = state.currentTab == item.tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(item.tab) },
                                icon = {
                                    val lbl = item.labelText ?: stringResource(item.labelRes!!)
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = lbl
                                    )
                                },
                                label = { Text(item.labelText ?: stringResource(item.labelRes!!)) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = RfColors.Cyan,
                                    selectedTextColor = RfColors.Cyan,
                                    indicatorColor = RfColors.PrimaryContainer,
                                    unselectedIconColor = RfColors.MutedText,
                                    unselectedTextColor = RfColors.MutedText
                                ),
                                modifier = Modifier.testTag(item.tag)
                            )
                        }
                    }
                }

                val contentModifier = Modifier
                    .fillMaxSize()
                    .widthIn(max = 1280.dp)

                when (state.currentTab) {
                    AppTab.SCANNER -> ScannerScreen(
                        state = state,
                        onStartScan = viewModel::startWidebandScan,
                        onStopCapture = viewModel::stopCapture,
                        onLoadIqFile = { iqPickerLauncher.launch(arrayOf("*/*")) },
                        onLoadPcapFile = { pcapPickerLauncher.launch(arrayOf("*/*")) },
                        onTuneChannel = viewModel::tuneChannel,
                        onFftRangeChange = viewModel::setFftRange,
                        onWaterfallRangeChange = viewModel::setWaterfallRange,
                        modifier = contentModifier
                    )

                    AppTab.CHANNEL -> ChannelScreen(
                        state = state,
                        onBackToScan = viewModel::backToScan,
                        onLoadPcapFile = { pcapPickerLauncher.launch(arrayOf("*/*")) },
                        onClearPcap = viewModel::clearPcapInspector,
                        onAudioEnabledChange = viewModel::setAudioEnabled,
                        onAudioMutedChange = viewModel::setAudioMuted,
                        onAudioVolumeChange = viewModel::setAudioVolume,
                        onVoiceFilterChange = viewModel::setVoiceFilterEnabled,
                        onSelectSlotPair = viewModel::selectSlotPair,
                        onAutoCalibratePpm = viewModel::autoCalibrateRtlPpm,
                        onPlayPcapAudio = viewModel::playPcapAudio,
                        onStopPcapAudio = viewModel::stopPcapAudio,
                        onFollowCallChange = viewModel::setFollowCall,
                        onClearFrames = viewModel::clearDecodedFrames,
                        onCopyFrameSummary = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("DECT Frames", viewModel.formatFramesSummary()))
                            Toast.makeText(context, "Frame summary copied", Toast.LENGTH_SHORT).show()
                        },
                        onToggleFindingVerified = viewModel::toggleFindingVerified,
                        onCopyFindingsJson = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("DeDECTive Findings JSON", viewModel.exportFindingsJson()))
                            Toast.makeText(context, "Findings JSON copied", Toast.LENGTH_SHORT).show()
                        },
                        onCopyFindingsMarkdown = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("DeDECTive Findings Markdown", viewModel.exportFindingsMarkdown()))
                            Toast.makeText(context, "Findings Markdown copied", Toast.LENGTH_SHORT).show()
                        },
                        modifier = contentModifier
                    )

                    AppTab.RECOVERY -> RecoveryScreen(
                        state = state,
                        onSolveFromLive = viewModel::runDscSolveFromLive,
                        onClearLiveKs = viewModel::clearLiveKsBuffer,
                        onLoadKsFile = { ksPickerLauncher.launch(arrayOf("*/*")) },
                        onSolveFromCapturePcap = viewModel::runDscSolveFromCapturePcap,
                        onUpdateRsPair = viewModel::updateRecoveryRsPair,
                        onUpdateRsAuth = viewModel::updateRecoveryRsAuth,
                        onUpdateRandF = viewModel::updateRecoveryRandF,
                        onUpdateRes1 = viewModel::updateRecoveryRes1,
                        onUpdatePinOrAc = viewModel::updateRecoveryPinOrAc,
                        onUpdatePinStart = viewModel::updateRecoveryPinStart,
                        onUpdatePinEnd = viewModel::updateRecoveryPinEnd,
                        onRunPinSweep = viewModel::runPinSweep,
                        onRunPrngSweep = viewModel::runPrngSweep,
                        onRunComboSweep = viewModel::runComboSweep,
                        onAutoRecover = viewModel::runAutoRecover,
                        onRunBenchmark = viewModel::runCryptoBenchmark,
                        onApplyRecoveredKey = viewModel::applyRecoveredKey,
                        onCancelRecovery = viewModel::cancelRecoveryTask,
                        modifier = contentModifier
                    )

                    AppTab.SETTINGS -> SettingsScreen(
                        state = state,
                        onRefreshUsb = viewModel::refreshUsbDevices,
                        onRequestUsbPermission = viewModel::requestUsbPermission,
                        onBandChange = viewModel::setBand,
                        onSourceChange = viewModel::setSourceType,
                        onRtlTcpHostChange = viewModel::setRtlTcpHost,
                        onRtlTcpPortChange = viewModel::setRtlTcpPort,
                        onRtlPpmChange = viewModel::setRtlPpm,
                        onAutoCalibratePpm = viewModel::autoCalibrateRtlPpm,
                        onPlutoHostChange = viewModel::setPlutoHost,
                        onPlutoPortChange = viewModel::setPlutoPort,
                        onIqFormatChange = viewModel::setIqFormat,
                        onLnaChange = viewModel::setLnaGain,
                        onVgaChange = viewModel::setVgaGain,
                        onAmpChange = viewModel::setAmpEnabled,
                        onDcBlockChange = viewModel::setDcBlockEnabled,
                        onWakeLockChange = viewModel::setWakeLockEnabled,
                        onDscKeyHexChange = viewModel::updateDscKeyHex,
                        onDscKeyDckChange = viewModel::updateDscKeyIsDck,
                        onApplyKey = viewModel::applyCipherKey,
                        onClearKey = viewModel::clearCipherKey,
                        onD80Change = viewModel::setD80Enabled,
                        onBFieldFormatChange = viewModel::setBFieldFormat,
                        onPcapFileNameChange = viewModel::updatePcapFileName,
                        onTogglePcap = viewModel::togglePcapCapture,
                        onSharePcap = {
                            shareFile(viewModel.getExportFile(state.pcapFileName), "application/vnd.tcpdump.pcap")
                        },
                        onSavePcapToDownloads = {
                            saveToDownloads(state.pcapFileName, "application/vnd.tcpdump.pcap")
                        },
                        onAuditFileNameChange = viewModel::updateAuditFileName,
                        onToggleAudit = viewModel::toggleAuditLog,
                        onShareAudit = {
                            shareFile(viewModel.getExportFile(state.auditLogFileName), "text/plain")
                        },
                        onSaveAuditToDownloads = {
                            saveToDownloads(state.auditLogFileName, "text/plain")
                        },
                        onWavFileNameChange = viewModel::updateWavFileName,
                        onToggleWav = viewModel::toggleWavRecording,
                        onShareWav = {
                            shareFile(viewModel.getExportFile(state.wavFileName), "audio/wav")
                        },
                        onSaveWavToDownloads = {
                            saveToDownloads(state.wavFileName, "audio/wav")
                        },
                        onRefreshDebugLogs = viewModel::refreshDebugLogs,
                        onCopyDebugLogs = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("DeDECTive Debug Log", viewModel.buildDebugLogClipboardText()))
                            Toast.makeText(context, "Debug log copied", Toast.LENGTH_SHORT).show()
                        },
                        onShareDebugLogs = {
                            shareFile(viewModel.exportDebugReportFile(), "text/plain")
                        },
                        onClearDebugLogs = viewModel::clearDebugLogs,
                        onReopenDisclaimer = viewModel::reopenDisclaimer,
                        modifier = contentModifier
                    )
                }
            }
        }
    }
}
