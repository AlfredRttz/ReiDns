package io.reidns.client

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.sp
import io.reidns.client.model.TunnelMode
import io.reidns.client.ui.MainViewModel
import io.reidns.client.ui.components.UpdateDialog
import io.reidns.client.ui.screens.LogsScreen
import io.reidns.client.ui.screens.ProfilesScreen
import io.reidns.client.ui.screens.ResolversScreen
import io.reidns.client.ui.screens.SettingsScreen
import io.reidns.client.ui.screens.SplitTunnelScreen
import io.reidns.client.ui.screens.TunnelScreen
import io.reidns.client.ui.stringsFor
import io.reidns.client.ui.theme.ReiDnsTheme
import io.reidns.client.ui.theme.SignalColors

private enum class Tab(val icon: ImageVector) {
    TUNNEL(Icons.Rounded.Shield),
    PROFILES(Icons.Rounded.Dns),
    RESOLVERS(Icons.Rounded.Radar),
    LOGS(Icons.Rounded.Terminal)
}

private enum class SubPage { NONE, SETTINGS, SPLIT_TUNNEL }

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleDeepLink(intent)

        setContent {
            ReiDnsTheme {
                ReiDnsRoot(vm = vm, activity = this)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    private fun handleDeepLink(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "reidns") {
            vm.importUri(data.toString())
                .onSuccess { Toast.makeText(this, "Imported ${it.name}", Toast.LENGTH_SHORT).show() }
                .onFailure { Toast.makeText(this, it.message ?: "Invalid URI", Toast.LENGTH_LONG).show() }
        }
    }
}

@Composable
private fun ReiDnsRoot(vm: MainViewModel, activity: ComponentActivity) {
    var tab by remember { mutableStateOf(Tab.TUNNEL) }
    var subPage by remember { mutableStateOf(SubPage.NONE) }
    var splitBackTarget by remember { mutableStateOf(SubPage.NONE) }
    var showUpdateDialog by remember { mutableStateOf(false) }

    val profiles by vm.profiles.collectAsState()
    val subscriptions by vm.subscriptions.collectAsState()
    val refreshingSubIds by vm.refreshingSubIds.collectAsState()
    val activeProfileId by vm.activeProfileId.collectAsState()
    val activeResolvers by vm.activeResolvers.collectAsState()
    val candidateResolvers by vm.candidateResolvers.collectAsState()
    val candidateSourceName by vm.candidateSourceName.collectAsState()
    val selectedCarriers by vm.selectedProbeCarriers.collectAsState()
    val settings by vm.settings.collectAsState()
    val telemetry by vm.telemetry.collectAsState()
    val rxHistory by vm.rxHistory.collectAsState()
    val txHistory by vm.txHistory.collectAsState()
    val logs by vm.logs.collectAsState()
    val probeResults by vm.probeResults.collectAsState()
    val probeProgress by vm.probeProgress.collectAsState()
    val probing by vm.probing.collectAsState()
    val probeError by vm.probeError.collectAsState()
    val apps by vm.installedApps.collectAsState()
    val nativeVersion by vm.nativeVersion.collectAsState()
    val selfTest by vm.selfTest.collectAsState()
    val testingHealth by vm.testingHealth.collectAsState()
    val updateState by vm.updateState.collectAsState()

    val uiStrings = remember(settings.language) { stringsFor(settings.language) }
    val activeProfile = profiles.firstOrNull { it.id == activeProfileId } ?: profiles.firstOrNull()

    val notifLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            vm.startTunnel()
        } else {
            Toast.makeText(activity, "VPN permission denied", Toast.LENGTH_SHORT).show()
        }
    }

    val resolverFilePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            var name = "resolvers.txt"
            activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) name = c.getString(idx) ?: name
                }
            }
            val text = activity.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
            name to text
        }.onSuccess { (name, text) ->
            vm.importResolversFromFile(text, name, replaceExisting = true, autoScan = true)
                .onSuccess { cnt ->
                    Toast.makeText(activity, "Loaded $cnt IPs from $name — auto-scanning live pool", Toast.LENGTH_LONG).show()
                    tab = Tab.RESOLVERS
                }
                .onFailure {
                    Toast.makeText(activity, it.message ?: "Invalid file", Toast.LENGTH_LONG).show()
                }
        }.onFailure {
            Toast.makeText(activity, "Failed to read file: ${it.message}", Toast.LENGTH_LONG).show()
        }
    }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    fun toggleConnect() {
        if (telemetry.isConnected || telemetry.isBusy) {
            vm.stopTunnel()
            return
        }
        if (activeProfile == null) {
            Toast.makeText(activity, "Import a reidns:// profile first", Toast.LENGTH_SHORT).show()
            tab = Tab.PROFILES
            return
        }
        if (settings.tunnelMode == TunnelMode.VPN) {
            val prep = VpnService.prepare(activity)
            if (prep != null) {
                vpnLauncher.launch(prep)
                return
            }
        }
        vm.startTunnel()
    }

    fun tabLabel(t: Tab): String = when (t) {
        Tab.TUNNEL -> uiStrings.tabTunnel
        Tab.PROFILES -> uiStrings.tabProfiles
        Tab.RESOLVERS -> uiStrings.tabResolvers
        Tab.LOGS -> uiStrings.tabLogs
    }

    CompositionLocalProvider(
        LocalLayoutDirection provides if (uiStrings.isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        Scaffold(
            containerColor = SignalColors.Void,
            bottomBar = {
                if (subPage == SubPage.NONE) {
                    NavigationBar(containerColor = SignalColors.Card) {
                        Tab.entries.forEach { t ->
                            val lbl = tabLabel(t)
                            NavigationBarItem(
                                selected = tab == t,
                                onClick = { tab = t },
                                icon = { Icon(t.icon, contentDescription = lbl) },
                                label = { Text(lbl, fontSize = 11.sp) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = SignalColors.Coffee,
                                    selectedTextColor = SignalColors.Coffee,
                                    indicatorColor = SignalColors.CoffeeDim,
                                    unselectedIconColor = SignalColors.TextMuted,
                                    unselectedTextColor = SignalColors.TextMuted
                                )
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                when (subPage) {
                    SubPage.SETTINGS -> SettingsScreen(
                        settings = settings,
                        strings = uiStrings,
                        nativeVersion = nativeVersion,
                        certSha256 = vm.certSha256,
                        updateState = updateState,
                        onUpdate = vm::updateSettings,
                        onCheckForUpdates = { vm.checkForUpdates(manual = true) },
                        onOpenUpdateDialog = { showUpdateDialog = true },
                        onOpenSplitTunnel = {
                            splitBackTarget = SubPage.SETTINGS
                            subPage = SubPage.SPLIT_TUNNEL
                        },
                        onExportBackup = vm::exportBackup,
                        onImportBackup = vm::importBackup,
                        onBack = { subPage = SubPage.NONE }
                    )
                    SubPage.SPLIT_TUNNEL -> SplitTunnelScreen(
                        settings = settings,
                        apps = apps,
                        connected = telemetry.isConnected || telemetry.isBusy,
                        onLoadApps = vm::loadInstalledApps,
                        onUpdate = vm::updateSettings,
                        onApplyReconnect = vm::reconnectTunnel,
                        onBack = { subPage = splitBackTarget }
                    )
                    SubPage.NONE -> when (tab) {
                        Tab.TUNNEL -> TunnelScreen(
                            profile = activeProfile,
                            resolvers = activeResolvers,
                            candidateCount = candidateResolvers.size,
                            candidateSourceName = candidateSourceName,
                            settings = settings,
                            strings = uiStrings,
                            telemetry = telemetry,
                            rxHistory = rxHistory,
                            txHistory = txHistory,
                            selfTest = selfTest,
                            testingHealth = testingHealth,
                            updateState = updateState,
                            onToggleConnect = ::toggleConnect,
                            onReconnect = vm::reconnectTunnel,
                            onRunHealthCheck = vm::runSelfTest,
                            onModeChange = { mode -> vm.updateSettings { it.copy(tunnelMode = mode) } },
                            onPinResolver = vm::pinResolver,
                            onOpenUpdateDialog = { showUpdateDialog = true },
                            onDismissUpdateBanner = vm::dismissUpdateBanner,
                            onOpenSettings = { subPage = SubPage.SETTINGS },
                            onOpenSplitTunnel = {
                                splitBackTarget = SubPage.NONE
                                subPage = SubPage.SPLIT_TUNNEL
                            },
                            onOpenProfiles = { tab = Tab.PROFILES },
                            onOpenResolvers = { tab = Tab.RESOLVERS },
                            onImportResolversFile = { resolverFilePicker.launch(arrayOf("text/*", "*/*")) },
                            onOpenLogs = { tab = Tab.LOGS }
                        )
                        Tab.PROFILES -> ProfilesScreen(
                            profiles = profiles,
                            subscriptions = subscriptions,
                            refreshingSubIds = refreshingSubIds,
                            activeProfileId = activeProfile?.id,
                            candidateCount = candidateResolvers.size,
                            candidateSourceName = candidateSourceName,
                            strings = uiStrings,
                            onSelect = vm::selectProfile,
                            onImportUri = { uri, name -> vm.importUri(uri, name) },
                            onImportQrImage = { imgUri, cb -> vm.importQrImage(activity, imgUri, cb) },
                            onAddSubscription = vm::addAndFetchSubscription,
                            onRefreshSubscription = vm::refreshSubscription,
                            onDeleteSubscription = { id -> vm.deleteSubscription(id, removeProfiles = true) },
                            onImportResolversFile = { resolverFilePicker.launch(arrayOf("text/*", "*/*")) },
                            onDuplicate = vm::duplicateProfile,
                            onSaveManual = vm::saveProfileManual,
                            onDelete = vm::deleteProfile
                        )
                        Tab.RESOLVERS -> ResolversScreen(
                            settings = settings,
                            strings = uiStrings,
                            activeResolvers = activeResolvers,
                            candidateResolvers = candidateResolvers,
                            candidateSourceName = candidateSourceName,
                            selectedCarriers = selectedCarriers,
                            probeResults = probeResults,
                            probeProgress = probeProgress,
                            probing = probing,
                            probeError = probeError,
                            onToggleCarrier = vm::toggleProbeCarrier,
                            onToggleActiveResolver = vm::toggleActiveResolver,
                            onUseTopResolvers = vm::setActiveResolvers,
                            onApplyVerifiedAndConnect = { results ->
                                val n = vm.applyVerifiedAndConnect(results)
                                if (n > 0) tab = Tab.TUNNEL
                                n
                            },
                            onImportFile = { text, name, replace -> vm.importResolversFromFile(text, name, replace, true) },
                            onApplyPreset = vm::applyResolverPreset,
                            onAddCandidates = vm::addCandidateResolvers,
                            onRemoveCandidate = vm::removeCandidateResolver,
                            onResetCandidates = vm::resetCandidateResolvers,
                            onAutoDiscoverChange = { v -> vm.updateSettings { it.copy(autoDiscover = v) } },
                            onClearResults = vm::clearProbeResults,
                            onStartProbe = vm::runProbeScan,
                            onCancelProbe = vm::cancelProbe
                        )
                        Tab.LOGS -> LogsScreen(
                            logs = logs,
                            strings = uiStrings,
                            connected = telemetry.isConnected,
                            selfTest = selfTest,
                            testingHealth = testingHealth,
                            onRunHealthCheck = vm::runSelfTest,
                            onBuildDiagnostics = vm::buildDiagnosticsReport,
                            onClear = vm::clearLogs
                        )
                    }
                }
            }
        }

        if (showUpdateDialog && updateState.available != null) {
            UpdateDialog(
                state = updateState,
                onDismiss = { showUpdateDialog = false },
                onDownloadAndInstall = { cb ->
                    vm.downloadAndInstallUpdate(activity, cb)
                }
            )
        }
    }
}
