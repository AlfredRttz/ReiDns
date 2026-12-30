package io.reidns.client.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.BuildConfig
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.AppLanguage
import io.reidns.client.model.AppSettings
import io.reidns.client.model.TrafficProfileMode
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SegmentedModeSwitch
import io.reidns.client.ui.theme.LocalIsRtl
import io.reidns.client.ui.theme.LocalUiFont
import io.reidns.client.ui.theme.LocalUiMonoFont
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.ui.theme.mirrorInRtl
import io.reidns.client.update.UpdateManager
import io.reidns.client.update.UpdateUiState

@Composable
fun SettingsScreen(
    settings: AppSettings,
    strings: UiStrings,
    updateState: UpdateUiState,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onCheckForUpdates: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onBack: () -> Unit
) {
    val ctx = LocalContext.current
    val isRtl = LocalIsRtl.current
    val uiFont = LocalUiFont.current
    val uiMono = LocalUiMonoFont.current

    var socksText by remember(settings.socksPort) { mutableStateOf(settings.socksPort.toString()) }
    var httpText by remember(settings.httpPort) { mutableStateOf(settings.httpPort.toString()) }
    var dnsText by remember(settings.remoteDns) { mutableStateOf(settings.remoteDns) }
    var mtuText by remember(settings.tunMtu) { mutableStateOf(settings.tunMtu.toString()) }
    var showAdvancedCarrier by remember { mutableStateOf(settings.carrierOverride.isNotBlank() && settings.carrierOverride != "auto") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(
                    Icons.Rounded.ArrowBack,
                    contentDescription = strings.back,
                    tint = SignalColors.TextPrimary,
                    modifier = Modifier.mirrorInRtl(isRtl)
                )
            }
            Text(
                strings.settings,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = uiFont,
                color = SignalColors.TextPrimary
            )
        }

        // Direct In-App Update Card
        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = if (updateState.available != null) {
                SignalColors.Amber.copy(alpha = 0.65f)
            } else {
                SignalColors.Border
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        Icons.Rounded.SystemUpdate,
                        contentDescription = null,
                        tint = if (updateState.available != null) SignalColors.Amber else SignalColors.Coffee,
                        modifier = Modifier.size(20.dp)
                    )
                    val avail = updateState.available
                    val errText = updateState.error
                    Column {
                        SectionLabel(strings.appUpdatesSection)
                        Text(
                            text = when {
                                avail != null ->
                                    "${strings.updateAvailable}: v${avail.versionName} (${avail.tagName})"
                                updateState.checking -> strings.checkingUpdates
                                updateState.upToDate -> "${strings.upToDate} · v${BuildConfig.VERSION_NAME}"
                                !errText.isNullOrBlank() -> errText
                                else -> "v${BuildConfig.VERSION_NAME} · ${strings.directGithubOta}"
                            },
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = uiFont,
                            color = when {
                                avail != null -> SignalColors.Amber
                                !errText.isNullOrBlank() -> SignalColors.Coral
                                else -> SignalColors.TextPrimary
                            },
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                if (updateState.available != null) {
                    Button(
                        onClick = onOpenUpdateDialog,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = SignalColors.CoffeeDeep,
                            contentColor = SignalColors.TextPrimary
                        )
                    ) {
                        Text(strings.updateNow, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
                    }
                } else {
                    OutlinedButton(
                        enabled = !updateState.checking,
                        onClick = onCheckForUpdates,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
                    ) {
                        if (updateState.checking) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(14.dp),
                                strokeWidth = 2.dp,
                                color = SignalColors.Coffee
                            )
                        } else {
                            Text(strings.checkUpdates, color = SignalColors.Coffee, fontSize = 11.sp, fontFamily = uiFont)
                        }
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            ToggleRow(strings.autoCheckUpdates, settings.autoCheckUpdates) { v ->
                onUpdate { s -> s.copy(autoCheckUpdates = v) }
            }
        }

        // Language Selector
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.languageLabel)
            Spacer(Modifier.height(8.dp))
            SegmentedModeSwitch(
                options = listOf(AppLanguage.EN.id to AppLanguage.EN.label, AppLanguage.FA.id to AppLanguage.FA.label),
                selectedId = settings.language.id,
                onSelect = { id ->
                    val lang = if (id == "fa") AppLanguage.FA else AppLanguage.EN
                    onUpdate { s -> s.copy(language = lang) }
                },
                modifier = Modifier.fillMaxWidth()
            )
        }

        // Split Tunneling quick card
        BentoCard(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onOpenSplitTunnel() },
            borderColor = SignalColors.Coffee.copy(alpha = 0.45f)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    SectionLabel(strings.splitTunnelSection)
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = if (isRtl) {
                            "${strings.splitModeLabel(settings.splitMode)} · ${settings.splitApps.size} برنامه"
                        } else {
                            "${strings.splitModeLabel(settings.splitMode)} · ${settings.splitApps.size} app(s)"
                        },
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = uiFont,
                        color = SignalColors.TextPrimary
                    )
                    Text(
                        strings.splitTunnelDesc,
                        fontSize = 11.sp,
                        fontFamily = uiFont,
                        color = SignalColors.TextSecondary
                    )
                }
                Icon(
                    Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = SignalColors.Coffee,
                    modifier = Modifier.mirrorInRtl(isRtl)
                )
            }
        }

        // Traffic Speed Profile & Tunnel Engine
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.trafficProfileSection)
            Spacer(Modifier.height(8.dp))
            SegmentedModeSwitch(
                options = TrafficProfileMode.entries.map { it.id to strings.trafficProfileLabel(it) },
                selectedId = settings.trafficProfile.id,
                onSelect = { id ->
                    val prof = TrafficProfileMode.entries.firstOrNull { it.id == id } ?: TrafficProfileMode.TURBO
                    onUpdate { s -> s.copy(trafficProfile = prof) }
                },
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = strings.trafficProfileSubtitle(settings.trafficProfile),
                color = SignalColors.Coffee,
                fontSize = 11.sp,
                fontFamily = uiMono
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showAdvancedCarrier = !showAdvancedCarrier }
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(strings.dnsCarrierSelection, fontSize = 12.sp, fontFamily = uiFont, color = SignalColors.TextPrimary)
                    Text(
                        if (settings.carrierOverride.isBlank() || settings.carrierOverride == "auto")
                            strings.carrierAutoDesc
                        else
                            "${strings.carrierOverrideDesc}: ${settings.carrierOverride.uppercase()}",
                        fontSize = 10.sp,
                        fontFamily = uiFont,
                        color = SignalColors.TextMuted
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    if (showAdvancedCarrier) strings.hide else strings.overrideLabel,
                    fontSize = 11.sp,
                    fontFamily = uiFont,
                    color = SignalColors.Ice
                )
            }
            if (showAdvancedCarrier) {
                Spacer(Modifier.height(4.dp))
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        (listOf("", "auto") + ALL_CARRIERS).forEach { c ->
                            val label = if (c.isEmpty()) "AUTO" else c.uppercase()
                            FilterChip(
                                selected = settings.carrierOverride == c,
                                onClick = { onUpdate { s -> s.copy(carrierOverride = c) } },
                                label = { Text(label, fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            ToggleRow(strings.iranSafeToggle, settings.iranSafe) { v ->
                onUpdate { s -> s.copy(iranSafe = v) }
            }
            ToggleRow(strings.fecToggle, settings.enableFec) { v ->
                onUpdate { s -> s.copy(enableFec = v) }
            }
            ToggleRow(strings.lz4Toggle, settings.enableCompression) { v ->
                onUpdate { s -> s.copy(enableCompression = v) }
            }
            ToggleRow(strings.tcpDnsToggle, settings.tcpDns) { v ->
                onUpdate { s -> s.copy(tcpDns = v) }
            }
            ToggleRow(strings.autoReconnectToggle, settings.autoReconnect) { v ->
                onUpdate { s -> s.copy(autoReconnect = v) }
            }
            ToggleRow(strings.autoDiscoverToggle, settings.autoDiscover) { v ->
                onUpdate { s -> s.copy(autoDiscover = v) }
            }
        }

        // Local Proxy Ports
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.localProxyPortsSection)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = socksText,
                    onValueChange = {
                        socksText = it
                        it.toIntOrNull()?.takeIf { p -> p in 1024..65535 }?.let { port ->
                            onUpdate { s -> s.copy(socksPort = port) }
                        }
                    },
                    label = { Text(strings.socks5Label, fontFamily = uiFont) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = httpText,
                    onValueChange = {
                        httpText = it
                        it.toIntOrNull()?.takeIf { p -> p in 0..65535 }?.let { port ->
                            onUpdate { s -> s.copy(httpPort = port) }
                        }
                    },
                    label = { Text(strings.httpOffLabel, fontFamily = uiFont) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // VPN & Routing
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.vpnRoutingSection)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = dnsText,
                    onValueChange = {
                        dnsText = it
                        onUpdate { s -> s.copy(remoteDns = it) }
                    },
                    label = { Text(strings.tunnelDnsLabel, fontFamily = uiFont) },
                    singleLine = true,
                    modifier = Modifier.weight(1.4f)
                )
                OutlinedTextField(
                    value = mtuText,
                    onValueChange = {
                        mtuText = it
                        it.toIntOrNull()?.takeIf { v -> v in 1200..1500 }?.let { v ->
                            onUpdate { s -> s.copy(tunMtu = v) }
                        }
                    },
                    label = { Text(strings.mtuLabel, fontFamily = uiFont) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(0.8f)
                )
            }
            Spacer(Modifier.height(4.dp))
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53").forEach { d ->
                        FilterChip(
                            selected = settings.remoteDns == d,
                            onClick = { onUpdate { s -> s.copy(remoteDns = d) } },
                            label = { Text(d, fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
                        )
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            ToggleRow(strings.rejectQuicToggle, settings.blockQuic) { v ->
                onUpdate { s -> s.copy(blockQuic = v) }
            }
            ToggleRow(strings.ipv6Toggle, settings.enableIpv6) { v ->
                onUpdate { s -> s.copy(enableIpv6 = v) }
            }
            ToggleRow(strings.resumeOnBootToggle, settings.startOnBoot) { v ->
                onUpdate { s -> s.copy(startOnBoot = v) }
            }
        }

        // Minimal Creator Card with "GitHub developer" button
        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = SignalColors.Coffee.copy(alpha = 0.45f)
        ) {
            SectionLabel(strings.creatorSection)
            Spacer(Modifier.height(8.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    Icons.Rounded.Person,
                    contentDescription = null,
                    tint = SignalColors.Coffee,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = strings.creatorName,
                    color = SignalColors.TextPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = uiFont
                )
            }
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = {
                    runCatching {
                        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(UpdateManager.REPO_URL)))
                    }
                },
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = SignalColors.CoffeeDeep,
                    contentColor = SignalColors.TextPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = strings.githubDeveloperBtn,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = uiFont
                )
                Spacer(Modifier.width(8.dp))
                Icon(
                    Icons.Rounded.OpenInNew,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
            }
        }

        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun SectionLabel(text: String) {
    val isRtl = LocalIsRtl.current
    val mono = LocalUiMonoFont.current
    Text(
        text = text,
        color = SignalColors.TextMuted,
        fontSize = if (isRtl) 11.sp else 10.sp,
        fontWeight = if (isRtl) FontWeight.SemiBold else FontWeight.Medium,
        fontFamily = mono,
        letterSpacing = if (isRtl) 0.sp else 0.7.sp
    )
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    val uiFont = LocalUiFont.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onChange(!checked) }
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            label,
            fontSize = 13.sp,
            fontFamily = uiFont,
            color = SignalColors.TextPrimary,
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp)
        )
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = SignalColors.TextPrimary,
                checkedTrackColor = SignalColors.CoffeeDeep
            )
        )
    }
}
