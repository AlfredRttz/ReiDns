package io.reidns.client.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.BuildConfig
import io.reidns.client.R
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.AppLanguage
import io.reidns.client.model.AppSettings
import io.reidns.client.model.TrafficProfileMode
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SegmentedModeSwitch
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.update.UpdateManager
import io.reidns.client.update.UpdateUiState

@Composable
fun SettingsScreen(
    settings: AppSettings,
    strings: UiStrings,
    nativeVersion: String,
    certSha256: String,
    updateState: UpdateUiState,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onCheckForUpdates: () -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onExportBackup: () -> String,
    onImportBackup: (String) -> Result<Int>,
    onBack: () -> Unit
) {
    val ctx = LocalContext.current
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
                Icon(Icons.Rounded.ArrowBack, contentDescription = "Back", tint = SignalColors.TextPrimary)
            }
            Text(strings.settings, fontSize = 22.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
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
                        SectionLabel("APP UPDATES")
                        Text(
                            text = when {
                                avail != null ->
                                    "${strings.updateAvailable}: v${avail.versionName} (${avail.tagName})"
                                updateState.checking -> "Checking GitHub releases…"
                                updateState.upToDate -> "${strings.upToDate} · v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})"
                                !errText.isNullOrBlank() -> errText
                                else -> "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) · Direct GitHub OTA"
                            },
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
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
                if (updateState.available != null) {
                    Button(
                        onClick = onOpenUpdateDialog,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = SignalColors.CoffeeDeep,
                            contentColor = SignalColors.TextPrimary
                        )
                    ) {
                        Text(strings.updateNow, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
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
                            Text(strings.checkUpdates, color = SignalColors.Coffee, fontSize = 11.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            ToggleRow("Auto-check for updates on launch", settings.autoCheckUpdates) { v ->
                onUpdate { s -> s.copy(autoCheckUpdates = v) }
            }
        }

        // Language Selector
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.languageLabel.uppercase())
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
                    SectionLabel("SPLIT TUNNELING (PER-APP)")
                    Spacer(Modifier.height(2.dp))
                    Text(
                        "${settings.splitMode.label} · ${settings.splitApps.size} app(s)",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = SignalColors.TextPrimary
                    )
                    Text(
                        "Choose Only Selected or Bypass Selected apps",
                        fontSize = 11.sp,
                        color = SignalColors.TextSecondary
                    )
                }
                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = SignalColors.Coffee)
            }
        }

        // Traffic Speed Profile & Tunnel Engine
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel(strings.trafficProfile.uppercase())
            Spacer(Modifier.height(8.dp))
            SegmentedModeSwitch(
                options = TrafficProfileMode.entries.map { it.id to it.label.uppercase() },
                selectedId = settings.trafficProfile.id,
                onSelect = { id ->
                    val prof = TrafficProfileMode.entries.firstOrNull { it.id == id } ?: TrafficProfileMode.TURBO
                    onUpdate { s -> s.copy(trafficProfile = prof) }
                },
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = settings.trafficProfile.subtitle,
                color = SignalColors.Coffee,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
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
                    Text("DNS Carrier Selection", fontSize = 12.sp, color = SignalColors.TextPrimary)
                    Text(
                        if (settings.carrierOverride.isBlank() || settings.carrierOverride == "auto")
                            "Automatic per resolver (recommended — managed by DNS engine)"
                        else
                            "Manual override: ${settings.carrierOverride.uppercase()}",
                        fontSize = 10.sp,
                        color = SignalColors.TextMuted
                    )
                }
                Text(if (showAdvancedCarrier) "Hide" else "Override", fontSize = 11.sp, color = SignalColors.Ice)
            }
            if (showAdvancedCarrier) {
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    (listOf("", "auto") + ALL_CARRIERS).forEach { c ->
                        val label = if (c.isEmpty()) "AUTO" else c.uppercase()
                        FilterChip(
                            selected = settings.carrierOverride == c,
                            onClick = { onUpdate { s -> s.copy(carrierOverride = c) } },
                            label = { Text(label, fontSize = 10.sp) }
                        )
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            ToggleRow("Iran-Safe Mode (Q101 + 512B + Stealth)", settings.iranSafe) { v ->
                onUpdate { s -> s.copy(iranSafe = v) }
            }
            ToggleRow("Adaptive Cauchy Reed-Solomon FEC", settings.enableFec) { v ->
                onUpdate { s -> s.copy(enableFec = v) }
            }
            ToggleRow("LZ4 Super-Pack Compression", settings.enableCompression) { v ->
                onUpdate { s -> s.copy(enableCompression = v) }
            }
            ToggleRow("TCP/53 Framing (fallback)", settings.tcpDns) { v ->
                onUpdate { s -> s.copy(tcpDns = v) }
            }
            ToggleRow("Auto-Reconnect", settings.autoReconnect) { v ->
                onUpdate { s -> s.copy(autoReconnect = v) }
            }
            ToggleRow("Auto-discover live resolvers from list", settings.autoDiscover) { v ->
                onUpdate { s -> s.copy(autoDiscover = v) }
            }
        }

        // Local Proxy Ports
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel("LOCAL PROXY PORTS")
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
                    label = { Text("SOCKS5") },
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
                    label = { Text("HTTP (0=off)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // VPN & Routing
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel("VPN & ROUTING")
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = dnsText,
                    onValueChange = {
                        dnsText = it
                        onUpdate { s -> s.copy(remoteDns = it) }
                    },
                    label = { Text("Tunnel DNS") },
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
                    label = { Text("MTU") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(0.8f)
                )
            }
            Spacer(Modifier.height(4.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53").forEach { d ->
                    FilterChip(
                        selected = settings.remoteDns == d,
                        onClick = { onUpdate { s -> s.copy(remoteDns = d) } },
                        label = { Text(d, fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            ToggleRow("Reject QUIC (UDP 443/80 fast TCP)", settings.blockQuic) { v ->
                onUpdate { s -> s.copy(blockQuic = v) }
            }
            ToggleRow("IPv6 inside VPN (experimental)", settings.enableIpv6) { v ->
                onUpdate { s -> s.copy(enableIpv6 = v) }
            }
            ToggleRow("Resume on device boot", settings.startOnBoot) { v ->
                onUpdate { s -> s.copy(startOnBoot = v) }
            }
        }

        // Brand, Creator Attribution, Cryptography & Backup Card
        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = SignalColors.Coffee.copy(alpha = 0.45f)
        ) {
            SectionLabel("ABOUT & CREATOR")
            Spacer(Modifier.height(10.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Image(
                    painter = painterResource(R.drawable.reidns_logo_mark),
                    contentDescription = "ReiDns Logo",
                    modifier = Modifier
                        .size(54.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color.Black)
                        .border(1.dp, SignalColors.Coffee.copy(alpha = 0.55f), RoundedCornerShape(14.dp))
                )
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "ReiDns",
                            color = SignalColors.TextPrimary,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Bold
                        )
                        SignalBadge("v${BuildConfig.VERSION_NAME}", SignalColors.Coffee)
                        SignalBadge("GPL-3.0", SignalColors.Ice)
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "Build #${BuildConfig.VERSION_CODE} · Rust Core v$nativeVersion",
                        color = SignalColors.TextSecondary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            // Dedicated Creator Attribution Pill
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable {
                        runCatching {
                            ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(UpdateManager.REPO_URL)))
                        }
                    },
                shape = RoundedCornerShape(12.dp),
                color = SignalColors.Elevated,
                border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.4f))
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            Icons.Rounded.Person,
                            contentDescription = null,
                            tint = SignalColors.Coffee,
                            modifier = Modifier.size(20.dp)
                        )
                        Column {
                            Text(
                                text = strings.creatorCredit,
                                color = SignalColors.TextPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "github.com/AlfredRttz/ReiDns",
                                color = SignalColors.Coffee,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    Icon(
                        Icons.Rounded.OpenInNew,
                        contentDescription = "Open GitHub",
                        tint = SignalColors.TextSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            // Cryptography Summary Row
            Row(
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(vertical = 4.dp)
            ) {
                Icon(
                    Icons.Rounded.EnhancedEncryption,
                    contentDescription = null,
                    tint = SignalColors.Ice,
                    modifier = Modifier.size(16.dp)
                )
                Column {
                    Text(
                        "CRYPTO SUITE V2",
                        color = SignalColors.TextMuted,
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        "Ed25519 full-transcript · X25519 · BLAKE3 65K-pkt forward-secret ratchet · RFC 8446 nonce salt · Optional 256-bit PQ-PSK · ChaCha20-Poly1305",
                        color = SignalColors.TextSecondary,
                        fontSize = 10.sp,
                        lineHeight = 14.sp
                    )
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { copyText(ctx, "APK Signing SHA-256", certSha256) }
                    .padding(vertical = 4.dp)
            ) {
                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(16.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("SIGNING CERT SHA-256 (tap to copy)", color = SignalColors.TextMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                    Text(
                        certSha256,
                        color = SignalColors.Coffee,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { copyText(ctx, "ReiDns Backup JSON", onExportBackup()) },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalColors.BorderBright),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Export JSON", color = SignalColors.TextPrimary, fontSize = 11.sp)
                }
                OutlinedButton(
                    onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                        if (clip.isBlank()) {
                            Toast.makeText(ctx, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                        } else {
                            onImportBackup(clip)
                                .onSuccess { Toast.makeText(ctx, "Restored backup ($it profiles)", Toast.LENGTH_SHORT).show() }
                                .onFailure { Toast.makeText(ctx, it.message ?: "Invalid backup", Toast.LENGTH_LONG).show() }
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalColors.BorderBright),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = SignalColors.Ice, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Import JSON", color = SignalColors.TextPrimary, fontSize = 11.sp)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        color = SignalColors.TextMuted,
        fontSize = 10.sp,
        fontFamily = FontFamily.Monospace,
        letterSpacing = 0.7.sp
    )
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onChange(!checked) }
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, fontSize = 13.sp, color = SignalColors.TextPrimary, modifier = Modifier.weight(1f))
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
