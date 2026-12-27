package io.reidns.client.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.AppSettings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.theme.SignalColors

@Composable
fun SettingsScreen(
    settings: AppSettings,
    nativeVersion: String,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onExportBackup: () -> String,
    onBack: () -> Unit
) {
    val ctx = LocalContext.current
    var socksText by remember(settings.socksPort) { mutableStateOf(settings.socksPort.toString()) }
    var httpText by remember(settings.httpPort) { mutableStateOf(settings.httpPort.toString()) }
    var dnsText by remember(settings.remoteDns) { mutableStateOf(settings.remoteDns) }
    var mtuText by remember(settings.tunMtu) { mutableStateOf(settings.tunMtu.toString()) }
    var pipeText by remember(settings.pipeline) { mutableStateOf(settings.pipeline.toString()) }
    var pollText by remember(settings.idlePollMs) { mutableStateOf(settings.idlePollMs.toString()) }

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
            Text("Settings", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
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

        // Tunnel Tuning
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel("TUNNEL ENGINE")
            Spacer(Modifier.height(8.dp))
            Text("Carrier Override", fontSize = 12.sp, color = SignalColors.TextSecondary)
            Spacer(Modifier.height(4.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf("", "auto", "txt", "svcb").forEach { c ->
                    val label = if (c.isEmpty()) "URI" else c.uppercase()
                    FilterChip(
                        selected = settings.carrierOverride == c,
                        onClick = { onUpdate { s -> s.copy(carrierOverride = c) } },
                        label = { Text(label, fontSize = 10.sp) }
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                ALL_CARRIERS.filterNot { it in listOf("txt", "svcb") }.forEach { c ->
                    FilterChip(
                        selected = settings.carrierOverride == c,
                        onClick = { onUpdate { s -> s.copy(carrierOverride = c) } },
                        label = { Text(c.uppercase(), fontSize = 10.sp) }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Text("Shaping Mode", fontSize = 12.sp, color = SignalColors.TextSecondary)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to "URI", "speed" to "SPEED", "stealth" to "STEALTH").forEach { (id, lbl) ->
                    FilterChip(
                        selected = settings.modeOverride == id,
                        onClick = { onUpdate { s -> s.copy(modeOverride = id) } },
                        label = { Text(lbl, fontSize = 10.sp) }
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = pipeText,
                    onValueChange = {
                        pipeText = it
                        it.toIntOrNull()?.takeIf { v -> v in 1..32 }?.let { v ->
                            onUpdate { s -> s.copy(pipeline = v) }
                        }
                    },
                    label = { Text("Pipeline") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = pollText,
                    onValueChange = {
                        pollText = it
                        it.toIntOrNull()?.takeIf { v -> v in 100..5000 }?.let { v ->
                            onUpdate { s -> s.copy(idlePollMs = v) }
                        }
                    },
                    label = { Text("Idle Poll ms") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(Modifier.height(8.dp))
            ToggleRow("Adaptive Reed-Solomon FEC", settings.enableFec) { v ->
                onUpdate { s -> s.copy(enableFec = v) }
            }
            ToggleRow("LZ4 Compression", settings.enableCompression) { v ->
                onUpdate { s -> s.copy(enableCompression = v) }
            }
            ToggleRow("TCP/53 Framing (fallback)", settings.tcpDns) { v ->
                onUpdate { s -> s.copy(tcpDns = v) }
            }
            ToggleRow("Auto-Reconnect", settings.autoReconnect) { v ->
                onUpdate { s -> s.copy(autoReconnect = v) }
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
            Spacer(Modifier.height(8.dp))
            ToggleRow("Reject QUIC (UDP/443 fast HTTPS)", settings.blockQuic) { v ->
                onUpdate { s -> s.copy(blockQuic = v) }
            }
            ToggleRow("IPv6 inside VPN (experimental)", settings.enableIpv6) { v ->
                onUpdate { s -> s.copy(enableIpv6 = v) }
            }
            ToggleRow("Resume on device boot", settings.startOnBoot) { v ->
                onUpdate { s -> s.copy(startOnBoot = v) }
            }
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onOpenSplitTunnel() }
                    .padding(vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("Split Tunneling (Per-App)", fontSize = 14.sp, color = SignalColors.TextPrimary)
                    Text(
                        "${settings.splitMode.label} · ${settings.splitApps.size} app(s)",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = SignalColors.TextSecondary
                    )
                }
                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = SignalColors.TextSecondary)
            }
        }

        // About & Backup
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            SectionLabel("ABOUT & BACKUP")
            Spacer(Modifier.height(6.dp))
            Text(
                "ReiDns Android  ·  Core v$nativeVersion  ·  Proto v1",
                color = SignalColors.TextSecondary,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace
            )
            Text(
                "Original Rust sans-IO engine + in-process smoltcp TUN",
                color = SignalColors.TextMuted,
                fontSize = 11.sp
            )
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { copyText(ctx, "ReiDns Backup JSON", onExportBackup()) },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = SignalColors.Mint)
                Spacer(Modifier.width(6.dp))
                Text("Copy Profiles Backup JSON", color = SignalColors.TextPrimary, fontSize = 12.sp)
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
                checkedThumbColor = SignalColors.Void,
                checkedTrackColor = SignalColors.Mint
            )
        )
    }
}
