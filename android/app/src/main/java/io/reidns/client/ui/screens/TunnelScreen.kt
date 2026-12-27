package io.reidns.client.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.AppSettings
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.Telemetry
import io.reidns.client.model.TunnelMode
import io.reidns.client.model.formatBytes
import io.reidns.client.model.formatRate
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.DualSparkline
import io.reidns.client.ui.components.MetricCell
import io.reidns.client.ui.components.SegmentedModeSwitch
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.components.StatusDot
import io.reidns.client.ui.theme.SignalColors
import kotlinx.coroutines.delay

@Composable
fun TunnelScreen(
    profile: ServerProfile?,
    resolvers: List<String>,
    settings: AppSettings,
    telemetry: Telemetry,
    rxHistory: List<Long>,
    txHistory: List<Long>,
    onToggleConnect: () -> Unit,
    onModeChange: (TunnelMode) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenResolvers: () -> Unit
) {
    val ctx = LocalContext.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(telemetry.isConnected) {
        while (telemetry.isConnected) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }

    val accentColor by animateColorAsState(
        targetValue = when {
            telemetry.isConnected -> SignalColors.Mint
            telemetry.isBusy -> SignalColors.Amber
            telemetry.state == "error" -> SignalColors.Coral
            else -> SignalColors.TextMuted
        },
        label = "accent"
    )
    val stateLabel = when (telemetry.state) {
        "connected" -> "ONLINE"
        "probing" -> "PROBING"
        "handshaking" -> "HANDSHAKE"
        "reconnecting" -> "RECONNECT"
        "error" -> "ERROR"
        else -> "STANDBY"
    }

    val pulse = rememberInfiniteTransition(label = "pulse")
    val pulseScale by pulse.animateFloat(
        initialValue = 1f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse),
        label = "scale"
    )

    val uptime = if (telemetry.isConnected && telemetry.connectedSinceMs > 0L) {
        val sec = ((nowMs - telemetry.connectedSinceMs).coerceAtLeast(0L)) / 1000L
        String.format("%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
    } else "00:00:00"

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "ReiDns",
                    color = SignalColors.TextPrimary,
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.5).sp
                )
                SignalBadge(text = stateLabel, accent = accentColor)
            }
            IconButton(onClick = onOpenSettings) {
                Icon(Icons.Rounded.Settings, contentDescription = "Settings", tint = SignalColors.TextSecondary)
            }
        }

        // Active Profile Selector Pill
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { onOpenProfiles() },
            shape = RoundedCornerShape(14.dp),
            color = SignalColors.Card,
            border = BorderStroke(1.dp, SignalColors.Border)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile?.name ?: "No server profile",
                        color = SignalColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = profile?.domains?.joinToString(", ") ?: "Tap to import a reidns:// URI",
                        color = SignalColors.TextSecondary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (profile != null) {
                    SignalBadge(
                        text = (settings.carrierOverride.ifBlank { profile.carrier }).uppercase(),
                        accent = SignalColors.Ice
                    )
                }
            }
        }

        // Main Signal Power Card
        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = if (telemetry.isConnected) SignalColors.Mint.copy(alpha = 0.45f) else SignalColors.Border
        ) {
            SegmentedModeSwitch(
                options = listOf("vpn" to "VPN TUN", "proxy" to "LOCAL PROXY"),
                selectedId = settings.tunnelMode.id,
                onSelect = { id ->
                    val mode = if (id == "proxy") TunnelMode.PROXY else TunnelMode.VPN
                    onModeChange(mode)
                },
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(Modifier.height(22.dp))

            Box(
                modifier = Modifier.fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(144.dp)
                        .scale(if (telemetry.isBusy) pulseScale else 1f)
                        .clip(CircleShape)
                        .background(accentColor.copy(alpha = if (telemetry.isConnected) 0.14f else 0.08f))
                        .border(2.dp, accentColor.copy(alpha = 0.7f), CircleShape)
                        .clickable { onToggleConnect() },
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = "Connect toggle",
                            tint = if (telemetry.isConnected) SignalColors.Mint else SignalColors.TextPrimary,
                            modifier = Modifier.size(44.dp)
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (telemetry.isConnected || telemetry.isBusy) "DISCONNECT" else "CONNECT",
                            color = if (telemetry.isConnected) SignalColors.Mint else SignalColors.TextSecondary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.sp
                        )
                    }
                }
            }

            Spacer(Modifier.height(16.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusDot(color = accentColor, sizeDp = 7)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (telemetry.isConnected) {
                        "Uptime $uptime  ·  ${telemetry.activeResolver.ifBlank { resolvers.firstOrNull().orEmpty() }}"
                    } else if (telemetry.lastError.isNotBlank()) {
                        telemetry.lastError
                    } else {
                        "${resolvers.size} resolver(s) ready  ·  ${settings.tunnelMode.label} mode"
                    },
                    color = if (telemetry.lastError.isNotBlank() && !telemetry.isConnected) SignalColors.Coral else SignalColors.TextSecondary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        // Throughput Card with Dual Sparkline
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "DOWN ↓",
                        color = SignalColors.Mint,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = formatRate(telemetry.rxBps),
                        color = SignalColors.TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = formatBytes(telemetry.rxBytes),
                        color = SignalColors.TextMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text(
                        text = "UP ↑",
                        color = SignalColors.Amber,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = formatRate(telemetry.txBps),
                        color = SignalColors.TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = formatBytes(telemetry.txBytes),
                        color = SignalColors.TextMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            DualSparkline(rxSamples = rxHistory, txSamples = txHistory)
        }

        // Telemetry Bento Grid
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MetricCell(
                label = "RTT",
                value = if (telemetry.rttMs > 0) "${telemetry.rttMs} ms" else "—",
                accent = if (telemetry.rttMs in 1..180) SignalColors.Mint else SignalColors.TextPrimary,
                modifier = Modifier.weight(1f)
            )
            MetricCell(
                label = "Carrier",
                value = telemetry.activeCarrier.ifBlank { "—" },
                accent = SignalColors.Ice,
                modifier = Modifier.weight(1f)
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MetricCell(
                label = "Loss",
                value = String.format("%.1f%%", telemetry.lossPct),
                accent = if (telemetry.lossPct > 10.0) SignalColors.Amber else SignalColors.TextPrimary,
                modifier = Modifier.weight(1f)
            )
            MetricCell(
                label = "Streams",
                value = "${telemetry.activeStreams}/${telemetry.totalStreams}",
                modifier = Modifier.weight(1f)
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MetricCell(
                label = "Retransmits",
                value = telemetry.retransmits.toString(),
                modifier = Modifier.weight(1f)
            )
            MetricCell(
                label = "FEC Recov",
                value = telemetry.fecRecovered.toString(),
                accent = if (telemetry.fecRecovered > 0) SignalColors.Mint else SignalColors.TextPrimary,
                modifier = Modifier.weight(1f)
            )
        }

        // Local proxy endpoints when active or in Proxy mode
        if (settings.tunnelMode == TunnelMode.PROXY || telemetry.isConnected) {
            BentoCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "LOCAL ENDPOINTS",
                    color = SignalColors.TextMuted,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    letterSpacing = 0.6.sp
                )
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CopyEndpointPill(
                        label = "SOCKS5",
                        value = "127.0.0.1:${settings.socksPort}",
                        modifier = Modifier.weight(1f),
                        context = ctx
                    )
                    if (settings.httpPort > 0) {
                        CopyEndpointPill(
                            label = "HTTP",
                            value = "127.0.0.1:${settings.httpPort}",
                            modifier = Modifier.weight(1f),
                            context = ctx
                        )
                    }
                }
            }
        }

        // Quick Actions
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = onOpenResolvers,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Mint)
                Spacer(Modifier.width(6.dp))
                Text("Probe Pool", color = SignalColors.TextPrimary, fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = {
                    val uri = profile?.uri ?: return@OutlinedButton
                    copyText(ctx, "ReiDns URI", uri)
                },
                enabled = profile != null,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Ice)
                Spacer(Modifier.width(6.dp))
                Text("Copy URI", color = SignalColors.TextPrimary, fontSize = 12.sp)
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun CopyEndpointPill(
    label: String,
    value: String,
    modifier: Modifier,
    context: Context
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable { copyText(context, label, value) },
        shape = RoundedCornerShape(10.dp),
        color = SignalColors.Elevated,
        border = BorderStroke(1.dp, SignalColors.Border)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(label, color = SignalColors.TextMuted, fontSize = 9.sp, fontFamily = FontFamily.Monospace)
                Text(value, color = SignalColors.TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
            }
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = SignalColors.TextSecondary, modifier = Modifier.size(14.dp))
        }
    }
}

fun copyText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}
