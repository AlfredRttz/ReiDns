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
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.material.icons.rounded.CallSplit
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.HealthAndSafety
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.R
import io.reidns.client.model.AppSettings
import io.reidns.client.model.SelfTestReport
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.SplitMode
import io.reidns.client.model.Telemetry
import io.reidns.client.model.TunnelMode
import io.reidns.client.model.formatBytes
import io.reidns.client.model.formatDuration
import io.reidns.client.model.formatRate
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.DualSparkline
import io.reidns.client.ui.components.MetricCell
import io.reidns.client.ui.components.SegmentedModeSwitch
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.components.StatusDot
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.update.UpdateUiState
import kotlinx.coroutines.delay

@Composable
fun TunnelScreen(
    profile: ServerProfile?,
    resolvers: List<String>,
    candidateCount: Int,
    candidateSourceName: String,
    settings: AppSettings,
    strings: UiStrings,
    telemetry: Telemetry,
    rxHistory: List<Long>,
    txHistory: List<Long>,
    selfTest: SelfTestReport?,
    testingHealth: Boolean,
    updateState: UpdateUiState,
    onToggleConnect: () -> Unit,
    onReconnect: () -> Unit,
    onRunHealthCheck: () -> Unit,
    onModeChange: (TunnelMode) -> Unit,
    onPinResolver: (String) -> Unit,
    onOpenUpdateDialog: () -> Unit,
    onDismissUpdateBanner: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenResolvers: () -> Unit,
    onImportResolversFile: () -> Unit,
    onOpenLogs: () -> Unit
) {
    val ctx = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(telemetry.isConnected) {
        while (telemetry.isConnected) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }

    val accentColor by animateColorAsState(
        targetValue = when {
            telemetry.isConnected -> SignalColors.Coffee
            telemetry.isBusy -> SignalColors.Amber
            telemetry.state == "error" -> SignalColors.Coral
            else -> SignalColors.TextMuted
        },
        label = "accent"
    )
    val stateLabel = when (telemetry.state) {
        "connected" -> if (telemetry.transferVerified) strings.online else strings.verifying
        "probing" -> if (telemetry.connectStage == "scanning") strings.scanning else strings.probing
        "handshaking" -> strings.handshaking
        "reconnecting" -> strings.reconnecting
        "error" -> strings.error
        else -> strings.standby
    }

    val pulse = rememberInfiniteTransition(label = "pulse")
    val pulseScale by pulse.animateFloat(
        initialValue = 1f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(tween(1000), RepeatMode.Reverse),
        label = "scale"
    )
    val ringAlpha by pulse.animateFloat(
        initialValue = 0.25f,
        targetValue = 0.7f,
        animationSpec = infiniteRepeatable(tween(1400), RepeatMode.Reverse),
        label = "ring"
    )

    val uptime = if (telemetry.isConnected && telemetry.connectedSinceMs > 0L) {
        formatDuration(((nowMs - telemetry.connectedSinceMs).coerceAtLeast(0L)) / 1000L)
    } else "00:00:00"

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Branded Header Bar with ReiDns Logo
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Image(
                    painter = painterResource(R.drawable.reidns_logo_mark),
                    contentDescription = "ReiDns",
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(Color.Black)
                        .border(1.dp, SignalColors.Coffee.copy(alpha = 0.55f), RoundedCornerShape(9.dp))
                )
                Text(
                    text = "ReiDns",
                    color = SignalColors.TextPrimary,
                    fontSize = 23.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.5).sp
                )
                SignalBadge(text = stateLabel, accent = accentColor)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (telemetry.isConnected || telemetry.isBusy) {
                    IconButton(onClick = onReconnect) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Reconnect", tint = SignalColors.TextSecondary)
                    }
                }
                IconButton(onClick = onOpenSettings) {
                    Icon(Icons.Rounded.Settings, contentDescription = "Settings", tint = SignalColors.TextSecondary)
                }
            }
        }

        // Direct In-App Update Available Banner
        val availUpdate = updateState.available
        if (availUpdate != null && availUpdate.tagName != updateState.dismissedTag) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = SignalColors.AmberDim,
                border = BorderStroke(1.dp, SignalColors.Amber.copy(alpha = 0.65f))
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
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            Icons.Rounded.SystemUpdate,
                            contentDescription = null,
                            tint = SignalColors.Amber,
                            modifier = Modifier.size(20.dp)
                        )
                        Column {
                            Text(
                                text = "${strings.updateAvailable} · v${availUpdate.versionName}",
                                color = SignalColors.TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "${availUpdate.tagName} · Direct signed APK update",
                                color = SignalColors.Amber,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Button(
                            onClick = onOpenUpdateDialog,
                            shape = RoundedCornerShape(9.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = SignalColors.CoffeeDeep,
                                contentColor = SignalColors.TextPrimary
                            )
                        ) {
                            Text(strings.updateNow, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        }
                        IconButton(
                            onClick = onDismissUpdateBanner,
                            modifier = Modifier.size(28.dp)
                        ) {
                            Icon(
                                Icons.Rounded.Close,
                                contentDescription = "Dismiss",
                                tint = SignalColors.TextSecondary,
                                modifier = Modifier.size(15.dp)
                            )
                        }
                    }
                }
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
                        text = profile?.domains?.joinToString(", ") ?: "Tap to import a reidns:// URI or QR",
                        color = SignalColors.TextSecondary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (profile != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        if (profile.hasPsk) {
                            SignalBadge(text = "PQ-PSK", accent = SignalColors.Amber)
                        }
                        SignalBadge(text = settings.trafficProfile.label.uppercase(), accent = SignalColors.Coffee)
                        SignalBadge(
                            text = if (settings.carrierOverride.isBlank() || settings.carrierOverride == "auto") "AUTO" else settings.carrierOverride.uppercase(),
                            accent = SignalColors.Ice
                        )
                    }
                }
            }
        }

        // Error Banner when disconnected with error
        if (telemetry.lastError.isNotBlank() && !telemetry.isConnected) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                color = SignalColors.CoralDim,
                border = BorderStroke(1.dp, SignalColors.Coral.copy(alpha = 0.5f))
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = SignalColors.Coral, modifier = Modifier.size(18.dp))
                        Text(
                            text = telemetry.lastError,
                            color = SignalColors.TextPrimary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    TextButton(onClick = onOpenLogs) {
                        Icon(Icons.Rounded.Terminal, contentDescription = null, tint = SignalColors.Coral, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Logs", color = SignalColors.Coral, fontSize = 11.sp)
                    }
                }
            }
        }

        // Main Signal Power Card
        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = if (telemetry.isConnected) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border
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
                        .size(164.dp)
                        .scale(if (telemetry.isBusy) pulseScale else 1f)
                        .clip(CircleShape)
                        .background(accentColor.copy(alpha = if (telemetry.isConnected) 0.06f else 0.03f))
                        .border(
                            1.dp,
                            accentColor.copy(alpha = if (telemetry.isConnected || telemetry.isBusy) ringAlpha else 0.2f),
                            CircleShape
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Box(
                        modifier = Modifier
                            .size(134.dp)
                            .clip(CircleShape)
                            .background(accentColor.copy(alpha = if (telemetry.isConnected) 0.16f else 0.08f))
                            .border(2.dp, accentColor.copy(alpha = 0.8f), CircleShape)
                            .clickable {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                onToggleConnect()
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = "Connect toggle",
                                tint = if (telemetry.isConnected) SignalColors.Coffee else SignalColors.TextPrimary,
                                modifier = Modifier.size(42.dp)
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = when {
                                    telemetry.isConnected -> strings.disconnect
                                    telemetry.isBusy -> strings.stop
                                    else -> strings.connect
                                },
                                color = if (telemetry.isConnected) SignalColors.Coffee else SignalColors.TextSecondary,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                letterSpacing = 1.sp
                            )
                        }
                    }
                }
            }

            // Live Step-by-Step Connection Readiness Progress Bar
            if (telemetry.isBusy || (telemetry.isConnected && !telemetry.transferVerified)) {
                Spacer(Modifier.height(14.dp))
                val frac = (telemetry.connectProgress / 100f).coerceIn(0.05f, 1f)
                LinearProgressIndicator(
                    progress = { frac },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(5.dp)
                        .clip(RoundedCornerShape(3.dp)),
                    color = accentColor,
                    trackColor = SignalColors.Elevated
                )
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = telemetry.connectStage.uppercase(),
                        color = accentColor,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "${telemetry.connectProgress}%",
                        color = SignalColors.TextSecondary,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusDot(color = accentColor, sizeDp = 7)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (telemetry.isConnected) {
                        val pingPart = if (telemetry.serverPingMs > 0) " · ${telemetry.serverPingMs}ms" else ""
                        "$uptime$pingPart · ${telemetry.activeResolver.ifBlank { resolvers.firstOrNull().orEmpty() }}"
                    } else if (telemetry.isBusy) {
                        "${stateLabel} · $candidateCount candidate(s)…"
                    } else {
                        "$candidateCount IPs ($candidateSourceName) · Multi-AIMD"
                    },
                    color = SignalColors.TextSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (telemetry.isConnected) {
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (telemetry.cryptoSuite.isNotBlank()) {
                        val cLabel = when (telemetry.cryptoSuite) {
                            "v2-pq-psk" -> "V2·PQ-PSK"
                            "v2-ratchet" -> "V2·RATCHET"
                            else -> "V1"
                        }
                        val epSuffix = if (telemetry.rekeyEpochs > 0) " E${telemetry.rekeyEpochs}" else ""
                        SignalBadge("$cLabel$epSuffix", if (telemetry.cryptoSuite == "v2-pq-psk") SignalColors.Amber else SignalColors.Coffee)
                    }
                    if (telemetry.activeCarrier.isNotBlank()) {
                        SignalBadge(telemetry.activeCarrier.uppercase(), SignalColors.Ice)
                    }
                    SignalBadge("Q${telemetry.qnameCap}/${telemetry.effectiveMaxDown}B", SignalColors.Coffee)
                    if (telemetry.extWindow) {
                        SignalBadge("EXT-256", SignalColors.Coffee)
                    }
                    if (telemetry.transport.equals("TCP", ignoreCase = true)) {
                        SignalBadge("TCP/53", SignalColors.Amber)
                    }
                    if (settings.iranSafe) {
                        SignalBadge("IRAN-SAFE", SignalColors.Amber)
                    }
                    if (telemetry.standbyResolvers > 0) {
                        SignalBadge("+${telemetry.standbyResolvers} BAK", SignalColors.TextMuted)
                    }
                    if (telemetry.timeoutStreak > 0) {
                        SignalBadge("STRIKE ${telemetry.timeoutStreak}/4", SignalColors.Coral)
                    }
                }
            }
        }

        // Live Resolver Pool Card
        if (telemetry.isConnected && telemetry.poolEntries.isNotEmpty()) {
            val orderedPool = remember(telemetry.poolEntries) {
                telemetry.poolEntries.sortedWith(
                    compareBy({ !it.locked }, { !it.verified }, { if (it.rttMs > 0) it.rttMs else Int.MAX_VALUE })
                )
            }
            BentoCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(15.dp))
                        Text(
                            text = "LIVE POOL",
                            color = SignalColors.TextMuted,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            letterSpacing = 0.7.sp
                        )
                    }
                    Text(
                        text = "${orderedPool.size} node(s) · Multi-AIMD parallel",
                        color = SignalColors.TextMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Spacer(Modifier.height(8.dp))
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    orderedPool.forEach { entry ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            color = if (entry.locked) SignalColors.Coffee.copy(alpha = 0.12f) else SignalColors.Elevated,
                            border = BorderStroke(
                                1.dp,
                                if (entry.locked) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border
                            )
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = entry.addr,
                                            color = SignalColors.TextPrimary,
                                            fontSize = 12.sp,
                                            fontWeight = if (entry.locked) FontWeight.Bold else FontWeight.Medium,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (entry.verified && !entry.locked) {
                                            SignalBadge("LIVE", SignalColors.Ice)
                                        }
                                    }
                                    val pacerTxt = if (entry.pacerMs > 0) " · pacer ${entry.pacerMs}ms" else ""
                                    val failTxt = if (entry.failures > 0) " · fail ${entry.failures}" else ""
                                    Text(
                                        text = "${entry.carrier.uppercase()} · ${if (entry.rttMs > 0) "${entry.rttMs}ms" else "—"} · Q${entry.qnameCap}/${entry.maxDown}B · ${String.format("%.0f%%", entry.lossPct)}$pacerTxt$failTxt",
                                        color = SignalColors.TextSecondary,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                if (entry.locked) {
                                    SignalBadge("PRIMARY", SignalColors.Coffee)
                                } else {
                                    OutlinedButton(
                                        onClick = {
                                            onPinResolver(entry.addr)
                                            Toast.makeText(ctx, "Prioritizing ${entry.addr}", Toast.LENGTH_SHORT).show()
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
                                    ) {
                                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(13.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Prefer", color = SignalColors.Coffee, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Live Health Check Card
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.HealthAndSafety, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(18.dp))
                    Text(
                        text = "TUNNEL HEALTH",
                        color = SignalColors.TextMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        letterSpacing = 0.7.sp
                    )
                }
                OutlinedButton(
                    onClick = onRunHealthCheck,
                    enabled = telemetry.isConnected && !testingHealth,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, if (telemetry.isConnected) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border)
                ) {
                    if (testingHealth) {
                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SignalColors.Coffee)
                        Spacer(Modifier.width(6.dp))
                        Text("Testing…", color = SignalColors.Coffee, fontSize = 11.sp)
                    } else {
                        Text("Run Check", color = if (telemetry.isConnected) SignalColors.Coffee else SignalColors.TextMuted, fontSize = 11.sp)
                    }
                }
            }
            if (selfTest != null) {
                Spacer(Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    HealthPill(
                        label = "DNS",
                        ok = selfTest.dnsOk,
                        detail = if (selfTest.dnsOk) "${selfTest.dnsRttMs}ms · ${selfTest.dnsAnswers} RR" else selfTest.dnsError.ifBlank { "fail" },
                        modifier = Modifier.weight(1f)
                    )
                    HealthPill(
                        label = "HTTP 204",
                        ok = selfTest.httpOk,
                        detail = if (selfTest.httpOk) "${selfTest.httpRttMs}ms · ${selfTest.httpStatus}" else selfTest.httpError.ifBlank { "fail" },
                        modifier = Modifier.weight(1f)
                    )
                }
            } else if (!telemetry.isConnected) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Connect to test real DNS resolution and HTTP traffic through the encrypted tunnel.",
                    color = SignalColors.TextMuted,
                    fontSize = 11.sp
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
                        color = SignalColors.Coffee,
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
                label = "RTT / RTO",
                value = if (telemetry.rttMs > 0) "${telemetry.rttMs}/${telemetry.rtoMs}ms" else "—",
                accent = when {
                    telemetry.rttMs in 1..200 -> SignalColors.Coffee
                    telemetry.rttMs in 201..450 -> SignalColors.Amber
                    telemetry.rttMs > 450 -> SignalColors.Coral
                    else -> SignalColors.TextPrimary
                },
                modifier = Modifier.weight(1f)
            )
            MetricCell(
                label = "Carrier / Pipe",
                value = if (telemetry.activeCarrier.isNotBlank()) "${telemetry.activeCarrier} · ${telemetry.transport} · ${telemetry.activePipeline.coerceAtLeast(settings.pipeline)}" else "—",
                accent = SignalColors.Ice,
                modifier = Modifier.weight(1f)
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MetricCell(
                label = "Loss / OK",
                value = String.format("%.1f%% · %d%%", telemetry.lossPct, telemetry.okRatioPct),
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
                label = "RT / FEC",
                value = "${telemetry.retransmits} / ${telemetry.fecRecovered}",
                accent = if (telemetry.fecRecovered > 0) SignalColors.Coffee else SignalColors.TextPrimary,
                modifier = Modifier.weight(1f)
            )
            MetricCell(
                label = "DNS Err / TC",
                value = "${telemetry.dnsErrors} / ${telemetry.truncatedReplies}",
                accent = if (telemetry.dnsErrors > 0 || telemetry.truncatedReplies > 0) SignalColors.Coral else SignalColors.TextPrimary,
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

        // Split Tunnel quick-access card
        BentoCard(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onOpenSplitTunnel() },
            borderColor = if (settings.splitMode != SplitMode.ALL) {
                SignalColors.Coffee.copy(alpha = 0.5f)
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
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        Icons.Rounded.CallSplit,
                        contentDescription = null,
                        tint = SignalColors.Coffee,
                        modifier = Modifier.size(20.dp)
                    )
                    Column {
                        Text(
                            strings.splitTunneling,
                            color = SignalColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = when (settings.splitMode) {
                                SplitMode.ALL -> "All Apps · Tap to bypass or select apps"
                                SplitMode.BYPASS -> "Bypass Selected · ${settings.splitApps.size} app(s)"
                                SplitMode.ONLY -> "Only Selected · ${settings.splitApps.size} app(s)"
                            },
                            color = SignalColors.TextSecondary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = SignalColors.TextSecondary)
            }
        }

        // Quick Actions
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = onImportResolversFile,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
            ) {
                Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Coffee)
                Spacer(Modifier.width(5.dp))
                Text("Import .txt", color = SignalColors.Coffee, fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = onOpenResolvers,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Radar, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Ice)
                Spacer(Modifier.width(5.dp))
                Text("Pool ($candidateCount)", color = SignalColors.TextPrimary, fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = {
                    val uri = profile?.uri ?: return@OutlinedButton
                    copyText(ctx, "ReiDns URI", uri)
                },
                enabled = profile != null,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Ice)
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun HealthPill(
    label: String,
    ok: Boolean,
    detail: String,
    modifier: Modifier
) {
    val accent = if (ok) SignalColors.Coffee else SignalColors.Coral
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = accent.copy(alpha = 0.1f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Icon(
                if (ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(15.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(label, color = accent, fontSize = 10.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                Text(
                    detail,
                    color = SignalColors.TextPrimary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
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
