package io.reidns.client.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.ProbeResult
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.SignalColors

@Composable
fun ResolversScreen(
    activeResolvers: List<String>,
    candidateResolvers: List<String>,
    selectedCarriers: Set<String>,
    probeResults: List<ProbeResult>,
    probing: Boolean,
    probeError: String?,
    onToggleCarrier: (String) -> Unit,
    onToggleActiveResolver: (String) -> Unit,
    onUseTopResolvers: (List<String>, Boolean) -> Unit,
    onAddCandidates: (String) -> Unit,
    onRemoveCandidate: (String) -> Unit,
    onResetCandidates: () -> Unit,
    onClearResults: () -> Unit,
    onStartProbe: () -> Unit,
    onCancelProbe: () -> Unit
) {
    val ctx = LocalContext.current
    var showAddDialog by remember { mutableStateOf(false) }
    var sortByCarriers by remember { mutableStateOf(false) }
    var expandedResolver by remember { mutableStateOf<String?>(null) }

    val sortedResults = remember(probeResults, sortByCarriers) {
        if (!sortByCarriers) {
            probeResults.sortedWith(compareBy({ !it.reachable }, { if (it.reachable) it.bestRttMs else Int.MAX_VALUE }))
        } else {
            probeResults.sortedWith(compareBy({ !it.reachable }, { -it.workingCarriers.size }, { if (it.reachable) it.bestRttMs else Int.MAX_VALUE }))
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Resolver Lab", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(
                    onClick = { showAddDialog = true },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalColors.BorderBright)
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("List", fontSize = 12.sp)
                }
                Button(
                    onClick = { if (probing) onCancelProbe() else onStartProbe() },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (probing) SignalColors.Coral else SignalColors.Mint,
                        contentColor = SignalColors.Void
                    )
                ) {
                    Icon(
                        if (probing) Icons.Rounded.Stop else Icons.Rounded.Radar,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(if (probing) "Stop" else "Scan", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        Text(
            text = "ACTIVE (${activeResolvers.size}): ${activeResolvers.joinToString(", ")}",
            color = SignalColors.Mint,
            fontSize = 11.sp,
            fontFamily = FontFamily.Monospace
        )

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ALL_CARRIERS.forEach { c ->
                FilterChip(
                    selected = c in selectedCarriers,
                    onClick = { onToggleCarrier(c) },
                    label = { Text(c.uppercase(), fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                )
            }
        }

        if (probing) {
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = SignalColors.Mint,
                trackColor = SignalColors.Elevated
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Parallel scan: ${candidateResolvers.size} resolvers × ${selectedCarriers.size} carrier(s)…",
                color = SignalColors.TextSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
        }

        if (probeError != null) {
            Spacer(Modifier.height(8.dp))
            Text(probeError, color = SignalColors.Coral, fontSize = 12.sp)
        }

        val reachable = sortedResults.filter { it.reachable }
        if (reachable.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedButton(
                    onClick = {
                        val top = reachable.take(3).map { it.resolver }
                        onUseTopResolvers(top, true)
                        Toast.makeText(ctx, "Applied top ${top.size} resolvers", Toast.LENGTH_SHORT).show()
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalColors.Mint.copy(alpha = 0.55f))
                ) {
                    Text("Top 3 + Apply", color = SignalColors.Mint, fontSize = 11.sp)
                }
                OutlinedButton(
                    onClick = {
                        val best = listOf(reachable.first().resolver)
                        onUseTopResolvers(best, true)
                        Toast.makeText(ctx, "Applied ${best.first()}", Toast.LENGTH_SHORT).show()
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, SignalColors.BorderBright)
                ) {
                    Text("Fastest", color = SignalColors.TextPrimary, fontSize = 11.sp)
                }
                FilterChip(
                    selected = sortByCarriers,
                    onClick = { sortByCarriers = !sortByCarriers },
                    label = { Text(if (sortByCarriers) "Sort: Carriers" else "Sort: RTT", fontSize = 10.sp) }
                )
                TextButton(onClick = onClearResults) {
                    Text("Clear", fontSize = 11.sp, color = SignalColors.TextMuted)
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        if (probeResults.isEmpty() && !probing) {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "CANDIDATE POOL (${candidateResolvers.size})",
                            color = SignalColors.TextMuted,
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace
                        )
                        TextButton(onClick = onResetCandidates) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Defaults", fontSize = 11.sp)
                        }
                    }
                }
                items(candidateResolvers, key = { it }) { ip ->
                    val active = activeResolvers.any { it.removeSuffix(":53") == ip.removeSuffix(":53") }
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onToggleActiveResolver(ip) },
                        borderColor = if (active) SignalColors.Mint.copy(alpha = 0.55f) else SignalColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(ip, fontFamily = FontFamily.Monospace, fontSize = 14.sp, color = SignalColors.TextPrimary)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (active) {
                                    SignalBadge("ACTIVE", SignalColors.Mint)
                                }
                                if (candidateResolvers.size > 1) {
                                    IconButton(
                                        onClick = { onRemoveCandidate(ip) },
                                        modifier = Modifier.size(28.dp)
                                    ) {
                                        Icon(Icons.Rounded.Close, contentDescription = "Remove", tint = SignalColors.TextMuted, modifier = Modifier.size(15.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Text(
                        "${reachable.size} / ${sortedResults.size} reachable · tap card for carrier breakdown",
                        color = SignalColors.TextMuted,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                items(sortedResults, key = { it.resolver }) { r ->
                    val active = activeResolvers.any { it.removeSuffix(":53") == r.resolver.removeSuffix(":53") }
                    val expanded = expandedResolver == r.resolver
                    val rttColor = when {
                        !r.reachable -> SignalColors.Coral
                        r.bestRttMs < 150 -> SignalColors.Mint
                        r.bestRttMs < 350 -> SignalColors.Amber
                        else -> SignalColors.Coral
                    }
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { expandedResolver = if (expanded) null else r.resolver },
                        borderColor = if (active) SignalColors.Mint.copy(alpha = 0.65f) else SignalColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                if (r.serverTagOk) {
                                    Icon(Icons.Rounded.VerifiedUser, contentDescription = "Verified", tint = SignalColors.Mint, modifier = Modifier.size(16.dp))
                                }
                                Text(
                                    text = r.resolver,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp,
                                    color = SignalColors.TextPrimary
                                )
                                if (active) {
                                    Icon(Icons.Rounded.CheckCircle, contentDescription = "In pool", tint = SignalColors.Mint, modifier = Modifier.size(15.dp))
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                SignalBadge(
                                    text = if (r.reachable) "${r.bestRttMs} ms" else "FAIL",
                                    accent = rttColor
                                )
                                Icon(
                                    if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = null,
                                    tint = SignalColors.TextMuted,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        if (r.reachable) {
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                r.workingCarriers.forEach { c ->
                                    SignalBadge(
                                        c.uppercase(),
                                        if (c == r.bestCarrier) SignalColors.Mint else SignalColors.Ice
                                    )
                                }
                                SignalBadge("${r.maxUdpPayload}B", SignalColors.TextMuted)
                            }
                        } else {
                            Text(
                                r.error ?: "No working carrier",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = SignalColors.TextSecondary
                            )
                        }
                        if (expanded) {
                            Spacer(Modifier.height(10.dp))
                            r.details.forEach { d ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 2.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(d.carrier.uppercase(), fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = SignalColors.TextSecondary)
                                    Text(
                                        text = when {
                                            d.ok && d.serverTagOk -> "OK · ${d.rttMs}ms · ${d.maxUdpPayload}B"
                                            d.ok -> "TAG MISMATCH"
                                            else -> "TIMEOUT / BLOCKED"
                                        },
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = if (d.ok && d.serverTagOk) SignalColors.Mint else SignalColors.Coral
                                    )
                                }
                            }
                            if (r.reachable) {
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = { onToggleActiveResolver(r.resolver) },
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, SignalColors.BorderBright)
                                    ) {
                                        Text(if (active) "Remove from Pool" else "Toggle in Pool", fontSize = 11.sp)
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            onUseTopResolvers(listOf(r.resolver), true)
                                            Toast.makeText(ctx, "Using ${r.resolver}", Toast.LENGTH_SHORT).show()
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, SignalColors.Mint.copy(alpha = 0.55f))
                                    ) {
                                        Text("Use Only + Apply", color = SignalColors.Mint, fontSize = 11.sp)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            containerColor = SignalColors.Card,
            title = { Text("Add Resolvers") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = text,
                        onValueChange = { text = it },
                        label = { Text("IP or IP:port (comma / newline)") },
                        minLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    TextButton(onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                        if (clip.isNotBlank()) text = if (text.isBlank()) clip else "$text\n$clip"
                    }) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste from clipboard")
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onAddCandidates(text)
                    showAddDialog = false
                }) { Text("Add") }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("Cancel") }
            }
        )
    }
}
