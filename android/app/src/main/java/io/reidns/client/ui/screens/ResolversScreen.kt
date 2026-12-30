package io.reidns.client.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Share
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
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.AppSettings
import io.reidns.client.model.DEFAULT_PUBLIC_RESOLVERS
import io.reidns.client.model.PRIVACY_RESOLVERS
import io.reidns.client.model.ProbeProgress
import io.reidns.client.model.ProbeResult
import io.reidns.client.model.REGIONAL_IRAN_RESOLVERS
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.LocalUiFont
import io.reidns.client.ui.theme.LocalUiMonoFont
import io.reidns.client.ui.theme.SignalColors

private enum class ResultFilter(val label: String) {
    ALL("ALL"), VERIFIED("VERIFIED"), ALIVE("ALIVE"), FAIL("FAIL")
}

@Composable
fun ResolversScreen(
    settings: AppSettings,
    strings: UiStrings,
    activeResolvers: List<String>,
    candidateResolvers: List<String>,
    candidateSourceName: String,
    selectedCarriers: Set<String>,
    probeResults: List<ProbeResult>,
    probeProgress: ProbeProgress,
    probing: Boolean,
    probeError: String?,
    onToggleCarrier: (String) -> Unit,
    onToggleActiveResolver: (String) -> Unit,
    onUseTopResolvers: (List<String>, Boolean) -> Unit,
    onApplyVerifiedAndConnect: (List<ProbeResult>) -> Int,
    onImportFile: (String, String, Boolean) -> Result<Int>,
    onApplyPreset: (String, List<String>) -> Unit,
    onAddCandidates: (String, String?) -> Int,
    onRemoveCandidate: (String) -> Unit,
    onResetCandidates: () -> Unit,
    onAutoDiscoverChange: (Boolean) -> Unit,
    onClearResults: () -> Unit,
    onStartProbe: () -> Unit,
    onCancelProbe: () -> Unit
) {
    val ctx = LocalContext.current
    val uiFont = LocalUiFont.current
    val uiMono = LocalUiMonoFont.current
    var showAddDialog by remember { mutableStateOf(false) }
    var sortByCarriers by remember { mutableStateOf(false) }
    var resultFilter by remember { mutableStateOf(ResultFilter.ALL) }
    var expandedResolver by remember { mutableStateOf<String?>(null) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            var displayName = "resolvers.txt"
            ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) displayName = c.getString(idx) ?: displayName
                }
            }
            val text = ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
            displayName to text
        }.onSuccess { (name, text) ->
            onImportFile(text, name, true)
                .onSuccess { cnt ->
                    Toast.makeText(ctx, "Loaded $cnt IPs from $name — auto-scanning live pool", Toast.LENGTH_LONG).show()
                }
                .onFailure {
                    Toast.makeText(ctx, it.message ?: "Invalid file", Toast.LENGTH_LONG).show()
                }
        }.onFailure {
            Toast.makeText(ctx, "Failed to read file: ${it.message}", Toast.LENGTH_LONG).show()
        }
    }

    val filteredSortedResults = remember(probeResults, sortByCarriers, resultFilter) {
        val filtered = when (resultFilter) {
            ResultFilter.ALL -> probeResults
            ResultFilter.VERIFIED -> probeResults.filter { it.verified }
            ResultFilter.ALIVE -> probeResults.filter { it.reachable }
            ResultFilter.FAIL -> probeResults.filter { !it.reachable }
        }
        if (!sortByCarriers) {
            filtered.sortedWith(compareBy({ !it.verified }, { !it.reachable }, { if (it.reachable) it.bestRttMs else Int.MAX_VALUE }))
        } else {
            filtered.sortedWith(compareBy({ !it.verified }, { !it.reachable }, { -it.workingCarriers.size }, { if (it.reachable) it.bestRttMs else Int.MAX_VALUE }))
        }
    }

    val verifiedCount = remember(probeResults) { probeResults.count { it.verified } }
    val aliveCount = remember(probeResults) { probeResults.count { it.reachable } }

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
            Column(modifier = Modifier.weight(1f)) {
                Text(strings.resolverLabTitle, fontSize = 22.sp, fontWeight = FontWeight.Bold, fontFamily = uiFont, color = SignalColors.TextPrimary)
                Text(
                    text = "$candidateSourceName · ${candidateResolvers.size} ${strings.candidatesLabel}",
                    color = SignalColors.TextSecondary,
                    fontSize = 11.sp,
                    fontFamily = uiMono,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Button(
                onClick = { if (probing) onCancelProbe() else onStartProbe() },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (probing) SignalColors.Coral else SignalColors.CoffeeDeep,
                    contentColor = SignalColors.TextPrimary
                )
            ) {
                Icon(
                    if (probing) Icons.Rounded.Stop else Icons.Rounded.Radar,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(4.dp))
                Text(if (probing) strings.stopBtn else strings.scanBtn, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
            }
        }

        Spacer(Modifier.height(8.dp))

        // Import File + Paste List + Defaults Action Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedButton(
                onClick = { filePicker.launch(arrayOf("text/*", "*/*")) },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
            ) {
                Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp), tint = SignalColors.Coffee)
                Spacer(Modifier.width(5.dp))
                Text(strings.importFileBtn, color = SignalColors.Coffee, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
            }
            OutlinedButton(
                onClick = { showAddDialog = true },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(Modifier.width(4.dp))
                Text(strings.pasteBtn, fontSize = 12.sp, fontFamily = uiFont)
            }
            OutlinedButton(
                onClick = onResetCandidates,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.Border)
            ) {
                Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(Modifier.width(4.dp))
                Text(strings.defaultsBtn, fontSize = 12.sp, fontFamily = uiFont)
            }
        }

        Spacer(Modifier.height(6.dp))

        // Curated Resolver Presets Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = candidateSourceName == "Global Anycast",
                onClick = {
                    onApplyPreset("Global Anycast", DEFAULT_PUBLIC_RESOLVERS)
                    Toast.makeText(ctx, "${strings.presetGlobal} (${DEFAULT_PUBLIC_RESOLVERS.size})", Toast.LENGTH_SHORT).show()
                },
                label = { Text("${strings.presetGlobal} (${DEFAULT_PUBLIC_RESOLVERS.size})", fontSize = 10.sp, fontFamily = uiMono) }
            )
            FilterChip(
                selected = candidateSourceName == "Privacy DNS",
                onClick = {
                    onApplyPreset("Privacy DNS", PRIVACY_RESOLVERS)
                    Toast.makeText(ctx, "${strings.presetPrivacy} (${PRIVACY_RESOLVERS.size})", Toast.LENGTH_SHORT).show()
                },
                label = { Text("${strings.presetPrivacy} (${PRIVACY_RESOLVERS.size})", fontSize = 10.sp, fontFamily = uiMono) }
            )
            FilterChip(
                selected = candidateSourceName == "Regional / Iran",
                onClick = {
                    onApplyPreset("Regional / Iran", REGIONAL_IRAN_RESOLVERS)
                    Toast.makeText(ctx, "${strings.presetIran} (${REGIONAL_IRAN_RESOLVERS.size})", Toast.LENGTH_SHORT).show()
                },
                label = { Text("${strings.presetIran} (${REGIONAL_IRAN_RESOLVERS.size})", fontSize = 10.sp, fontFamily = uiMono) }
            )
        }

        Spacer(Modifier.height(8.dp))

        // Auto-Discover Card (unified sticky-primary + adaptive multipath engine)
        BentoCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(strings.autoExpandTitle, fontSize = 12.sp, fontFamily = uiFont, color = SignalColors.TextPrimary)
                    Text(
                        strings.autoExpandDesc,
                        fontSize = 10.sp,
                        fontFamily = uiFont,
                        color = SignalColors.TextMuted
                    )
                }
                Switch(
                    checked = settings.autoDiscover,
                    onCheckedChange = onAutoDiscoverChange,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = SignalColors.TextPrimary,
                        checkedTrackColor = SignalColors.CoffeeDeep
                    )
                )
            }
        }

        Spacer(Modifier.height(6.dp))

        Text(
            text = strings.autoCarrierHint,
            color = SignalColors.TextMuted,
            fontSize = 10.sp,
            fontFamily = uiMono
        )

        if (probing) {
            Spacer(Modifier.height(6.dp))
            val frac = if (probeProgress.total > 0) {
                (probeProgress.done.toFloat() / probeProgress.total.toFloat()).coerceIn(0f, 1f)
            } else 0f
            LinearProgressIndicator(
                progress = { frac },
                modifier = Modifier.fillMaxWidth(),
                color = SignalColors.Coffee,
                trackColor = SignalColors.Elevated
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "${probeProgress.done} / ${probeProgress.total.coerceAtLeast(candidateResolvers.size)} tested  ·  ${probeProgress.alive} alive  ·  ${probeProgress.verified} verified (handshake OK)",
                color = SignalColors.TextSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
        }

        if (probeError != null) {
            Spacer(Modifier.height(6.dp))
            Text(probeError, color = SignalColors.Coral, fontSize = 12.sp)
        }

        if (probeResults.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (aliveCount > 0) {
                    Button(
                        onClick = {
                            val n = onApplyVerifiedAndConnect(probeResults)
                            Toast.makeText(ctx, "Using $n live resolver(s) & connecting", Toast.LENGTH_SHORT).show()
                        },
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = SignalColors.CoffeeDeep, contentColor = SignalColors.TextPrimary)
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(3.dp))
                        Text(strings.useLiveConnect, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
                    }
                    OutlinedButton(
                        onClick = {
                            val dump = probeResults.filter { it.verified }.ifEmpty { probeResults.filter { it.reachable } }
                                .joinToString("\n") { it.resolver.removeSuffix(":53") }
                            val share = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, dump)
                            }
                            ctx.startActivity(Intent.createChooser(share, strings.exportBtn))
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, SignalColors.BorderBright)
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(strings.exportBtn, fontSize = 11.sp, fontFamily = uiFont)
                    }
                }
                FilterChip(
                    selected = sortByCarriers,
                    onClick = { sortByCarriers = !sortByCarriers },
                    label = { Text(if (sortByCarriers) strings.sortCarriers else strings.sortRtt, fontSize = 10.sp, fontFamily = uiFont) }
                )
                TextButton(onClick = onClearResults) {
                    Text(strings.clear, fontSize = 11.sp, fontFamily = uiFont, color = SignalColors.TextMuted)
                }
            }
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ResultFilter.entries.forEach { f ->
                    val count = when (f) {
                        ResultFilter.ALL -> probeResults.size
                        ResultFilter.VERIFIED -> verifiedCount
                        ResultFilter.ALIVE -> aliveCount
                        ResultFilter.FAIL -> probeResults.size - aliveCount
                    }
                    val fLabel = when (f) {
                        ResultFilter.ALL -> strings.filterAll
                        ResultFilter.VERIFIED -> strings.filterVerified
                        ResultFilter.ALIVE -> strings.filterAlive
                        ResultFilter.FAIL -> strings.filterFail
                    }
                    FilterChip(
                        selected = resultFilter == f,
                        onClick = { resultFilter = f },
                        label = { Text("$fLabel ($count)", fontSize = 10.sp, fontFamily = uiMono) }
                    )
                }
            }
        }

        Spacer(Modifier.height(6.dp))

        if (probeResults.isEmpty() && !probing) {
            val preview = candidateResolvers.take(120)
            LazyColumn(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                item {
                    Text(
                        "${strings.activeLabel} (${activeResolvers.size}): ${activeResolvers.take(5).joinToString(", ")}${if (activeResolvers.size > 5) "…" else ""}",
                        color = SignalColors.Coffee,
                        fontSize = 10.sp,
                        fontFamily = uiMono
                    )
                }
                items(preview, key = { it }) { ip ->
                    val active = activeResolvers.any { it.removeSuffix(":53") == ip.removeSuffix(":53") }
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onToggleActiveResolver(ip) },
                        borderColor = if (active) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(ip, fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = SignalColors.TextPrimary)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (active) SignalBadge("ACTIVE", SignalColors.Coffee)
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
                if (candidateResolvers.size > preview.size) {
                    item {
                        Text(
                            "+ ${candidateResolvers.size - preview.size} more resolvers in list (all will be scanned automatically)",
                            color = SignalColors.TextMuted,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(vertical = 8.dp)
                        )
                    }
                }
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(filteredSortedResults, key = { it.resolver }) { r ->
                    val active = activeResolvers.any { it.removeSuffix(":53") == r.resolver.removeSuffix(":53") }
                    val expanded = expandedResolver == r.resolver
                    val rttColor = when {
                        !r.reachable -> SignalColors.Coral
                        r.verified && r.bestRttMs < 200 -> SignalColors.Coffee
                        r.verified -> SignalColors.Amber
                        else -> SignalColors.Amber
                    }
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { expandedResolver = if (expanded) null else r.resolver },
                        borderColor = when {
                            active -> SignalColors.Coffee.copy(alpha = 0.7f)
                            r.verified -> SignalColors.Coffee.copy(alpha = 0.35f)
                            else -> SignalColors.Border
                        }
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
                                if (r.verified) {
                                    Icon(Icons.Rounded.VerifiedUser, contentDescription = "Handshake verified", tint = SignalColors.Coffee, modifier = Modifier.size(16.dp))
                                }
                                Text(
                                    text = r.resolver,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp,
                                    color = SignalColors.TextPrimary
                                )
                                if (active) {
                                    Icon(Icons.Rounded.CheckCircle, contentDescription = "In pool", tint = SignalColors.Coffee, modifier = Modifier.size(15.dp))
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                SignalBadge(
                                    text = when {
                                        r.verified -> "${r.bestRttMs} ms"
                                        r.reachable -> "PROBE"
                                        else -> "FAIL"
                                    },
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
                                SignalBadge(
                                    if (r.verified) "VERIFIED" else "PROBE ONLY",
                                    if (r.verified) SignalColors.Coffee else SignalColors.Amber
                                )
                                r.workingCarriers.forEach { c ->
                                    SignalBadge(
                                        c.uppercase(),
                                        if (c == r.bestCarrier) SignalColors.Coffee else SignalColors.Ice
                                    )
                                }
                                SignalBadge("${r.maxUdpPayload}B", SignalColors.TextMuted)
                                if (r.maxQname > 0) {
                                    SignalBadge("Q${r.maxQname}", if (r.maxQname >= 200) SignalColors.Coffee else SignalColors.Amber)
                                }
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
                                            else -> d.error ?: "TIMEOUT"
                                        },
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = if (d.ok && d.serverTagOk) SignalColors.Coffee else SignalColors.Coral
                                    )
                                }
                            }
                            if (r.error != null && r.reachable) {
                                Spacer(Modifier.height(4.dp))
                                Text(r.error, color = SignalColors.Amber, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                            }
                            if (r.reachable) {
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = { onToggleActiveResolver(r.resolver) },
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, SignalColors.BorderBright)
                                    ) {
                                        Text(if (active) "Remove" else "Add to Active", fontSize = 11.sp)
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            onUseTopResolvers(listOf(r.resolver), true)
                                            Toast.makeText(ctx, "Using ${r.resolver}", Toast.LENGTH_SHORT).show()
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
                                    ) {
                                        Text("Use Only + Apply", color = SignalColors.Coffee, fontSize = 11.sp)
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
            title = { Text(strings.pasteResolversTitle, fontFamily = uiFont) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = text,
                        onValueChange = { text = it },
                        label = { Text(strings.ipsLabel, fontFamily = uiFont) },
                        minLines = 5,
                        modifier = Modifier.fillMaxWidth()
                    )
                    TextButton(onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                        if (clip.isNotBlank()) text = if (text.isBlank()) clip else "$text\n$clip"
                    }) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(strings.pasteClipboard, fontFamily = uiFont)
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    val cnt = onAddCandidates(text, "Custom list")
                    Toast.makeText(ctx, "+$cnt", Toast.LENGTH_SHORT).show()
                    showAddDialog = false
                }) { Text(strings.addBtn, fontFamily = uiFont) }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text(strings.cancel, fontFamily = uiFont) }
            }
        )
    }
}
