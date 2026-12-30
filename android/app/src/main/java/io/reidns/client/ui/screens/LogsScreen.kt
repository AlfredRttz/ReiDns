package io.reidns.client.ui.screens

import android.content.Intent
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.HealthAndSafety
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import io.reidns.client.model.LogItem
import io.reidns.client.model.SelfTestReport
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.SignalColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen(
    logs: List<LogItem>,
    strings: UiStrings,
    connected: Boolean,
    selfTest: SelfTestReport?,
    testingHealth: Boolean,
    onRunHealthCheck: () -> Unit,
    onBuildDiagnostics: () -> String,
    onClear: () -> Unit
) {
    val ctx = LocalContext.current
    var filter by remember { mutableStateOf("ALL") }
    var search by remember { mutableStateOf("") }
    var autoScroll by remember { mutableStateOf(true) }
    val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    val counts = remember(logs) {
        mapOf(
            "ALL" to logs.size,
            "INFO" to logs.count { it.level.equals("INFO", true) },
            "WARN" to logs.count { it.level.equals("WARN", true) },
            "ERROR" to logs.count { it.level.equals("ERROR", true) },
            "DEBUG" to logs.count { it.level.equals("DEBUG", true) }
        )
    }

    val filtered = remember(logs, filter, search) {
        logs.filter { item ->
            (filter == "ALL" || item.level.equals(filter, ignoreCase = true)) &&
                (search.isBlank() ||
                    item.tag.contains(search, ignoreCase = true) ||
                    item.msg.contains(search, ignoreCase = true))
        }
    }
    val listState = rememberLazyListState()
    LaunchedEffect(filtered.size, autoScroll) {
        if (autoScroll && filtered.isNotEmpty()) {
            listState.scrollToItem(filtered.lastIndex)
        }
    }

    fun formatDump(): String = filtered.joinToString("\n") {
        "${fmt.format(Date(it.tsMs))} [${it.level}/${it.tag}] ${it.msg}"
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
            Text(strings.diagnosticsTitle, fontSize = 22.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
            Row {
                IconButton(onClick = {
                    val share = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "ReiDns Diagnostics Bundle")
                        putExtra(Intent.EXTRA_TEXT, onBuildDiagnostics())
                    }
                    ctx.startActivity(Intent.createChooser(share, "Export Sanitized Diagnostics"))
                }) {
                    Icon(Icons.Rounded.BugReport, contentDescription = "Diagnostics bundle", tint = SignalColors.Coffee, modifier = Modifier.size(19.dp))
                }
                IconButton(onClick = { copyText(ctx, "Logs", formatDump()) }) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy logs", tint = SignalColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = {
                    val share = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TEXT, formatDump())
                    }
                    ctx.startActivity(Intent.createChooser(share, "Share ReiDns Logs"))
                }) {
                    Icon(Icons.Rounded.Share, contentDescription = "Share logs", tint = SignalColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onClear) {
                    Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear logs", tint = SignalColors.TextSecondary, modifier = Modifier.size(20.dp))
                }
            }
        }

        // Quick Self-Test Bar
        BentoCard(modifier = Modifier.fillMaxWidth()) {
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
                    Icon(Icons.Rounded.HealthAndSafety, contentDescription = null, tint = SignalColors.Coffee, modifier = Modifier.size(18.dp))
                    if (selfTest != null) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            SignalBadge(
                                text = if (selfTest.dnsOk) "DNS ${selfTest.dnsRttMs}ms" else "DNS FAIL",
                                accent = if (selfTest.dnsOk) SignalColors.Coffee else SignalColors.Coral
                            )
                            SignalBadge(
                                text = if (selfTest.httpOk) "HTTP ${selfTest.httpStatus}" else "HTTP FAIL",
                                accent = if (selfTest.httpOk) SignalColors.Coffee else SignalColors.Coral
                            )
                        }
                    } else {
                        Text("Run DNS + HTTP check", fontSize = 12.sp, color = SignalColors.TextSecondary)
                    }
                }
                OutlinedButton(
                    onClick = onRunHealthCheck,
                    enabled = connected && !testingHealth,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, if (connected) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border)
                ) {
                    if (testingHealth) {
                        CircularProgressIndicator(modifier = Modifier.size(12.dp), strokeWidth = 2.dp, color = SignalColors.Coffee)
                    } else {
                        Text("Test", fontSize = 11.sp, color = if (connected) SignalColors.Coffee else SignalColors.TextMuted)
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text("Filter tag or message…", fontSize = 12.sp) },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(16.dp)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Spacer(Modifier.height(6.dp))

        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            listOf("ALL", "INFO", "WARN", "ERROR", "DEBUG").forEach { lvl ->
                FilterChip(
                    selected = filter == lvl,
                    onClick = { filter = lvl },
                    label = { Text("$lvl (${counts[lvl] ?: 0})", fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
                )
            }
            FilterChip(
                selected = autoScroll,
                onClick = { autoScroll = !autoScroll },
                label = { Text("TAIL", fontSize = 10.sp, fontFamily = FontFamily.Monospace) }
            )
        }

        Spacer(Modifier.height(8.dp))

        BentoCard(modifier = Modifier.fillMaxSize()) {
            if (filtered.isEmpty()) {
                Text("No matching log events.", color = SignalColors.TextMuted, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            } else {
                LazyColumn(
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(filtered, key = { it.id }) { item ->
                        val color = when (item.level.uppercase()) {
                            "ERROR" -> SignalColors.Coral
                            "WARN" -> SignalColors.Amber
                            "DEBUG" -> SignalColors.TextMuted
                            else -> SignalColors.Coffee
                        }
                        Text(
                            text = "${fmt.format(Date(item.tsMs))} [${item.level}/${item.tag}] ${item.msg}",
                            color = color,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 15.sp
                        )
                    }
                }
            }
        }
    }
}
