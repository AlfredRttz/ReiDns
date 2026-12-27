package io.reidns.client.ui.screens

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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.theme.SignalColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen(
    logs: List<LogItem>,
    onClear: () -> Unit
) {
    val ctx = LocalContext.current
    var filter by remember { mutableStateOf("ALL") }
    val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    val filtered = remember(logs, filter) {
        if (filter == "ALL") logs else logs.filter { it.level.equals(filter, ignoreCase = true) }
    }
    val listState = rememberLazyListState()
    LaunchedEffect(filtered.size) {
        if (filtered.isNotEmpty()) {
            listState.scrollToItem(filtered.lastIndex)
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
            Text("Diagnostics", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
            Row {
                IconButton(onClick = {
                    val dump = filtered.joinToString("\n") {
                        "${fmt.format(Date(it.tsMs))} [${it.level}/${it.tag}] ${it.msg}"
                    }
                    copyText(ctx, "Logs", dump)
                }) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy logs", tint = SignalColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onClear) {
                    Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear logs", tint = SignalColors.TextSecondary, modifier = Modifier.size(20.dp))
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("ALL", "INFO", "WARN", "ERROR").forEach { lvl ->
                FilterChip(
                    selected = filter == lvl,
                    onClick = { filter = lvl },
                    label = { Text(lvl, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        BentoCard(modifier = Modifier.fillMaxSize()) {
            if (filtered.isEmpty()) {
                Text("No log events yet.", color = SignalColors.TextMuted, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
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
                            else -> SignalColors.Mint
                        }
                        Text(
                            text = "${fmt.format(Date(item.tsMs))} [${item.tag}] ${item.msg}",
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
