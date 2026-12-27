package io.reidns.client.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.AppEntry
import io.reidns.client.model.AppSettings
import io.reidns.client.model.SplitMode
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.theme.SignalColors

@Composable
fun SplitTunnelScreen(
    settings: AppSettings,
    apps: List<AppEntry>,
    onLoadApps: () -> Unit,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onBack: () -> Unit
) {
    LaunchedEffect(Unit) { onLoadApps() }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }

    val filtered = remember(apps, query, showSystem) {
        apps.filter { app ->
            (showSystem || !app.isSystem) &&
                (query.isBlank() ||
                    app.label.contains(query, ignoreCase = true) ||
                    app.packageName.contains(query, ignoreCase = true))
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.Rounded.ArrowBack, contentDescription = "Back", tint = SignalColors.TextPrimary)
            }
            Text("Split Tunneling", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = SignalColors.TextPrimary)
        }

        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SplitMode.entries.forEach { m ->
                FilterChip(
                    selected = settings.splitMode == m,
                    onClick = { onUpdate { s -> s.copy(splitMode = m) } },
                    label = { Text(m.label, fontSize = 11.sp) }
                )
            }
        }

        if (settings.splitMode != SplitMode.ALL) {
            Spacer(Modifier.height(8.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("Search apps…") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                FilterChip(
                    selected = showSystem,
                    onClick = { showSystem = !showSystem },
                    label = { Text("SYS", fontSize = 10.sp) }
                )
            }
            Spacer(Modifier.height(8.dp))
            LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                items(filtered, key = { it.packageName }) { app ->
                    val checked = app.packageName in settings.splitApps
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                onUpdate { s ->
                                    val next = s.splitApps.toMutableSet()
                                    if (checked) next.remove(app.packageName) else next.add(app.packageName)
                                    s.copy(splitApps = next)
                                }
                            },
                        borderColor = if (checked) SignalColors.Coffee.copy(alpha = 0.55f) else SignalColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, fontSize = 14.sp, color = SignalColors.TextPrimary)
                                Text(
                                    app.packageName,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = SignalColors.TextSecondary
                                )
                            }
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { c ->
                                    onUpdate { s ->
                                        val next = s.splitApps.toMutableSet()
                                        if (c) next.add(app.packageName) else next.remove(app.packageName)
                                        s.copy(splitApps = next)
                                    }
                                },
                                colors = CheckboxDefaults.colors(checkedColor = SignalColors.CoffeeDeep, checkmarkColor = SignalColors.TextPrimary)
                            )
                        }
                    }
                }
            }
        } else {
            Spacer(Modifier.height(12.dp))
            BentoCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    "All apps on the device route through the ReiDns VPN tunnel (ReiDns itself is always excluded to prevent loops).",
                    color = SignalColors.TextSecondary,
                    fontSize = 13.sp
                )
            }
        }
    }
}
