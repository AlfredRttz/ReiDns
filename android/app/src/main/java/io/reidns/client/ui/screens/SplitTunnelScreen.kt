package io.reidns.client.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.AppEntry
import io.reidns.client.model.AppSettings
import io.reidns.client.model.SplitMode
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.LocalIsRtl
import io.reidns.client.ui.theme.LocalUiFont
import io.reidns.client.ui.theme.LocalUiMonoFont
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.ui.theme.mirrorInRtl
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun SplitTunnelScreen(
    settings: AppSettings,
    strings: UiStrings,
    apps: List<AppEntry>,
    connected: Boolean,
    onLoadApps: () -> Unit,
    onUpdate: ((AppSettings) -> AppSettings) -> Unit,
    onApplyReconnect: () -> Unit,
    onBack: () -> Unit
) {
    LaunchedEffect(Unit) { onLoadApps() }
    val isRtl = LocalIsRtl.current
    val uiFont = LocalUiFont.current
    val uiMono = LocalUiMonoFont.current

    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var dirty by remember { mutableStateOf(false) }

    val filtered = remember(apps, query, showSystem, settings.splitApps) {
        apps.filter { app ->
            (showSystem || !app.isSystem || app.packageName in settings.splitApps) &&
                (query.isBlank() ||
                    app.label.contains(query, ignoreCase = true) ||
                    app.packageName.contains(query, ignoreCase = true))
        }.sortedWith(
            compareByDescending<AppEntry> { it.packageName in settings.splitApps }
                .thenBy { it.label.lowercase() }
        )
    }

    val modeDesc = when (settings.splitMode) {
        SplitMode.ALL -> strings.splitAllDesc
        SplitMode.BYPASS -> strings.splitBypassDesc
        SplitMode.ONLY -> strings.splitOnlyDesc
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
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
                    strings.splitTitle,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = uiFont,
                    color = SignalColors.TextPrimary
                )
            }
            if (settings.splitMode != SplitMode.ALL) {
                SignalBadge(
                    text = "${settings.splitApps.size} ${strings.selectedBadge}",
                    accent = SignalColors.Coffee
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            SplitMode.entries.forEach { m ->
                FilterChip(
                    selected = settings.splitMode == m,
                    onClick = {
                        onUpdate { s -> s.copy(splitMode = m) }
                        dirty = true
                    },
                    label = { Text(strings.splitModeLabel(m), fontSize = 11.sp, fontWeight = FontWeight.Medium, fontFamily = uiFont) }
                )
            }
        }

        Spacer(Modifier.height(6.dp))

        BentoCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = if (settings.splitMode == SplitMode.ONLY && settings.splitApps.isEmpty()) {
                SignalColors.Amber.copy(alpha = 0.6f)
            } else {
                SignalColors.Border
            }
        ) {
            Text(modeDesc, color = SignalColors.TextSecondary, fontSize = 12.sp, fontFamily = uiFont)
            if (settings.splitMode == SplitMode.ONLY && settings.splitApps.isEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(strings.splitOnlyEmptyWarn, color = SignalColors.Amber, fontSize = 11.sp, fontFamily = uiFont)
            }
            if (connected && dirty) {
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        dirty = false
                        onApplyReconnect()
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SignalColors.CoffeeDeep,
                        contentColor = SignalColors.TextPrimary
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(strings.applyReconnect, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
                }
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
                    placeholder = { Text(strings.searchAppsHint, fontSize = 12.sp, fontFamily = uiFont) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                FilterChip(
                    selected = showSystem,
                    onClick = { showSystem = !showSystem },
                    label = { Text(strings.sysLabel, fontSize = 10.sp, fontFamily = uiMono) }
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (isRtl) "${filtered.size} برنامه" else "${filtered.size} app(s) shown",
                    color = SignalColors.TextMuted,
                    fontSize = 10.sp,
                    fontFamily = uiMono
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = {
                        val visiblePkgs = filtered.map { it.packageName }
                        onUpdate { s -> s.copy(splitApps = s.splitApps + visiblePkgs) }
                        dirty = true
                    }) {
                        Text(strings.selectAll, color = SignalColors.Coffee, fontSize = 11.sp, fontFamily = uiFont)
                    }
                    OutlinedButton(
                        onClick = {
                            onUpdate { s -> s.copy(splitApps = emptySet()) }
                            dirty = true
                        },
                        enabled = settings.splitApps.isNotEmpty(),
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, SignalColors.BorderBright)
                    ) {
                        Text(strings.clear, fontSize = 11.sp, fontFamily = uiFont, color = SignalColors.TextSecondary)
                    }
                }
            }
            Spacer(Modifier.height(4.dp))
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
                                dirty = true
                            },
                        borderColor = if (checked) SignalColors.Coffee.copy(alpha = 0.6f) else SignalColors.Border
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            AppIconView(packageName = app.packageName)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    app.label,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Medium,
                                    fontFamily = uiFont,
                                    color = SignalColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    app.packageName,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = SignalColors.TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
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
                                    dirty = true
                                },
                                colors = CheckboxDefaults.colors(
                                    checkedColor = SignalColors.CoffeeDeep,
                                    checkmarkColor = SignalColors.TextPrimary
                                )
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppIconView(packageName: String) {
    val ctx = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(initialValue = null, key1 = packageName) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                val drawable = ctx.packageManager.getApplicationIcon(packageName)
                drawableToBitmap(drawable, 72)?.asImageBitmap()
            }.getOrNull()
        }
    }
    if (bitmap != null) {
        Image(
            bitmap = bitmap!!,
            contentDescription = null,
            modifier = Modifier
                .size(34.dp)
                .clip(RoundedCornerShape(8.dp))
        )
    } else {
        Icon(
            Icons.Rounded.Android,
            contentDescription = null,
            tint = SignalColors.TextMuted,
            modifier = Modifier.size(30.dp)
        )
    }
}

private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap? {
    return runCatching {
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        bmp
    }.getOrNull()
}
