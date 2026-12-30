package io.reidns.client.ui.screens

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FileCopy
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.SubscriptionItem
import io.reidns.client.ui.UiStrings
import io.reidns.client.ui.components.BentoCard
import io.reidns.client.ui.components.SignalBadge
import io.reidns.client.ui.theme.LocalIsRtl
import io.reidns.client.ui.theme.LocalUiFont
import io.reidns.client.ui.theme.LocalUiMonoFont
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.util.QrUtils
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ProfilesScreen(
    profiles: List<ServerProfile>,
    subscriptions: List<SubscriptionItem>,
    refreshingSubIds: Set<String>,
    activeProfileId: String?,
    candidateCount: Int,
    candidateSourceName: String,
    strings: UiStrings,
    onSelect: (String) -> Unit,
    onImportUri: (String, String?) -> Result<ServerProfile>,
    onImportQrImage: (Uri, (Result<ServerProfile>) -> Unit) -> Unit,
    onAddSubscription: (String, String, (Result<Int>) -> Unit) -> Unit,
    onRefreshSubscription: (String, (Result<Int>) -> Unit) -> Unit,
    onDeleteSubscription: (String) -> Unit,
    onImportResolversFile: () -> Unit,
    onDuplicate: (String) -> Unit,
    onSaveManual: (String?, String, String, String, String, String, String, String) -> Result<ServerProfile>,
    onDelete: (String) -> Unit
) {
    val ctx = LocalContext.current
    val isRtl = LocalIsRtl.current
    val uiFont = LocalUiFont.current
    val uiMono = LocalUiMonoFont.current
    var showImportDialog by remember { mutableStateOf(false) }
    var showSubDialog by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<ServerProfile?>(null) }
    var showManualDialog by remember { mutableStateOf(false) }
    var deleteCandidate by remember { mutableStateOf<ServerProfile?>(null) }
    var qrProfile by remember { mutableStateOf<ServerProfile?>(null) }
    var query by remember { mutableStateOf("") }
    val dateFmt = remember { SimpleDateFormat("MM-dd HH:mm", Locale.US) }

    val qrImagePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        onImportQrImage(uri) { res ->
            res.onSuccess { p ->
                Toast.makeText(ctx, "Imported QR profile: ${p.name}", Toast.LENGTH_SHORT).show()
            }.onFailure { err ->
                Toast.makeText(ctx, err.message ?: "No valid ReiDns QR found", Toast.LENGTH_LONG).show()
            }
        }
    }

    val filtered = remember(profiles, query) {
        if (query.isBlank()) profiles
        else profiles.filter {
            it.name.contains(query, ignoreCase = true) ||
                it.domains.any { d -> d.contains(query, ignoreCase = true) }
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
            Text(strings.profilesTitle, fontSize = 22.sp, fontWeight = FontWeight.Bold, fontFamily = uiFont, color = SignalColors.TextPrimary)
            Button(
                onClick = {
                    editingProfile = null
                    showManualDialog = true
                },
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = SignalColors.CoffeeDeep, contentColor = SignalColors.TextPrimary)
            ) {
                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text(strings.newBtn, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
            }
        }

        Spacer(Modifier.height(8.dp))

        // Quick Import Bar: URI / QR Photo / Subscription
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedButton(
                onClick = { showImportDialog = true },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.Coffee.copy(alpha = 0.55f))
            ) {
                Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(15.dp), tint = SignalColors.Coffee)
                Spacer(Modifier.width(4.dp))
                Text(strings.importUriBtn, color = SignalColors.Coffee, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, fontFamily = uiFont)
            }
            OutlinedButton(
                onClick = { qrImagePicker.launch("image/*") },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.Image, contentDescription = null, modifier = Modifier.size(15.dp), tint = SignalColors.Ice)
                Spacer(Modifier.width(4.dp))
                Text(strings.qrPhotoBtn, fontSize = 12.sp, fontFamily = uiFont)
            }
            OutlinedButton(
                onClick = { showSubDialog = true },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, SignalColors.BorderBright)
            ) {
                Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(15.dp), tint = SignalColors.Ice)
                Spacer(Modifier.width(4.dp))
                Text(strings.subscriptionBtn, fontSize = 12.sp, fontFamily = uiFont)
            }
        }

        if (profiles.size > 3) {
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(strings.filterProfilesHint, fontFamily = uiFont) },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        Spacer(Modifier.height(10.dp))

        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            // Direct resolver list file import card
            item(key = "resolver_file_card") {
                BentoCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onImportResolversFile() },
                    borderColor = SignalColors.Coffee.copy(alpha = 0.45f)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(strings.resolverListTitle, color = SignalColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, fontFamily = uiFont)
                            Text(
                                "$candidateSourceName · $candidateCount ${strings.candidatesLabel} (${strings.resolverListDesc})",
                                color = SignalColors.TextSecondary,
                                fontSize = 11.sp,
                                fontFamily = uiMono
                            )
                        }
                        Icon(Icons.Rounded.FolderOpen, contentDescription = "Import .txt", tint = SignalColors.Coffee, modifier = Modifier.size(20.dp))
                    }
                }
            }

            // Persistent Subscriptions Manager Section
            if (subscriptions.isNotEmpty()) {
                item(key = "subs_header") {
                    Text(
                        text = "${strings.subscriptionsHeader} (${subscriptions.size})",
                        color = SignalColors.TextMuted,
                        fontSize = 10.sp,
                        fontFamily = uiMono,
                        letterSpacing = if (isRtl) 0.sp else 0.7.sp
                    )
                }
                items(subscriptions, key = { "sub_${it.id}" }) { sub ->
                    val refreshing = sub.id in refreshingSubIds
                    BentoCard(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = sub.name,
                                    color = SignalColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                val ts = if (sub.lastUpdatedMs > 0L) dateFmt.format(Date(sub.lastUpdatedMs)) else "never"
                                Text(
                                    text = "${sub.profileCount} profile(s) · updated $ts",
                                    color = SignalColors.TextSecondary,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                                if (sub.lastError.isNotBlank()) {
                                    Text(
                                        text = sub.lastError,
                                        color = SignalColors.Coral,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(
                                    enabled = !refreshing,
                                    onClick = {
                                        onRefreshSubscription(sub.id) { res ->
                                            res.onSuccess { n ->
                                                Toast.makeText(ctx, "Refreshed ${sub.name} ($n profiles)", Toast.LENGTH_SHORT).show()
                                            }.onFailure { err ->
                                                Toast.makeText(ctx, err.message ?: "Refresh failed", Toast.LENGTH_LONG).show()
                                            }
                                        }
                                    },
                                    modifier = Modifier.size(32.dp)
                                ) {
                                    if (refreshing) {
                                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SignalColors.Coffee)
                                    } else {
                                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh", tint = SignalColors.Coffee, modifier = Modifier.size(17.dp))
                                    }
                                }
                                IconButton(
                                    onClick = { onDeleteSubscription(sub.id) },
                                    modifier = Modifier.size(32.dp)
                                ) {
                                    Icon(Icons.Rounded.Delete, contentDescription = "Remove sub", tint = SignalColors.Coral, modifier = Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }
            }

            if (profiles.isEmpty()) {
                item(key = "empty_profiles") {
                    BentoCard(modifier = Modifier.fillMaxWidth()) {
                        Text(strings.noProfilesTitle, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, fontFamily = uiFont, color = SignalColors.TextPrimary)
                        Spacer(Modifier.height(6.dp))
                        Text(
                            strings.noProfilesDesc,
                            color = SignalColors.TextSecondary,
                            fontSize = 13.sp,
                            fontFamily = uiFont
                        )
                    }
                }
            } else {
                items(filtered, key = { it.id }) { p ->
                    val isActive = p.id == activeProfileId
                    BentoCard(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect(p.id) },
                        borderColor = if (isActive) SignalColors.Coffee.copy(alpha = 0.65f) else SignalColors.Border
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
                                if (isActive) {
                                    Icon(Icons.Rounded.CheckCircle, contentDescription = "Active", tint = SignalColors.Coffee, modifier = Modifier.size(18.dp))
                                }
                                Text(
                                    p.name,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 15.sp,
                                    color = SignalColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Row {
                                IconButton(onClick = { qrProfile = p }, modifier = Modifier.size(30.dp)) {
                                    Icon(Icons.Rounded.QrCode2, contentDescription = "QR", tint = SignalColors.Coffee, modifier = Modifier.size(16.dp))
                                }
                                IconButton(onClick = { copyText(ctx, "URI", p.uri) }, modifier = Modifier.size(30.dp)) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = SignalColors.TextSecondary, modifier = Modifier.size(15.dp))
                                }
                                IconButton(
                                    onClick = {
                                        val share = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/plain"
                                            putExtra(Intent.EXTRA_TEXT, p.uri)
                                        }
                                        ctx.startActivity(Intent.createChooser(share, "Share ReiDns URI"))
                                    },
                                    modifier = Modifier.size(30.dp)
                                ) {
                                    Icon(Icons.Rounded.Share, contentDescription = "Share", tint = SignalColors.TextSecondary, modifier = Modifier.size(15.dp))
                                }
                                IconButton(onClick = { onDuplicate(p.id) }, modifier = Modifier.size(30.dp)) {
                                    Icon(Icons.Rounded.FileCopy, contentDescription = "Duplicate", tint = SignalColors.TextSecondary, modifier = Modifier.size(15.dp))
                                }
                                IconButton(
                                    onClick = {
                                        editingProfile = p
                                        showManualDialog = true
                                    },
                                    modifier = Modifier.size(30.dp)
                                ) {
                                    Icon(Icons.Rounded.Edit, contentDescription = "Edit", tint = SignalColors.TextSecondary, modifier = Modifier.size(15.dp))
                                }
                                IconButton(onClick = { deleteCandidate = p }, modifier = Modifier.size(30.dp)) {
                                    Icon(Icons.Rounded.Delete, contentDescription = "Delete", tint = SignalColors.Coral, modifier = Modifier.size(15.dp))
                                }
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = p.domains.joinToString(", "),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            color = SignalColors.TextSecondary
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            if (p.hasPsk) {
                                SignalBadge("PQ-PSK", SignalColors.Amber)
                            }
                            SignalBadge(p.carrier.uppercase(), SignalColors.Ice)
                            SignalBadge(p.encoding.uppercase(), SignalColors.TextSecondary)
                            SignalBadge(p.mode.uppercase(), if (p.mode == "stealth") SignalColors.Amber else SignalColors.Coffee)
                            if (p.fingerprint.isNotBlank()) {
                                SignalBadge("#${p.fingerprint}", SignalColors.TextMuted)
                            }
                            if (!p.subscriptionId.isNullOrBlank()) {
                                SignalBadge("SUB", SignalColors.TextMuted)
                            }
                        }
                    }
                }
            }
        }
    }

    // QR Code Share Dialog
    if (qrProfile != null) {
        val target = qrProfile!!
        val qrBitmap = remember(target.uri) { QrUtils.generateQrBitmap(target.uri, 560) }
        AlertDialog(
            onDismissRequest = { qrProfile = null },
            containerColor = SignalColors.Card,
            title = {
                Column {
                    Text(target.name, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = SignalColors.TextPrimary)
                    Text(
                        target.domains.joinToString(", "),
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = SignalColors.TextSecondary
                    )
                }
            },
            text = {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (qrBitmap != null) {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = SignalColors.TextPrimary,
                            border = BorderStroke(2.dp, SignalColors.Coffee.copy(alpha = 0.65f))
                        ) {
                            Box(modifier = Modifier.padding(10.dp)) {
                                Image(
                                    bitmap = qrBitmap.asImageBitmap(),
                                    contentDescription = "ReiDns Profile QR",
                                    modifier = Modifier
                                        .size(220.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                )
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (target.hasPsk) SignalBadge("V2·PQ-PSK", SignalColors.Amber)
                        if (target.fingerprint.isNotBlank()) SignalBadge("#${target.fingerprint}", SignalColors.Coffee)
                    }
                }
            },
            confirmButton = {
                Button(onClick = { copyText(ctx, "ReiDns URI", target.uri) }) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(strings.copyUriBtn, fontFamily = uiFont)
                }
            },
            dismissButton = {
                TextButton(onClick = { qrProfile = null }) { Text(strings.close, fontFamily = uiFont) }
            }
        )
    }

    if (deleteCandidate != null) {
        val target = deleteCandidate!!
        AlertDialog(
            onDismissRequest = { deleteCandidate = null },
            containerColor = SignalColors.Card,
            title = { Text(strings.deleteProfileTitle, fontFamily = uiFont) },
            text = { Text("${target.name} (${target.domains.joinToString(", ")})", fontFamily = uiFont) },
            confirmButton = {
                Button(
                    onClick = {
                        onDelete(target.id)
                        deleteCandidate = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = SignalColors.Coral, contentColor = SignalColors.Void)
                ) { Text(strings.delete, fontFamily = uiFont) }
            },
            dismissButton = {
                TextButton(onClick = { deleteCandidate = null }) { Text(strings.cancel, fontFamily = uiFont) }
            }
        )
    }

    if (showImportDialog) {
        var uriText by remember { mutableStateOf("") }
        var nameText by remember { mutableStateOf("") }
        var errText by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            containerColor = SignalColors.Card,
            title = { Text(strings.importUriTitle, fontFamily = uiFont) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = nameText,
                        onValueChange = { nameText = it },
                        label = { Text(strings.labelOptional, fontFamily = uiFont) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = uriText,
                        onValueChange = { uriText = it; errText = null },
                        label = { Text("reidns://...") },
                        minLines = 3,
                        isError = errText != null,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (errText != null) {
                        Text(errText!!, color = SignalColors.Coral, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    TextButton(onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                        if (clip.isNotBlank()) {
                            uriText = clip
                            errText = null
                        }
                    }) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(strings.pasteClipboard, fontFamily = uiFont)
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onImportUri(uriText, nameText)
                        .onSuccess {
                            showImportDialog = false
                            Toast.makeText(ctx, it.name, Toast.LENGTH_SHORT).show()
                        }
                        .onFailure { errText = it.message ?: "Invalid URI" }
                }) { Text(strings.importBtn, fontFamily = uiFont) }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) { Text(strings.cancel, fontFamily = uiFont) }
            }
        )
    }

    if (showSubDialog) {
        var subName by remember { mutableStateOf("") }
        var subUrl by remember { mutableStateOf("") }
        var loading by remember { mutableStateOf(false) }
        var errText by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { if (!loading) showSubDialog = false },
            containerColor = SignalColors.Card,
            title = { Text(strings.addSubTitle, fontFamily = uiFont) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        strings.addSubDesc,
                        color = SignalColors.TextSecondary,
                        fontSize = 12.sp,
                        fontFamily = uiFont
                    )
                    OutlinedTextField(
                        value = subName,
                        onValueChange = { subName = it },
                        label = { Text(strings.nameOptional, fontFamily = uiFont) },
                        singleLine = true,
                        enabled = !loading,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = subUrl,
                        onValueChange = { subUrl = it; errText = null },
                        label = { Text("https://...") },
                        singleLine = true,
                        enabled = !loading,
                        isError = errText != null,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (errText != null) {
                        Text(errText!!, color = SignalColors.Coral, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    if (loading) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SignalColors.Coffee)
                            Text(strings.fetchingSub, color = SignalColors.TextSecondary, fontSize = 12.sp, fontFamily = uiFont)
                        }
                    } else {
                        TextButton(onClick = {
                            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                            if (clip.isNotBlank()) {
                                subUrl = clip.trim()
                                errText = null
                            }
                        }) {
                            Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(strings.pasteClipboard, fontFamily = uiFont)
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !loading && subUrl.isNotBlank(),
                    onClick = {
                        loading = true
                        errText = null
                        onAddSubscription(subUrl.trim(), subName.trim()) { res ->
                            loading = false
                            res.onSuccess { cnt ->
                                showSubDialog = false
                                Toast.makeText(ctx, "($cnt)", Toast.LENGTH_SHORT).show()
                            }.onFailure { e ->
                                errText = e.message ?: "Subscription fetch failed"
                            }
                        }
                    }
                ) { Text(strings.saveAndFetch, fontFamily = uiFont) }
            },
            dismissButton = {
                TextButton(enabled = !loading, onClick = { showSubDialog = false }) { Text(strings.cancel, fontFamily = uiFont) }
            }
        )
    }

    if (showManualDialog) {
        val existing = editingProfile
        var name by remember(existing) { mutableStateOf(existing?.name.orEmpty()) }
        var pubkey by remember(existing) { mutableStateOf(existing?.pubkeyB64.orEmpty()) }
        var psk by remember(existing) { mutableStateOf(existing?.pskB64.orEmpty()) }
        var domains by remember(existing) { mutableStateOf(existing?.domains?.joinToString(", ").orEmpty()) }
        var carrier by remember(existing) { mutableStateOf(existing?.carrier ?: "auto") }
        var encoding by remember(existing) { mutableStateOf(existing?.encoding ?: "base36") }
        var mode by remember(existing) { mutableStateOf(existing?.mode ?: "speed") }
        var errText by remember(existing) { mutableStateOf<String?>(null) }

        AlertDialog(
            onDismissRequest = { showManualDialog = false },
            containerColor = SignalColors.Card,
            title = { Text(if (existing == null) strings.newProfileTitle else strings.editProfileTitle, fontFamily = uiFont) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text(strings.nameLabel, fontFamily = uiFont) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = domains, onValueChange = { domains = it; errText = null }, label = { Text(strings.domainsLabel, fontFamily = uiFont) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = pubkey, onValueChange = { pubkey = it; errText = null }, label = { Text(strings.pubkeyLabel, fontFamily = uiFont) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = psk, onValueChange = { psk = it; errText = null }, label = { Text(strings.pskOptionalLabel, fontFamily = uiFont) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    if (errText != null) {
                        Text(errText!!, color = SignalColors.Coral, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    Text(strings.carrierAutoHint, fontSize = 11.sp, fontFamily = uiFont, color = SignalColors.TextMuted)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("base36", "base32").forEach { e ->
                            FilterChip(selected = encoding == e, onClick = { encoding = e }, label = { Text(e.uppercase(), fontSize = 10.sp) })
                        }
                        listOf("speed", "stealth").forEach { m ->
                            FilterChip(selected = mode == m, onClick = { mode = m }, label = { Text(m.uppercase(), fontSize = 10.sp) })
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    onSaveManual(existing?.id, name, pubkey, domains, carrier, encoding, mode, psk)
                        .onSuccess { showManualDialog = false }
                        .onFailure { errText = it.message ?: "Error" }
                }) { Text(strings.save, fontFamily = uiFont) }
            },
            dismissButton = {
                TextButton(onClick = { showManualDialog = false }) { Text(strings.cancel, fontFamily = uiFont) }
            }
        )
    }
}
