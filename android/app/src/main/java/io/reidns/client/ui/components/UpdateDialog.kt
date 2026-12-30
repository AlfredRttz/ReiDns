package io.reidns.client.ui.components

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.BuildConfig
import io.reidns.client.R
import io.reidns.client.model.formatBytes
import io.reidns.client.ui.theme.SignalColors
import io.reidns.client.update.InstallLaunchOutcome
import io.reidns.client.update.UpdateUiState

@Composable
fun UpdateDialog(
    state: UpdateUiState,
    onDismiss: () -> Unit,
    onDownloadAndInstall: ((InstallLaunchOutcome, String?) -> Unit) -> Unit
) {
    val info = state.available ?: return
    val ctx = LocalContext.current

    AlertDialog(
        onDismissRequest = { if (!state.downloading) onDismiss() },
        containerColor = SignalColors.Card,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Image(
                    painter = painterResource(R.drawable.reidns_logo_mark),
                    contentDescription = "ReiDns",
                    modifier = Modifier
                        .size(34.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color.Black)
                        .border(1.dp, SignalColors.Coffee.copy(alpha = 0.5f), RoundedCornerShape(8.dp))
                )
                Column {
                    Text(
                        text = "ReiDns Update Ready",
                        color = SignalColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )
                    Text(
                        text = "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) → v${info.versionName} (${info.tagName})",
                        color = SignalColors.Coffee,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = SignalColors.Elevated,
                    border = BorderStroke(1.dp, SignalColors.Border)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = info.apkName,
                                color = SignalColors.TextPrimary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = if (info.apkSizeBytes > 0L) formatBytes(info.apkSizeBytes) else "Signed release APK",
                                color = SignalColors.TextMuted,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        if (!info.expectedSha256.isNullOrBlank()) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Icon(
                                    Icons.Rounded.VerifiedUser,
                                    contentDescription = null,
                                    tint = SignalColors.Coffee,
                                    modifier = Modifier.size(14.dp)
                                )
                                Text(
                                    "SHA-256",
                                    color = SignalColors.Coffee,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }

                if (info.notes.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = SignalColors.Void,
                        border = BorderStroke(1.dp, SignalColors.Border)
                    ) {
                        Text(
                            text = info.notes,
                            color = SignalColors.TextSecondary,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 180.dp)
                                .verticalScroll(rememberScrollState())
                                .padding(10.dp)
                        )
                    }
                }

                if (state.downloading || state.verifying) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        LinearProgressIndicator(
                            progress = { if (state.verifying) 1f else state.progress },
                            modifier = Modifier.fillMaxWidth(),
                            color = SignalColors.Coffee,
                            trackColor = SignalColors.Elevated
                        )
                        Text(
                            text = if (state.verifying) {
                                "Verifying SHA-256 checksum…"
                            } else {
                                val pct = (state.progress * 100f).toInt()
                                "${formatBytes(state.downloadedBytes)} / ${formatBytes(state.totalBytes)} ($pct%)"
                            },
                            color = SignalColors.TextSecondary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }

                val errMsg = state.error
                if (!errMsg.isNullOrBlank()) {
                    Text(
                        text = errMsg,
                        color = SignalColors.Coral,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !state.downloading && !state.verifying,
                onClick = {
                    onDownloadAndInstall { outcome, err ->
                        when (outcome) {
                            InstallLaunchOutcome.LAUNCHED -> {
                                Toast.makeText(ctx, "Launching installer…", Toast.LENGTH_SHORT).show()
                            }
                            InstallLaunchOutcome.NEEDS_PERMISSION -> {
                                Toast.makeText(
                                    ctx,
                                    "Allow \"Install unknown apps\" for ReiDns, then tap Install again.",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                            InstallLaunchOutcome.FAILED -> {
                                Toast.makeText(ctx, err ?: "Update failed", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = SignalColors.CoffeeDeep,
                    contentColor = SignalColors.TextPrimary
                )
            ) {
                Icon(
                    if (state.readyApkPath != null) Icons.Rounded.SystemUpdate else Icons.Rounded.Download,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(5.dp))
                Text(
                    text = when {
                        state.downloading -> "Downloading…"
                        state.verifying -> "Verifying…"
                        state.readyApkPath != null -> "Install APK"
                        else -> "Update Now"
                    },
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedButton(
                    enabled = !state.downloading,
                    onClick = {
                        runCatching {
                            ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(info.releaseUrl)))
                        }
                    },
                    border = BorderStroke(1.dp, SignalColors.BorderBright)
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("GitHub", fontSize = 11.sp)
                }
                TextButton(enabled = !state.downloading, onClick = onDismiss) {
                    Text("Later", fontSize = 12.sp)
                }
            }
        }
    )
}
