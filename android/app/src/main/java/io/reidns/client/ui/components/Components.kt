package io.reidns.client.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.reidns.client.ui.theme.LocalIsRtl
import io.reidns.client.ui.theme.LocalUiMonoFont
import io.reidns.client.ui.theme.SignalColors
import kotlin.math.max

@Composable
fun BentoCard(
    modifier: Modifier = Modifier,
    borderColor: Color = SignalColors.Border,
    containerColor: Color = SignalColors.Card,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(18.dp),
        color = containerColor,
        border = BorderStroke(1.dp, borderColor)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            content = content
        )
    }
}

@Composable
fun SignalBadge(
    text: String,
    accent: Color,
    background: Color = accent.copy(alpha = 0.14f),
    modifier: Modifier = Modifier
) {
    val isRtl = LocalIsRtl.current
    val font = LocalUiMonoFont.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        color = background,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f))
    ) {
        Text(
            text = text,
            color = accent,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = font,
            letterSpacing = if (isRtl) 0.sp else 0.5.sp,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
fun MetricCell(
    label: String,
    value: String,
    accent: Color = SignalColors.TextPrimary,
    modifier: Modifier = Modifier
) {
    val isRtl = LocalIsRtl.current
    val labelFont = LocalUiMonoFont.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = SignalColors.Elevated,
        border = BorderStroke(1.dp, SignalColors.Border)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = if (isRtl) label else label.uppercase(),
                color = SignalColors.TextMuted,
                fontSize = 10.sp,
                fontFamily = labelFont,
                letterSpacing = if (isRtl) 0.sp else 0.6.sp
            )
            Text(
                text = value,
                color = accent,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = labelFont,
                letterSpacing = 0.sp
            )
        }
    }
}

@Composable
fun SegmentedModeSwitch(
    options: List<Pair<String, String>>,
    selectedId: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val font = LocalUiMonoFont.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = SignalColors.Void,
        border = BorderStroke(1.dp, SignalColors.Border)
    ) {
        Row(
            modifier = Modifier.padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            options.forEach { (id, label) ->
                val selected = id == selectedId
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(9.dp))
                        .background(if (selected) SignalColors.Elevated else Color.Transparent)
                        .clickable { onSelect(id) }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        color = if (selected) SignalColors.Coffee else SignalColors.TextSecondary,
                        fontSize = 12.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                        fontFamily = font,
                        letterSpacing = 0.sp
                    )
                }
            }
        }
    }
}

@Composable
fun DualSparkline(
    rxSamples: List<Long>,
    txSamples: List<Long>,
    modifier: Modifier = Modifier
) {
    val peakLong = max(1L, max(rxSamples.maxOrNull() ?: 0L, txSamples.maxOrNull() ?: 0L))
    val peak = peakLong.toFloat()
    val peakLabel = if (peakLong <= 1L) "" else {
        if (peakLong < 1024L) "${peakLong} B/s"
        else if (peakLong < 1024L * 1024L) String.format("%.0f KB/s", peakLong / 1024.0)
        else String.format("%.1f MB/s", peakLong / (1024.0 * 1024.0))
    }
    Box(modifier = modifier.fillMaxWidth()) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(68.dp)
        ) {
            val w = size.width
            val h = size.height
            val pad = 4f

            drawLine(
                color = SignalColors.Border,
                start = Offset(0f, h - pad),
                end = Offset(w, h - pad),
                strokeWidth = 1f
            )
            drawLine(
                color = SignalColors.Border.copy(alpha = 0.5f),
                start = Offset(0f, h / 2f),
                end = Offset(w, h / 2f),
                strokeWidth = 1f
            )
            drawLine(
                color = SignalColors.Border.copy(alpha = 0.35f),
                start = Offset(0f, pad),
                end = Offset(w, pad),
                strokeWidth = 1f
            )

            fun drawSeries(data: List<Long>, color: Color, fill: Boolean) {
                if (data.size < 2) return
                val step = w / (data.size - 1).coerceAtLeast(1)
                val path = Path()
                val fillPath = Path()
                data.forEachIndexed { idx, v ->
                    val x = idx * step
                    val y = (h - pad) - ((v / peak) * (h - pad * 2))
                    if (idx == 0) {
                        path.moveTo(x, y)
                        fillPath.moveTo(x, h - pad)
                        fillPath.lineTo(x, y)
                    } else {
                        path.lineTo(x, y)
                        fillPath.lineTo(x, y)
                    }
                }
                if (fill) {
                    fillPath.lineTo(w, h - pad)
                    fillPath.close()
                    drawPath(
                        path = fillPath,
                        brush = Brush.verticalGradient(
                            colors = listOf(color.copy(alpha = 0.28f), Color.Transparent)
                        )
                    )
                }
                drawPath(
                    path = path,
                    color = color,
                    style = Stroke(width = 3f, cap = StrokeCap.Round, join = StrokeJoin.Round)
                )
            }

            drawSeries(rxSamples, SignalColors.Coffee, fill = true)
            drawSeries(txSamples, SignalColors.Amber, fill = false)
        }
        if (peakLabel.isNotEmpty()) {
            Text(
                text = "peak $peakLabel",
                color = SignalColors.TextMuted,
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(top = 2.dp, end = 2.dp)
            )
        }
    }
}

@Composable
fun StatusDot(color: Color, sizeDp: Int = 8) {
    Box(
        modifier = Modifier
            .size(sizeDp.dp)
            .clip(CircleShape)
            .background(color)
    )
}
