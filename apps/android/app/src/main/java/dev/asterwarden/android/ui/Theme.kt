package dev.asterwarden.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.cos
import kotlin.math.sin

val AsterBlue = Color(0xFF0A66FF)
val AsterIndigo = Color(0xFF2563EB)
val AsterEmerald = Color(0xFF10B981)
val AsterAmber = Color(0xFFF59E0B)
val AsterRose = Color(0xFFEF4444)

// Crisp neutral Slate + Aster Blue palette (ZERO default Material 3 lilac/lavender!)
private val LightColors = lightColorScheme(
    primary = AsterBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE6F0FF),
    onPrimaryContainer = Color(0xFF0842A8),
    secondary = Color(0xFF334155),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE8F0FE),
    onSecondaryContainer = Color(0xFF0A56D6),
    tertiary = AsterEmerald,
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFD1FAE5),
    onTertiaryContainer = Color(0xFF065F46),
    background = Color(0xFFF4F6F9),
    onBackground = Color(0xFF0F172A),
    surface = Color.White,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEDF1F7),
    onSurfaceVariant = Color(0xFF64748B),
    surfaceTint = Color.Transparent,
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFFAFBFC),
    surfaceContainer = Color(0xFFF1F5F9),
    surfaceContainerHigh = Color(0xFFE8EEF5),
    surfaceContainerHighest = Color(0xFFDFE7F0),
    outline = Color(0xFFDCE3ED),
    outlineVariant = Color(0xFFE9EEF5),
    error = AsterRose,
    onError = Color.White,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF3B82F6),
    onPrimary = Color.White,
    primaryContainer = Color(0xFF172B52),
    onPrimaryContainer = Color(0xFFBFDBFE),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    secondaryContainer = Color(0xFF1A2A47),
    onSecondaryContainer = Color(0xFF93C5FD),
    tertiary = AsterEmerald,
    onTertiary = Color(0xFF064E3B),
    tertiaryContainer = Color(0xFF064E3B),
    onTertiaryContainer = Color(0xFFA7F3D0),
    background = Color(0xFF0B1018),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF121926),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1B2435),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceTint = Color.Transparent,
    surfaceContainerLowest = Color(0xFF080C13),
    surfaceContainerLow = Color(0xFF101724),
    surfaceContainer = Color(0xFF151E2E),
    surfaceContainerHigh = Color(0xFF1D283C),
    surfaceContainerHighest = Color(0xFF26344C),
    outline = Color(0xFF283549),
    outlineVariant = Color(0xFF1E293B),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
)

// Compact, information-dense mobile typography (tight tracking, crisp hierarchy)
private val AsterTypography = Typography(
    headlineSmall = TextStyle(fontSize = 19.sp, lineHeight = 25.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp),
    titleLarge = TextStyle(fontSize = 17.sp, lineHeight = 22.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.1).sp),
    titleMedium = TextStyle(fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    titleSmall = TextStyle(fontSize = 13.5.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 14.sp, lineHeight = 19.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Normal),
    bodySmall = TextStyle(fontSize = 11.5.sp, lineHeight = 16.sp, fontWeight = FontWeight.Normal),
    labelLarge = TextStyle(fontSize = 13.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium),
    labelMedium = TextStyle(fontSize = 11.5.sp, lineHeight = 15.sp, fontWeight = FontWeight.Medium),
    labelSmall = TextStyle(fontSize = 10.5.sp, lineHeight = 14.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.sp),
)

@Composable
fun AsterWardenTheme(
    themePref: String = "system",
    content: @Composable () -> Unit,
) {
    val dark = when (themePref) {
        "dark" -> true
        "light" -> false
        else -> isSystemInDarkTheme()
    }
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = AsterTypography,
        content = content,
    )
}

/**
 * Aster Warden iconic 6-spoke geometric `*` Asterisk brand mark.
 */
@Composable
fun AsterLogo(size: Dp = 44.dp, modifier: Modifier = Modifier) {
    val radius = size * 0.23f
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(radius))
            .background(
                Brush.linearGradient(
                    colors = listOf(Color(0xFF3B82F6), Color(0xFF2563EB), Color(0xFF1D4ED8)),
                ),
            ),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val cx = this.size.width / 2f
            val cy = this.size.height / 2f
            val r = this.size.minDimension * 0.297f
            val stroke = this.size.minDimension * 0.113f
            for (angleDeg in listOf(90.0, 30.0, 150.0)) {
                val rad = Math.toRadians(angleDeg)
                val dx = (r * cos(rad)).toFloat()
                val dy = (r * sin(rad)).toFloat()
                drawLine(
                    color = Color.White,
                    start = Offset(cx - dx, cy - dy),
                    end = Offset(cx + dx, cy + dy),
                    strokeWidth = stroke,
                    cap = StrokeCap.Round,
                )
            }
        }
    }
}

@Composable
fun ColoredPasswordText(
    password: String,
    fontSize: TextUnit = 13.5.sp,
    modifier: Modifier = Modifier,
) {
    val digitColor = MaterialTheme.colorScheme.primary
    val symbolColor = AsterAmber
    val letterColor = MaterialTheme.colorScheme.onSurface
    val styled = buildAnnotatedString {
        for (ch in password) {
            val c = when {
                ch.isDigit() -> digitColor
                !ch.isLetterOrDigit() -> symbolColor
                else -> letterColor
            }
            withStyle(SpanStyle(color = c, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium, letterSpacing = 0.sp)) {
                append(ch)
            }
        }
    }
    Text(text = styled, fontSize = fontSize, lineHeight = fontSize * 1.35f, modifier = modifier)
}
