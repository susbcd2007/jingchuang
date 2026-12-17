package com.jingchuang.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 净窗品牌视觉色板（严格延续桌面版 MainForm.cs 与 iOS 版深青墨 + 翡翠青极简安全美学）。
 */
object JingColors {
    val Ink = Color(0xFF162D3A)
    val InkDeep = Color(0xFF0E222D)
    val HeaderTeal = Color(0xFF0B4C4F)
    val Accent = Color(0xFF006B60)
    val AccentDark = Color(0xFF00564E)
    val Mint = Color(0xFF8CE6C9)
    val MintSoft = Color(0xFFDCF3EA)
    val MintDarkContainer = Color(0xFF123630)
    val Muted = Color(0xFF536A77)
    val SubtleLine = Color(0xFFD4E0E3)
    val Paper = Color(0xFFF3F7F8)
    val Warning = Color(0xFFA14618)
    val WarningSoft = Color(0xFFFBF0EA)
    val WarningDarkContainer = Color(0xFF3A2318)
    val Danger = Color(0xFF9F381D)
    val DangerSoft = Color(0xFFFDF1EE)
    val DangerDarkContainer = Color(0xFF3E1C16)

    val HeaderGradient = Brush.linearGradient(
        colors = listOf(Ink, HeaderTeal)
    )
}

private val LightColors = lightColorScheme(
    primary = JingColors.Accent,
    onPrimary = Color.White,
    primaryContainer = JingColors.MintSoft,
    onPrimaryContainer = JingColors.AccentDark,
    secondary = JingColors.Ink,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE3ECEF),
    onSecondaryContainer = JingColors.Ink,
    background = JingColors.Paper,
    onBackground = JingColors.Ink,
    surface = Color.White,
    onSurface = JingColors.Ink,
    surfaceVariant = Color(0xFFE9F0F2),
    onSurfaceVariant = JingColors.Muted,
    outline = JingColors.SubtleLine,
    error = JingColors.Danger,
    onError = Color.White,
    errorContainer = JingColors.DangerSoft,
    onErrorContainer = JingColors.Danger
)

private val DarkColors = darkColorScheme(
    primary = JingColors.Mint,
    onPrimary = JingColors.InkDeep,
    primaryContainer = JingColors.MintDarkContainer,
    onPrimaryContainer = JingColors.Mint,
    secondary = Color(0xFF8FB4C4),
    onSecondary = JingColors.InkDeep,
    secondaryContainer = Color(0xFF1F323D),
    onSecondaryContainer = Color(0xFFD7E6EC),
    background = Color(0xFF0D151A),
    onBackground = Color(0xFFEBF2F5),
    surface = Color(0xFF142129),
    onSurface = Color(0xFFEBF2F5),
    surfaceVariant = Color(0xFF1C2D37),
    onSurfaceVariant = Color(0xFF9AB0BC),
    outline = Color(0xFF2B414E),
    error = Color(0xFFFF8F75),
    onError = Color(0xFF3E1108),
    errorContainer = JingColors.DangerDarkContainer,
    onErrorContainer = Color(0xFFFFC7BA)
)

@Composable
fun JingChuangTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}

object JingFormat {
    fun bytes(raw: Long): String {
        val value = raw.coerceAtLeast(0L)
        return when {
            value >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
            value >= 1024L * 1024L -> String.format(Locale.US, "%.1f MB", value / (1024.0 * 1024.0))
            value >= 1024L -> String.format(Locale.US, "%.1f KB", value / 1024.0)
            else -> "$value B"
        }
    }

    fun time(epochMs: Long): String {
        val fmt = SimpleDateFormat("HH:mm:ss", Locale.CHINA)
        return fmt.format(Date(epochMs))
    }
}
