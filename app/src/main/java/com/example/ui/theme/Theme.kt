package com.example.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext

private val NullVaultDarkColorScheme =
  darkColorScheme(
    primary = PrecisionEmerald,
    onPrimary = DeepSlate,
    primaryContainer = EmeraldContainerDark,
    onPrimaryContainer = EmeraldOnContainerDark,
    secondary = MintEmerald,
    onSecondary = DeepSlate,
    secondaryContainer = TealContainerDark,
    onSecondaryContainer = TealOnContainerDark,
    background = DeepSlate,
    onBackground = CrispAlabaster,
    surface = ElevatedSlate,
    onSurface = CrispAlabaster,
    surfaceVariant = HairlineSlate,
    onSurfaceVariant = MutedSlate,
    outline = HairlineSlate,
    outlineVariant = HairlineSlate,
    error = CrimsonAlert,
    onError = CrispAlabaster,
  )

private val NullVaultLightColorScheme =
  lightColorScheme(
    primary = PrecisionEmerald,
    onPrimary = DeepSlate,
    primaryContainer = EmeraldContainerLight,
    onPrimaryContainer = EmeraldOnContainerLight,
    secondary = TealSecondaryLight,
    onSecondary = LightSurface,
    secondaryContainer = TealContainerLight,
    onSecondaryContainer = TealOnContainerLight,
    background = CrispAlabaster,
    onBackground = DeepSlate,
    surface = LightSurface,
    onSurface = DeepSlate,
    surfaceVariant = SlateLightSurfaceVariant,
    onSurfaceVariant = SlateLightOnSurfaceVariant,
    outline = SlateLightOutline,
    outlineVariant = SlateLightOutline,
    error = CrimsonAlert,
    onError = LightSurface,
  )

@Composable
fun NullVaultTheme(
  darkTheme: Boolean = isSystemInDarkTheme(),
  dynamicColor: Boolean = false,
  content: @Composable () -> Unit,
) {
  val colorScheme =
    when {
      dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
        val context = LocalContext.current
        if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
      }
      darkTheme -> NullVaultDarkColorScheme
      else -> NullVaultLightColorScheme
    }

  MaterialTheme(
    colorScheme = colorScheme,
    typography = NullVaultTypography,
    content = content,
  )
}
