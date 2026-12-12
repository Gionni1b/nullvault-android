package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.ui.VaultUiState
import com.example.ui.theme.NullVaultMonoTextStyle
import com.example.ui.theme.SecurityDanger
import com.example.ui.theme.SecurityWarning
import com.keyguard.security.PasswordGenerator
import com.keyguard.security.PasswordOptions
import com.keyguard.security.PasswordStrengthLevel
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorScreen(
  uiState: VaultUiState,
  onOptionsChange: (PasswordOptions) -> Unit,
  onRegenerate: () -> Unit,
  onCopyPassword: (String) -> Unit,
) {
  val options = uiState.generatorOptions
  val generated = uiState.generatedPassword
  val strength =
    remember(generated) {
      val chars = generated.toCharArray()
      PasswordGenerator.estimateStrength(chars).also { chars.fill('\u0000') }
    }

  val digitColor = MaterialTheme.colorScheme.primary
  val symbolColor = MaterialTheme.colorScheme.secondary
  val textColor = MaterialTheme.colorScheme.onSurface

  val styledPassword =
    remember(generated, digitColor, symbolColor, textColor) {
      buildAnnotatedString {
        for (ch in generated) {
          val color =
            when {
              ch.isDigit() -> digitColor
              !ch.isLetter() -> symbolColor
              else -> textColor
            }
          withStyle(SpanStyle(color = color)) { append(ch) }
        }
      }
    }

  Scaffold(
    contentWindowInsets = WindowInsets(0, 0, 0, 0),
    topBar = {
      TopAppBar(
        title = {
          Column {
            Text(
              text = "Password Generator",
              style = MaterialTheme.typography.titleLarge,
            )
            Text(
              text = "Backed by java.security.SecureRandom",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
          }
        },
      )
    },
  ) { innerPadding ->
    Box(
      modifier = Modifier.fillMaxSize().padding(innerPadding),
      contentAlignment = Alignment.TopCenter,
    ) {
      Column(
        modifier =
          Modifier
            .fillMaxSize()
            .widthIn(max = 620.dp)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
      ) {
        Card(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(22.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
          ) {
            Surface(
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
              shape = RoundedCornerShape(14.dp),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Text(
                text = styledPassword,
                style =
                  MaterialTheme.typography.titleLarge
                    .merge(NullVaultMonoTextStyle)
                    .copy(
                      fontSize = 20.sp,
                      lineHeight = 28.sp,
                    ),
                modifier = Modifier.padding(16.dp).testTag("generator_password_output"),
              )
            }

            val strengthColor: Color =
              when (strength.level) {
                PasswordStrengthLevel.WEAK -> SecurityDanger
                PasswordStrengthLevel.FAIR -> SecurityWarning
                PasswordStrengthLevel.STRONG -> MaterialTheme.colorScheme.secondary
                PasswordStrengthLevel.EXCELLENT -> MaterialTheme.colorScheme.primary
              }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
              LinearProgressIndicator(
                progress = { strength.progress },
                color = strengthColor,
                trackColor = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.fillMaxWidth().height(6.dp),
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
              ) {
                Text(
                  text = "${strength.level.label} Entropy",
                  style = MaterialTheme.typography.labelMedium,
                  color = strengthColor,
                )
                Text(
                  text = "${strength.entropyBits.toInt()} bits",
                  style = MaterialTheme.typography.labelMedium.merge(NullVaultMonoTextStyle),
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
              }
            }

            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
              OutlinedButton(
                onClick = onRegenerate,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("generator_refresh_button"),
              ) {
                Icon(imageVector = Icons.Default.Refresh, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text("Regenerate")
              }
              Button(
                onClick = { onCopyPassword(generated) },
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.weight(1f).height(48.dp).testTag("generator_copy_button"),
              ) {
                Icon(imageVector = Icons.Default.ContentCopy, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text("Copy")
              }
            }
          }
        }

        Card(
          modifier = Modifier.fillMaxWidth(),
          shape = RoundedCornerShape(22.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        ) {
          Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(
                text = "Length",
                style = MaterialTheme.typography.titleMedium,
              )
              Text(
                text = "${options.length} characters",
                style = MaterialTheme.typography.titleMedium.merge(NullVaultMonoTextStyle),
                color = MaterialTheme.colorScheme.primary,
              )
            }
            Slider(
              value = options.length.toFloat(),
              onValueChange = { onOptionsChange(options.copy(length = it.roundToInt())) },
              valueRange = 8f..64f,
              modifier = Modifier.testTag("generator_length_slider"),
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            GeneratorToggleRow(
              label = "Uppercase (A-Z)",
              checked = options.includeUppercase,
              testTag = "generator_toggle_upper",
              onCheckedChange = { onOptionsChange(options.copy(includeUppercase = it)) },
            )
            GeneratorToggleRow(
              label = "Lowercase (a-z)",
              checked = options.includeLowercase,
              testTag = "generator_toggle_lower",
              onCheckedChange = { onOptionsChange(options.copy(includeLowercase = it)) },
            )
            GeneratorToggleRow(
              label = "Digits (0-9)",
              checked = options.includeDigits,
              testTag = "generator_toggle_digits",
              onCheckedChange = { onOptionsChange(options.copy(includeDigits = it)) },
            )
            GeneratorToggleRow(
              label = "Symbols (!@#\$%…)",
              checked = options.includeSymbols,
              testTag = "generator_toggle_symbols",
              onCheckedChange = { onOptionsChange(options.copy(includeSymbols = it)) },
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
            GeneratorToggleRow(
              label = "Exclude Ambiguous (0, O, o, 1, l, I)",
              checked = options.excludeAmbiguous,
              testTag = "generator_toggle_ambiguous",
              onCheckedChange = { onOptionsChange(options.copy(excludeAmbiguous = it)) },
            )
          }
        }
      }
    }
  }
}

@Composable
private fun GeneratorToggleRow(
  label: String,
  checked: Boolean,
  testTag: String,
  onCheckedChange: (Boolean) -> Unit,
) {
  Row(
    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.SpaceBetween,
  ) {
    Text(
      text = label,
      style = MaterialTheme.typography.bodyLarge,
      modifier = Modifier.weight(1f),
    )
    Switch(
      checked = checked,
      onCheckedChange = onCheckedChange,
      modifier = Modifier.testTag(testTag),
    )
  }
}
