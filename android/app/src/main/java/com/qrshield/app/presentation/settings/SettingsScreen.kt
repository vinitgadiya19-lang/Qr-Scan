package com.qrshield.app.presentation.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.qrshield.app.domain.model.AppSettings
import com.qrshield.app.domain.repository.SettingsRepository
import com.qrshield.app.presentation.theme.ShieldShapes
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val settingsRepository: SettingsRepository
) : ViewModel() {

    val settings: StateFlow<AppSettings> = settingsRepository.settings
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppSettings())

    fun setDarkTheme(enabled: Boolean) = viewModelScope.launch {
        settingsRepository.updateDarkTheme(enabled)
    }

    fun setFamilyDefault(enabled: Boolean) = viewModelScope.launch {
        settingsRepository.updateFamilyModeDefault(enabled)
    }

    fun setHaptic(enabled: Boolean) = viewModelScope.launch {
        settingsRepository.updateHapticFeedback(enabled)
    }

    fun setRetentionDays(days: Int) = viewModelScope.launch {
        settingsRepository.updateRetentionDays(days)
    }
}

@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    darkTheme: Boolean
) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Settings & Privacy", style = MaterialTheme.typography.displaySmall)

        SettingSwitchRow(
            title = "Dark Theme",
            subtitle = "Use dark surfaces with high-contrast verdict states",
            checked = settings.darkTheme,
            darkTheme = darkTheme,
            onCheckedChange = viewModel::setDarkTheme
        )
        SettingSwitchRow(
            title = "Family Mode Default",
            subtitle = "Open every scan as one simple Green, Yellow, or Red card",
            checked = settings.familyModeDefault,
            darkTheme = darkTheme,
            onCheckedChange = viewModel::setFamilyDefault
        )
        SettingSwitchRow(
            title = "Haptic Alerts",
            subtitle = "Vibrate when a dangerous QR code is detected",
            checked = settings.hapticFeedbackEnabled,
            darkTheme = darkTheme,
            onCheckedChange = viewModel::setHaptic
        )

        Card(
            shape = ShieldShapes.Card,
            border = ShieldShapes.cardBorder(darkTheme),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("History Retention", style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(7, 30, 90).forEach { days ->
                        FilterChip(
                            selected = settings.historyRetentionDays == days,
                            onClick = { viewModel.setRetentionDays(days) },
                            label = { Text("$days days") }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    darkTheme: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Card(
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, style = MaterialTheme.typography.bodyMedium)
            }
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
    }
}
