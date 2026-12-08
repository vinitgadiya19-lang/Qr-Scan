package com.qrshield.app.data.repository

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import com.qrshield.app.domain.model.AppSettings
import com.qrshield.app.domain.repository.SettingsRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject

/**
 * DataStore-backed settings repository keeping all preferences local.
 */
class SettingsRepositoryImpl @Inject constructor(
    private val dataStore: DataStore<Preferences>
) : SettingsRepository {

    override val settings: Flow<AppSettings> = dataStore.data.map { prefs ->
        AppSettings(
            darkTheme = prefs[KEY_DARK_THEME] ?: true,
            familyModeDefault = prefs[KEY_FAMILY_DEFAULT] ?: false,
            hapticFeedbackEnabled = prefs[KEY_HAPTIC] ?: true,
            historyRetentionDays = prefs[KEY_RETENTION_DAYS] ?: 30,
            optInSafeBrowsing = prefs[KEY_SAFE_BROWSING] ?: false,
            onboardingCompleted = prefs[KEY_ONBOARDING_DONE] ?: false
        )
    }

    override suspend fun updateDarkTheme(enabled: Boolean) {
        dataStore.edit { it[KEY_DARK_THEME] = enabled }
    }

    override suspend fun updateFamilyModeDefault(enabled: Boolean) {
        dataStore.edit { it[KEY_FAMILY_DEFAULT] = enabled }
    }

    override suspend fun updateHapticFeedback(enabled: Boolean) {
        dataStore.edit { it[KEY_HAPTIC] = enabled }
    }

    override suspend fun updateRetentionDays(days: Int) {
        dataStore.edit { it[KEY_RETENTION_DAYS] = days }
    }

    override suspend fun updateOptInSafeBrowsing(enabled: Boolean) {
        dataStore.edit { it[KEY_SAFE_BROWSING] = enabled }
    }

    override suspend fun setOnboardingCompleted(completed: Boolean) {
        dataStore.edit { it[KEY_ONBOARDING_DONE] = completed }
    }

    private companion object {
        val KEY_DARK_THEME = booleanPreferencesKey("dark_theme")
        val KEY_FAMILY_DEFAULT = booleanPreferencesKey("family_mode_default")
        val KEY_HAPTIC = booleanPreferencesKey("haptic_feedback")
        val KEY_RETENTION_DAYS = intPreferencesKey("history_retention_days")
        val KEY_SAFE_BROWSING = booleanPreferencesKey("opt_in_safe_browsing")
        val KEY_ONBOARDING_DONE = booleanPreferencesKey("onboarding_completed")
    }
}
