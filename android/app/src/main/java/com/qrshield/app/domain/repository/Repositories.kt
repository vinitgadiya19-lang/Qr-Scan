package com.qrshield.app.domain.repository

import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.AppSettings
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.WifiEnvironmentScan
import kotlinx.coroutines.flow.Flow

/**
 * Local persistence contract for scanned QR scorecards.
 */
interface ScanHistoryRepository {
    fun observeHistory(
        query: String = "",
        category: QrCategory? = null,
        riskLevel: RiskLevel? = null
    ): Flow<List<AnalysisResult>>

    suspend fun saveResult(result: AnalysisResult)
    suspend fun getById(id: String): AnalysisResult?
    suspend fun deleteById(id: String)
    suspend fun clearAll()
    suspend fun pruneOlderThan(cutoffMillis: Long)
}

/**
 * Persistence contract for user preferences stored via DataStore.
 */
interface SettingsRepository {
    val settings: Flow<AppSettings>
    suspend fun updateDarkTheme(enabled: Boolean)
    suspend fun updateFamilyModeDefault(enabled: Boolean)
    suspend fun updateHapticFeedback(enabled: Boolean)
    suspend fun updateRetentionDays(days: Int)
    suspend fun updateOptInSafeBrowsing(enabled: Boolean)
    suspend fun setOnboardingCompleted(completed: Boolean)
}

/**
 * Platform-backed Wi-Fi environment inspector abstracting WifiManager and runtime permissions.
 */
interface WifiInspectorRepository {
    suspend fun inspectEnvironment(ssid: String?, claimedSecurity: String): WifiEnvironmentScan
}

/**
 * Optional opt-in URL reputation check with offline fallback.
 */
interface OnlineReputationRepository {
    suspend fun checkUrlReputation(url: String): Boolean
}
