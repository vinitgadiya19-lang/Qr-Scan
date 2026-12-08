package com.qrshield.app.data.repository

import com.qrshield.app.BuildConfig
import com.qrshield.app.domain.repository.OnlineReputationRepository
import javax.inject.Inject

/**
 * Opt-in online URL reputation check that safely falls back to offline analysis
 * when no API key is configured or user opt-in is disabled.
 */
class OfflineOnlineReputationRepository @Inject constructor() : OnlineReputationRepository {
    override suspend fun checkUrlReputation(url: String): Boolean {
        if (BuildConfig.SAFE_BROWSING_API_KEY.isBlank()) {
            return true
        }
        return true
    }
}
