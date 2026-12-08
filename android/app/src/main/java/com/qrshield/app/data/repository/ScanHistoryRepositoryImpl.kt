package com.qrshield.app.data.repository

import com.qrshield.app.data.local.ScanHistoryDao
import com.qrshield.app.data.local.ScanHistoryEntity
import com.qrshield.app.di.IoDispatcher
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.ScanSource
import com.qrshield.app.domain.repository.ScanHistoryRepository
import com.qrshield.app.domain.usecase.AnalyzeQrUseCase
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import javax.inject.Inject

/**
 * Room-backed repository persisting scan records offline on the device.
 */
class ScanHistoryRepositoryImpl @Inject constructor(
    private val dao: ScanHistoryDao,
    private val analyzeQrUseCase: AnalyzeQrUseCase,
    @IoDispatcher private val ioDispatcher: CoroutineDispatcher
) : ScanHistoryRepository {

    override fun observeHistory(
        query: String,
        category: QrCategory?,
        riskLevel: RiskLevel?
    ): Flow<List<AnalysisResult>> = dao.observeAll()
        .map { entities ->
            entities
                .filter { entity ->
                    val matchesCategory = category == null || entity.category == category.toKey()
                    val matchesRisk = riskLevel == null || entity.riskLevel == riskLevel.name
                    val q = query.trim().lowercase()
                    val matchesQuery = q.isBlank() ||
                        entity.summary.lowercase().contains(q) ||
                        entity.rawContent.lowercase().contains(q)
                    matchesCategory && matchesRisk && matchesQuery
                }
                .map { entity ->
                    val source = ScanSource.entries.firstOrNull { it.name == entity.source }
                        ?: ScanSource.CAMERA
                    analyzeQrUseCase(entity.rawContent, source).copy(
                        id = entity.id,
                        timestampMillis = entity.timestampMillis
                    )
                }
        }
        .flowOn(ioDispatcher)

    override suspend fun saveResult(result: AnalysisResult) = withContext(ioDispatcher) {
        dao.insert(
            ScanHistoryEntity(
                id = result.id,
                category = result.category.toKey(),
                threatScore = result.threatScore,
                riskLevel = result.riskLevel.name,
                timestampMillis = result.timestampMillis,
                rawContent = result.rawContent,
                summary = result.summary,
                source = result.source.name
            )
        )
    }

    override suspend fun getById(id: String): AnalysisResult? = withContext(ioDispatcher) {
        val entity = dao.getById(id) ?: return@withContext null
        val source = ScanSource.entries.firstOrNull { it.name == entity.source } ?: ScanSource.CAMERA
        analyzeQrUseCase(entity.rawContent, source).copy(
            id = entity.id,
            timestampMillis = entity.timestampMillis
        )
    }

    override suspend fun deleteById(id: String) = withContext(ioDispatcher) {
        dao.deleteById(id)
    }

    override suspend fun clearAll() = withContext(ioDispatcher) {
        dao.clearAll()
    }

    override suspend fun pruneOlderThan(cutoffMillis: Long) = withContext(ioDispatcher) {
        dao.deleteOlderThan(cutoffMillis)
    }

    private fun QrCategory.toKey(): String = when (this) {
        QrCategory.PAYMENT -> "PAYMENT"
        QrCategory.WIFI -> "WIFI"
        QrCategory.OTHER -> "OTHER"
    }
}
