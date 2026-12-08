package com.qrshield.app

import android.net.Uri
import app.cash.turbine.test
import com.qrshield.app.data.scanner.MlKitQrImageDecoder
import com.qrshield.app.domain.analyzer.GenericQrAnalyzer
import com.qrshield.app.domain.analyzer.PaymentQrAnalyzer
import com.qrshield.app.domain.analyzer.UrlQrAnalyzer
import com.qrshield.app.domain.analyzer.WifiQrAnalyzer
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.AppSettings
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.SignalRating
import com.qrshield.app.domain.model.WifiEnvironmentScan
import com.qrshield.app.domain.repository.ScanHistoryRepository
import com.qrshield.app.domain.repository.SettingsRepository
import com.qrshield.app.domain.repository.WifiInspectorRepository
import com.qrshield.app.domain.usecase.AnalyzePaymentQrUseCase
import com.qrshield.app.domain.usecase.AnalyzeQrUseCase
import com.qrshield.app.domain.usecase.AnalyzeUrlUseCase
import com.qrshield.app.domain.usecase.AnalyzeWifiQrUseCase
import com.qrshield.app.domain.usecase.BuildThreatContextUseCase
import com.qrshield.app.domain.usecase.CalculateSafetyScoreUseCase
import com.qrshield.app.domain.usecase.ClassifyQrUseCase
import com.qrshield.app.domain.usecase.DetermineActionAvailabilityUseCase
import com.qrshield.app.presentation.scanner.ScannerEffect
import com.qrshield.app.presentation.scanner.ScannerUiEvent
import com.qrshield.app.presentation.scanner.ScannerUiState
import com.qrshield.app.presentation.scanner.ScannerViewModel
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScannerViewModelTest {

    private val testDispatcher = StandardTestDispatcher()
    private lateinit var fakeHistory: FakeScanHistoryRepository
    private lateinit var fakeSettings: FakeSettingsRepository
    private lateinit var fakeWifi: WifiInspectorRepository
    private lateinit var mockDecoder: MlKitQrImageDecoder
    private lateinit var viewModel: ScannerViewModel

    @Before
    fun setup() {
        Dispatchers.setMain(testDispatcher)
        fakeHistory = FakeScanHistoryRepository()
        fakeSettings = FakeSettingsRepository()
        fakeWifi = WifiInspectorRepository { _, _ ->
            WifiEnvironmentScan(-50, SignalRating.EXCELLENT, false, false, "OK")
        }
        mockDecoder = mockk(relaxed = true)

        val analyzeQrUseCase = AnalyzeQrUseCase(
            classifyQrUseCase = ClassifyQrUseCase(),
            analyzePaymentQrUseCase = AnalyzePaymentQrUseCase(PaymentQrAnalyzer()),
            analyzeWifiQrUseCase = AnalyzeWifiQrUseCase(WifiQrAnalyzer(), fakeWifi),
            analyzeUrlUseCase = AnalyzeUrlUseCase(UrlQrAnalyzer(), GenericQrAnalyzer()),
            calculateSafetyScoreUseCase = CalculateSafetyScoreUseCase(),
            determineActionAvailabilityUseCase = DetermineActionAvailabilityUseCase(),
            buildThreatContextUseCase = BuildThreatContextUseCase()
        )

        viewModel = ScannerViewModel(analyzeQrUseCase, fakeHistory, fakeSettings, mockDecoder)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `scanning dangerous QR emits ResultReady with disabled action and haptic alert`() = runTest {
        viewModel.effects.test {
            viewModel.onEvent(ScannerUiEvent.OnBarcodeScanned("http://paypa1.xyz/update.apk"))
            testDispatcher.scheduler.advanceUntilIdle()

            val state = viewModel.state.value.uiState as ScannerUiState.ResultReady
            assertTrue(state.result.threatScore >= 50)
            assertFalse(state.result.actionAvailability.isEnabled)
            assertEquals(1, fakeHistory.saved.size)

            val effect = awaitItem() as ScannerEffect.TriggerHaptic
            assertTrue(effect.isDangerous)
        }
    }

    @Test
    fun `gallery image decode failure emits Error state`() = runTest {
        val uri = mockk<Uri>()
        coEvery { mockDecoder.decodeFromUri(uri) } returns null

        viewModel.onEvent(ScannerUiEvent.OnImagePicked(uri))
        testDispatcher.scheduler.advanceUntilIdle()

        assertTrue(viewModel.state.value.uiState is ScannerUiState.Error)
    }

    @Test
    fun `toggling family mode flips ResultReady flag without re-analyzing`() = runTest {
        viewModel.onEvent(ScannerUiEvent.OnBarcodeScanned("https://kotlinlang.org"))
        testDispatcher.scheduler.advanceUntilIdle()

        val initial = viewModel.state.value.uiState as ScannerUiState.ResultReady
        assertFalse(initial.isFamilyMode)

        viewModel.onEvent(ScannerUiEvent.OnToggleFamilyMode)
        val toggled = viewModel.state.value.uiState as ScannerUiState.ResultReady
        assertTrue(toggled.isFamilyMode)
    }
}

private class FakeScanHistoryRepository : ScanHistoryRepository {
    val saved = mutableListOf<AnalysisResult>()
    private val flow = MutableStateFlow<List<AnalysisResult>>(emptyList())

    override fun observeHistory(query: String, category: QrCategory?, riskLevel: RiskLevel?): Flow<List<AnalysisResult>> =
        flow.map { it }

    override suspend fun saveResult(result: AnalysisResult) {
        saved.add(result)
        flow.value = saved.toList()
    }

    override suspend fun getById(id: String) = saved.firstOrNull { it.id == id }
    override suspend fun deleteById(id: String) { saved.removeAll { it.id == id } }
    override suspend fun clearAll() { saved.clear() }
    override suspend fun pruneOlderThan(cutoffMillis: Long) { saved.removeAll { it.timestampMillis < cutoffMillis } }
}

private class FakeSettingsRepository : SettingsRepository {
    private val flow = MutableStateFlow(AppSettings())
    override val settings: Flow<AppSettings> = flow
    override suspend fun updateDarkTheme(enabled: Boolean) { flow.value = flow.value.copy(darkTheme = enabled) }
    override suspend fun updateFamilyModeDefault(enabled: Boolean) { flow.value = flow.value.copy(familyModeDefault = enabled) }
    override suspend fun updateHapticFeedback(enabled: Boolean) { flow.value = flow.value.copy(hapticFeedbackEnabled = enabled) }
    override suspend fun updateRetentionDays(days: Int) { flow.value = flow.value.copy(historyRetentionDays = days) }
    override suspend fun updateOptInSafeBrowsing(enabled: Boolean) { flow.value = flow.value.copy(optInSafeBrowsing = enabled) }
    override suspend fun setOnboardingCompleted(completed: Boolean) { flow.value = flow.value.copy(onboardingCompleted = completed) }
}
