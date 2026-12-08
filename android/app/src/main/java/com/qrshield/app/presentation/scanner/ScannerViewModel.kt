package com.qrshield.app.presentation.scanner

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.qrshield.app.data.scanner.MlKitQrImageDecoder
import com.qrshield.app.domain.model.RiskThresholds
import com.qrshield.app.domain.model.ScanSource
import com.qrshield.app.domain.repository.ScanHistoryRepository
import com.qrshield.app.domain.repository.SettingsRepository
import com.qrshield.app.domain.usecase.AnalyzeQrUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

/**
 * ViewModel driving live QR camera scanning, gallery decoding, and Scorecard state.
 */
@HiltViewModel
class ScannerViewModel @Inject constructor(
    private val analyzeQrUseCase: AnalyzeQrUseCase,
    private val historyRepository: ScanHistoryRepository,
    private val settingsRepository: SettingsRepository,
    private val qrImageDecoder: MlKitQrImageDecoder
) : ViewModel() {

    private val _state = MutableStateFlow(ScannerContainerState())
    val state: StateFlow<ScannerContainerState> = _state.asStateFlow()

    private val _effects = Channel<ScannerEffect>(Channel.BUFFERED)
    val effects = _effects.receiveAsFlow()

    init {
        settingsRepository.settings
            .onEach { prefs ->
                _state.update { it.copy(settings = prefs) }
            }
            .launchIn(viewModelScope)
    }

    fun onEvent(event: ScannerUiEvent) {
        when (event) {
            is ScannerUiEvent.OnBarcodeScanned -> processRawQr(event.rawContent, ScanSource.CAMERA)
            is ScannerUiEvent.OnImagePicked -> decodeAndAnalyzeUri(event.uri)
            ScannerUiEvent.OnToggleFamilyMode -> toggleFamilyMode()
            ScannerUiEvent.OnScanAnother -> _state.update { it.copy(uiState = ScannerUiState.Idle) }
            ScannerUiEvent.OnDismissOnboarding -> viewModelScope.launch {
                settingsRepository.setOnboardingCompleted(true)
            }
        }
    }

    fun loadExistingResult(resultId: String) {
        viewModelScope.launch {
            val saved = historyRepository.getById(resultId)
            if (saved != null) {
                _state.update {
                    it.copy(
                        uiState = ScannerUiState.ResultReady(
                            result = saved,
                            isFamilyMode = it.settings.familyModeDefault
                        )
                    )
                }
            }
        }
    }

    private fun decodeAndAnalyzeUri(uri: Uri) {
        viewModelScope.launch {
            _state.update { it.copy(uiState = ScannerUiState.Analyzing) }
            val decoded = runCatching { qrImageDecoder.decodeFromUri(uri) }.getOrNull()
            if (decoded.isNullOrBlank()) {
                _state.update {
                    it.copy(
                        uiState = ScannerUiState.Error(
                            "No QR code found in that image. Choose a clearer screenshot or photo."
                        )
                    )
                }
            } else {
                processRawQr(decoded, ScanSource.GALLERY)
            }
        }
    }

    private fun processRawQr(rawContent: String, source: ScanSource) {
        if (rawContent.isBlank()) return
        viewModelScope.launch {
            _state.update { it.copy(uiState = ScannerUiState.Analyzing) }
            val result = analyzeQrUseCase(rawContent, source)
            historyRepository.saveResult(result)
            _state.update { current ->
                current.copy(
                    uiState = ScannerUiState.ResultReady(
                        result = result,
                        isFamilyMode = current.settings.familyModeDefault
                    )
                )
            }
            if (_state.value.settings.hapticFeedbackEnabled) {
                _effects.send(
                    ScannerEffect.TriggerHaptic(result.threatScore >= RiskThresholds.DANGEROUS_MIN)
                )
            }
        }
    }

    private fun toggleFamilyMode() {
        _state.update { current ->
            val ready = current.uiState as? ScannerUiState.ResultReady ?: return@update current
            current.copy(uiState = ready.copy(isFamilyMode = !ready.isFamilyMode))
        }
    }
}
