package com.qrshield.app.presentation.scanner

import android.net.Uri
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.AppSettings

/**
 * Immutable UI state for the Scanner & Result workflow.
 */
sealed interface ScannerUiState {
    data object Idle : ScannerUiState
    data object Analyzing : ScannerUiState
    data class ResultReady(
        val result: AnalysisResult,
        val isFamilyMode: Boolean
    ) : ScannerUiState
    data class Error(val message: String) : ScannerUiState
}

/**
 * Unidirectional events sent from the UI to [ScannerViewModel].
 */
sealed interface ScannerUiEvent {
    data class OnBarcodeScanned(val rawContent: String) : ScannerUiEvent
    data class OnImagePicked(val uri: Uri) : ScannerUiEvent
    data object OnToggleFamilyMode : ScannerUiEvent
    data object OnScanAnother : ScannerUiEvent
    data object OnDismissOnboarding : ScannerUiEvent
}

/**
 * One-off side effects delivered via Channel.
 */
sealed interface ScannerEffect {
    data class TriggerHaptic(val isDangerous: Boolean) : ScannerEffect
    data class ShowMessage(val text: String) : ScannerEffect
}

data class ScannerContainerState(
    val uiState: ScannerUiState = ScannerUiState.Idle,
    val settings: AppSettings = AppSettings()
)
