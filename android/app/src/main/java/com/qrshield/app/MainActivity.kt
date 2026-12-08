package com.qrshield.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.qrshield.app.data.scanner.MlKitQrImageDecoder
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskThresholds
import com.qrshield.app.presentation.history.HistoryScreen
import com.qrshield.app.presentation.history.HistoryViewModel
import com.qrshield.app.presentation.result.ScorecardScreen
import com.qrshield.app.presentation.scanner.ScannerEffect
import com.qrshield.app.presentation.scanner.ScannerScreen
import com.qrshield.app.presentation.scanner.ScannerUiEvent
import com.qrshield.app.presentation.scanner.ScannerUiState
import com.qrshield.app.presentation.scanner.ScannerViewModel
import com.qrshield.app.presentation.settings.SettingsScreen
import com.qrshield.app.presentation.settings.SettingsViewModel
import com.qrshield.app.presentation.theme.QrShieldTheme
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    @Inject
    lateinit var mlKitDecoder: MlKitQrImageDecoder

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val scannerViewModel: ScannerViewModel = hiltViewModel()
            val container by scannerViewModel.state.collectAsStateWithLifecycle()
            val darkTheme = container.settings.darkTheme
            val navController = rememberNavController()
            val backStackEntry by navController.currentBackStackEntryAsState()
            val currentRoute = backStackEntry?.destination?.route

            LaunchedEffect(Unit) {
                scannerViewModel.effects.collect { effect ->
                    when (effect) {
                        is ScannerEffect.TriggerHaptic -> vibrateFeedback(effect.isDangerous)
                        is ScannerEffect.ShowMessage -> Unit
                    }
                }
            }

            QrShieldTheme(darkTheme = darkTheme) {
                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            NavigationBarItem(
                                selected = currentRoute == "scanner",
                                onClick = { navController.navigate("scanner") { launchSingleTop = true } },
                                icon = { Icon(Icons.Default.QrCodeScanner, contentDescription = "Scanner") },
                                label = { Text("Scan") }
                            )
                            NavigationBarItem(
                                selected = currentRoute == "history",
                                onClick = { navController.navigate("history") { launchSingleTop = true } },
                                icon = { Icon(Icons.Default.History, contentDescription = "History") },
                                label = { Text("History") }
                            )
                            NavigationBarItem(
                                selected = currentRoute == "settings",
                                onClick = { navController.navigate("settings") { launchSingleTop = true } },
                                icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                                label = { Text("Settings") }
                            )
                        }
                    }
                ) { innerPadding ->
                    NavHost(
                        navController = navController,
                        startDestination = "scanner",
                        modifier = Modifier.padding(innerPadding)
                    ) {
                        composable("scanner") {
                            when (val ui = container.uiState) {
                                is ScannerUiState.ResultReady -> ScorecardScreen(
                                    result = ui.result,
                                    isFamilyMode = ui.isFamilyMode,
                                    darkTheme = darkTheme,
                                    onToggleFamilyMode = { scannerViewModel.onEvent(ScannerUiEvent.OnToggleFamilyMode) },
                                    onScanAnother = { scannerViewModel.onEvent(ScannerUiEvent.OnScanAnother) },
                                    onExecuteAllowedAction = { res -> launchSafeAction(res) }
                                )
                                else -> ScannerScreen(
                                    uiState = ui,
                                    showOnboarding = !container.settings.onboardingCompleted,
                                    darkTheme = darkTheme,
                                    decoder = mlKitDecoder,
                                    onEvent = scannerViewModel::onEvent
                                )
                            }
                        }

                        composable("history") {
                            val historyVm: HistoryViewModel = hiltViewModel()
                            HistoryScreen(
                                viewModel = historyVm,
                                darkTheme = darkTheme,
                                onOpenResult = { id ->
                                    scannerViewModel.loadExistingResult(id)
                                    navController.navigate("scanner")
                                }
                            )
                        }

                        composable("settings") {
                            val settingsVm: SettingsViewModel = hiltViewModel()
                            SettingsScreen(viewModel = settingsVm, darkTheme = darkTheme)
                        }
                    }
                }
            }
        }
    }

    private fun launchSafeAction(result: AnalysisResult) {
        if (result.threatScore >= RiskThresholds.DANGEROUS_MIN) return
        val intent = when (result.category) {
            QrCategory.PAYMENT -> Intent(Intent.ACTION_VIEW, Uri.parse(result.rawContent))
            QrCategory.WIFI -> Intent(Settings.ACTION_WIFI_SETTINGS)
            QrCategory.OTHER -> Intent(Intent.ACTION_VIEW, Uri.parse(result.rawContent))
        }
        runCatching { startActivity(intent) }
    }

    @Suppress("DEPRECATION")
    private fun vibrateFeedback(isDangerous: Boolean) {
        val vibrator = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val mgr = getSystemService(VIBRATOR_MANAGER_SERVICE) as? VibratorManager
            mgr?.defaultVibrator
        } else {
            getSystemService(VIBRATOR_SERVICE) as? Vibrator
        } ?: return

        val duration = if (isDangerous) 180L else 35L
        vibrator.vibrate(VibrationEffect.createOneShot(duration, VibrationEffect.DEFAULT_AMPLITUDE))
    }
}
