package com.qrshield.app.presentation.scanner

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.qrshield.app.R
import com.qrshield.app.data.scanner.MlKitQrImageDecoder
import com.qrshield.app.presentation.theme.ShieldPalette
import com.qrshield.app.presentation.theme.ShieldShapes
import kotlinx.coroutines.launch
import java.util.concurrent.Executors

@Composable
fun ScannerScreen(
    uiState: ScannerUiState,
    showOnboarding: Boolean,
    darkTheme: Boolean,
    decoder: MlKitQrImageDecoder,
    onEvent: (ScannerUiEvent) -> Unit
) {
    val context = LocalContext.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> hasCameraPermission = granted }

    val galleryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri != null) onEvent(ScannerUiEvent.OnImagePicked(uri))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(
            text = "Check every QR before you act.",
            style = MaterialTheme.typography.displaySmall,
            color = MaterialTheme.colorScheme.onBackground
        )

        if (showOnboarding) {
            OnboardingCard(
                darkTheme = darkTheme,
                onDismiss = { onEvent(ScannerUiEvent.OnDismissOnboarding) }
            )
        }

        Card(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            shape = ShieldShapes.Card,
            border = ShieldShapes.cardBorder(darkTheme),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondary)
        ) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                when {
                    uiState is ScannerUiState.Analyzing -> {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                    hasCameraPermission -> {
                        CameraQrPreview(
                            decoder = decoder,
                            onQrDetected = { raw -> onEvent(ScannerUiEvent.OnBarcodeScanned(raw)) }
                        )
                    }
                    else -> {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.QrCodeScanner,
                                contentDescription = stringResource(R.string.camera_rationale_title),
                                modifier = Modifier.size(48.dp)
                            )
                            Text(
                                text = stringResource(R.string.camera_rationale_title),
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = stringResource(R.string.camera_rationale_body),
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Button(
                                onClick = { cameraPermissionLauncher.launch(Manifest.permission.CAMERA) },
                                shape = ShieldShapes.Pill,
                                colors = ButtonDefaults.buttonColors(containerColor = ShieldPalette.CoralPink)
                            ) {
                                Icon(Icons.Default.CameraAlt, contentDescription = null)
                                Spacer(Modifier.size(8.dp))
                                Text("Enable Camera")
                            }
                        }
                    }
                }
            }
        }

        if (uiState is ScannerUiState.Error) {
            Text(
                text = uiState.message,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedButton(
                onClick = {
                    galleryLauncher.launch(
                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                    )
                },
                modifier = Modifier
                    .weight(1f)
                    .height(52.dp),
                shape = ShieldShapes.Pill,
                border = BorderStroke(1.5.dp, MaterialTheme.colorScheme.outline)
            ) {
                Icon(Icons.Default.Image, contentDescription = "Upload QR image")
                Spacer(Modifier.size(8.dp))
                Text("Upload QR Image", fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun OnboardingCard(darkTheme: Boolean, onDismiss: () -> Unit) {
    Card(
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text("100% On-Device Protection", style = MaterialTheme.typography.titleMedium)
            Text(
                "QR Shield inspects payment, Wi-Fi, and link QR codes offline and locks risky actions at 50%+ threat score.",
                style = MaterialTheme.typography.bodyMedium
            )
            Button(
                onClick = onDismiss,
                shape = ShieldShapes.Pill,
                modifier = Modifier.height(48.dp)
            ) {
                Text("Got it")
            }
        }
    }
}

@androidx.annotation.OptIn(ExperimentalGetImage::class)
@Composable
private fun CameraQrPreview(
    decoder: MlKitQrImageDecoder,
    onQrDetected: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val executor = remember { Executors.newSingleThreadExecutor() }
    var dispatched by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { executor.shutdown() }
    }

    AndroidView(
        modifier = Modifier.fillMaxSize(),
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val future = ProcessCameraProvider.getInstance(ctx)
            future.addListener({
                val provider = future.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(executor) { imageProxy ->
                    if (dispatched) {
                        imageProxy.close()
                        return@setAnalyzer
                    }
                    scope.launch {
                        try {
                            val raw = decoder.decodeFromImageProxy(imageProxy)
                            if (!raw.isNullOrBlank() && !dispatched) {
                                dispatched = true
                                onQrDetected(raw)
                            }
                        } finally {
                            imageProxy.close()
                        }
                    }
                }
                runCatching {
                    provider.unbindAll()
                    provider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        }
    )
}
