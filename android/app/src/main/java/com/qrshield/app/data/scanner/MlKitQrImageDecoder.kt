package com.qrshield.app.data.scanner

import android.content.Context
import android.net.Uri
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageProxy
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.suspendCancellableCoroutine
import javax.inject.Inject
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Shared ML Kit QR decoding pipeline used by both live CameraX frames and gallery image uploads.
 */
class MlKitQrImageDecoder @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val scanner = BarcodeScanning.getClient(
        BarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .build()
    )

    suspend fun decodeFromUri(uri: Uri): String? {
        val image = InputImage.fromFilePath(context, uri)
        return processInputImage(image)
    }

    @ExperimentalGetImage
    suspend fun decodeFromImageProxy(imageProxy: ImageProxy): String? {
        val mediaImage = imageProxy.image ?: return null
        val image = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
        return processInputImage(image)
    }

    private suspend fun processInputImage(image: InputImage): String? =
        suspendCancellableCoroutine { continuation ->
            scanner.process(image)
                .addOnSuccessListener { barcodes ->
                    val raw = barcodes.firstOrNull { !it.rawValue.isNullOrBlank() }?.rawValue
                    continuation.resume(raw)
                }
                .addOnFailureListener { error ->
                    continuation.resumeWithException(error)
                }
        }
}
