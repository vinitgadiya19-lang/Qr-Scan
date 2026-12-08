package com.qrshield.app.data.wifi

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.qrshield.app.di.IoDispatcher
import com.qrshield.app.domain.model.SignalRating
import com.qrshield.app.domain.model.WifiEnvironmentScan
import com.qrshield.app.domain.repository.WifiInspectorRepository
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import javax.inject.Inject

/**
 * Inspects nearby Wi-Fi scan results via [WifiManager] while handling Android 13+ permissions,
 * scan throttling, signal rating, evil-twin BSSID patterns, and security downgrades gracefully.
 */
class WifiInspectorRepositoryImpl @Inject constructor(
    @ApplicationContext private val context: Context,
    @IoDispatcher private val ioDispatcher: CoroutineDispatcher
) : WifiInspectorRepository {

    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    override suspend fun inspectEnvironment(
        ssid: String?,
        claimedSecurity: String
    ): WifiEnvironmentScan = withContext(ioDispatcher) {
        if (ssid.isNullOrBlank()) {
            return@withContext WifiEnvironmentScan(
                rssiDbm = null,
                signalRating = SignalRating.NOT_IN_RANGE,
                evilTwinDetected = false,
                securityDowngradeDetected = false,
                statusMessage = "No SSID provided in QR code."
            )
        }

        if (!hasWifiScanPermission()) {
            return@withContext WifiEnvironmentScan(
                rssiDbm = null,
                signalRating = SignalRating.PERMISSION_DENIED,
                evilTwinDetected = false,
                securityDowngradeDetected = false,
                statusMessage = "Nearby Wi-Fi permission not granted. Showing offline QR config checks only."
            )
        }

        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return@withContext WifiEnvironmentScan(
                rssiDbm = null,
                signalRating = SignalRating.NOT_IN_RANGE,
                evilTwinDetected = false,
                securityDowngradeDetected = false,
                statusMessage = "Wi-Fi hardware service unavailable on this device."
            )

        // Respect Android 9+ Wi-Fi scan throttling (max 4 scans per 2 minutes in foreground)
        runCatching { wifiManager.startScan() }

        val results = runCatching { wifiManager.scanResults }.getOrDefault(emptyList())
        val matching = results.filter { extractSsid(it) == ssid }

        if (matching.isEmpty()) {
            return@withContext WifiEnvironmentScan(
                rssiDbm = null,
                signalRating = SignalRating.NOT_IN_RANGE,
                evilTwinDetected = false,
                securityDowngradeDetected = false,
                statusMessage = "\"$ssid\" is not currently in range of this device."
            )
        }

        val strongest = matching.maxByOrNull { it.level }
        val rssi = strongest?.level
        val signalRating = mapRssiToRating(rssi)

        val securityProfiles = matching.map { classifyCapabilities(it.capabilities) }.toSet()
        val evilTwinDetected = matching.size > 1 && securityProfiles.size > 1

        val claimsEncrypted = claimedSecurity in setOf("WPA", "WPA2", "WPA3")
        val hasOpenMatch = "OPEN" in securityProfiles
        val downgradeDetected = claimsEncrypted && hasOpenMatch

        val statusMessage = buildString {
            append("Detected ${matching.size} nearby access point(s)")
            if (rssi != null) append(" · Signal $rssi dBm (${signalRating.name})")
        }

        WifiEnvironmentScan(
            rssiDbm = rssi,
            signalRating = signalRating,
            evilTwinDetected = evilTwinDetected,
            securityDowngradeDetected = downgradeDetected,
            statusMessage = statusMessage
        )
    }

    fun hasWifiScanPermission(): Boolean {
        val permission = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Manifest.permission.NEARBY_WIFI_DEVICES
        } else {
            Manifest.permission.ACCESS_FINE_LOCATION
        }
        return ContextCompat.checkSelfPermission(context, permission) ==
            PackageManager.PERMISSION_GRANTED
    }

    @Suppress("DEPRECATION")
    private fun extractSsid(scanResult: ScanResult): String =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            scanResult.wifiSsid?.toString()?.trim('"').orEmpty()
        } else {
            scanResult.SSID.orEmpty()
        }

    private fun classifyCapabilities(caps: String): String {
        val upper = caps.uppercase()
        return when {
            upper.contains("SAE") || upper.contains("WPA3") -> "WPA3"
            upper.contains("WPA2") || upper.contains("WPA") -> "WPA"
            upper.contains("WEP") -> "WEP"
            else -> "OPEN"
        }
    }

    private fun mapRssiToRating(rssi: Int?): SignalRating = when {
        rssi == null -> SignalRating.NOT_IN_RANGE
        rssi >= -55 -> SignalRating.EXCELLENT
        rssi >= -67 -> SignalRating.GOOD
        rssi >= -78 -> SignalRating.FAIR
        else -> SignalRating.WEAK
    }
}
