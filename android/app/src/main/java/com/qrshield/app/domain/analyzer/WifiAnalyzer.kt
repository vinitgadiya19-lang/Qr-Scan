package com.qrshield.app.domain.analyzer

import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.ParsedQrContent.WifiData
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan
import com.qrshield.app.domain.model.WifiSecurityType

private val PUBLIC_BRAND_PATTERNS = listOf(
    "free_wifi", "free wifi", "airport_free", "airport free",
    "starbucks_guest", "starbucks", "hotel_free", "public_wifi", "guest_free"
)

/**
 * Parses WIFI:T:...;S:...;P:...;H:...;; payloads and evaluates both QR config and live Wi-Fi environment.
 */
class WifiQrAnalyzer(
    private val rules: List<ThreatRule<WifiData>> = defaultWifiRules()
) : QrAnalyzer<WifiData> {

    override fun parse(rawContent: String): WifiData {
        val trimmed = rawContent.trim()
        val body = trimmed.replace(Regex("^wifi:", RegexOption.IGNORE_CASE), "").removeSuffix(";;")
        val fields = splitEscapedFields(body)

        val rawType = fields["T"].orEmpty().trim().uppercase()
        val ssid = fields["S"]
        val password = fields["P"].orEmpty()
        val hiddenRaw = fields["H"].orEmpty().trim().lowercase()

        val security = when {
            rawType == "WPA3" -> WifiSecurityType.WPA3
            rawType == "WPA2" -> WifiSecurityType.WPA2
            rawType == "WPA" -> WifiSecurityType.WPA
            rawType == "WEP" -> WifiSecurityType.WEP
            rawType == "NOPASS" || rawType.isBlank() -> WifiSecurityType.NOPASS
            rawType.contains("WPA") -> WifiSecurityType.WPA2
            else -> WifiSecurityType.UNKNOWN
        }

        return WifiData(
            raw = trimmed,
            ssid = ssid,
            securityType = security,
            hasPassword = password.isNotEmpty(),
            isHidden = hiddenRaw == "true" || hiddenRaw == "1",
            isMalformed = ssid.isNullOrBlank()
        )
    }

    override fun analyze(
        parsed: WifiData,
        wifiEnvironment: WifiEnvironmentScan?
    ): List<ThreatFinding> = rules.mapNotNull { it.evaluate(parsed, wifiEnvironment) }

    private fun splitEscapedFields(body: String): Map<String, String> {
        val tokens = mutableListOf<String>()
        val current = StringBuilder()
        var escaped = false
        for (ch in body) {
            when {
                escaped -> {
                    current.append(ch)
                    escaped = false
                }
                ch == '\\' -> escaped = true
                ch == ';' -> {
                    if (current.isNotEmpty()) tokens.add(current.toString())
                    current.clear()
                }
                else -> current.append(ch)
            }
        }
        if (current.isNotEmpty()) tokens.add(current.toString())

        val map = mutableMapOf<String, String>()
        for (token in tokens) {
            val idx = token.indexOf(':')
            if (idx > 0) {
                map[token.substring(0, idx).trim().uppercase()] = token.substring(idx + 1)
            }
        }
        return map
    }

    companion object {
        fun defaultWifiRules(): List<ThreatRule<WifiData>> = listOf(
            OpenWifiNetworkRule(),
            WeakWepSecurityRule(),
            HiddenSsidRule(),
            BrandMimicrySsidRule(),
            SuspiciousSsidCharsRule(),
            EvilTwinWifiRule(),
            SecurityDowngradeWifiRule()
        )
    }
}

class OpenWifiNetworkRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_open_network"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (data.securityType != WifiSecurityType.NOPASS && data.hasPassword) return null
        return ThreatFinding(
            id = ruleId,
            title = "Open unencrypted Wi-Fi network",
            explanation = "This Wi-Fi network has no password protection. Traffic can be sniffed by nearby attackers.",
            severity = FindingSeverity.HIGH,
            points = 45
        )
    }
}

class WeakWepSecurityRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_weak_wep"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (data.securityType != WifiSecurityType.WEP) return null
        return ThreatFinding(
            id = ruleId,
            title = "Weak, outdated WEP encryption",
            explanation = "WEP encryption is broken and easily cracked. Use WPA2 or WPA3 networks instead.",
            severity = FindingSeverity.HIGH,
            points = 40
        )
    }
}

class HiddenSsidRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_hidden_ssid"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (!data.isHidden) return null
        return ThreatFinding(
            id = ruleId,
            title = "Hidden Wi-Fi network name",
            explanation = "Hidden SSIDs obscure the access point and cause devices to probe continuously.",
            severity = FindingSeverity.MEDIUM,
            points = 18
        )
    }
}

class BrandMimicrySsidRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_brand_mimicry"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val ssid = data.ssid?.lowercase() ?: return null
        if (PUBLIC_BRAND_PATTERNS.none { ssid.contains(it) }) return null
        return ThreatFinding(
            id = ruleId,
            title = "Public or brand-mimicking Wi-Fi name",
            explanation = "The name \"${data.ssid}\" mimics free public or store hotspots often spoofed by attackers.",
            severity = FindingSeverity.MEDIUM,
            points = 25
        )
    }
}

class SuspiciousSsidCharsRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_suspicious_chars"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val ssid = data.ssid ?: return null
        val suspicious = ssid != ssid.trim() || ssid.any { it.code < 32 || it.code > 126 }
        if (!suspicious) return null
        return ThreatFinding(
            id = ruleId,
            title = "Suspicious characters in Wi-Fi name",
            explanation = "The SSID contains hidden spaces or non-ASCII characters used to disguise rogue networks.",
            severity = FindingSeverity.MEDIUM,
            points = 22
        )
    }
}

class EvilTwinWifiRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_evil_twin"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (wifiEnvironment?.evilTwinDetected != true) return null
        return ThreatFinding(
            id = ruleId,
            title = "Evil-twin access point pattern detected",
            explanation = "Multiple nearby BSSIDs broadcast this SSID with differing security settings.",
            severity = FindingSeverity.CRITICAL,
            points = 55
        )
    }
}

class SecurityDowngradeWifiRule : ThreatRule<WifiData> {
    override val ruleId: String = "wifi_security_mismatch"
    override fun evaluate(data: WifiData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (wifiEnvironment?.securityDowngradeDetected != true) return null
        return ThreatFinding(
            id = ruleId,
            title = "QR security contradicts live Wi-Fi scan",
            explanation = "The QR claims ${data.securityType.name}, but the scanned nearby hotspot is open/unsecured.",
            severity = FindingSeverity.CRITICAL,
            points = 55
        )
    }
}
