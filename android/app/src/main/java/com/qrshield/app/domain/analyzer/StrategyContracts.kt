package com.qrshield.app.domain.analyzer

import com.qrshield.app.domain.model.ParsedQrContent
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan

/**
 * Strategy contract for category-specific QR analyzers.
 */
interface QrAnalyzer<T : ParsedQrContent> {
    fun parse(rawContent: String): T
    fun analyze(parsed: T, wifiEnvironment: WifiEnvironmentScan? = null): List<ThreatFinding>
}

/**
 * Open/Closed single-responsibility threat evaluation rule.
 */
interface ThreatRule<in T : ParsedQrContent> {
    val ruleId: String
    fun evaluate(data: T, wifiEnvironment: WifiEnvironmentScan? = null): ThreatFinding?
}
