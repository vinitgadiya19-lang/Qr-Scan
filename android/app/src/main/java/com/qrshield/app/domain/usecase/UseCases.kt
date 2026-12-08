package com.qrshield.app.domain.usecase

import com.qrshield.app.domain.analyzer.GenericQrAnalyzer
import com.qrshield.app.domain.analyzer.PaymentQrAnalyzer
import com.qrshield.app.domain.analyzer.UrlQrAnalyzer
import com.qrshield.app.domain.analyzer.WifiQrAnalyzer
import com.qrshield.app.domain.model.ActionAvailability
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.FamilyTone
import com.qrshield.app.domain.model.FamilyVerdict
import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.ParsedQrContent
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.RiskThresholds
import com.qrshield.app.domain.model.ScanSource
import com.qrshield.app.domain.model.ThreatContext
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan
import com.qrshield.app.domain.repository.WifiInspectorRepository
import java.util.UUID
import javax.inject.Inject

/**
 * Classifies any raw QR payload into PAYMENT, WIFI, or OTHER.
 */
class ClassifyQrUseCase @Inject constructor() {
    operator fun invoke(rawContent: String): QrCategory {
        val trimmed = rawContent.trim().lowercase()
        return when {
            trimmed.startsWith("upi://") -> QrCategory.PAYMENT
            trimmed.startsWith("wifi:") -> QrCategory.WIFI
            else -> QrCategory.OTHER
        }
    }
}

/**
 * Sums threat points and maps the score onto centralized [RiskThresholds].
 */
class CalculateSafetyScoreUseCase @Inject constructor() {
    operator fun invoke(findings: List<ThreatFinding>): Pair<Int, RiskLevel> {
        val score = findings.sumOf { it.points }.coerceIn(0, RiskThresholds.MAX_SCORE)
        val riskLevel = when {
            score <= RiskThresholds.SAFE_MAX -> RiskLevel.SAFE
            score <= RiskThresholds.SUSPICIOUS_MAX -> RiskLevel.SUSPICIOUS
            else -> RiskLevel.DANGEROUS
        }
        return score to riskLevel
    }
}

/**
 * Enforces the strict action gating policy:
 * threatScore < 50% -> Action enabled
 * threatScore >= 50% -> Action disabled and blocked
 */
class DetermineActionAvailabilityUseCase @Inject constructor() {
    operator fun invoke(category: QrCategory, threatScore: Int): ActionAvailability {
        val label = when (category) {
            QrCategory.PAYMENT -> "Proceed to pay"
            QrCategory.WIFI -> "Connect"
            QrCategory.OTHER -> "Open link"
        }
        return if (threatScore < RiskThresholds.DANGEROUS_MIN) {
            ActionAvailability(isEnabled = true, actionLabel = label, blockedReason = null)
        } else {
            ActionAvailability(
                isEnabled = false,
                actionLabel = label,
                blockedReason = "Blocked because threat score is $threatScore% (50% safety limit)."
            )
        }
    }
}

/**
 * Maps an existing [AnalysisResult] to a plain-language Family Mode verdict without duplicating logic.
 */
class MapFamilyVerdictUseCase @Inject constructor() {
    operator fun invoke(result: AnalysisResult): FamilyVerdict = when (result.riskLevel) {
        RiskLevel.SAFE -> {
            val sentence = when (result.category) {
                QrCategory.PAYMENT -> "Safe to pay — remember you only scan to send money."
                QrCategory.WIFI -> "Safe to connect to this Wi-Fi."
                QrCategory.OTHER -> "Safe to open."
            }
            FamilyVerdict(FamilyTone.GREEN, "Looks safe", sentence, "Looks safe. $sentence")
        }
        RiskLevel.SUSPICIOUS -> FamilyVerdict(
            tone = FamilyTone.YELLOW,
            headline = "Be careful",
            sentence = "Be careful - ask someone you trust first.",
            spokenText = "Be careful. Ask someone you trust first."
        )
        RiskLevel.DANGEROUS -> {
            val sentence = when (result.category) {
                QrCategory.PAYMENT -> "Do not pay this — it looks like a scam."
                QrCategory.WIFI -> "Do not connect to this Wi-Fi."
                QrCategory.OTHER -> "Do not open this."
            }
            FamilyVerdict(FamilyTone.RED, "Stop — not safe", sentence, "Stop. $sentence")
        }
    }
}

/**
 * Generates a plain-language Threat Context summary explaining why a QR received
 * its classification along with category-specific actionable security advice.
 */
class BuildThreatContextUseCase @Inject constructor() {
    operator fun invoke(
        category: QrCategory,
        riskLevel: RiskLevel,
        threatScore: Int,
        findings: List<ThreatFinding>
    ): ThreatContext {
        val sorted = findings.sortedWith(
            compareByDescending<ThreatFinding> { severityRank(it.severity) }
                .thenByDescending { it.points }
        )
        val reasons = formatReasonList(sorted.take(3).map { it.title })
        val subject = when (category) {
            QrCategory.PAYMENT -> "payment QR code"
            QrCategory.WIFI -> "Wi-Fi QR code"
            QrCategory.OTHER -> "QR code"
        }

        return when (riskLevel) {
            RiskLevel.DANGEROUS -> ThreatContext(
                headline = "Why this $subject is dangerous",
                whyFlagged = if (reasons.isNotEmpty()) {
                    "Classified as dangerous ($threatScore%) because on-device checks flagged $reasons. Combined, these signals match known scam, interception, or malware patterns, so the action button is locked."
                } else {
                    "Reached a $threatScore% threat score (at or above the ${RiskThresholds.DANGEROUS_MIN}% safety cutoff) and was blocked."
                },
                actionableAdvice = dangerousAdviceFor(category)
            )
            RiskLevel.SUSPICIOUS -> ThreatContext(
                headline = "Why caution is advised",
                whyFlagged = if (reasons.isNotEmpty()) {
                    "Marked suspicious ($threatScore%) because it triggered cautionary checks for $reasons. Verify the source before proceeding."
                } else {
                    "Scored $threatScore%, placing it in the caution band."
                },
                actionableAdvice = suspiciousAdviceFor(category)
            )
            RiskLevel.SAFE -> ThreatContext(
                headline = "Why this scan looks safe",
                whyFlagged = if (reasons.isNotEmpty()) {
                    "Scored $threatScore% (safe range 0–${RiskThresholds.SAFE_MAX}%), with only a minor informational note for $reasons."
                } else {
                    "Passed every on-device security rule with a $threatScore% threat score and no warning signs."
                },
                actionableAdvice = safeAdviceFor(category)
            )
        }
    }

    private fun dangerousAdviceFor(category: QrCategory): List<String> = when (category) {
        QrCategory.PAYMENT -> listOf(
            "Do not enter your UPI PIN or approve any payment request from this code.",
            "Remember: you never scan a QR code to receive money — it only sends money.",
            "Confirm the recipient through an official phone number or in person."
        )
        QrCategory.WIFI -> listOf(
            "Do not join this Wi-Fi network; switch to cellular mobile data for sensitive tasks.",
            "Ask venue staff to confirm the exact official network name and password.",
            "Remove this network name from saved Wi-Fi networks if previously stored."
        )
        QrCategory.OTHER -> listOf(
            "Close this scan immediately without visiting the link or installing any files.",
            "Never enter passwords, banking details, or one-time codes from an untrusted QR.",
            "Type the organization's official web address directly into your browser instead."
        )
    }

    private fun suspiciousAdviceFor(category: QrCategory): List<String> = when (category) {
        QrCategory.PAYMENT -> listOf(
            "Confirm the payee name and exact amount with the merchant before paying.",
            "Cancel immediately if anyone claimed scanning this code deposits money."
        )
        QrCategory.WIFI -> listOf(
            "Confirm with staff that this is their genuine guest network before connecting.",
            "Avoid banking or email logins on unverified hotspots."
        )
        QrCategory.OTHER -> listOf(
            "Inspect the destination domain carefully for misspellings before signing in.",
            "Prefer opening the official website directly instead of following the QR."
        )
    }

    private fun safeAdviceFor(category: QrCategory): List<String> = when (category) {
        QrCategory.PAYMENT -> listOf(
            "Double-check the recipient name and amount inside your UPI app before entering your PIN."
        )
        QrCategory.WIFI -> listOf(
            "Verify the network name matches what the venue or host posted before connecting."
        )
        QrCategory.OTHER -> listOf(
            "Check that the QR sticker has not been pasted over another sign before opening."
        )
    }

    private fun severityRank(severity: FindingSeverity): Int = when (severity) {
        FindingSeverity.CRITICAL -> 4
        FindingSeverity.HIGH -> 3
        FindingSeverity.MEDIUM -> 2
        FindingSeverity.LOW -> 1
    }

    private fun formatReasonList(titles: List<String>): String {
        val cleaned = titles.map { it.replaceFirstChar { ch -> ch.lowercase() } }
        return when (cleaned.size) {
            0 -> ""
            1 -> cleaned[0]
            2 -> "${cleaned[0]} and ${cleaned[1]}"
            else -> "${cleaned.dropLast(1).joinToString(", ")}, and ${cleaned.last()}"
        }
    }
}

class AnalyzePaymentQrUseCase @Inject constructor(
    private val analyzer: PaymentQrAnalyzer
) {
    operator fun invoke(raw: String): Pair<ParsedQrContent.PaymentData, List<ThreatFinding>> {
        val parsed = analyzer.parse(raw)
        return parsed to analyzer.analyze(parsed)
    }
}

class AnalyzeWifiQrUseCase @Inject constructor(
    private val analyzer: WifiQrAnalyzer,
    private val wifiInspectorRepository: WifiInspectorRepository
) {
    suspend operator fun invoke(
        raw: String
    ): Triple<ParsedQrContent.WifiData, List<ThreatFinding>, WifiEnvironmentScan> {
        val parsed = analyzer.parse(raw)
        val env = wifiInspectorRepository.inspectEnvironment(parsed.ssid, parsed.securityType.name)
        val findings = analyzer.analyze(parsed, env)
        return Triple(parsed, findings, env)
    }
}

class AnalyzeUrlUseCase @Inject constructor(
    private val urlAnalyzer: UrlQrAnalyzer,
    private val genericAnalyzer: GenericQrAnalyzer
) {
    operator fun invoke(raw: String): Pair<ParsedQrContent, List<ThreatFinding>> {
        return if (UrlQrAnalyzer.isUrlPayload(raw)) {
            val parsed = urlAnalyzer.parse(raw)
            parsed to urlAnalyzer.analyze(parsed)
        } else {
            val parsed = genericAnalyzer.parse(raw)
            parsed to genericAnalyzer.analyze(parsed)
        }
    }
}

/**
 * Top-level orchestrator producing a complete [AnalysisResult] for every scan or gallery upload.
 */
class AnalyzeQrUseCase @Inject constructor(
    private val classifyQrUseCase: ClassifyQrUseCase,
    private val analyzePaymentQrUseCase: AnalyzePaymentQrUseCase,
    private val analyzeWifiQrUseCase: AnalyzeWifiQrUseCase,
    private val analyzeUrlUseCase: AnalyzeUrlUseCase,
    private val calculateSafetyScoreUseCase: CalculateSafetyScoreUseCase,
    private val determineActionAvailabilityUseCase: DetermineActionAvailabilityUseCase,
    private val buildThreatContextUseCase: BuildThreatContextUseCase
) {
    suspend operator fun invoke(rawContent: String, source: ScanSource): AnalysisResult {
        val category = classifyQrUseCase(rawContent)
        var wifiEnv: WifiEnvironmentScan? = null

        val (parsed, findings, summary) = when (category) {
            QrCategory.PAYMENT -> {
                val (data, list) = analyzePaymentQrUseCase(rawContent)
                val who = data.payeeName ?: data.payeeAddress ?: "Unknown payee"
                val amt = data.numericAmount?.let { " · ${data.currency ?: "INR"} $it" }.orEmpty()
                Triple(data, list, "Pay $who$amt")
            }
            QrCategory.WIFI -> {
                val (data, list, env) = analyzeWifiQrUseCase(rawContent)
                wifiEnv = env
                Triple(data, list, "Wi-Fi ${data.ssid ?: "Unknown"} · ${data.securityType.name}")
            }
            QrCategory.OTHER -> {
                val (data, list) = analyzeUrlUseCase(rawContent)
                val label = when (data) {
                    is ParsedQrContent.UrlData -> "${data.host}${if (data.path != "/") data.path else ""}"
                    is ParsedQrContent.GenericData -> "${data.subtype.name}: ${data.fields.values.firstOrNull().orEmpty().take(50)}"
                    else -> rawContent.take(50)
                }
                Triple(data, list, label)
            }
        }

        val (score, riskLevel) = calculateSafetyScoreUseCase(findings)
        val threatContext = buildThreatContextUseCase(category, riskLevel, score, findings)
        val actionAvailability = determineActionAvailabilityUseCase(category, score)

        return AnalysisResult(
            id = UUID.randomUUID().toString(),
            timestampMillis = System.currentTimeMillis(),
            category = category,
            rawContent = rawContent.trim(),
            summary = summary,
            parsedContent = parsed,
            threatScore = score,
            riskLevel = riskLevel,
            findings = findings,
            threatContext = threatContext,
            actionAvailability = actionAvailability,
            wifiEnvironment = wifiEnv,
            source = source
        )
    }
}
