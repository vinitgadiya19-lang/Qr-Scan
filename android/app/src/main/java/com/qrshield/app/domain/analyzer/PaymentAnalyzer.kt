package com.qrshield.app.domain.analyzer

import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.ParsedQrContent.PaymentData
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

private val KNOWN_UPI_HANDLES = setOf(
    "okicici", "oksbi", "okaxis", "okhdfcbank", "ybl", "ibl", "axl", "paytm",
    "ptyes", "ptaxis", "ptsbi", "pthdfc", "upi", "sbi", "icici", "hdfcbank",
    "apl", "rapl", "ikwik", "freecharge", "jupiteraxis", "slice", "fam"
)

private val SCAM_NOTE_TERMS = listOf(
    "receive", "claim", "reward", "lottery", "prize", "winner",
    "cashback", "refund", "urgent", "kyc", "verify", "bonus", "gift", "collect"
)

private const val HIGH_AMOUNT_THRESHOLD = 5000.0
private const val CRITICAL_AMOUNT_THRESHOLD = 20000.0
private val UPI_ID_REGEX = Regex("^[\\w.\\-]{2,}@[\\w.\\-]{2,}$")

/**
 * Parses and evaluates UPI-style payment QR payloads.
 */
class PaymentQrAnalyzer(
    private val rules: List<ThreatRule<PaymentData>> = defaultPaymentRules()
) : QrAnalyzer<PaymentData> {

    override fun parse(rawContent: String): PaymentData {
        val trimmed = rawContent.trim()
        val queryStart = trimmed.indexOf('?')
        val query = if (queryStart >= 0) trimmed.substring(queryStart + 1) else ""
        var malformed = !trimmed.lowercase().startsWith("upi://pay")

        var pa: String? = null
        var pn: String? = null
        var am: String? = null
        var numericAmount: Double? = null
        var cu: String? = null
        var tn: String? = null
        var mc: String? = null
        val extras = mutableMapOf<String, String>()

        if (query.isBlank()) {
            malformed = true
        } else {
            for (pair in query.split("&")) {
                if (pair.isBlank()) continue
                val eqIndex = pair.indexOf('=')
                if (eqIndex <= 0) {
                    malformed = true
                    continue
                }
                val key = decodeParam(pair.substring(0, eqIndex)).trim().lowercase()
                val value = decodeParam(pair.substring(eqIndex + 1)).trim()
                when (key) {
                    "pa" -> pa = value.ifBlank { null }
                    "pn" -> pn = value.ifBlank { null }
                    "am" -> {
                        am = value.ifBlank { null }
                        if (am != null) {
                            val parsed = am.toDoubleOrNull()
                            if (parsed != null && parsed > 0.0) {
                                numericAmount = parsed
                            } else {
                                malformed = true
                            }
                        }
                    }
                    "cu" -> cu = value.ifBlank { null }
                    "tn" -> tn = value.ifBlank { null }
                    "mc" -> mc = value.ifBlank { null }
                    else -> extras[key] = value
                }
            }
        }

        if (pa == null || !UPI_ID_REGEX.matches(pa)) {
            malformed = true
        }

        return PaymentData(
            raw = trimmed,
            payeeAddress = pa,
            payeeName = pn,
            amount = am,
            numericAmount = numericAmount,
            currency = cu,
            note = tn,
            merchantCode = mc,
            extraParams = extras,
            isMalformed = malformed
        )
    }

    override fun analyze(
        parsed: PaymentData,
        wifiEnvironment: WifiEnvironmentScan?
    ): List<ThreatFinding> = rules.mapNotNull { it.evaluate(parsed, wifiEnvironment) }

    private fun decodeParam(raw: String): String = try {
        URLDecoder.decode(raw, StandardCharsets.UTF_8.name())
    } catch (_: Exception) {
        raw
    }

    companion object {
        fun defaultPaymentRules(): List<ThreatRule<PaymentData>> = listOf(
            MalformedUpiParamsRule(),
            MissingPayeeNameRule(),
            UnknownUpiHandleRule(),
            PayeeNameVsHandleMismatchRule(),
            PreFilledAmountRule(),
            HighAmountRule(),
            UrgencyOrRewardNoteRule()
        )
    }
}

class MalformedUpiParamsRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_malformed"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (!data.isMalformed) return null
        return ThreatFinding(
            id = ruleId,
            title = "Malformed or tampered payment parameters",
            explanation = "This payment QR has missing or invalid UPI parameters and may have been tampered with.",
            severity = FindingSeverity.HIGH,
            points = 35
        )
    }
}

class MissingPayeeNameRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_missing_payee_name"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        if (!data.payeeName.isNullOrBlank()) return null
        return ThreatFinding(
            id = ruleId,
            title = "Missing payee name",
            explanation = "No recipient name is provided, making it harder to confirm who receives the funds.",
            severity = FindingSeverity.MEDIUM,
            points = 18
        )
    }
}

class UnknownUpiHandleRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_unknown_handle"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val address = data.payeeAddress ?: return null
        val handle = address.substringAfter('@', "").lowercase()
        if (handle.isBlank() || handle in KNOWN_UPI_HANDLES) return null
        return ThreatFinding(
            id = ruleId,
            title = "Unusual UPI handle (@$handle)",
            explanation = "The payment handle is not a commonly recognized UPI bank suffix. Double-check the recipient.",
            severity = FindingSeverity.MEDIUM,
            points = 16
        )
    }
}

class PayeeNameVsHandleMismatchRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_name_handle_mismatch"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val address = data.payeeAddress ?: return null
        val name = data.payeeName ?: return null
        val localPart = address.substringBefore('@').lowercase()
        if (localPart.all { it.isDigit() } && localPart.length >= 8) return null
        val tokens = name.lowercase().split(Regex("[^a-z0-9]+")).filter { it.length >= 3 }
        if (tokens.isEmpty() || tokens.any { localPart.contains(it) }) return null
        return ThreatFinding(
            id = ruleId,
            title = "Payee name does not match UPI ID",
            explanation = "The displayed payee name \"$name\" does not resemble \"$address\". Scammers often spoof merchant names.",
            severity = FindingSeverity.MEDIUM,
            points = 20
        )
    }
}

class PreFilledAmountRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_prefilled_amount"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val amount = data.numericAmount ?: return null
        val currency = data.currency ?: "INR"
        return ThreatFinding(
            id = ruleId,
            title = "Pre-filled amount ($currency $amount)",
            explanation = "This QR pre-fills a fixed charge. Confirm you expected to pay this exact amount.",
            severity = FindingSeverity.LOW,
            points = 10
        )
    }
}

class HighAmountRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_high_amount"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val amount = data.numericAmount ?: return null
        if (amount < HIGH_AMOUNT_THRESHOLD) return null
        val isCritical = amount >= CRITICAL_AMOUNT_THRESHOLD
        return ThreatFinding(
            id = ruleId,
            title = if (isCritical) "Very high requested payment amount" else "High requested payment amount",
            explanation = "The QR requests ${data.currency ?: "INR"} $amount. Large pre-filled transfers are common in refund scams.",
            severity = if (isCritical) FindingSeverity.HIGH else FindingSeverity.MEDIUM,
            points = if (isCritical) 30 else 18
        )
    }
}

class UrgencyOrRewardNoteRule : ThreatRule<PaymentData> {
    override val ruleId: String = "upi_scam_note_keywords"
    override fun evaluate(data: PaymentData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val noteLower = data.note?.lowercase() ?: return null
        val matched = SCAM_NOTE_TERMS.filter { noteLower.contains(it) }
        if (matched.isEmpty()) return null
        return ThreatFinding(
            id = ruleId,
            title = "Urgency or reward words in payment note",
            explanation = "The note uses lure words (${matched.take(3).joinToString()}). Scanning a QR never sends money into your account.",
            severity = FindingSeverity.CRITICAL,
            points = 45
        )
    }
}
