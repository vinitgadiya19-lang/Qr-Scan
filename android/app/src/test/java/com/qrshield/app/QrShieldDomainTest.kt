package com.qrshield.app

import com.qrshield.app.domain.analyzer.AtSymbolUrlRule
import com.qrshield.app.domain.analyzer.BrandLookalikeRule
import com.qrshield.app.domain.analyzer.BrandMimicrySsidRule
import com.qrshield.app.domain.analyzer.CleartextHttpRule
import com.qrshield.app.domain.analyzer.DirectExecutableDownloadRule
import com.qrshield.app.domain.analyzer.EvilTwinWifiRule
import com.qrshield.app.domain.analyzer.ExcessiveSubdomainsRule
import com.qrshield.app.domain.analyzer.HiddenSsidRule
import com.qrshield.app.domain.analyzer.HighAmountRule
import com.qrshield.app.domain.analyzer.IpAddressHostRule
import com.qrshield.app.domain.analyzer.LongOrEncodedUrlRule
import com.qrshield.app.domain.analyzer.MalformedUpiParamsRule
import com.qrshield.app.domain.analyzer.MissingPayeeNameRule
import com.qrshield.app.domain.analyzer.OpenRedirectParamRule
import com.qrshield.app.domain.analyzer.OpenWifiNetworkRule
import com.qrshield.app.domain.analyzer.PayeeNameVsHandleMismatchRule
import com.qrshield.app.domain.analyzer.PaymentQrAnalyzer
import com.qrshield.app.domain.analyzer.PhishingKeywordsRule
import com.qrshield.app.domain.analyzer.PreFilledAmountRule
import com.qrshield.app.domain.analyzer.PunycodeHomographRule
import com.qrshield.app.domain.analyzer.SecurityDowngradeWifiRule
import com.qrshield.app.domain.analyzer.SuspiciousSsidCharsRule
import com.qrshield.app.domain.analyzer.SuspiciousTldRule
import com.qrshield.app.domain.analyzer.UnknownUpiHandleRule
import com.qrshield.app.domain.analyzer.UrgencyOrRewardNoteRule
import com.qrshield.app.domain.analyzer.UrlQrAnalyzer
import com.qrshield.app.domain.analyzer.UrlShortenerRule
import com.qrshield.app.domain.analyzer.WeakWepSecurityRule
import com.qrshield.app.domain.analyzer.WifiQrAnalyzer
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.FamilyTone
import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.ParsedQrContent
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.SignalRating
import com.qrshield.app.domain.model.ThreatContext
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan
import com.qrshield.app.domain.model.WifiSecurityType
import com.qrshield.app.domain.usecase.BuildThreatContextUseCase
import com.qrshield.app.domain.usecase.CalculateSafetyScoreUseCase
import com.qrshield.app.domain.usecase.ClassifyQrUseCase
import com.qrshield.app.domain.usecase.DetermineActionAvailabilityUseCase
import com.qrshield.app.domain.usecase.MapFamilyVerdictUseCase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrShieldDomainTest {

    private val classifyQr = ClassifyQrUseCase()
    private val calculateScore = CalculateSafetyScoreUseCase()
    private val actionGate = DetermineActionAvailabilityUseCase()
    private val familyMapper = MapFamilyVerdictUseCase()
    private val paymentAnalyzer = PaymentQrAnalyzer()
    private val wifiAnalyzer = WifiQrAnalyzer()
    private val urlAnalyzer = UrlQrAnalyzer()

    @Test
    fun `classifyQr assigns strictly PAYMENT, WIFI, or OTHER`() {
        assertEquals(QrCategory.PAYMENT, classifyQr("upi://pay?pa=cafe@okicici"))
        assertEquals(QrCategory.WIFI, classifyQr("WIFI:T:WPA;S:HomeNet;P:secret;;"))
        assertEquals(QrCategory.OTHER, classifyQr("https://kotlinlang.org"))
        assertEquals(QrCategory.OTHER, classifyQr("Hello plain text"))
    }

    @Test
    fun `payment parser extracts all UPI parameters safely`() {
        val parsed = paymentAnalyzer.parse(
            "upi://pay?pa=tea@okicici&pn=Chai%20Point&am=120&cu=INR&tn=Order%2042&mc=5814&tr=REF99"
        )
        assertEquals("tea@okicici", parsed.payeeAddress)
        assertEquals("Chai Point", parsed.payeeName)
        assertEquals("120", parsed.amount)
        assertEquals("INR", parsed.currency)
        assertEquals("Order 42", parsed.note)
        assertEquals("5814", parsed.merchantCode)
        assertEquals("REF99", parsed.extraParams["tr"])
        assertFalse(parsed.isMalformed)
    }

    @Test
    fun `all payment ThreatRules trigger on risky payloads`() {
        val malformed = paymentAnalyzer.parse("upi://pay?pa=badformat")
        assertNotNull(MalformedUpiParamsRule().evaluate(malformed))

        val missingName = paymentAnalyzer.parse("upi://pay?pa=user@okicici")
        assertNotNull(MissingPayeeNameRule().evaluate(missingName))

        val unknownHandle = paymentAnalyzer.parse("upi://pay?pa=user@shadybank&pn=User")
        assertNotNull(UnknownUpiHandleRule().evaluate(unknownHandle))

        val mismatch = paymentAnalyzer.parse("upi://pay?pa=rahul99@okicici&pn=Official%20Support")
        assertNotNull(PayeeNameVsHandleMismatchRule().evaluate(mismatch))

        val highAmount = paymentAnalyzer.parse("upi://pay?pa=rahul@okicici&pn=Rahul&am=25000")
        assertNotNull(PreFilledAmountRule().evaluate(highAmount))
        assertNotNull(HighAmountRule().evaluate(highAmount))

        val lureNote = paymentAnalyzer.parse("upi://pay?pa=rahul@okicici&pn=Rahul&tn=Claim%20urgent%20reward")
        assertNotNull(UrgencyOrRewardNoteRule().evaluate(lureNote))
    }

    @Test
    fun `wifi parser and every Wi-Fi ThreatRule evaluate accurately`() {
        val openNet = wifiAnalyzer.parse("WIFI:T:nopass;S:Airport_Free;;")
        assertEquals(WifiSecurityType.NOPASS, openNet.securityType)
        assertNotNull(OpenWifiNetworkRule().evaluate(openNet))
        assertNotNull(BrandMimicrySsidRule().evaluate(openNet))

        val wepHidden = wifiAnalyzer.parse("WIFI:T:WEP;S:Guest\u200BNet;P:12345;H:true;;")
        assertNotNull(WeakWepSecurityRule().evaluate(wepHidden))
        assertNotNull(HiddenSsidRule().evaluate(wepHidden))
        assertNotNull(SuspiciousSsidCharsRule().evaluate(wepHidden))

        val wpa3 = wifiAnalyzer.parse("WIFI:T:WPA3;S:OfficeNet;P:StrongPass!;;")
        assertNull(OpenWifiNetworkRule().evaluate(wpa3))

        val evilEnv = WifiEnvironmentScan(-45, SignalRating.EXCELLENT, evilTwinDetected = true, securityDowngradeDetected = true, "Conflict")
        assertNotNull(EvilTwinWifiRule().evaluate(wpa3, evilEnv))
        assertNotNull(SecurityDowngradeWifiRule().evaluate(wpa3, evilEnv))
    }

    @Test
    fun `all 12 URL ThreatRules trigger as expected`() {
        assertNotNull(UrlShortenerRule().evaluate(urlAnalyzer.parse("https://bit.ly/3xyz")))
        assertNotNull(CleartextHttpRule().evaluate(urlAnalyzer.parse("http://example.com")))
        assertNotNull(IpAddressHostRule().evaluate(urlAnalyzer.parse("https://192.168.1.10/login")))
        assertNotNull(PunycodeHomographRule().evaluate(urlAnalyzer.parse("https://xn--pypal-4ve.com")))
        assertNotNull(SuspiciousTldRule().evaluate(urlAnalyzer.parse("https://login-portal.xyz")))
        assertNotNull(ExcessiveSubdomainsRule().evaluate(urlAnalyzer.parse("https://a.b.c.d.example.com")))
        assertNotNull(BrandLookalikeRule().evaluate(urlAnalyzer.parse("https://paypa1.com/signin")))
        assertNotNull(PhishingKeywordsRule().evaluate(urlAnalyzer.parse("https://example.com/kyc/verify")))
        assertNotNull(LongOrEncodedUrlRule().evaluate(urlAnalyzer.parse("https://example.com/" + "a".repeat(160))))
        assertNotNull(AtSymbolUrlRule().evaluate(urlAnalyzer.parse("https://google.com@evil.com/login")))
        assertNotNull(OpenRedirectParamRule().evaluate(urlAnalyzer.parse("https://example.com/?redirect=https://evil.com")))
        assertNotNull(DirectExecutableDownloadRule().evaluate(urlAnalyzer.parse("https://example.com/app.apk")))
    }

    @Test
    fun `score boundaries and action gating enforce 49 vs 50 vs 51 threshold`() {
        val (s24, r24) = calculateScore(listOf(ThreatFinding("1", "t", "e", FindingSeverity.LOW, 24)))
        assertEquals(24, s24)
        assertEquals(RiskLevel.SAFE, r24)

        val (s25, r25) = calculateScore(listOf(ThreatFinding("1", "t", "e", FindingSeverity.MEDIUM, 25)))
        assertEquals(25, s25)
        assertEquals(RiskLevel.SUSPICIOUS, r25)

        val (s49, r49) = calculateScore(listOf(ThreatFinding("1", "t", "e", FindingSeverity.MEDIUM, 49)))
        assertEquals(49, s49)
        assertEquals(RiskLevel.SUSPICIOUS, r49)
        assertTrue(actionGate(QrCategory.OTHER, 49).isEnabled)

        val (s50, r50) = calculateScore(listOf(ThreatFinding("1", "t", "e", FindingSeverity.HIGH, 50)))
        assertEquals(50, s50)
        assertEquals(RiskLevel.DANGEROUS, r50)
        assertFalse(actionGate(QrCategory.OTHER, 50).isEnabled)
        assertFalse(actionGate(QrCategory.PAYMENT, 51).isEnabled)
        assertFalse(actionGate(QrCategory.WIFI, 50).isEnabled)
    }

    @Test
    fun `family mode maps SAFE, SUSPICIOUS, DANGEROUS consistently`() {
        fun sampleResult(risk: RiskLevel, score: Int) = AnalysisResult(
            id = "id",
            timestampMillis = 0L,
            category = QrCategory.OTHER,
            rawContent = "https://example.com",
            summary = "example.com",
            parsedContent = ParsedQrContent.GenericData("x", com.qrshield.app.domain.model.GenericSubtype.TEXT, emptyMap()),
            threatScore = score,
            riskLevel = risk,
            findings = emptyList(),
            threatContext = ThreatContext("Summary", "Explanation", listOf("Advice")),
            actionAvailability = actionGate(QrCategory.OTHER, score)
        )

        assertEquals(FamilyTone.GREEN, familyMapper(sampleResult(RiskLevel.SAFE, 0)).tone)
        assertEquals(FamilyTone.YELLOW, familyMapper(sampleResult(RiskLevel.SUSPICIOUS, 35)).tone)
        assertEquals(FamilyTone.RED, familyMapper(sampleResult(RiskLevel.DANGEROUS, 75)).tone)
    }

    @Test
    fun `buildThreatContext explains dangerous classification with plain-language advice`() {
        val builder = BuildThreatContextUseCase()
        val findings = listOf(
            ThreatFinding("upi_scam_note", "Urgency or reward words in payment note", "Scam note", FindingSeverity.CRITICAL, 45),
            ThreatFinding("upi_high_amount", "High requested payment amount", "High amount", FindingSeverity.HIGH, 30)
        )
        val context = builder(QrCategory.PAYMENT, RiskLevel.DANGEROUS, 75, findings)

        assertTrue(context.headline.contains("dangerous", ignoreCase = true))
        assertTrue(context.whyFlagged.contains("75%"))
        assertTrue(context.whyFlagged.contains("urgency or reward words in payment note", ignoreCase = true))
        assertTrue(context.actionableAdvice.any { it.contains("UPI PIN") })
    }
}
