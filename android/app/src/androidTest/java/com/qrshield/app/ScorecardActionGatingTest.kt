package com.qrshield.app

import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import com.qrshield.app.domain.model.ActionAvailability
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.ParsedQrContent
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.ThreatContext
import com.qrshield.app.presentation.result.ScorecardScreen
import com.qrshield.app.presentation.theme.QrShieldTheme
import org.junit.Rule
import org.junit.Test

class ScorecardActionGatingTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun openButtonIsDisabledWhenThreatScoreIs50OrHigher() {
        val dangerousResult = AnalysisResult(
            id = "test-50",
            timestampMillis = 0L,
            category = QrCategory.OTHER,
            rawContent = "http://phish-kyc.xyz/update.apk",
            summary = "phish-kyc.xyz/update.apk",
            parsedContent = ParsedQrContent.UrlData(
                raw = "http://phish-kyc.xyz/update.apk",
                normalizedUrl = "http://phish-kyc.xyz/update.apk",
                protocol = "http",
                host = "phish-kyc.xyz",
                path = "/update.apk",
                queryParams = emptyMap()
            ),
            threatScore = 50,
            riskLevel = RiskLevel.DANGEROUS,
            findings = emptyList(),
            threatContext = ThreatContext(
                headline = "Why this QR code is dangerous",
                whyFlagged = "Classified as dangerous (50%) due to executable download.",
                actionableAdvice = listOf("Do not open or install.")
            ),
            actionAvailability = ActionAvailability(
                isEnabled = false,
                actionLabel = "Open link",
                blockedReason = "Blocked because threat score is 50%."
            )
        )

        composeRule.setContent {
            QrShieldTheme(darkTheme = false) {
                ScorecardScreen(
                    result = dangerousResult,
                    isFamilyMode = false,
                    darkTheme = false,
                    onToggleFamilyMode = {},
                    onScanAnother = {},
                    onExecuteAllowedAction = {}
                )
            }
        }

        composeRule.onNodeWithTag("gated_action_button").assertIsNotEnabled()
    }

    @Test
    fun openButtonIsEnabledWhenThreatScoreIsBelow50() {
        val safeResult = AnalysisResult(
            id = "test-10",
            timestampMillis = 0L,
            category = QrCategory.OTHER,
            rawContent = "https://kotlinlang.org",
            summary = "kotlinlang.org",
            parsedContent = ParsedQrContent.UrlData(
                raw = "https://kotlinlang.org",
                normalizedUrl = "https://kotlinlang.org",
                protocol = "https",
                host = "kotlinlang.org",
                path = "/",
                queryParams = emptyMap()
            ),
            threatScore = 10,
            riskLevel = RiskLevel.SAFE,
            findings = emptyList(),
            threatContext = ThreatContext(
                headline = "Why this scan looks safe",
                whyFlagged = "Passed all checks with 10% score.",
                actionableAdvice = listOf("Verify physical sign before opening.")
            ),
            actionAvailability = ActionAvailability(
                isEnabled = true,
                actionLabel = "Open link",
                blockedReason = null
            )
        )

        composeRule.setContent {
            QrShieldTheme(darkTheme = false) {
                ScorecardScreen(
                    result = safeResult,
                    isFamilyMode = false,
                    darkTheme = false,
                    onToggleFamilyMode = {},
                    onScanAnother = {},
                    onExecuteAllowedAction = {}
                )
            }
        }

        composeRule.onNodeWithTag("gated_action_button").assertIsEnabled()
    }
}
