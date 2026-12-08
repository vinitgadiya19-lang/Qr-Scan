package com.qrshield.app.presentation.result

import android.speech.tts.TextToSpeech
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.People
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.qrshield.app.R
import com.qrshield.app.domain.model.ActionAvailability
import com.qrshield.app.domain.model.AnalysisResult
import com.qrshield.app.domain.model.FamilyTone
import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.ParsedQrContent
import com.qrshield.app.domain.model.QrCategory
import com.qrshield.app.domain.model.RiskLevel
import com.qrshield.app.domain.model.ThreatContext
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.usecase.MapFamilyVerdictUseCase
import com.qrshield.app.presentation.theme.QrShieldTheme
import com.qrshield.app.presentation.theme.ShieldPalette
import com.qrshield.app.presentation.theme.ShieldShapes
import java.util.Locale

@Composable
fun ScorecardScreen(
    result: AnalysisResult,
    isFamilyMode: Boolean,
    darkTheme: Boolean,
    onToggleFamilyMode: () -> Unit,
    onScanAnother: () -> Unit,
    onExecuteAllowedAction: (AnalysisResult) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedButton(
                onClick = onScanAnother,
                shape = ShieldShapes.Pill,
                modifier = Modifier.height(48.dp)
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Scan another")
                Spacer(Modifier.size(6.dp))
                Text("Scan another")
            }

            Button(
                onClick = onToggleFamilyMode,
                shape = ShieldShapes.Pill,
                modifier = Modifier.height(48.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = ShieldPalette.PastelYellow,
                    contentColor = ShieldPalette.InkBlack
                )
            ) {
                Icon(Icons.Default.People, contentDescription = "Toggle Family Mode")
                Spacer(Modifier.size(6.dp))
                Text(if (isFamilyMode) "Technical View" else stringResource(R.string.family_mode_label))
            }
        }

        if (isFamilyMode) {
            FamilyVerdictSection(
                result = result,
                darkTheme = darkTheme,
                onExecuteAllowedAction = { onExecuteAllowedAction(result) }
            )
        } else {
            TechnicalScorecardSection(
                result = result,
                darkTheme = darkTheme,
                onExecuteAllowedAction = { onExecuteAllowedAction(result) }
            )
        }
    }
}

@Composable
private fun FamilyVerdictSection(
    result: AnalysisResult,
    darkTheme: Boolean,
    onExecuteAllowedAction: () -> Unit
) {
    val verdict = remember(result) { MapFamilyVerdictUseCase().invoke(result) }
    val context = LocalContext.current
    var ttsReady by remember { mutableStateOf(false) }
    val tts = remember {
        var engine: TextToSpeech? = null
        engine = TextToSpeech(context) { status ->
            if (status == TextToSpeech.SUCCESS) {
                engine?.language = Locale.getDefault()
                ttsReady = true
            }
        }
        engine
    }

    DisposableEffect(Unit) {
        onDispose { tts.shutdown() }
    }

    val (cardColor, badgeColor, icon) = when (verdict.tone) {
        FamilyTone.GREEN -> Triple(ShieldPalette.PastelMint, ShieldPalette.SafeGreen, Icons.Default.CheckCircle)
        FamilyTone.YELLOW -> Triple(ShieldPalette.PastelYellow, ShieldPalette.CautionAmber, Icons.Default.Warning)
        FamilyTone.RED -> Triple(ShieldPalette.PastelPink, ShieldPalette.DangerRed, Icons.Default.Block)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = cardColor)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = verdict.headline,
                tint = badgeColor,
                modifier = Modifier.size(64.dp)
            )
            Text(
                text = verdict.headline,
                style = MaterialTheme.typography.displaySmall,
                color = ShieldPalette.InkBlack,
                textAlign = TextAlign.Center
            )
            Text(
                text = verdict.sentence,
                fontSize = 20.sp,
                lineHeight = 28.sp,
                fontWeight = FontWeight.Medium,
                color = ShieldPalette.InkBlack,
                textAlign = TextAlign.Center
            )
            if (ttsReady) {
                OutlinedButton(
                    onClick = { tts.speak(verdict.spokenText, TextToSpeech.QUEUE_FLUSH, null, "verdict") },
                    shape = ShieldShapes.Pill,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                ) {
                    Icon(Icons.AutoMirrored.Filled.VolumeUp, contentDescription = "Read verdict aloud")
                    Spacer(Modifier.size(8.dp))
                    Text("Read aloud", color = ShieldPalette.InkBlack)
                }
            }
            GatedActionButton(
                availability = result.actionAvailability,
                onClick = onExecuteAllowedAction
            )
        }
    }
}

@Composable
private fun TechnicalScorecardSection(
    result: AnalysisResult,
    darkTheme: Boolean,
    onExecuteAllowedAction: () -> Unit
) {
    if (result.category == QrCategory.PAYMENT) {
        Card(
            shape = ShieldShapes.Card,
            border = ShieldShapes.cardBorder(darkTheme),
            colors = CardDefaults.cardColors(containerColor = ShieldPalette.PastelYellow)
        ) {
            Row(
                modifier = Modifier.padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(Icons.Default.Warning, contentDescription = "Payment scam warning", tint = ShieldPalette.CautionAmber)
                Text(
                    text = stringResource(R.string.payment_education_banner),
                    style = MaterialTheme.typography.bodyMedium,
                    color = ShieldPalette.InkBlack,
                    fontWeight = FontWeight.Medium
                )
            }
        }
    }

    ThreatScoreCard(score = result.threatScore, riskLevel = result.riskLevel, darkTheme = darkTheme)

    Card(
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(text = result.summary, style = MaterialTheme.typography.headlineSmall)
            Text(text = result.rawContent, style = MaterialTheme.typography.bodyMedium)
            GatedActionButton(availability = result.actionAvailability, onClick = onExecuteAllowedAction)
            result.actionAvailability.blockedReason?.let { reason ->
                Text(
                    text = reason,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
    }

    ThreatContextCard(
        riskLevel = result.riskLevel,
        context = result.threatContext,
        darkTheme = darkTheme
    )

    result.wifiEnvironment?.let { env ->
        Card(
            shape = ShieldShapes.Card,
            border = ShieldShapes.cardBorder(darkTheme),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Wi-Fi Signal Inspection", style = MaterialTheme.typography.titleMedium)
                Text("Rating: ${env.signalRating.name} ${env.rssiDbm?.let { "($it dBm)" }.orEmpty()}")
                Text(env.statusMessage, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }

    Text("Findings (${result.findings.size})", style = MaterialTheme.typography.headlineSmall)
    result.findings.forEach { finding ->
        Card(
            shape = ShieldShapes.Card,
            border = ShieldShapes.cardBorder(darkTheme),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondary)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("${finding.severity.name} · +${finding.points} risk", style = MaterialTheme.typography.labelLarge)
                Text(finding.title, style = MaterialTheme.typography.titleMedium)
                Text(finding.explanation, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun ThreatScoreCard(score: Int, riskLevel: RiskLevel, darkTheme: Boolean) {
    val progress by animateFloatAsState(
        targetValue = (score / 100f).coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 600),
        label = "ThreatGauge"
    )
    val (bg, accent, icon) = when (riskLevel) {
        RiskLevel.SAFE -> Triple(ShieldPalette.PastelMint, ShieldPalette.SafeGreen, Icons.Default.Shield)
        RiskLevel.SUSPICIOUS -> Triple(ShieldPalette.PastelYellow, ShieldPalette.CautionAmber, Icons.Default.Warning)
        RiskLevel.DANGEROUS -> Triple(ShieldPalette.PastelPink, ShieldPalette.DangerRed, Icons.Default.Block)
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .semantics { contentDescription = "Threat score $score percent, ${riskLevel.name}" },
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = bg)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Box(contentAlignment = Alignment.BottomCenter, modifier = Modifier.size(160.dp, 90.dp)) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    drawArc(
                        color = Color.Black.copy(alpha = 0.12f),
                        startAngle = 180f,
                        sweepAngle = 180f,
                        useCenter = false,
                        style = Stroke(width = 22f, cap = StrokeCap.Round)
                    )
                    drawArc(
                        color = accent,
                        startAngle = 180f,
                        sweepAngle = 180f * progress,
                        useCenter = false,
                        style = Stroke(width = 22f, cap = StrokeCap.Round)
                    )
                }
                Text(
                    text = "$score%",
                    style = MaterialTheme.typography.displaySmall,
                    color = ShieldPalette.InkBlack
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(icon, contentDescription = null, tint = accent)
                Text(text = riskLevel.name, fontWeight = FontWeight.Bold, color = accent)
            }
        }
    }
}

@Composable
fun GatedActionButton(
    availability: ActionAvailability,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        enabled = availability.isEnabled,
        shape = ShieldShapes.Pill,
        modifier = Modifier
            .fillMaxWidth()
            .height(52.dp)
            .testTag("gated_action_button"),
        colors = ButtonDefaults.buttonColors(
            containerColor = ShieldPalette.CoralPink,
            disabledContainerColor = Color(0xFFE0DBD0)
        )
    ) {
        if (!availability.isEnabled) {
            Icon(Icons.Default.Lock, contentDescription = "Action locked")
            Spacer(Modifier.size(8.dp))
        }
        Text(text = availability.actionLabel, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun ThreatContextCard(
    riskLevel: RiskLevel,
    context: ThreatContext,
    darkTheme: Boolean
) {
    val bg = when (riskLevel) {
        RiskLevel.SAFE -> ShieldPalette.PastelMint
        RiskLevel.SUSPICIOUS -> ShieldPalette.PastelYellow
        RiskLevel.DANGEROUS -> ShieldPalette.PastelPink
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("threat_context_card"),
        shape = ShieldShapes.Card,
        border = ShieldShapes.cardBorder(darkTheme),
        colors = CardDefaults.cardColors(containerColor = bg)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "THREAT CONTEXT",
                style = MaterialTheme.typography.labelLarge,
                color = ShieldPalette.InkBlack.copy(alpha = 0.7f)
            )
            Text(
                text = context.headline,
                style = MaterialTheme.typography.headlineSmall,
                color = ShieldPalette.InkBlack
            )
            Text(
                text = context.whyFlagged,
                style = MaterialTheme.typography.bodyMedium,
                color = ShieldPalette.InkBlack
            )
            if (context.actionableAdvice.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "What you should do",
                    style = MaterialTheme.typography.titleMedium,
                    color = ShieldPalette.InkBlack
                )
                context.actionableAdvice.forEachIndexed { index, advice ->
                    Text(
                        text = "${index + 1}. $advice",
                        style = MaterialTheme.typography.bodyMedium,
                        color = ShieldPalette.InkBlack
                    )
                }
            }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun ScorecardBlockedPreview() {
    val sample = AnalysisResult(
        id = "preview-1",
        timestampMillis = 0L,
        category = QrCategory.OTHER,
        rawContent = "http://paypa1-verify.xyz/update.apk",
        summary = "paypa1-verify.xyz/update.apk",
        parsedContent = ParsedQrContent.UrlData(
            raw = "http://paypa1-verify.xyz/update.apk",
            normalizedUrl = "http://paypa1-verify.xyz/update.apk",
            protocol = "http",
            host = "paypa1-verify.xyz",
            path = "/update.apk",
            queryParams = emptyMap()
        ),
        threatScore = 85,
        riskLevel = RiskLevel.DANGEROUS,
        findings = listOf(
            ThreatFinding(
                id = "url_executable_download",
                title = "Direct executable download (.apk)",
                explanation = "Installing APK files from QR links is a malware vector.",
                severity = FindingSeverity.CRITICAL,
                points = 55
            )
        ),
        threatContext = ThreatContext(
            headline = "Why this QR code is dangerous",
            whyFlagged = "Classified as dangerous (85%) because on-device checks flagged direct executable download (.apk).",
            actionableAdvice = listOf(
                "Close this scan immediately without visiting the link or installing any files.",
                "Type the organization's official web address directly into your browser instead."
            )
        ),
        actionAvailability = ActionAvailability(
            isEnabled = false,
            actionLabel = "Open link",
            blockedReason = "Blocked because threat score is 85% (50% safety limit)."
        )
    )
    QrShieldTheme(darkTheme = false) {
        ScorecardScreen(
            result = sample,
            isFamilyMode = false,
            darkTheme = false,
            onToggleFamilyMode = {},
            onScanAnother = {},
            onExecuteAllowedAction = {}
        )
    }
}
