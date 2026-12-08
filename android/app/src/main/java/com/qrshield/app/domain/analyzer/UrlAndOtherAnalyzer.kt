package com.qrshield.app.domain.analyzer

import com.qrshield.app.domain.model.FindingSeverity
import com.qrshield.app.domain.model.GenericSubtype
import com.qrshield.app.domain.model.ParsedQrContent.GenericData
import com.qrshield.app.domain.model.ParsedQrContent.UrlData
import com.qrshield.app.domain.model.ThreatFinding
import com.qrshield.app.domain.model.WifiEnvironmentScan
import java.net.URI
import kotlin.math.min

private val SHORTENERS = setOf(
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "cutt.ly", "ow.ly", "shorturl.at"
)
private val RISKY_TLDS = setOf(
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "loan", "work", "support", "cam"
)
private val BRANDS = listOf(
    "google", "paypal", "amazon", "microsoft", "apple", "netflix", "hdfcbank", "icicibank", "sbi", "paytm"
)
private val PHISH_WORDS = listOf(
    "login", "signin", "verify", "update", "secure", "bank", "reward", "kyc", "wallet", "refund"
)
private val REDIRECT_KEYS = setOf("redirect", "redirect_uri", "next", "url", "return", "dest", "goto")
private val EXECUTABLES = listOf(".apk", ".exe", ".bat", ".msi", ".dmg", ".scr", ".sh")

/**
 * Rule-based analyzer for HTTP/HTTPS URLs.
 */
class UrlQrAnalyzer(
    private val rules: List<ThreatRule<UrlData>> = defaultUrlRules()
) : QrAnalyzer<UrlData> {

    override fun parse(rawContent: String): UrlData {
        val trimmed = rawContent.trim()
        val normalized = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else {
            "https://$trimmed"
        }
        return try {
            val uri = URI(normalized)
            val params = uri.rawQuery.orEmpty().split("&")
                .mapNotNull { pair ->
                    val idx = pair.indexOf('=')
                    if (idx > 0) pair.substring(0, idx) to pair.substring(idx + 1) else null
                }.toMap()
            UrlData(
                raw = trimmed,
                normalizedUrl = normalized,
                protocol = uri.scheme?.lowercase() ?: "https",
                host = uri.host?.lowercase() ?: trimmed.substringBefore('/').lowercase(),
                path = uri.path.orEmpty().ifBlank { "/" },
                queryParams = params
            )
        } catch (_: Exception) {
            UrlData(
                raw = trimmed,
                normalizedUrl = normalized,
                protocol = if (trimmed.startsWith("http://", true)) "http" else "https",
                host = trimmed.removePrefix("http://").removePrefix("https://").substringBefore('/').lowercase(),
                path = "/",
                queryParams = emptyMap()
            )
        }
    }

    override fun analyze(
        parsed: UrlData,
        wifiEnvironment: WifiEnvironmentScan?
    ): List<ThreatFinding> = rules.mapNotNull { it.evaluate(parsed, wifiEnvironment) }

    companion object {
        fun isUrlPayload(raw: String): Boolean {
            val t = raw.trim()
            return t.startsWith("http://", true) || t.startsWith("https://", true) ||
                Regex("^www\\.[a-z0-9\\-]+\\.[a-z]{2,}", RegexOption.IGNORE_CASE).containsMatchIn(t)
        }

        fun defaultUrlRules(): List<ThreatRule<UrlData>> = listOf(
            UrlShortenerRule(),
            CleartextHttpRule(),
            IpAddressHostRule(),
            PunycodeHomographRule(),
            SuspiciousTldRule(),
            ExcessiveSubdomainsRule(),
            BrandLookalikeRule(),
            PhishingKeywordsRule(),
            LongOrEncodedUrlRule(),
            AtSymbolUrlRule(),
            OpenRedirectParamRule(),
            DirectExecutableDownloadRule()
        )
    }
}

class UrlShortenerRule : ThreatRule<UrlData> {
    override val ruleId = "url_shortener"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?) =
        if (data.host in SHORTENERS) ThreatFinding(
            ruleId, "Hidden destination via URL shortener (${data.host})",
            "Shortened URLs mask the real destination site.", FindingSeverity.MEDIUM, 26
        ) else null
}

class CleartextHttpRule : ThreatRule<UrlData> {
    override val ruleId = "url_cleartext_http"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?) =
        if (data.protocol == "http") ThreatFinding(
            ruleId, "Unencrypted HTTP connection",
            "HTTP traffic is unencrypted and vulnerable to tampering.", FindingSeverity.MEDIUM, 24
        ) else null
}

class IpAddressHostRule : ThreatRule<UrlData> {
    override val ruleId = "url_ip_host"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val isIp = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$").matches(data.host) || data.host.startsWith("[")
        return if (isIp) ThreatFinding(
            ruleId, "Direct numeric IP address host",
            "Phishing sites often host pages on raw IP addresses instead of domains.", FindingSeverity.HIGH, 35
        ) else null
    }
}

class PunycodeHomographRule : ThreatRule<UrlData> {
    override val ruleId = "url_punycode"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val bad = data.host.contains("xn--") || data.host.any { it.code > 127 }
        return if (bad) ThreatFinding(
            ruleId, "Internationalized punycode lookalike domain",
            "Punycode domains can visually imitate trusted brands.", FindingSeverity.HIGH, 40
        ) else null
    }
}

class SuspiciousTldRule : ThreatRule<UrlData> {
    override val ruleId = "url_suspicious_tld"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val tld = data.host.substringAfterLast('.', "")
        return if (tld in RISKY_TLDS) ThreatFinding(
            ruleId, "High-risk top-level domain (.$tld)",
            "The .$tld extension is heavily abused in disposable phishing kits.", FindingSeverity.MEDIUM, 20
        ) else null
    }
}

class ExcessiveSubdomainsRule : ThreatRule<UrlData> {
    override val ruleId = "url_excessive_subdomains"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val count = data.host.split('.').count { it.isNotBlank() }
        return if (count > 4) ThreatFinding(
            ruleId, "Deep subdomain chain ($count segments)",
            "Extra subdomains push decoy brand names to the left of the real domain.", FindingSeverity.MEDIUM, 18
        ) else null
    }
}

class BrandLookalikeRule : ThreatRule<UrlData> {
    override val ruleId = "url_brand_lookalike"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val labels = data.host.split('.')
        val sld = if (labels.size >= 2) labels[labels.size - 2] else data.host
        val normalized = sld.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('5', 's')
        for (brand in BRANDS) {
            if (sld == brand) return null
            val dist = levenshtein(normalized, brand)
            val spoof = dist == 1 || (dist == 2 && brand.length >= 6) || normalized.contains(brand)
            if (spoof) {
                return ThreatFinding(
                    ruleId,
                    "Possible brand impersonation ($sld vs $brand)",
                    "The domain closely mimics \"$brand\" to deceive users.",
                    FindingSeverity.CRITICAL,
                    45
                )
            }
        }
        return null
    }

    private fun levenshtein(a: String, b: String): Int {
        val dp = Array(a.length + 1) { IntArray(b.length + 1) }
        for (i in 0..a.length) dp[i][0] = i
        for (j in 0..b.length) dp[0][j] = j
        for (i in 1..a.length) {
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                dp[i][j] = min(dp[i - 1][j] + 1, min(dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost))
            }
        }
        return dp[a.length][b.length]
    }
}

class PhishingKeywordsRule : ThreatRule<UrlData> {
    override val ruleId = "url_phishing_keywords"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val target = "${data.host}${data.path}".lowercase()
        val hits = PHISH_WORDS.filter { target.contains(it) }
        if (hits.size < 2 && !(hits.size == 1 && target.contains("kyc"))) return null
        return ThreatFinding(
            ruleId, "Phishing trigger keywords (${hits.take(3).joinToString()})",
            "Account-verification and urgency terms are common in credential phishing.", FindingSeverity.MEDIUM, 20
        )
    }
}

class LongOrEncodedUrlRule : ThreatRule<UrlData> {
    override val ruleId = "url_obfuscated_long"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val encodedCount = Regex("%[0-9a-fA-F]{2}").findAll(data.raw).count()
        if (data.raw.length <= 140 && encodedCount < 5) return null
        return ThreatFinding(
            ruleId, "Unusually long or encoded URL",
            "Long encoded links often conceal tracking redirects or obfuscated targets.", FindingSeverity.LOW, 12
        )
    }
}

class AtSymbolUrlRule : ThreatRule<UrlData> {
    override val ruleId = "url_at_symbol"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val authority = data.raw.substringAfter("://", data.raw).substringBefore('/')
        if (!authority.contains('@')) return null
        return ThreatFinding(
            ruleId, "Deceptive '@' character in web address",
            "Text before '@' can be ignored by browsers to hide the true destination host.", FindingSeverity.HIGH, 35
        )
    }
}

class OpenRedirectParamRule : ThreatRule<UrlData> {
    override val ruleId = "url_open_redirect"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val hit = data.queryParams.entries.firstOrNull { (k, v) ->
            k.lowercase() in REDIRECT_KEYS && v.startsWith("http", ignoreCase = true)
        } ?: return null
        return ThreatFinding(
            ruleId, "Open-redirect parameter (${hit.key})",
            "This link forwards visitors onward to an external destination.", FindingSeverity.MEDIUM, 25
        )
    }
}

class DirectExecutableDownloadRule : ThreatRule<UrlData> {
    override val ruleId = "url_executable_download"
    override fun evaluate(data: UrlData, wifiEnvironment: WifiEnvironmentScan?): ThreatFinding? {
        val ext = EXECUTABLES.firstOrNull { data.path.lowercase().endsWith(it) } ?: return null
        return ThreatFinding(
            ruleId, "Direct executable download ($ext)",
            "Downloading $ext files directly from QR links is a primary Android malware vector.",
            FindingSeverity.CRITICAL, 55
        )
    }
}

/**
 * Parser and analyzer for non-URL generic QR payloads (SMS, Phone, Email, vCard, Geo, Plain Text).
 */
class GenericQrAnalyzer : QrAnalyzer<GenericData> {
    override fun parse(rawContent: String): GenericData {
        val t = rawContent.trim()
        val lower = t.lowercase()
        val fields = mutableMapOf<String, String>()
        val subtype = when {
            lower.startsWith("smsto:") || lower.startsWith("sms:") -> {
                val parts = t.substringAfter(':').split(':')
                fields["Recipient"] = parts.firstOrNull().orEmpty().ifBlank { "Unknown" }
                if (parts.size > 1) fields["Message"] = parts.drop(1).joinToString(":")
                GenericSubtype.SMS
            }
            lower.startsWith("tel:") -> {
                fields["Phone"] = t.substringAfter(':')
                GenericSubtype.PHONE
            }
            lower.startsWith("mailto:") -> {
                fields["Email"] = t.substringAfter(':').substringBefore('?')
                GenericSubtype.EMAIL
            }
            lower.startsWith("begin:vcard") -> {
                fields["Contact"] = t.lines().firstOrNull { it.startsWith("FN:", true) }?.substringAfter(':') ?: "vCard"
                GenericSubtype.VCARD
            }
            lower.startsWith("geo:") -> {
                fields["Coordinates"] = t.substringAfter(':')
                GenericSubtype.GEO
            }
            else -> {
                fields["Text"] = t
                GenericSubtype.TEXT
            }
        }
        return GenericData(raw = t, subtype = subtype, fields = fields)
    }

    override fun analyze(
        parsed: GenericData,
        wifiEnvironment: WifiEnvironmentScan?
    ): List<ThreatFinding> {
        val lower = parsed.raw.lowercase()
        if (parsed.subtype == GenericSubtype.SMS &&
            Regex("(otp|bank|kyc|prize|urgent)").containsMatchIn(lower)
        ) {
            return listOf(
                ThreatFinding(
                    "generic_sms_phish",
                    "Suspicious pre-filled SMS command",
                    "Never send unexpected automated banking or KYC SMS messages from a QR.",
                    FindingSeverity.HIGH,
                    35
                )
            )
        }
        return emptyList()
    }
}
