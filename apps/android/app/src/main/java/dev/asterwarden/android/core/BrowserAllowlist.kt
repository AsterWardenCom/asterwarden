package dev.asterwarden.android.core

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale

/**
 * Cryptographic allowlist of trusted Android browsers for:
 * 1. Autofill `ViewNode.webDomain` / `ViewNode.webScheme` trust gating (AW-138-C02).
 * 2. Credential Manager `CallingAppInfo.getOrigin(PRIVILEGED_BROWSER_ALLOWLIST_JSON)` verification (AW-138-C03).
 */
object BrowserAllowlist {

    private const val CHROME_GOOGLE_RELEASE_SHA256 =
        "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
    private const val CHROME_GOOGLE_ALT_SHA256 =
        "19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00"
    private const val EDGE_RELEASE_SHA256 =
        "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"
    private const val FIREFOX_RELEASE_SHA256 =
        "50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11"
    private const val FIREFOX_LEGACY_RELEASE_SHA256 =
        "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"
    private const val FIREFOX_BETA_SHA256 =
        "F5:62:C0:8F:30:77:86:86:D2:A4:7B:85:8F:45:E9:EF:35:70:83:08:5C:B2:89:1A:96:C4:09:F3:60:E9:CA:B9"
    private const val FIREFOX_NIGHTLY_SHA256 =
        "77:EA:C4:CE:ED:36:AF:EF:BA:76:17:99:31:DD:4C:C1:95:AB:0C:D5:4B:AF:35:5D:21:5E:7B:BD:D2:8E:40:2A"
    private const val FIREFOX_FOCUS_SHA256 =
        "62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC"
    private const val BRAVE_RELEASE_SHA256 =
        "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC"
    private const val OPERA_RELEASE_SHA256 =
        "5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8"
    private const val VIVALDI_RELEASE_SHA256 =
        "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E"
    private const val SAMSUNG_BROWSER_SHA256 =
        "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42"
    private const val DUCKDUCKGO_RELEASE_SHA256 =
        "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4"

    /**
     * Trusted browser package name -> allowed uppercase colon-separated SHA-256 signing certificate digests.
     */
    val TRUSTED_BROWSER_CERT_SHA256: Map<String, Set<String>> = linkedMapOf(
        "com.android.chrome" to setOf(CHROME_GOOGLE_RELEASE_SHA256, CHROME_GOOGLE_ALT_SHA256),
        "com.chrome.beta" to setOf(CHROME_GOOGLE_RELEASE_SHA256),
        "com.chrome.dev" to setOf(CHROME_GOOGLE_RELEASE_SHA256),
        "com.chrome.canary" to setOf(CHROME_GOOGLE_RELEASE_SHA256),
        "com.microsoft.emmx" to setOf(EDGE_RELEASE_SHA256),
        "com.microsoft.emmx.beta" to setOf(EDGE_RELEASE_SHA256),
        "com.microsoft.emmx.dev" to setOf(EDGE_RELEASE_SHA256),
        "com.microsoft.emmx.canary" to setOf(EDGE_RELEASE_SHA256),
        "org.mozilla.firefox" to setOf(FIREFOX_RELEASE_SHA256, FIREFOX_LEGACY_RELEASE_SHA256),
        "org.mozilla.firefox_beta" to setOf(FIREFOX_BETA_SHA256),
        "org.mozilla.fenix" to setOf(FIREFOX_NIGHTLY_SHA256),
        "org.mozilla.focus" to setOf(FIREFOX_FOCUS_SHA256),
        "com.brave.browser" to setOf(BRAVE_RELEASE_SHA256),
        "com.brave.browser_beta" to setOf(BRAVE_RELEASE_SHA256),
        "com.brave.browser_nightly" to setOf(BRAVE_RELEASE_SHA256),
        "com.opera.browser" to setOf(OPERA_RELEASE_SHA256),
        "com.vivaldi.browser" to setOf(VIVALDI_RELEASE_SHA256),
        "com.sec.android.app.sbrowser" to setOf(SAMSUNG_BROWSER_SHA256),
        "com.sec.android.app.sbrowser.beta" to setOf(SAMSUNG_BROWSER_SHA256),
        "com.duckduckgo.mobile.android" to setOf(DUCKDUCKGO_RELEASE_SHA256),
    )

    /**
     * Exact AndroidX Credential Manager `CallingAppInfo.getOrigin(privilegedAllowlist)` JSON schema:
     * `{"apps":[{"type":"android","info":{"package_name":"...","signatures":[{"build":"release","cert_fingerprint_sha256":"AA:BB:..."}]}}]}`
     */
    val PRIVILEGED_BROWSER_ALLOWLIST_JSON: String by lazy {
        buildPrivilegedBrowserAllowlistJson(TRUSTED_BROWSER_CERT_SHA256)
    }

    internal fun buildPrivilegedBrowserAllowlistJson(
        allowlist: Map<String, Set<String>> = TRUSTED_BROWSER_CERT_SHA256,
    ): String {
        val appsArray = JSONArray()
        for ((pkg, digests) in allowlist) {
            if (pkg.isBlank() || digests.isEmpty()) continue
            val sigArray = JSONArray()
            for (digest in digests) {
                val normalized = normalizeFingerprint(digest) ?: continue
                sigArray.put(
                    JSONObject().apply {
                        put("build", "release")
                        put("cert_fingerprint_sha256", normalized)
                    },
                )
            }
            if (sigArray.length() == 0) continue
            appsArray.put(
                JSONObject().apply {
                    put("type", "android")
                    put(
                        "info",
                        JSONObject().apply {
                            put("package_name", pkg)
                            put("signatures", sigArray)
                        },
                    )
                },
            )
        }
        return JSONObject().apply {
            put("apps", appsArray)
        }.toString()
    }

    fun formatSha256ColonHex(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        return digest.joinToString(":") { byte -> "%02X".format(Locale.ROOT, byte) }
    }

    fun normalizeFingerprint(fingerprint: String?): String? {
        val cleaned = fingerprint?.trim()
            ?.replace(":", "")
            ?.replace("-", "")
            ?.replace(" ", "")
            ?.uppercase(Locale.ROOT)
            ?: return null
        if (cleaned.length != 64) return null
        if (!cleaned.all { it in '0'..'9' || it in 'A'..'F' }) return null
        return buildString(95) {
            for (i in 0 until 64 step 2) {
                if (i > 0) append(':')
                append(cleaned[i])
                append(cleaned[i + 1])
            }
        }
    }

    fun extractSigningCertSha256(signingInfo: SigningInfo?): List<String> {
        if (signingInfo == null) return emptyList()
        val certs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            val current = signingInfo.apkContentsSigners
            if (!current.isNullOrEmpty()) current else signingInfo.signingCertificateHistory
        }
        if (certs.isNullOrEmpty()) return emptyList()
        return certs.mapNotNull { sig ->
            runCatching { formatSha256ColonHex(sig.toByteArray()) }.getOrNull()
        }
    }

    fun isTrustedBrowserSignatures(
        packageName: String?,
        certSha256List: List<String>,
        allowlist: Map<String, Set<String>> = TRUSTED_BROWSER_CERT_SHA256,
    ): Boolean {
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val allowedDigests = allowlist[pkg] ?: return false
        if (allowedDigests.isEmpty() || certSha256List.isEmpty()) return false
        val normalizedAllowed = allowedDigests.mapNotNull(::normalizeFingerprint).toSet()
        if (normalizedAllowed.isEmpty()) return false
        return certSha256List.all { raw ->
            val norm = normalizeFingerprint(raw)
            norm != null && norm in normalizedAllowed
        }
    }

    fun isTrustedBrowser(
        packageName: String?,
        signingInfo: SigningInfo?,
        allowlist: Map<String, Set<String>> = TRUSTED_BROWSER_CERT_SHA256,
    ): Boolean {
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (pkg !in allowlist) return false
        val certs = extractSigningCertSha256(signingInfo)
        return isTrustedBrowserSignatures(pkg, certs, allowlist)
    }

    @Suppress("DEPRECATION")
    fun isTrustedBrowser(
        packageManager: PackageManager?,
        packageName: String?,
        allowlist: Map<String, Set<String>> = TRUSTED_BROWSER_CERT_SHA256,
    ): Boolean {
        if (packageManager == null) return false
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (pkg !in allowlist) return false
        return runCatching {
            val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    pkg,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            isTrustedBrowser(pkg, packageInfo?.signingInfo, allowlist)
        }.getOrDefault(false)
    }
}
