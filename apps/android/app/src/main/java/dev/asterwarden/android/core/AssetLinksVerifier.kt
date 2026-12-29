package dev.asterwarden.android.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.net.URL
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

/**
 * Verifies Android Digital Asset Links (`https://<rpId>/.well-known/assetlinks.json`)
 * for native Android app callers requesting Credential Manager / WebAuthn credentials (AW-138-C03).
 *
 * Security invariants:
 * - HTTPS only (no cleartext fallback).
 * - Redirects disabled (`instanceFollowRedirects = false`).
 * - Bounded timeouts (5s connect/read) and 256 KiB response size cap.
 * - Requires `"delegate_permission/common.get_login_creds"`, `namespace == "android_app"`,
 *   exact `package_name`, and matching normalized uppercase colon-separated SHA-256 cert fingerprint.
 * - Short-TTL bounded in-memory cache + fail-closed on any error.
 */
class AssetLinksVerifier(
    private val fetcher: AssetLinksFetcher = defaultHttpsFetcher,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val positiveCacheTtlMs: Long = DEFAULT_POSITIVE_CACHE_TTL_MS,
    private val negativeCacheTtlMs: Long = DEFAULT_NEGATIVE_CACHE_TTL_MS,
) {
    data class FetchResult(
        val statusCode: Int,
        val body: ByteArray,
    )

    fun interface AssetLinksFetcher {
        fun fetch(url: String): FetchResult?
    }

    private data class CacheKey(
        val rpId: String,
        val packageName: String,
        val certFingerprintKey: String,
    )

    private data class CacheEntry(
        val allowed: Boolean,
        val expiresAtMs: Long,
    )

    private val cacheLock = Any()
    private val cache = object : LinkedHashMap<CacheKey, CacheEntry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CacheEntry>?): Boolean {
            return size > MAX_CACHE_ENTRIES
        }
    }

    suspend fun verify(
        rpId: String?,
        packageName: String?,
        certSha256List: List<String>,
    ): Boolean {
        val normRpId = rpId?.trim()?.let(PublicSuffixMatcher::normalizeHost)?.takeIf { it.isNotEmpty() }
            ?: return false
        if (!PasskeyCrypto.isValidRpIdForHost(normRpId, normRpId)) return false
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val normalizedCerts = certSha256List.mapNotNull(BrowserAllowlist::normalizeFingerprint).distinct().sorted()
        if (normalizedCerts.isEmpty()) return false

        val key = CacheKey(
            rpId = normRpId,
            packageName = pkg,
            certFingerprintKey = normalizedCerts.joinToString(","),
        )
        val now = clockMs()
        synchronized(cacheLock) {
            val existing = cache[key]
            if (existing != null) {
                if (now < existing.expiresAtMs) {
                    return existing.allowed
                }
                cache.remove(key)
            }
        }

        val url = "https://$normRpId/.well-known/assetlinks.json"
        val allowed = withContext(Dispatchers.IO) {
            runCatching {
                val res = fetcher.fetch(url) ?: return@runCatching false
                if (res.statusCode != 200) return@runCatching false
                if (res.body.size > MAX_RESPONSE_BYTES) return@runCatching false
                val jsonText = res.body.toString(Charsets.UTF_8)
                parseAndVerifyAssetLinks(jsonText, pkg, normalizedCerts)
            }.getOrDefault(false)
        }

        val ttl = if (allowed) positiveCacheTtlMs else negativeCacheTtlMs
        if (ttl > 0L) {
            synchronized(cacheLock) {
                cache[key] = CacheEntry(allowed = allowed, expiresAtMs = clockMs() + ttl)
            }
        }
        return allowed
    }

    fun clearCache() {
        synchronized(cacheLock) {
            cache.clear()
        }
    }

    companion object {
        const val REQUIRED_RELATION = "delegate_permission/common.get_login_creds"
        const val MAX_RESPONSE_BYTES = 256 * 1024 // 256 KiB
        const val TIMEOUT_MS = 5_000
        const val DEFAULT_POSITIVE_CACHE_TTL_MS = 5L * 60L * 1000L // 5 minutes
        const val DEFAULT_NEGATIVE_CACHE_TTL_MS = 30L * 1000L // 30 seconds
        private const val MAX_CACHE_ENTRIES = 256

        val default: AssetLinksVerifier by lazy { AssetLinksVerifier() }

        val defaultHttpsFetcher = AssetLinksFetcher { rawUrl ->
            val parsed = URL(rawUrl)
            if (!parsed.protocol.equals("https", ignoreCase = true)) return@AssetLinksFetcher null
            val conn = (parsed.openConnection() as? HttpsURLConnection) ?: return@AssetLinksFetcher null
            try {
                conn.requestMethod = "GET"
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = TIMEOUT_MS
                conn.readTimeout = TIMEOUT_MS
                conn.setRequestProperty("Accept", "application/json")

                val status = conn.responseCode
                if (status != 200) {
                    return@AssetLinksFetcher FetchResult(status, ByteArray(0))
                }
                val contentLength = conn.contentLengthLong
                if (contentLength > MAX_RESPONSE_BYTES.toLong()) {
                    return@AssetLinksFetcher null
                }

                conn.inputStream.use { stream ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val n = stream.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_RESPONSE_BYTES) {
                            return@AssetLinksFetcher null
                        }
                        out.write(buf, 0, n)
                    }
                    FetchResult(status, out.toByteArray())
                }
            } finally {
                conn.disconnect()
            }
        }

        fun parseAndVerifyAssetLinks(
            jsonText: String,
            packageName: String,
            certSha256List: List<String>,
        ): Boolean {
            val pkg = packageName.trim()
            if (pkg.isEmpty()) return false
            val expectedCerts = certSha256List.mapNotNull(BrowserAllowlist::normalizeFingerprint).toSet()
            if (expectedCerts.isEmpty()) return false

            val statements = runCatching { JSONArray(jsonText) }.getOrNull() ?: return false
            for (i in 0 until statements.length()) {
                val stmt = statements.optJSONObject(i) ?: continue
                val relations = stmt.optJSONArray("relation") ?: continue
                var hasRequiredRelation = false
                for (r in 0 until relations.length()) {
                    if (relations.optString(r, "").trim() == REQUIRED_RELATION) {
                        hasRequiredRelation = true
                        break
                    }
                }
                if (!hasRequiredRelation) continue

                val target = stmt.optJSONObject("target") ?: continue
                val namespace = target.optString("namespace", "").trim().lowercase(Locale.ROOT)
                if (namespace != "android_app") continue

                val targetPkg = target.optString("package_name", "").trim()
                if (targetPkg != pkg) continue

                val fingerprints = target.optJSONArray("sha256_cert_fingerprints") ?: continue
                for (f in 0 until fingerprints.length()) {
                    val normFp = BrowserAllowlist.normalizeFingerprint(fingerprints.optString(f, ""))
                    if (normFp != null && normFp in expectedCerts) {
                        return true
                    }
                }
            }
            return false
        }
    }
}
