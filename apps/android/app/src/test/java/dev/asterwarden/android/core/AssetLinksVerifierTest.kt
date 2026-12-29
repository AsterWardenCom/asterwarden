package dev.asterwarden.android.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class AssetLinksVerifierTest {

    private val certHex =
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

    private fun validStatementJson(
        pkg: String = "com.example.app",
        fp: String = certHex,
        relation: String = AssetLinksVerifier.REQUIRED_RELATION,
    ): String = """
        [
          {
            "relation": ["$relation"],
            "target": {
              "namespace": "android_app",
              "package_name": "$pkg",
              "sha256_cert_fingerprints": ["$fp"]
            }
          }
        ]
    """.trimIndent()

    @Test
    fun assetLinksVerifier_validAndDeniedCases() = runBlocking {
        val verifier = AssetLinksVerifier(
            fetcher = { url ->
                assertEquals("https://example.com/.well-known/assetlinks.json", url)
                AssetLinksVerifier.FetchResult(200, validStatementJson().toByteArray())
            },
        )

        assertTrue(verifier.verify("example.com", "com.example.app", listOf(certHex)))
        // Wrong package name
        assertFalse(verifier.verify("example.com", "com.other.app", listOf(certHex)))
        // Wrong cert fingerprint
        assertFalse(
            verifier.verify(
                "example.com",
                "com.example.app",
                listOf("00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"),
            ),
        )
        // Public suffix or IP rpId rejected without network fetch
        assertFalse(verifier.verify("co.uk", "com.example.app", listOf(certHex)))
        assertFalse(verifier.verify("github.io", "com.example.app", listOf(certHex)))
        assertFalse(verifier.verify("127.0.0.1", "com.example.app", listOf(certHex)))
        assertFalse(verifier.verify("", "com.example.app", listOf(certHex)))
    }

    @Test
    fun assetLinksVerifier_rejectsWrongRelationRedirectsOversizedAndMalformed() = runBlocking {
        val wrongRelation = AssetLinksVerifier(
            fetcher = {
                AssetLinksVerifier.FetchResult(
                    200,
                    validStatementJson(relation = "delegate_permission/common.handle_all_urls").toByteArray(),
                )
            },
        )
        assertFalse(wrongRelation.verify("example.com", "com.example.app", listOf(certHex)))

        val redirect = AssetLinksVerifier(
            fetcher = { AssetLinksVerifier.FetchResult(302, ByteArray(0)) },
        )
        assertFalse(redirect.verify("example.com", "com.example.app", listOf(certHex)))

        val oversized = AssetLinksVerifier(
            fetcher = {
                AssetLinksVerifier.FetchResult(
                    200,
                    ByteArray(AssetLinksVerifier.MAX_RESPONSE_BYTES + 1),
                )
            },
        )
        assertFalse(oversized.verify("example.com", "com.example.app", listOf(certHex)))

        val malformed = AssetLinksVerifier(
            fetcher = { AssetLinksVerifier.FetchResult(200, "{not-an-array".toByteArray()) },
        )
        assertFalse(malformed.verify("example.com", "com.example.app", listOf(certHex)))

        val throwsError = AssetLinksVerifier(
            fetcher = { throw RuntimeException("network timeout") },
        )
        assertFalse(throwsError.verify("example.com", "com.example.app", listOf(certHex)))
    }

    @Test
    fun assetLinksVerifier_usesShortTtlCache() = runBlocking {
        val fetchCount = AtomicInteger(0)
        val nowMs = AtomicLong(1_000_000L)
        val verifier = AssetLinksVerifier(
            fetcher = {
                fetchCount.incrementAndGet()
                AssetLinksVerifier.FetchResult(200, validStatementJson().toByteArray())
            },
            clockMs = { nowMs.get() },
            positiveCacheTtlMs = 5_000L,
        )

        assertTrue(verifier.verify("example.com", "com.example.app", listOf(certHex)))
        assertTrue(verifier.verify("example.com", "com.example.app", listOf(certHex)))
        assertEquals(1, fetchCount.get())

        nowMs.addAndGet(6_000L)
        assertTrue(verifier.verify("example.com", "com.example.app", listOf(certHex)))
        assertEquals(2, fetchCount.get())
    }
}
