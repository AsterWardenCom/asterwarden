package dev.asterwarden.android.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyCryptoTest {

    @Test
    fun isValidRpIdForHost_enforcesDomainBoundaryPublicSuffixesAndIpLiterals() {
        assertTrue(PasskeyCrypto.isValidRpIdForHost("example.com", "example.com"))
        assertTrue(PasskeyCrypto.isValidRpIdForHost("example.com", "login.example.com"))
        assertTrue(PasskeyCrypto.isValidRpIdForHost("Example.COM.", "app.example.com"))
        assertTrue(PasskeyCrypto.isValidRpIdForHost("example.co.uk", "login.example.co.uk"))
        assertTrue(PasskeyCrypto.isValidRpIdForHost("alice.github.io", "docs.alice.github.io"))

        // Subdomain RP ID cannot claim parent host or unrelated host
        assertFalse(PasskeyCrypto.isValidRpIdForHost("login.example.com", "example.com"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("example.com", "notexample.com"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("evil.com", "example.com"))

        // Reject public suffixes (ICANN + multi-tenant private)
        assertFalse(PasskeyCrypto.isValidRpIdForHost("com", "example.com"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("co.uk", "evil.co.uk"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("sch.uk", "foo.sch.uk"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("foo.sch.uk", "bar.foo.sch.uk"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("blogspot.co.uk", "evil.blogspot.co.uk"))
        assertFalse(
            PasskeyCrypto.isValidRpIdForHost(
                "execute-api.us-east-1.amazonaws.com",
                "tenant.execute-api.us-east-1.amazonaws.com",
            ),
        )
        assertTrue(
            PasskeyCrypto.isValidRpIdForHost(
                "tenant.execute-api.us-east-1.amazonaws.com",
                "v1.tenant.execute-api.us-east-1.amazonaws.com",
            ),
        )
        assertFalse(PasskeyCrypto.isValidRpIdForHost("co.za", "evil.co.za"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("github.io", "evil.github.io"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("herokuapp.com", "evil.herokuapp.com"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("vercel.app", "evil.vercel.app"))

        // Reject IPv4 / IPv6 literals, numeric TLDs, and invalid inputs
        assertFalse(PasskeyCrypto.isValidRpIdForHost("127.0.0.1", "127.0.0.1"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("999.999.999.999", "999.999.999.999"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("0.1", "0.1"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("foo.123", "foo.123"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("::1", "::1"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("", "example.com"))
        assertFalse(PasskeyCrypto.isValidRpIdForHost("example.com", ""))
    }

    @Test
    fun resolveCallingOrigin_failsClosedOnNullSigningInfoAndUnverifiedBrowserOrigin() {
        val reqJson = """{"rpId":"bank.com","challenge":"Y2hhbGxlbmdl"}"""

        // Native app with signingInfo == null MUST fail closed (never synthesize https://bank.com!)
        assertNull(
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.evil.app",
                signingInfo = null,
                requestJson = reqJson,
                clientDataHash = null,
            ),
        )

        // Privileged browser path with clientDataHash != null and missing privilegedOrigin MUST fail closed
        assertNull(
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.android.chrome",
                signingInfo = null,
                requestJson = reqJson,
                clientDataHash = byteArrayOf(1, 2, 3),
                privilegedOrigin = null,
            ),
        )

        // Non-HTTPS privilegedOrigin MUST fail closed
        assertNull(
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.android.chrome",
                signingInfo = null,
                requestJson = reqJson,
                clientDataHash = byteArrayOf(1, 2, 3),
                privilegedOrigin = "http://bank.com",
            ),
        )

        // Origin host mismatch against rpId MUST fail closed
        assertNull(
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.android.chrome",
                signingInfo = null,
                requestJson = reqJson,
                clientDataHash = byteArrayOf(1, 2, 3),
                privilegedOrigin = "https://evil.com",
            ),
        )

        // Blank rpId MUST fail closed
        assertNull(
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.android.chrome",
                signingInfo = null,
                requestJson = """{"challenge":"Y2hhbGxlbmdl"}""",
                clientDataHash = byteArrayOf(1, 2, 3),
                privilegedOrigin = "https://bank.com",
            ),
        )

        // Valid privileged browser origin matching rpId succeeds
        assertEquals(
            "https://login.bank.com",
            PasskeyCrypto.resolveCallingOrigin(
                packageName = "com.android.chrome",
                signingInfo = null,
                requestJson = reqJson,
                clientDataHash = byteArrayOf(1, 2, 3),
                privilegedOrigin = "https://login.bank.com",
            ),
        )

        // Native app with valid APK key hash origin succeeds
        val apkOrigin = PasskeyCrypto.computeApkKeyHashOriginFromCertBytes(byteArrayOf(10, 20, 30))
        assertEquals(
            apkOrigin,
            PasskeyCrypto.resolveCallingOriginWithApkOrigin(
                packageName = "com.bank.app",
                apkKeyHashOrigin = apkOrigin,
                requestJson = reqJson,
                clientDataHash = null,
                privilegedOrigin = null,
            ),
        )
    }

    @Test
    fun passkeyCreateAndSign_enforcesRpIdAndProducesValidAssertion() {
        val createJson = """
            {
              "rp": {"id": "example.com", "name": "Example"},
              "user": {"id": "dXNlcg", "name": "alice@example.com", "displayName": "Alice"},
              "challenge": "Y2hhbGxlbmdlMQ",
              "pubKeyCredParams": [{"type": "public-key", "alg": -7}]
            }
        """.trimIndent()
        val created = PasskeyCrypto.createPasskeyCredential(
            requestJson = createJson,
            callingOriginOrPkg = "https://login.example.com",
            clientDataHash = byteArrayOf(1, 2, 3, 4),
            callingPackageName = "com.android.chrome",
        )
        assertEquals("example.com", created.credential.rpId)
        assertNotNull(created.credential.keyValue)

        // Signing with matching rpId succeeds
        val getJson = """{"rpId":"example.com","challenge":"Y2hhbGxlbmdlMg"}"""
        val assertion = PasskeyCrypto.signPasskeyAssertion(
            requestJson = getJson,
            credential = created.credential,
            callingOriginOrPkg = "https://login.example.com",
            clientDataHash = byteArrayOf(5, 6, 7, 8),
        )
        val parsed = JSONObject(assertion)
        assertEquals("public-key", parsed.getString("type"))

        // Signing with blank rpId or mismatched rpId must throw
        var blankThrew = false
        try {
            PasskeyCrypto.signPasskeyAssertion(
                requestJson = """{"rpId":"","challenge":"Y2hhbGxlbmdlMg"}""",
                credential = created.credential,
                callingOriginOrPkg = "https://login.example.com",
                clientDataHash = byteArrayOf(5, 6, 7, 8),
            )
        } catch (_: IllegalArgumentException) {
            blankThrew = true
        }
        assertTrue(blankThrew)

        var mismatchThrew = false
        try {
            PasskeyCrypto.signPasskeyAssertion(
                requestJson = """{"rpId":"evil.com","challenge":"Y2hhbGxlbmdlMg"}""",
                credential = created.credential,
                callingOriginOrPkg = "https://evil.com",
                clientDataHash = byteArrayOf(5, 6, 7, 8),
            )
        } catch (_: IllegalArgumentException) {
            mismatchThrew = true
        }
        assertTrue(mismatchThrew)
    }

    @Test
    fun extractUserVerification_readsCreateAndGetPoliciesWithPreferredDefault() {
        assertEquals(
            "required",
            PasskeyCrypto.extractUserVerification(
                """{"authenticatorSelection":{"userVerification":"required"}}""",
                isCreate = true,
            ),
        )
        assertEquals(
            "discouraged",
            PasskeyCrypto.extractUserVerification(
                """{"authenticatorSelection":{"userVerification":" DISCOURAGED "}}""",
                isCreate = true,
            ),
        )
        assertEquals(
            "preferred",
            PasskeyCrypto.extractUserVerification(
                """{"authenticatorSelection":{}}""",
                isCreate = true,
            ),
        )
        assertEquals(
            "required",
            PasskeyCrypto.extractUserVerification(
                """{"userVerification":"required"}""",
                isCreate = false,
            ),
        )
        assertEquals(
            "discouraged",
            PasskeyCrypto.extractUserVerification(
                """{"userVerification":"discouraged"}""",
                isCreate = false,
            ),
        )
        assertEquals(
            "preferred",
            PasskeyCrypto.extractUserVerification(
                """{"userVerification":"unknown-value"}""",
                isCreate = false,
            ),
        )
        assertEquals(
            "preferred",
            PasskeyCrypto.extractUserVerification("not-json", isCreate = false),
        )
    }

    @Test
    fun createAndSignPasskey_setsUvFlagOnlyWhenUserVerified() {
        val createJson = """
            {
              "rp": {"id": "example.com", "name": "Example"},
              "user": {"id": "dXNlcg", "name": "alice@example.com"},
              "challenge": "Y2hhbGxlbmdlMQ",
              "pubKeyCredParams": [{"type": "public-key", "alg": -7}]
            }
        """.trimIndent()
        val getJson = """{"rpId":"example.com","challenge":"Y2hhbGxlbmdlMg"}"""

        val createdVerified = PasskeyCrypto.createPasskeyCredential(
            requestJson = createJson,
            callingOriginOrPkg = "https://example.com",
            clientDataHash = byteArrayOf(1, 2, 3),
            userVerified = true,
        )
        val createAuthDataVerified = PasskeyCrypto.decodeBase64Tolerant(
            JSONObject(createdVerified.registrationResponseJson)
                .getJSONObject("response")
                .getString("authenticatorData"),
        )
        val createFlagsVerified = createAuthDataVerified[32].toInt() and 0xFF
        assertTrue((createFlagsVerified and 0x01) != 0) // FLAG_UP
        assertTrue((createFlagsVerified and 0x04) != 0) // FLAG_UV

        val createdUnverified = PasskeyCrypto.createPasskeyCredential(
            requestJson = createJson,
            callingOriginOrPkg = "https://example.com",
            clientDataHash = byteArrayOf(1, 2, 3),
            userVerified = false,
        )
        val createAuthDataUnverified = PasskeyCrypto.decodeBase64Tolerant(
            JSONObject(createdUnverified.registrationResponseJson)
                .getJSONObject("response")
                .getString("authenticatorData"),
        )
        val createFlagsUnverified = createAuthDataUnverified[32].toInt() and 0xFF
        assertTrue((createFlagsUnverified and 0x01) != 0) // FLAG_UP
        assertFalse((createFlagsUnverified and 0x04) != 0) // FLAG_UV MUST be 0

        val assertVerified = PasskeyCrypto.signPasskeyAssertion(
            requestJson = getJson,
            credential = createdVerified.credential,
            callingOriginOrPkg = "https://example.com",
            clientDataHash = byteArrayOf(4, 5, 6),
            userVerified = true,
        )
        val assertAuthDataVerified = PasskeyCrypto.decodeBase64Tolerant(
            JSONObject(assertVerified).getJSONObject("response").getString("authenticatorData"),
        )
        val assertFlagsVerified = assertAuthDataVerified[32].toInt() and 0xFF
        assertTrue((assertFlagsVerified and 0x01) != 0)
        assertTrue((assertFlagsVerified and 0x04) != 0)

        val assertUnverified = PasskeyCrypto.signPasskeyAssertion(
            requestJson = getJson,
            credential = createdVerified.credential,
            callingOriginOrPkg = "https://example.com",
            clientDataHash = byteArrayOf(4, 5, 6),
            userVerified = false,
        )
        val assertAuthDataUnverified = PasskeyCrypto.decodeBase64Tolerant(
            JSONObject(assertUnverified).getJSONObject("response").getString("authenticatorData"),
        )
        val assertFlagsUnverified = assertAuthDataUnverified[32].toInt() and 0xFF
        assertTrue((assertFlagsUnverified and 0x01) != 0)
        assertFalse((assertFlagsUnverified and 0x04) != 0)
    }

    @Test
    fun hasExcludedCredentialMatch_detectsDuplicateCredentialsByNormalizedId() {
        val uuidStr = "11111111-1111-1111-1111-111111111111"
        val b64UrlId = PasskeyCrypto.normalizedCredentialId(uuidStr)
        val existingItems = listOf(
            VaultItem(
                id = "item-1",
                login = DecryptedLogin(
                    username = "alice",
                    fido2Credentials = listOf(
                        DecryptedFido2Credential(
                            credentialId = uuidStr,
                            rpId = "example.com",
                            keyValue = "secret",
                        ),
                    ),
                ),
            ),
        )

        val reqWithDup = """
            {
              "rp": {"id": "example.com"},
              "excludeCredentials": [{"type": "public-key", "id": "$b64UrlId"}]
            }
        """.trimIndent()
        assertTrue(PasskeyCrypto.hasExcludedCredentialMatch(reqWithDup, "example.com", existingItems))
        assertFalse(PasskeyCrypto.hasExcludedCredentialMatch(reqWithDup, "other.com", existingItems))

        val reqNoDup = """
            {
              "rp": {"id": "example.com"},
              "excludeCredentials": [{"type": "public-key", "id": "AAAAAAAAAAAAAAAAAAAAAA"}]
            }
        """.trimIndent()
        assertFalse(PasskeyCrypto.hasExcludedCredentialMatch(reqNoDup, "example.com", existingItems))
    }
}
