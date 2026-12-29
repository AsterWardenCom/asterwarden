package dev.asterwarden.android.service

import dev.asterwarden.android.core.AssetLinksVerifier
import dev.asterwarden.android.core.DecryptedFido2Credential
import dev.asterwarden.android.core.DecryptedLogin
import dev.asterwarden.android.core.OriginMatchEntry
import dev.asterwarden.android.core.OriginMatchResponse
import dev.asterwarden.android.core.VaultItem
import dev.asterwarden.android.core.VaultSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AsterCredentialProviderTest {

    private val certHex =
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

    private fun samplePasskeyItems(): List<VaultItem> = listOf(
        VaultItem(
            id = "item-bank",
            name = "Bank Login",
            login = DecryptedLogin(
                username = "alice@bank.com",
                password = "secret",
                uris = listOf("https://bank.com"),
                hasPasskey = true,
                fido2Credentials = listOf(
                    DecryptedFido2Credential(
                        credentialId = "11111111-1111-1111-1111-111111111111",
                        keyValue = "pkcs8-key-bank",
                        rpId = "bank.com",
                        userName = "alice@bank.com",
                    ),
                ),
            ),
        ),
        VaultItem(
            id = "item-other",
            name = "Other Login",
            login = DecryptedLogin(
                username = "bob@other.com",
                password = "secret2",
                uris = listOf("https://other.com"),
                hasPasskey = true,
                fido2Credentials = listOf(
                    DecryptedFido2Credential(
                        credentialId = "22222222-2222-2222-2222-222222222222",
                        keyValue = "pkcs8-key-other",
                        rpId = "other.com",
                        userName = "bob@other.com",
                    ),
                ),
            ),
        ),
    )

    @Test
    fun beginGetPasswordOption_isIsolatedFromSiblingPublicKeyRpId() = runBlocking {
        val observedQueries = mutableListOf<Pair<String?, String?>>()
        val evilNativeCaller = AsterCredentialProviderService.Companion.CallerContext(
            packageName = "com.evil.app",
            privilegedHttpsOrigin = null,
            certSha256List = listOf(certHex),
        )
        val verifierDenying = AssetLinksVerifier(
            fetcher = { AssetLinksVerifier.FetchResult(404, ByteArray(0)) },
        )

        val planned = AsterCredentialProviderService.planUnlockedBeginGetEntries(
            caller = evilNativeCaller,
            options = listOf(
                AsterCredentialProviderService.Companion.BeginGetOptionInput.Password(emptySet()),
                AsterCredentialProviderService.Companion.BeginGetOptionInput.PublicKey(
                    """{"rpId":"bank.com","challenge":"abc"}""",
                ),
            ),
            items = samplePasskeyItems(),
            matchForOrigin = { webOrigin, pkg ->
                observedQueries.add(webOrigin to pkg)
                OriginMatchResponse(
                    status = "unlocked",
                    matches = if (webOrigin == "bank.com" || webOrigin == "https://bank.com") {
                        listOf(OriginMatchEntry(item = samplePasskeyItems().first()))
                    } else {
                        emptyList()
                    },
                )
            },
            assetLinksVerifier = verifierDenying,
        )

        // Password option MUST query (null, "com.evil.app") — NEVER "bank.com"!
        assertEquals(listOf(null to "com.evil.app"), observedQueries)
        assertTrue(planned.passwordEntries.single().second.isEmpty())
        // Passkey option MUST return zero entries because AssetLinks failed
        assertTrue(planned.passkeyEntries.single().second.isEmpty())

        // Privileged browser must query ("https://login.other.com", null) even when sibling option asks for bank.com
        val browserCaller = AsterCredentialProviderService.Companion.CallerContext(
            packageName = "com.android.chrome",
            privilegedHttpsOrigin = "https://login.other.com",
            certSha256List = emptyList(),
        )
        assertEquals(
            "https://login.other.com" to null,
            AsterCredentialProviderService.resolveBeginGetPasswordMatchQuery(browserCaller),
        )
    }

    @Test
    fun beginGetPublicKeyOption_rejectsBlankRpIdAndUnverifiedCallers() = runBlocking {
        val browserCaller = AsterCredentialProviderService.Companion.CallerContext(
            packageName = "com.android.chrome",
            privilegedHttpsOrigin = "https://bank.com",
            certSha256List = emptyList(),
        )
        val allowVerifier = AssetLinksVerifier(
            fetcher = {
                val json = """
                    [{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app","package_name":"com.bank.app","sha256_cert_fingerprints":["$certHex"]}}]
                """.trimIndent()
                AssetLinksVerifier.FetchResult(200, json.toByteArray())
            },
        )

        // Blank or missing rpId must NEVER enumerate passkeys
        assertTrue(
            AsterCredentialProviderService.filterPasskeysForOption(
                caller = browserCaller,
                requestJson = """{"challenge":"abc"}""",
                items = samplePasskeyItems(),
                assetLinksVerifier = allowVerifier,
            ).isEmpty(),
        )
        assertTrue(
            AsterCredentialProviderService.filterPasskeysForOption(
                caller = browserCaller,
                requestJson = """{"rpId":"   ","challenge":"abc"}""",
                items = samplePasskeyItems(),
                assetLinksVerifier = allowVerifier,
            ).isEmpty(),
        )

        // Native app with missing signingInfo certs must fail closed
        val missingCertCaller = AsterCredentialProviderService.Companion.CallerContext(
            packageName = "com.bank.app",
            privilegedHttpsOrigin = null,
            certSha256List = emptyList(),
        )
        assertTrue(
            AsterCredentialProviderService.filterPasskeysForOption(
                caller = missingCertCaller,
                requestJson = """{"rpId":"bank.com","challenge":"abc"}""",
                items = samplePasskeyItems(),
                assetLinksVerifier = allowVerifier,
            ).isEmpty(),
        )

        // Verified native app via AssetLinks gets ONLY bank.com passkeys
        val verifiedNativeCaller = AsterCredentialProviderService.Companion.CallerContext(
            packageName = "com.bank.app",
            privilegedHttpsOrigin = null,
            certSha256List = listOf(certHex),
        )
        val nativeMatches = AsterCredentialProviderService.filterPasskeysForOption(
            caller = verifiedNativeCaller,
            requestJson = """{"rpId":"bank.com","challenge":"abc"}""",
            items = samplePasskeyItems(),
            assetLinksVerifier = allowVerifier,
        )
        assertEquals(listOf("item-bank"), nativeMatches.map { it.first.id })

        // Privileged browser at https://bank.com gets ONLY bank.com passkeys (NOT other.com)
        val browserMatches = AsterCredentialProviderService.filterPasskeysForOption(
            caller = browserCaller,
            requestJson = """{"rpId":"bank.com","challenge":"abc"}""",
            items = samplePasskeyItems(),
            assetLinksVerifier = allowVerifier,
        )
        assertEquals(listOf("item-bank"), browserMatches.map { it.first.id })
        assertTrue(
            AsterCredentialProviderService.filterPasskeysForOption(
                caller = browserCaller,
                requestJson = """{"rpId":"other.com","challenge":"abc"}""",
                items = samplePasskeyItems(),
                assetLinksVerifier = allowVerifier,
            ).isEmpty(),
        )
    }

    @Test
    fun activityHelpers_enforceRpIdMatchAndBrowserCreateOrigin() {
        val bankCred = DecryptedFido2Credential(
            credentialId = "cred-1",
            rpId = "bank.com",
        )
        assertTrue(AsterCredentialProviderActivity.isPasskeyCredentialMatch(bankCred, "cred-1", "bank.com"))
        // Even with matching credId, mismatched rpId MUST be rejected!
        assertFalse(AsterCredentialProviderActivity.isPasskeyCredentialMatch(bankCred, "cred-1", "evil.com"))
        assertFalse(AsterCredentialProviderActivity.isPasskeyCredentialMatch(bankCred, "cred-1", ""))
        assertFalse(AsterCredentialProviderActivity.isPasskeyCredentialMatch(bankCred, "wrong-cred", "bank.com"))

        // CreatePasswordRequest target resolution
        assertEquals(
            "https://login.example.com" to "login.example.com",
            AsterCredentialProviderActivity.resolveCreatePasswordTarget(
                browserOrigin = "https://login.example.com",
                packageName = "com.android.chrome",
                fallbackUsername = "alice",
            ),
        )
        assertEquals(
            "androidapp://com.example.app" to "com.example.app",
            AsterCredentialProviderActivity.resolveCreatePasswordTarget(
                browserOrigin = null,
                packageName = "com.example.app",
                fallbackUsername = "alice",
            ),
        )
        assertNull(
            AsterCredentialProviderActivity.resolveCreatePasswordTarget(
                browserOrigin = null,
                packageName = "",
                fallbackUsername = "alice",
            ),
        )
        // Trusted browser without resolved web origin MUST NOT save under androidapp://<browserPkg>
        assertNull(
            AsterCredentialProviderActivity.resolveCreatePasswordTarget(
                browserOrigin = null,
                packageName = "com.android.chrome",
                fallbackUsername = "alice",
            ),
        )

        // V2 read-only vault rejection check
        assertTrue(
            AsterCredentialProviderActivity.isVaultReadOnlyForCreate(
                VaultSnapshot(status = "unlocked", readOnly = false, encryptionVersion = 2, v2Write = false),
            ),
        )
        assertFalse(
            AsterCredentialProviderActivity.isVaultReadOnlyForCreate(
                VaultSnapshot(status = "unlocked", readOnly = false, encryptionVersion = 2, v2Write = true),
            ),
        )
    }

    @Test
    fun decideUserVerification_enforcesDiscouragedPreferredAndRequiredPolicies() {
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Ready(userVerified = false),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "discouraged",
                unlockedDuringSession = false,
                canAuthenticateWithBiometricOrCredential = true,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Ready(userVerified = true),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "discouraged",
                unlockedDuringSession = true,
                canAuthenticateWithBiometricOrCredential = false,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.RequirePrompt,
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "preferred",
                unlockedDuringSession = false,
                canAuthenticateWithBiometricOrCredential = true,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Ready(userVerified = false),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "preferred",
                unlockedDuringSession = false,
                canAuthenticateWithBiometricOrCredential = false,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Ready(userVerified = true),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "preferred",
                unlockedDuringSession = true,
                canAuthenticateWithBiometricOrCredential = false,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.RequirePrompt,
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "required",
                unlockedDuringSession = false,
                canAuthenticateWithBiometricOrCredential = true,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Reject("User verification is required"),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "required",
                unlockedDuringSession = false,
                canAuthenticateWithBiometricOrCredential = false,
            ),
        )
        assertEquals(
            AsterCredentialProviderActivity.Companion.UserVerificationDecision.Ready(userVerified = true),
            AsterCredentialProviderActivity.decideUserVerification(
                uvPolicy = "required",
                unlockedDuringSession = true,
                canAuthenticateWithBiometricOrCredential = false,
            ),
        )
    }
}
