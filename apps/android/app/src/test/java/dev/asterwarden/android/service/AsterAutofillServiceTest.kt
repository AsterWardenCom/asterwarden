package dev.asterwarden.android.service

import android.text.InputType
import dev.asterwarden.android.core.DecryptedLogin
import dev.asterwarden.android.core.DecryptedUri
import dev.asterwarden.android.core.OriginMatchEntry
import dev.asterwarden.android.core.VaultItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AsterAutofillServiceTest {

    @Test
    fun resolveAutofillWebOrigin_rejectsUntrustedAppsConflictsAndNonHttpSchemes() {
        // Untrusted app spoofing webDomain="bank.com" must NOT receive webOrigin
        val untrusted = AsterAutofillService.resolveAutofillWebOrigin(
            trustedBrowser = false,
            observedNodes = listOf("bank.com" to "https"),
        )
        assertFalse(untrusted.trustedBrowser)
        assertNull(untrusted.webDomain)
        assertNull(untrusted.webOrigin)

        // Trusted browser with null webScheme defaults to https
        val trustedDefaultScheme = AsterAutofillService.resolveAutofillWebOrigin(
            trustedBrowser = true,
            observedNodes = listOf("Bank.com" to null),
        )
        assertEquals("https://bank.com", trustedDefaultScheme.webOrigin)
        assertEquals("https", trustedDefaultScheme.webScheme)
        assertFalse(trustedDefaultScheme.webDomainConflict)

        // Trusted browser on plaintext http preserves http://
        val trustedHttp = AsterAutofillService.resolveAutofillWebOrigin(
            trustedBrowser = true,
            observedNodes = listOf("login.example.com" to "http"),
        )
        assertEquals("http://login.example.com", trustedHttp.webOrigin)
        assertEquals("http", trustedHttp.webScheme)

        // Conflicting webDomain nodes across view tree must be rejected
        val conflictingDomains = AsterAutofillService.resolveAutofillWebOrigin(
            trustedBrowser = true,
            observedNodes = listOf("bank.com" to "https", "evil.com" to "https"),
        )
        assertTrue(conflictingDomains.webDomainConflict)
        assertNull(conflictingDomains.webOrigin)

        // Conflicting webScheme nodes must be rejected
        val conflictingSchemes = AsterAutofillService.resolveAutofillWebOrigin(
            trustedBrowser = true,
            observedNodes = listOf("bank.com" to "https", "bank.com" to "http"),
        )
        assertTrue(conflictingSchemes.webDomainConflict)
        assertNull(conflictingSchemes.webOrigin)

        // Non-HTTP schemes (javascript:, file:, data:, empty) must be rejected
        for (badScheme in listOf("javascript", "file", "data", "ftp", "")) {
            val bad = AsterAutofillService.resolveAutofillWebOrigin(
                trustedBrowser = true,
                observedNodes = listOf("bank.com" to badScheme),
            )
            assertNull("Expected null origin for scheme '$badScheme'", bad.webOrigin)
        }
    }

    @Test
    fun filterMatchesForScheme_excludesHttpsOnlyCredentialsOnHttpPages() {
        val httpsOnly = OriginMatchEntry(
            item = VaultItem(
                id = "1",
                name = "HTTPS Only",
                login = DecryptedLogin(
                    username = "alice",
                    password = "pw1",
                    uris = listOf("https://example.com"),
                    uriItems = listOf(DecryptedUri(uri = "https://example.com")),
                ),
            ),
        )
        val httpExplicit = OriginMatchEntry(
            item = VaultItem(
                id = "2",
                name = "HTTP Explicit",
                login = DecryptedLogin(
                    username = "bob",
                    password = "pw2",
                    uris = listOf("http://example.com"),
                    uriItems = listOf(DecryptedUri(uri = "http://example.com")),
                ),
            ),
        )
        val schemeless = OriginMatchEntry(
            item = VaultItem(
                id = "3",
                name = "Schemeless",
                login = DecryptedLogin(
                    username = "carol",
                    password = "pw3",
                    uris = listOf("example.com"),
                    uriItems = listOf(DecryptedUri(uri = "example.com")),
                ),
            ),
        )
        val httpsPlusUnrelatedHttp = OriginMatchEntry(
            item = VaultItem(
                id = "4",
                name = "Mixed Unrelated",
                login = DecryptedLogin(
                    username = "dave",
                    password = "pw4",
                    uris = listOf("https://example.com", "http://unrelated.test"),
                    uriItems = listOf(
                        DecryptedUri(uri = "https://example.com"),
                        DecryptedUri(uri = "http://unrelated.test"),
                    ),
                ),
            ),
        )

        val all = listOf(httpsOnly, httpExplicit, schemeless, httpsPlusUnrelatedHttp)
        val httpFiltered = AsterAutofillService.filterMatchesForScheme(
            matches = all,
            webScheme = "http",
            webDomain = "example.com",
            packageName = "com.android.chrome",
        )
        assertEquals(listOf("2", "3"), httpFiltered.map { it.item.id })

        val httpsFiltered = AsterAutofillService.filterMatchesForScheme(
            matches = all,
            webScheme = "https",
            webDomain = "example.com",
            packageName = "com.android.chrome",
        )
        assertEquals(4, httpsFiltered.size)
    }

    @Test
    fun buildSaveUri_usesVerifiedWebOriginOnlyForTrustedNonConflictingBrowsers() {
        val trustedHttp = AsterAutofillService.ParsedAutofillFields(
            trustedBrowser = true,
            webDomainConflict = false,
            webDomain = "router.local",
            webScheme = "http",
            webOrigin = "http://router.local",
            packageName = "com.android.chrome",
            usernameId = null,
            passwordId = null,
            otpId = null,
            usernameValue = "admin",
            passwordValue = "pw",
        )
        assertEquals("http://router.local", AsterAutofillService.buildSaveUri(trustedHttp))

        val untrustedSpoof = trustedHttp.copy(trustedBrowser = false, packageName = "com.evil.app")
        assertEquals("androidapp://com.evil.app", AsterAutofillService.buildSaveUri(untrustedSpoof))

        val conflicted = trustedHttp.copy(webDomainConflict = true)
        assertEquals("androidapp://com.android.chrome", AsterAutofillService.buildSaveUri(conflicted))
    }

    @Test
    fun isPasswordInputType_masksClassAndVariationCorrectly() {
        // Non-password text variations that share bit 0x80 must NOT match as password!
        assertFalse(AsterAutofillService.isPasswordInputType(0xa1)) // WEB_EDIT_TEXT
        assertFalse(AsterAutofillService.isPasswordInputType(0x21)) // EMAIL_ADDRESS
        assertFalse(AsterAutofillService.isPasswordInputType(0xd1)) // WEB_EMAIL_ADDRESS
        assertFalse(AsterAutofillService.isPasswordInputType(0xb1)) // SEARCH / WEB_SEARCH
        assertFalse(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_EDIT_TEXT,
            ),
        )
        assertFalse(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
            ),
        )
        assertFalse(AsterAutofillService.isPasswordInputType(InputType.TYPE_CLASS_NUMBER))

        // True password variations (text & number) must return true
        assertTrue(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
            ),
        )
        assertTrue(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            ),
        )
        assertTrue(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
            ),
        )
        assertTrue(
            AsterAutofillService.isPasswordInputType(
                InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD,
            ),
        )
    }

    @Test
    fun classifyFieldKind_respectsHtmlInfoTypeAttribute() {
        // <input type="email"> with deceptive hintText must NOT be classified as password
        assertEquals(
            AsterAutofillService.Companion.AutofillFieldKind.USERNAME,
            AsterAutofillService.classifyFieldKind(
                autofillHints = emptyList(),
                hintText = "username or password",
                inputType = 0xd1,
                htmlTypeAttr = "email",
            ),
        )
        // <input type="text"> or <input type="search"> must NOT be classified as password
        assertEquals(
            AsterAutofillService.Companion.AutofillFieldKind.NONE,
            AsterAutofillService.classifyFieldKind(
                autofillHints = emptyList(),
                hintText = "search password",
                inputType = 0xb1,
                htmlTypeAttr = "search",
            ),
        )
        assertEquals(
            AsterAutofillService.Companion.AutofillFieldKind.USERNAME,
            AsterAutofillService.classifyFieldKind(
                autofillHints = emptyList(),
                hintText = "username or password",
                inputType = 0xa1,
                htmlTypeAttr = "text",
            ),
        )
        // <input type="password"> IS password
        assertEquals(
            AsterAutofillService.Companion.AutofillFieldKind.PASSWORD,
            AsterAutofillService.classifyFieldKind(
                autofillHints = emptyList(),
                hintText = "",
                inputType = 0xa1,
                htmlTypeAttr = "password",
            ),
        )
    }

    @Test
    fun autofillSafetyHelpers_deferTotpGuardEmptyDatasetsAndUniqueRequestCodes() {
        val totpItem = VaultItem(
            id = "totp-1",
            name = "GitHub",
            reprompt = false,
            login = DecryptedLogin(
                username = "alice",
                password = "pw",
                totp = "JBSWY3DPEHPK3PXP",
            ),
        )
        // TOTP items on username/password screen must defer through AsterAutofillAuthActivity
        assertTrue(
            AsterAutofillService.shouldDeferDatasetToAuthActivity(
                item = totpItem,
                otpFieldPresent = false,
                autoCopyOtpOnFill = true,
            ),
        )
        // On dedicated OTP screen, direct fill is allowed
        assertFalse(
            AsterAutofillService.shouldDeferDatasetToAuthActivity(
                item = totpItem,
                otpFieldPresent = true,
                autoCopyOtpOnFill = true,
            ),
        )
        // Reprompt item always defers
        assertTrue(
            AsterAutofillService.shouldDeferDatasetToAuthActivity(
                item = totpItem.copy(reprompt = true),
                otpFieldPresent = true,
                autoCopyOtpOnFill = false,
            ),
        )

        // Empty login values guard Dataset.Builder().build() against IllegalStateException
        val emptyLogin = DecryptedLogin(username = "", password = "", totp = "")
        assertFalse(
            AsterAutofillService.hasFillableAutofillField(
                login = emptyLogin,
                hasUsernameId = true,
                hasPasswordId = true,
                hasOtpId = true,
                totpCode = null,
            ),
        )
        assertTrue(
            AsterAutofillService.hasFillableAutofillField(
                login = DecryptedLogin(username = "alice", password = ""),
                hasUsernameId = true,
                hasPasswordId = false,
                hasOtpId = false,
                totpCode = null,
            ),
        )

        val c1 = AsterAutofillService.nextRequestCode()
        val c2 = AsterAutofillService.nextRequestCode()
        assertTrue(c2 != c1)
    }
}
