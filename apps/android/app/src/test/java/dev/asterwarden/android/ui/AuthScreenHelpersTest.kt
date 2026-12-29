package dev.asterwarden.android.ui

import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import dev.asterwarden.android.core.AppI18n
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthScreenHelpersTest {

    @Test
    fun shouldAcceptWebAuthnCallback_requiresActiveWaitingStateWithinTtl() {
        val t0 = 1_000_000L

        // Reject when not actively waiting (even if initiatedAtMs is set)
        assertFalse(shouldAcceptWebAuthnCallback(waitingWebAuthn = false, initiatedAtMs = t0, nowMs = t0 + 1_000L))
        // Reject when initiatedAtMs is missing
        assertFalse(shouldAcceptWebAuthnCallback(waitingWebAuthn = true, initiatedAtMs = null, nowMs = t0))
        // Accept within 5 minute TTL
        assertTrue(shouldAcceptWebAuthnCallback(waitingWebAuthn = true, initiatedAtMs = t0, nowMs = t0))
        assertTrue(shouldAcceptWebAuthnCallback(waitingWebAuthn = true, initiatedAtMs = t0, nowMs = t0 + WEBAUTHN_CALLBACK_TTL_MS))
        // Reject after 5 minute TTL expires or clock skew < 0
        assertFalse(shouldAcceptWebAuthnCallback(waitingWebAuthn = true, initiatedAtMs = t0, nowMs = t0 + WEBAUTHN_CALLBACK_TTL_MS + 1L))
        assertFalse(shouldAcceptWebAuthnCallback(waitingWebAuthn = true, initiatedAtMs = t0, nowMs = t0 - 1L))
    }

    @Test
    fun sanitizeWebAuthnCallbackError_returnsFixedLocalizedMessage() {
        val enMsg = sanitizeWebAuthnCallbackError(AppI18n("en"))
        val zhMsg = sanitizeWebAuthnCallbackError(AppI18n("zh-CN"))
        assertEquals("Passkey verification failed, please retry", enMsg)
        assertEquals("Passkey 验证未完成，请重试", zhMsg)
    }

    @Test
    fun editorKeyboardOptions_disablesAutoCorrectAndUsesPasswordKeyboardForSensitiveFields() {
        val sensitive = editorKeyboardOptions(isSensitive = true)
        assertEquals(false, sensitive.autoCorrectEnabled)
        assertEquals(KeyboardType.Password, sensitive.keyboardType)
        assertEquals(KeyboardCapitalization.None, sensitive.capitalization)

        val normal = editorKeyboardOptions(isSensitive = false)
        assertEquals(KeyboardType.Unspecified, normal.keyboardType)
    }

    @Test
    fun validateVaultExportInput_enforcesMasterPasswordAndMin10CharExportPassword() {
        assertEquals(
            "export_password_too_short",
            validateVaultExportInput("encrypted_json", "123456789", "master-pwd"),
        )
        assertEquals(
            "master_password_required",
            validateVaultExportInput("json", "", ""),
        )
        assertNull(validateVaultExportInput("encrypted_json", "1234567890", "master-pwd"))
        assertNull(validateVaultExportInput("json", "", "master-pwd"))
    }
}
