package dev.asterwarden.android.core

import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeBridgePayloadsTest {

    @Test
    fun unlockWithKeyParams_requiresAndIncludesAccountId() {
        val payload = NativeBridgePayloads.unlockWithKeyParams("dGVzdGtleQ==", "acct-123")
        assertEquals("dGVzdGtleQ==", payload["userKeyB64"]?.jsonPrimitive?.content)
        assertEquals("acct-123", payload["accountId"]?.jsonPrimitive?.content)

        var blankAccountRejected = false
        try {
            NativeBridgePayloads.unlockWithKeyParams("dGVzdGtleQ==", "   ")
        } catch (_: IllegalArgumentException) {
            blankAccountRejected = true
        }
        assertTrue(blankAccountRejected)

        var blankKeyRejected = false
        try {
            NativeBridgePayloads.unlockWithKeyParams("", "acct-123")
        } catch (_: IllegalArgumentException) {
            blankKeyRejected = true
        }
        assertTrue(blankKeyRejected)
    }

    @Test
    fun exportVaultAndExportCxfParams_requireAndIncludeMasterPassword() {
        val exportPayload = NativeBridgePayloads.exportVaultParams(
            format = "encrypted_json",
            password = "backup-password",
            masterPassword = "my-master-password",
        )
        assertEquals("encrypted_json", exportPayload["format"]?.jsonPrimitive?.content)
        assertEquals("backup-password", exportPayload["password"]?.jsonPrimitive?.content)
        assertEquals("my-master-password", exportPayload["masterPassword"]?.jsonPrimitive?.content)

        val cxfPayload = NativeBridgePayloads.exportCxfParams("my-master-password")
        assertEquals("my-master-password", cxfPayload["masterPassword"]?.jsonPrimitive?.content)

        var exportVaultRejected = false
        try {
            NativeBridgePayloads.exportVaultParams("json", "", "")
        } catch (_: IllegalArgumentException) {
            exportVaultRejected = true
        }
        assertTrue(exportVaultRejected)

        var exportCxfRejected = false
        try {
            NativeBridgePayloads.exportCxfParams("")
        } catch (_: IllegalArgumentException) {
            exportCxfRejected = true
        }
        assertTrue(exportCxfRejected)
    }

    @Test
    fun exportUserKeyForBiometricParams_requiresMasterPassword() {
        val payload = NativeBridgePayloads.exportUserKeyForBiometricParams("master-secret")
        assertEquals("master-secret", payload["masterPassword"]?.jsonPrimitive?.content)

        var rejectedEmpty = false
        try {
            NativeBridgePayloads.exportUserKeyForBiometricParams("")
        } catch (_: IllegalArgumentException) {
            rejectedEmpty = true
        }
        assertTrue(rejectedEmpty)
    }
}
