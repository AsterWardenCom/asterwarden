package dev.asterwarden.android.core

import android.security.keystore.KeyPermanentlyInvalidatedException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.UnrecoverableKeyException

class BiometricKeystoreManagerTest {

    private class FakeEnrollmentStore(
        private var storedAccountId: String?,
        private var payloadPresent: Boolean,
    ) : BiometricKeystoreManager.EnrollmentStore {
        var cleared = false

        override fun getAccountId(): String? = storedAccountId
        override fun hasPayload(): Boolean = payloadPresent
        override fun clear() {
            cleared = true
            storedAccountId = null
            payloadPresent = false
        }
    }

    @Test
    fun isEnrollmentBoundToAccount_rejectsMissingOrMismatchedAccountId() {
        assertTrue(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, "acct-1", "acct-1"))
        assertTrue(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, " acct-1 ", "acct-1"))
        assertTrue(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, "acct-1", null))

        assertFalse(BiometricKeystoreManager.isEnrollmentBoundToAccount(false, "acct-1", "acct-1"))
        assertFalse(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, null, "acct-1"))
        assertFalse(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, "  ", "acct-1"))
        assertFalse(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, "acct-1", "acct-2"))
        assertFalse(BiometricKeystoreManager.isEnrollmentBoundToAccount(true, "acct-1", ""))
    }

    @Test
    fun syncEnrollmentStore_clearsOnLoggedOutOrAccountMismatchOrUnboundPayload() {
        // Logged out (e.g. 401 session expiry) clears enrollment
        val loggedOutStore = FakeEnrollmentStore("acct-1", true)
        assertTrue(BiometricKeystoreManager.syncEnrollmentStore(loggedOutStore, "logged_out", null))
        assertTrue(loggedOutStore.cleared)

        // Account mismatch clears enrollment
        val mismatchStore = FakeEnrollmentStore("acct-1", true)
        assertTrue(BiometricKeystoreManager.syncEnrollmentStore(mismatchStore, "locked", "acct-2"))
        assertTrue(mismatchStore.cleared)

        // Legacy unbound enrollment (null accountId) is auto-cleared
        val legacyStore = FakeEnrollmentStore(null, true)
        assertTrue(BiometricKeystoreManager.syncEnrollmentStore(legacyStore, "locked", "acct-1"))
        assertTrue(legacyStore.cleared)

        // Matching locked/unlocked account stays enrolled
        val matchingStore = FakeEnrollmentStore("acct-1", true)
        assertFalse(BiometricKeystoreManager.syncEnrollmentStore(matchingStore, "locked", "acct-1"))
        assertFalse(matchingStore.cleared)
    }

    @Test
    fun isKeyInvalidatedException_detectsInvalidationAndUnrecoverableExceptions() {
        assertTrue(
            BiometricKeystoreManager.isKeyInvalidatedException(
                KeyPermanentlyInvalidatedException("biometrics changed"),
            ),
        )
        assertTrue(
            BiometricKeystoreManager.isKeyInvalidatedException(
                RuntimeException("wrapped", UnrecoverableKeyException("gone")),
            ),
        )
        assertFalse(
            BiometricKeystoreManager.isKeyInvalidatedException(IllegalStateException("other")),
        )
    }

    @Test
    fun biometricKeystoreManager_enforcesKeystoreHardeningAndBufferZeroization() {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        val candidates = listOf(
            File(cwd, "src/main/java/dev/asterwarden/android/core/BiometricKeystoreManager.kt"),
            File(cwd, "app/src/main/java/dev/asterwarden/android/core/BiometricKeystoreManager.kt"),
            File(cwd, "apps/android/app/src/main/java/dev/asterwarden/android/core/BiometricKeystoreManager.kt"),
        )
        val src = candidates.first { it.isFile }.readText()
        assertTrue(src.contains("setUnlockedDeviceRequired(true)"))
        assertTrue(src.contains("setRandomizedEncryptionRequired(true)"))
        assertTrue(src.contains("setIsStrongBoxBacked(true)"))
        assertTrue(src.contains("StrongBoxUnavailableException"))
        assertTrue(src.contains("plainBytes?.fill(0)"))
    }
}
