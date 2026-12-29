package dev.asterwarden.android.core

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore + BiometricPrompt manager.
 *
 * Security model:
 * - Generates a non-exportable AES-256-GCM key inside Android Keystore (StrongBox preferred,
 *   TEE fallback) requiring unlocked device + user biometric authentication
 *   (`setUserAuthenticationRequired(true)`, `setUnlockedDeviceRequired(true)`,
 *   `setRandomizedEncryptionRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`).
 * - Binds wrapped UserKey metadata strictly to `accountId` and auto-clears on mismatch,
 *   session logout/401, or `KeyPermanentlyInvalidatedException`.
 * - Decrypts the UserKey ONLY inside an authenticated BiometricPrompt CryptoObject callback
 *   and zeroizes decrypted byte buffers in `finally`.
 */
object BiometricKeystoreManager {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "asterwarden_biometric_user_key_v1"
    private const val PREFS_NAME = "asterwarden_bio_keystore"
    private const val KEY_CIPHERTEXT = "wrapped_user_key_ct"
    private const val KEY_IV = "wrapped_user_key_iv"
    private const val KEY_ACCOUNT_ID = "wrapped_account_id"

    internal interface EnrollmentStore {
        fun getAccountId(): String?
        fun hasPayload(): Boolean
        fun clear()
    }

    internal fun shouldClearEnrollmentForAccountState(
        status: String,
        activeAccountId: String?,
        enrolledAccountId: String?,
    ): Boolean {
        if (status == "logged_out") return true
        val boundAccount = enrolledAccountId?.trim().orEmpty()
        if (boundAccount.isEmpty()) return true
        val active = activeAccountId?.trim().orEmpty()
        if (active.isNotEmpty() && active != boundAccount) return true
        return false
    }

    internal fun isEnrollmentBoundToAccount(
        hasPayload: Boolean,
        enrolledAccountId: String?,
        expectedAccountId: String?,
    ): Boolean {
        if (!hasPayload) return false
        val bound = enrolledAccountId?.trim().orEmpty()
        if (bound.isEmpty()) return false
        if (expectedAccountId == null) return true
        val expected = expectedAccountId.trim()
        return expected.isNotEmpty() && bound == expected
    }

    internal fun isKeyInvalidatedException(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is KeyPermanentlyInvalidatedException || cur is UnrecoverableKeyException) {
                return true
            }
            cur = cur.cause
        }
        return false
    }

    internal fun syncEnrollmentStore(
        store: EnrollmentStore,
        status: String,
        activeAccountId: String?,
    ): Boolean {
        if (!store.hasPayload() && store.getAccountId().isNullOrBlank()) {
            return false
        }
        if (shouldClearEnrollmentForAccountState(status, activeAccountId, store.getAccountId())) {
            store.clear()
            return true
        }
        return false
    }

    internal fun buildKeyGenParameterSpec(strongBoxBacked: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
            if (strongBoxBacked) {
                builder.setIsStrongBoxBacked(true)
            }
        }
        return builder.build()
    }

    fun isHardwareAvailable(context: Context): Boolean {
        val mgr = BiometricManager.from(context)
        val res = mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return res == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun enrolledAccountId(context: Context): String? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_ACCOUNT_ID, null)?.trim()?.takeIf { it.isNotEmpty() }
    }

    fun isEnrolled(context: Context, expectedAccountId: String? = null): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val hasPayload = !prefs.getString(KEY_CIPHERTEXT, null).isNullOrBlank() &&
            !prefs.getString(KEY_IV, null).isNullOrBlank()
        val storedAccount = prefs.getString(KEY_ACCOUNT_ID, null)
        if (!hasPayload && storedAccount.isNullOrBlank()) {
            return false
        }
        val valid = isEnrollmentBoundToAccount(hasPayload, storedAccount, expectedAccountId)
        if (!valid) {
            clearEnrollment(context)
            return false
        }
        return true
    }

    fun syncAccountState(context: Context, status: String, accountId: String?) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val store = object : EnrollmentStore {
            override fun getAccountId(): String? = prefs.getString(KEY_ACCOUNT_ID, null)
            override fun hasPayload(): Boolean =
                !prefs.getString(KEY_CIPHERTEXT, null).isNullOrBlank() &&
                    !prefs.getString(KEY_IV, null).isNullOrBlank()
            override fun clear() = clearEnrollment(context)
        }
        syncEnrollmentStore(store, status, accountId)
    }

    fun clearEnrollment(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .clear()
            .apply()
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                keyGen.init(buildKeyGenParameterSpec(strongBoxBacked = true))
                return keyGen.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE-backed Keystore when StrongBox HSM is unavailable.
            } catch (_: Exception) {
                // Some vendor HALs throw ProviderException/InvalidAlgorithmParameterException for StrongBox.
            }
        }
        keyGen.init(buildKeyGenParameterSpec(strongBoxBacked = false))
        return keyGen.generateKey()
    }

    fun enrollWithPrompt(
        activity: FragmentActivity,
        accountId: String,
        userKeyB64: String,
        title: String,
        subtitle: String,
        cancelText: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val cleanAccountId = accountId.trim()
        if (cleanAccountId.isEmpty()) {
            onError("Missing accountId for biometric enrollment")
            return
        }
        try {
            clearEnrollment(activity)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())

            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        var rawKeyBytes: ByteArray? = null
                        var encrypted: ByteArray? = null
                        try {
                            val authCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("Missing CryptoObject cipher")
                            rawKeyBytes = userKeyB64.toByteArray(Charsets.UTF_8)
                            encrypted = authCipher.doFinal(rawKeyBytes)
                            val iv = authCipher.iv
                            activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                                .edit()
                                .putString(KEY_ACCOUNT_ID, cleanAccountId)
                                .putString(KEY_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                                .apply()
                            onSuccess()
                        } catch (e: Exception) {
                            if (isKeyInvalidatedException(e)) {
                                clearEnrollment(activity)
                            }
                            onError(e.message ?: "Encryption failed")
                        } finally {
                            rawKeyBytes?.fill(0)
                            encrypted?.fill(0)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                },
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText(cancelText)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            if (isKeyInvalidatedException(e)) {
                clearEnrollment(activity)
            }
            onError(e.message ?: "Biometric initialization failed")
        }
    }

    fun unlockWithPrompt(
        activity: FragmentActivity,
        expectedAccountId: String,
        title: String,
        subtitle: String,
        cancelText: String,
        onSuccess: (userKeyB64: String) -> Unit,
        onError: (String) -> Unit,
    ) {
        try {
            val cleanAccountId = expectedAccountId.trim()
            if (cleanAccountId.isEmpty() || !isEnrolled(activity, cleanAccountId)) {
                clearEnrollment(activity)
                onError("Biometric unlock is not enrolled for this account")
                return
            }

            val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val ctB64 = prefs.getString(KEY_CIPHERTEXT, null)
            val ivB64 = prefs.getString(KEY_IV, null)
            if (ctB64.isNullOrBlank() || ivB64.isNullOrBlank()) {
                clearEnrollment(activity)
                onError("Biometric unlock is not enrolled")
                return
            }

            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val key = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (key == null) {
                clearEnrollment(activity)
                onError("Biometric key expired; please unlock with Master Password")
                return
            }

            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))

            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        var ct: ByteArray? = null
                        var plainBytes: ByteArray? = null
                        try {
                            val authCipher = result.cryptoObject?.cipher
                                ?: throw IllegalStateException("Missing CryptoObject cipher")
                            ct = Base64.decode(ctB64, Base64.NO_WRAP)
                            plainBytes = authCipher.doFinal(ct)
                            val plain = String(plainBytes, Charsets.UTF_8)
                            onSuccess(plain)
                        } catch (e: Exception) {
                            if (isKeyInvalidatedException(e)) {
                                clearEnrollment(activity)
                            }
                            onError(e.message ?: "Decryption failed")
                        } finally {
                            plainBytes?.fill(0)
                            ct?.fill(0)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                },
            )

            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText(cancelText)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clearEnrollment(activity)
            onError("Biometric credentials changed; please re-enable biometric unlock with Master Password")
        } catch (e: InvalidKeyException) {
            clearEnrollment(activity)
            onError("Biometric key invalidated; please unlock with Master Password")
        } catch (e: UnrecoverableKeyException) {
            clearEnrollment(activity)
            onError("Biometric key expired; please unlock with Master Password")
        } catch (e: Exception) {
            if (isKeyInvalidatedException(e)) {
                clearEnrollment(activity)
            }
            onError(e.message ?: "Biometric unlock failed")
        }
    }

    fun authenticateUserPresence(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        cancelText: String,
        allowDeviceCredential: Boolean = true,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        authenticateUserPresenceInternal(
            activity = activity,
            title = title,
            subtitle = subtitle,
            cancelText = cancelText,
            allowDeviceCredential = allowDeviceCredential,
            onSuccess = onSuccess,
            onError = { _, err -> onError(err) },
        )
    }

    internal fun authenticateUserPresenceInternal(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        cancelText: String,
        allowDeviceCredential: Boolean = true,
        onSuccess: () -> Unit,
        onError: (errorCode: Int, message: String) -> Unit,
    ) {
        try {
            val executor = ContextCompat.getMainExecutor(activity)
            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onSuccess()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errorCode, errString.toString())
                    }
                },
            )

            val builder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
            if (allowDeviceCredential) {
                builder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                )
            } else {
                builder
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText(cancelText)
            }
            prompt.authenticate(builder.build())
        } catch (e: Exception) {
            onError(BiometricPrompt.ERROR_HW_UNAVAILABLE, e.message ?: "User verification failed")
        }
    }
}
