package dev.asterwarden.android.service

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.asterwarden.android.core.*
import dev.asterwarden.android.ui.AsterWardenTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.net.URI
import java.util.Locale
import kotlin.coroutines.resume

/**
 * Android 14+ Credential Manager interactive Activity handling all 4 PendingIntent flows:
 * 1. [ACTION_UNLOCK_GET]: Unlock vault and return populated [BeginGetCredentialResponse].
 * 2. [ACTION_GET_PASSWORD]: Return selected [PasswordCredential] (plus optional auto-copy TOTP).
 * 3. [ACTION_GET_PASSKEY]: Verify caller origin/AssetLinks + RP ID, sign WebAuthn assertion, return [PublicKeyCredential].
 * 4. [ACTION_CREATE_CREDENTIAL]: Verify caller origin/AssetLinks + RP ID, enforce reprompt before overwriting `reprompt` items, and save Password/Passkey.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class AsterCredentialProviderActivity : FragmentActivity() {

    private sealed interface PendingRepromptOverwrite {
        val targetItem: VaultItem

        data class PasswordOverwrite(
            override val targetItem: VaultItem,
            val username: String,
            val password: String,
        ) : PendingRepromptOverwrite

        data class PasskeyOverwrite(
            override val targetItem: VaultItem,
            val created: PasskeyCrypto.CreatedPasskeyResult,
        ) : PendingRepromptOverwrite
    }

    private val requestAction: String
        get() = intent?.action.orEmpty()

    private val isCreateFlow: Boolean
        get() = requestAction == ACTION_CREATE_CREDENTIAL

    private var unlockedDuringSession: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        unlockedDuringSession = false
        NativeBridge.ensureInitialized(applicationContext)
        I18nCatalog.ensureInitialized(applicationContext)

        setContent {
            var prefs by remember { mutableStateOf(MobilePrefs()) }
            var snapshot by remember { mutableStateOf(VaultSnapshot()) }
            var initialized by remember { mutableStateOf(false) }
            var processing by remember { mutableStateOf(false) }
            var biometricPrompted by remember { mutableStateOf(false) }
            var password by remember { mutableStateOf("") }
            var pin by remember { mutableStateOf("") }
            var usePin by remember { mutableStateOf(false) }
            var unlocking by remember { mutableStateOf(false) }
            var error by remember { mutableStateOf<String?>(null) }

            var pendingRepromptOverwrite by remember { mutableStateOf<PendingRepromptOverwrite?>(null) }
            var repromptPassword by remember { mutableStateOf("") }
            var repromptError by remember { mutableStateOf<String?>(null) }
            var repromptVerifying by remember { mutableStateOf(false) }

            val i18n = remember(prefs.language) { AppI18n(prefs.language) }

            BackHandler {
                finishWithCancellation()
            }

            LaunchedEffect(Unit) {
                prefs = NativeBridge.loadPrefs()
                snapshot = runCatching { NativeBridge.enforceAutoLock() }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
                BiometricKeystoreManager.syncAccountState(
                    this@AsterCredentialProviderActivity,
                    snapshot.status,
                    snapshot.accountId,
                )
                usePin = snapshot.pinEnabled
                initialized = true
            }

            LaunchedEffect(initialized, snapshot.status) {
                if (!initialized) return@LaunchedEffect
                when (snapshot.status) {
                    "unlocked" -> {
                        if (!processing) {
                            processing = true
                            executeUnlockedFlow(
                                snapshot = snapshot,
                                prefs = prefs,
                                i18n = i18n,
                                onRequireRepromptOverwrite = { pending ->
                                    repromptPassword = ""
                                    repromptError = null
                                    pendingRepromptOverwrite = pending
                                },
                            )
                        }
                    }
                    "locked" -> {
                        val accountId = snapshot.accountId?.trim().orEmpty()
                        if (
                            !biometricPrompted &&
                            accountId.isNotEmpty() &&
                            BiometricKeystoreManager.isEnrolled(this@AsterCredentialProviderActivity, accountId)
                        ) {
                            biometricPrompted = true
                            BiometricKeystoreManager.unlockWithPrompt(
                                activity = this@AsterCredentialProviderActivity,
                                expectedAccountId = accountId,
                                title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                subtitle = flowSubtitle(i18n),
                                cancelText = i18n.l("使用主密码", "Use Master Password"),
                                onSuccess = { key ->
                                    lifecycleScope.launch {
                                        unlocking = true
                                        val currentAccountId = snapshot.accountId?.trim().orEmpty()
                                        if (currentAccountId.isEmpty()) {
                                            error = i18n.l(
                                                "账号信息缺失，请使用主密码解锁",
                                                "Missing account ID. Please unlock with Master Password.",
                                            )
                                        } else {
                                            runCatching { NativeBridge.unlockWithKey(key, currentAccountId) }
                                                .onSuccess {
                                                    if (it.status == "unlocked") unlockedDuringSession = true
                                                    snapshot = it
                                                }
                                                .onFailure { error = i18n.localizeError(it.message) }
                                        }
                                        unlocking = false
                                    }
                                },
                                onError = { /* allow fallback to PIN / Master Password */ },
                            )
                        }
                    }
                }
            }

            AsterWardenTheme(themePref = prefs.theme) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    when {
                        pendingRepromptOverwrite != null -> {
                            val pending = pendingRepromptOverwrite!!
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .statusBarsPadding()
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = i18n.l("需要验证主密码", "Master Password Required"),
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                )
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = i18n.l(
                                        "更新受主密码保护的项目「${pending.targetItem.name}」前需要验证主密码。",
                                        "Verify your master password before updating protected item \"${pending.targetItem.name}\".",
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(16.dp))
                                OutlinedTextField(
                                    value = repromptPassword,
                                    onValueChange = { repromptPassword = it; repromptError = null },
                                    label = { Text(i18n.l("主密码", "Master Password")) },
                                    visualTransformation = PasswordVisualTransformation(),
                                    singleLine = true,
                                    enabled = !repromptVerifying,
                                    isError = repromptError != null,
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                )
                                if (repromptError != null) {
                                    Spacer(Modifier.height(8.dp))
                                    Text(
                                        repromptError!!,
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                                Spacer(Modifier.height(14.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    OutlinedButton(
                                        onClick = {
                                            repromptPassword = ""
                                            finishWithCancellation()
                                        },
                                        enabled = !repromptVerifying,
                                        modifier = Modifier.weight(1f),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Text(i18n.l("取消", "Cancel"))
                                    }
                                    Button(
                                        onClick = {
                                            val pwd = repromptPassword
                                            if (pwd.isEmpty() || repromptVerifying) return@Button
                                            repromptVerifying = true
                                            repromptError = null
                                            lifecycleScope.launch {
                                                runCatching {
                                                    val fullItem = NativeBridge.authorizeItemReprompt(
                                                        pending.targetItem.id,
                                                        pwd,
                                                    )
                                                    completeAuthorizedOverwrite(pending, fullItem)
                                                }.onFailure { err ->
                                                    repromptError = i18n.localizeError(err.message)
                                                }
                                                repromptPassword = ""
                                                repromptVerifying = false
                                            }
                                        },
                                        enabled = repromptPassword.isNotEmpty() && !repromptVerifying,
                                        modifier = Modifier.weight(1f),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        if (repromptVerifying) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(16.dp),
                                                strokeWidth = 2.dp,
                                                color = MaterialTheme.colorScheme.onPrimary,
                                            )
                                        } else {
                                            Text(i18n.l("验证并保存", "Verify & Save"))
                                        }
                                    }
                                }
                            }
                        }

                        !initialized || snapshot.status == "unlocked" -> {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                CircularProgressIndicator()
                                Spacer(Modifier.height(14.dp))
                                Text(
                                    text = if (isCreateFlow) {
                                        i18n.l("正在保存凭证...", "Saving credential...")
                                    } else {
                                        i18n.l("正在验证凭证...", "Verifying credential...")
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        snapshot.status == "logged_out" -> {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = i18n.l("未登录 Aster Warden", "Not Signed In"),
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                )
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    text = i18n.l(
                                        "请先打开 Aster Warden 应用登录您的账号。",
                                        "Please open the Aster Warden app and sign in first.",
                                    ),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(20.dp))
                                OutlinedButton(
                                    onClick = { finishWithCancellation() },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Text(i18n.l("取消", "Cancel"))
                                }
                            }
                        }

                        else -> {
                            // Vault is locked -> BiometricPrompt / PIN / Master Password unlock UI
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .statusBarsPadding()
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = flowTitle(i18n),
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                )
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = flowSubtitle(i18n),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.height(20.dp))

                                val accountIdForBio = snapshot.accountId?.trim().orEmpty()
                                if (
                                    accountIdForBio.isNotEmpty() &&
                                    BiometricKeystoreManager.isEnrolled(this@AsterCredentialProviderActivity, accountIdForBio)
                                ) {
                                    Button(
                                        onClick = {
                                            BiometricKeystoreManager.unlockWithPrompt(
                                                activity = this@AsterCredentialProviderActivity,
                                                expectedAccountId = accountIdForBio,
                                                title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                                subtitle = flowSubtitle(i18n),
                                                cancelText = i18n.l("取消", "Cancel"),
                                                onSuccess = { key ->
                                                    lifecycleScope.launch {
                                                        unlocking = true
                                                        val currentAccountId = snapshot.accountId?.trim().orEmpty()
                                                        if (currentAccountId.isEmpty()) {
                                                            error = i18n.l(
                                                                "账号信息缺失，请使用主密码解锁",
                                                                "Missing account ID. Please unlock with Master Password.",
                                                            )
                                                        } else {
                                                            runCatching { NativeBridge.unlockWithKey(key, currentAccountId) }
                                                                .onSuccess {
                                                                    if (it.status == "unlocked") unlockedDuringSession = true
                                                                    snapshot = it
                                                                }
                                                                .onFailure { error = i18n.localizeError(it.message) }
                                                        }
                                                        unlocking = false
                                                    }
                                                },
                                                onError = { error = it },
                                            )
                                        },
                                        enabled = !unlocking,
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Icon(Icons.Default.Fingerprint, null)
                                        Spacer(Modifier.width(8.dp))
                                        Text(i18n.l("使用生物识别解锁", "Unlock with Biometrics"))
                                    }
                                    Spacer(Modifier.height(12.dp))
                                }

                                if (snapshot.pinEnabled && usePin) {
                                    OutlinedTextField(
                                        value = pin,
                                        onValueChange = { pin = it; error = null },
                                        label = { Text(i18n.l("本地 PIN 码", "Local PIN")) },
                                        visualTransformation = PasswordVisualTransformation(),
                                        singleLine = true,
                                        enabled = !unlocking,
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(14.dp),
                                    )
                                } else {
                                    OutlinedTextField(
                                        value = password,
                                        onValueChange = { password = it; error = null },
                                        label = { Text(i18n.l("主密码", "Master Password")) },
                                        visualTransformation = PasswordVisualTransformation(),
                                        singleLine = true,
                                        enabled = !unlocking,
                                        modifier = Modifier.fillMaxWidth(),
                                        shape = RoundedCornerShape(14.dp),
                                    )
                                }

                                if (error != null) {
                                    Spacer(Modifier.height(8.dp))
                                    Text(
                                        error!!,
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }

                                Spacer(Modifier.height(12.dp))
                                Button(
                                    onClick = {
                                        lifecycleScope.launch {
                                            unlocking = true
                                            error = null
                                            val attemptedPin = snapshot.pinEnabled && usePin
                                            val result = if (attemptedPin) {
                                                runCatching { NativeBridge.unlockPin(pin) }
                                            } else {
                                                runCatching { NativeBridge.unlock(password) }
                                            }
                                            result
                                                .onSuccess {
                                                    if (it.status == "unlocked") unlockedDuringSession = true
                                                    snapshot = it
                                                }
                                                .onFailure { err ->
                                                    error = i18n.localizeError(err.message)
                                                    if (attemptedPin) {
                                                        val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                                                        if (latest != null) {
                                                            snapshot = latest
                                                            if (!latest.pinEnabled) {
                                                                usePin = false
                                                                pin = ""
                                                            }
                                                        }
                                                    }
                                                }
                                            unlocking = false
                                        }
                                    },
                                    enabled = !unlocking && (if (snapshot.pinEnabled && usePin) pin.isNotBlank() else password.isNotBlank()),
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    if (unlocking) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            strokeWidth = 2.dp,
                                            color = MaterialTheme.colorScheme.onPrimary,
                                        )
                                    } else {
                                        Text(i18n.l("解锁密码库", "Unlock Vault"))
                                    }
                                }

                                if (snapshot.pinEnabled) {
                                    Spacer(Modifier.height(6.dp))
                                    TextButton(
                                        onClick = { usePin = !usePin; error = null },
                                        enabled = !unlocking,
                                    ) {
                                        Text(
                                            if (usePin) i18n.l("改用主密码", "Use Master Password")
                                            else i18n.l("改用 PIN 码", "Use PIN"),
                                            fontSize = 12.5.sp,
                                        )
                                    }
                                }

                                Spacer(Modifier.height(4.dp))
                                TextButton(
                                    onClick = { finishWithCancellation() },
                                    enabled = !unlocking,
                                ) {
                                    Text(i18n.l("取消", "Cancel"), fontSize = 13.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun flowTitle(i18n: AppI18n): String = when (requestAction) {
        ACTION_CREATE_CREDENTIAL -> i18n.l("解锁以保存凭证", "Unlock to Save Credential")
        ACTION_GET_PASSKEY -> i18n.l("解锁以使用通行密钥", "Unlock to Use Passkey")
        ACTION_GET_PASSWORD -> i18n.l("解锁以填充密码", "Unlock to Fill Password")
        else -> i18n.l("解锁 Aster Warden", "Unlock Aster Warden")
    }

    private fun flowSubtitle(i18n: AppI18n): String = when (requestAction) {
        ACTION_CREATE_CREDENTIAL -> i18n.l("密码与通行密钥管理器", "Password & Passkey Manager")
        ACTION_GET_PASSKEY -> i18n.l("验证通行密钥登录", "Authenticate with Passkey")
        ACTION_GET_PASSWORD -> i18n.l("系统凭证管理器", "System Credential Manager")
        else -> i18n.l("查看可用密码与通行密钥", "View available passwords & passkeys")
    }

    private suspend fun executeUnlockedFlow(
        snapshot: VaultSnapshot,
        prefs: MobilePrefs,
        i18n: AppI18n,
        onRequireRepromptOverwrite: (PendingRepromptOverwrite) -> Unit,
    ) {
        try {
            when (requestAction) {
                ACTION_UNLOCK_GET -> handleUnlockGet(snapshot, i18n)
                ACTION_GET_PASSWORD -> handleGetPassword(snapshot, prefs, i18n)
                ACTION_GET_PASSKEY -> handleGetPasskey(snapshot, i18n)
                ACTION_CREATE_CREDENTIAL -> handleCreateCredential(snapshot, i18n, onRequireRepromptOverwrite)
                else -> finishWithError("Unsupported credential provider action: $requestAction")
            }
        } catch (e: Throwable) {
            finishWithError(e.message ?: "Credential provider operation failed")
        }
    }

    private suspend fun handleUnlockGet(snapshot: VaultSnapshot, i18n: AppI18n) {
        val beginReq = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
        if (beginReq == null) {
            finishWithError("Missing BeginGetCredentialRequest")
            return
        }
        val response = AsterCredentialProviderService.buildUnlockedBeginGetResponse(
            context = applicationContext,
            request = beginReq,
            snapshot = snapshot,
            i18n = i18n,
        )
        val resultIntent = Intent()
        PendingIntentHandler.setBeginGetCredentialResponse(resultIntent, response)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private suspend fun handleGetPassword(
        snapshot: VaultSnapshot,
        prefs: MobilePrefs,
        i18n: AppI18n,
    ) {
        val providerReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        if (providerReq == null) {
            finishWithError("Missing ProviderGetCredentialRequest")
            return
        }
        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val item = snapshot.items.firstOrNull {
            it.id == itemId &&
                it.archivedDate.isNullOrBlank() &&
                it.deletedDate.isNullOrBlank()
        }
        if (item == null || item.reprompt) {
            finishWithError(
                if (item?.reprompt == true) "Master password verification required for this item"
                else "Selected password item is no longer available",
            )
            return
        }
        val login = item.login
        if (login == null) {
            finishWithError("Selected password item is no longer available")
            return
        }

        if (login.totp.isNotBlank() && prefs.autoCopyOtpOnFill) {
            runCatching { NativeBridge.generateTotp(login.totp) }.onSuccess { totp ->
                OtpClipboardNotifier.copyOtpAndNotify(
                    context = applicationContext,
                    itemName = item.name,
                    code = totp.code,
                    formatted = totp.formatted,
                    remainingSeconds = totp.remainingSeconds,
                    i18n = i18n,
                    clearAfterSeconds = prefs.clipboardClearSeconds,
                    showNotification = prefs.otpNotificationOnFill,
                )
            }
        }

        val response = GetCredentialResponse(PasswordCredential(login.username, login.password))
        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialResponse(resultIntent, response)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private sealed interface UserPresencePromptResult {
        data object Success : UserPresencePromptResult
        data object Cancelled : UserPresencePromptResult
        data class Failed(val message: String) : UserPresencePromptResult
    }

    private suspend fun promptUserPresence(
        i18n: AppI18n,
        subtitle: String,
    ): UserPresencePromptResult = withContext(Dispatchers.Main) {
        suspendCancellableCoroutine { cont ->
            BiometricKeystoreManager.authenticateUserPresenceInternal(
                activity = this@AsterCredentialProviderActivity,
                title = i18n.l("验证您的身份", "Verify your identity"),
                subtitle = subtitle,
                cancelText = i18n.l("取消", "Cancel"),
                allowDeviceCredential = true,
                onSuccess = {
                    if (cont.isActive) cont.resume(UserPresencePromptResult.Success)
                },
                onError = { errorCode, message ->
                    if (cont.isActive) {
                        val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                            errorCode == BiometricPrompt.ERROR_CANCELED
                        if (cancelled) {
                            cont.resume(UserPresencePromptResult.Cancelled)
                        } else {
                            cont.resume(
                                UserPresencePromptResult.Failed(
                                    message.ifBlank { "User verification failed" },
                                ),
                            )
                        }
                    }
                },
            )
        }
    }

    private suspend fun resolveUserVerifiedOrFinish(
        requestJson: String,
        isCreate: Boolean,
        i18n: AppI18n,
    ): Boolean? {
        val uvPolicy = PasskeyCrypto.extractUserVerification(requestJson, isCreate)
        val canAuth = BiometricManager.from(this).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        ) == BiometricManager.BIOMETRIC_SUCCESS

        return when (val decision = decideUserVerification(uvPolicy, unlockedDuringSession, canAuth)) {
            is UserVerificationDecision.Ready -> decision.userVerified
            is UserVerificationDecision.Reject -> {
                finishWithError(decision.message)
                null
            }
            UserVerificationDecision.RequirePrompt -> {
                when (val res = promptUserPresence(i18n, flowSubtitle(i18n))) {
                    UserPresencePromptResult.Success -> true
                    UserPresencePromptResult.Cancelled -> {
                        finishWithCancellation()
                        null
                    }
                    is UserPresencePromptResult.Failed -> {
                        finishWithError(res.message)
                        null
                    }
                }
            }
        }
    }

    private suspend fun handleGetPasskey(snapshot: VaultSnapshot, i18n: AppI18n) {
        val providerReq = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        if (providerReq == null) {
            finishWithError("Missing ProviderGetCredentialRequest")
            return
        }
        val pkOption = providerReq.credentialOptions
            .filterIsInstance<GetPublicKeyCredentialOption>()
            .firstOrNull()
        if (pkOption == null) {
            finishWithError("Missing GetPublicKeyCredentialOption")
            return
        }

        val rpId = PasskeyCrypto.extractRequestRpId(pkOption.requestJson)?.trim()
            ?.takeIf { it.isNotEmpty() }
        if (rpId == null || !PasskeyCrypto.isValidRpIdForHost(rpId, rpId)) {
            finishWithError("Invalid or missing relying party ID (rpId)")
            return
        }

        val callingInfo = providerReq.callingAppInfo
        val originOrPkg = verifyAndResolveCallerOrigin(
            callingInfo = callingInfo,
            rpId = rpId,
            requestJson = pkOption.requestJson,
            clientDataHash = pkOption.clientDataHash,
        )
        if (originOrPkg == null) {
            finishWithError("Caller origin or Digital Asset Links verification failed")
            return
        }

        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val credId = intent.getStringExtra(EXTRA_CREDENTIAL_ID)
        val item = snapshot.items.firstOrNull {
            it.id == itemId &&
                it.archivedDate.isNullOrBlank() &&
                it.deletedDate.isNullOrBlank()
        }
        if (item == null || item.reprompt) {
            finishWithError(
                if (item?.reprompt == true) "Master password verification required for this passkey"
                else "Selected passkey is no longer available",
            )
            return
        }
        val credential = item.login?.fido2Credentials?.firstOrNull { cred ->
            isPasskeyCredentialMatch(cred, credId, rpId)
        }
        if (credential == null) {
            finishWithError("Selected passkey is no longer available")
            return
        }

        val userVerified = resolveUserVerifiedOrFinish(
            requestJson = pkOption.requestJson,
            isCreate = false,
            i18n = i18n,
        ) ?: return

        val assertionJson = PasskeyCrypto.signPasskeyAssertion(
            requestJson = pkOption.requestJson,
            credential = credential,
            callingOriginOrPkg = originOrPkg,
            clientDataHash = pkOption.clientDataHash,
            callingPackageName = callingInfo.packageName,
            userVerified = userVerified,
        )

        val response = GetCredentialResponse(PublicKeyCredential(assertionJson))
        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialResponse(resultIntent, response)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private suspend fun handleCreateCredential(
        snapshot: VaultSnapshot,
        i18n: AppI18n,
        onRequireRepromptOverwrite: (PendingRepromptOverwrite) -> Unit,
    ) {
        if (isVaultReadOnlyForCreate(snapshot)) {
            finishWithCreateException(
                CreateCredentialUnsupportedException(
                    i18n.l("当前加密库为只读模式，无法保存新凭据", "Vault is read-only; cannot save new credentials"),
                ),
            )
            return
        }
        val providerReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        if (providerReq == null) {
            finishWithError("Missing ProviderCreateCredentialRequest")
            return
        }

        val callingInfo = providerReq.callingAppInfo
        val pkg = callingInfo.packageName
        val browserOrigin = runCatching {
            callingInfo.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSER_ALLOWLIST_JSON)
        }.getOrNull()?.takeIf { PasskeyCrypto.extractHttpsOriginHost(it) != null }

        when (val callingReq = providerReq.callingRequest) {
            is CreatePasswordRequest -> {
                val (uri, defaultTitle) = resolveCreatePasswordTarget(
                    browserOrigin = browserOrigin,
                    packageName = pkg,
                    fallbackUsername = callingReq.id,
                ) ?: run {
                    finishWithError("Unable to verify caller package or origin")
                    return
                }
                val targetHost = PasskeyCrypto.extractHttpsOriginHost(uri)
                val existing = snapshot.items.firstOrNull { item ->
                    item.cipherType == "Login" &&
                        item.archivedDate.isNullOrBlank() &&
                        item.deletedDate.isNullOrBlank() &&
                        item.login != null &&
                        item.login.username.equals(callingReq.id, ignoreCase = true) &&
                        item.login.uris.any { stored ->
                            if (targetHost != null) {
                                extractHostLower(stored) == targetHost
                            } else {
                                stored.equals(uri, ignoreCase = true)
                            }
                        }
                }
                if (existing?.reprompt == true) {
                    onRequireRepromptOverwrite(
                        PendingRepromptOverwrite.PasswordOverwrite(
                            targetItem = existing,
                            username = callingReq.id,
                            password = callingReq.password,
                        ),
                    )
                    return
                }

                val toSave = if (existing != null && existing.login != null) {
                    existing.copy(
                        login = existing.login.copy(
                            username = callingReq.id,
                            password = callingReq.password,
                        ),
                    )
                } else {
                    VaultItem(
                        cipherType = "Login",
                        name = defaultTitle,
                        login = DecryptedLogin(
                            username = callingReq.id,
                            password = callingReq.password,
                            uris = listOf(uri),
                            uriItems = listOf(DecryptedUri(uri = uri)),
                        ),
                    )
                }
                NativeBridge.saveItem(toSave)

                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialResponse(resultIntent, CreatePasswordResponse())
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }

            is CreatePublicKeyCredentialRequest -> {
                val rpId = PasskeyCrypto.extractRequestRpId(callingReq.requestJson)?.trim()
                    ?.takeIf { it.isNotEmpty() }
                if (rpId == null || !PasskeyCrypto.isValidRpIdForHost(rpId, rpId)) {
                    finishWithError("Invalid or missing relying party ID (rp.id)")
                    return
                }

                val originOrPkg = verifyAndResolveCallerOrigin(
                    callingInfo = callingInfo,
                    rpId = rpId,
                    requestJson = callingReq.requestJson,
                    clientDataHash = callingReq.clientDataHash,
                )
                if (originOrPkg == null) {
                    finishWithError("Caller origin or Digital Asset Links verification failed")
                    return
                }

                if (PasskeyCrypto.hasExcludedCredentialMatch(callingReq.requestJson, rpId, snapshot.items)) {
                    finishWithCreateException(
                        CreatePublicKeyCredentialDomException(
                            InvalidStateError(),
                            "A passkey for this account already exists in Aster Warden",
                        ),
                    )
                    return
                }

                val userVerified = resolveUserVerifiedOrFinish(
                    requestJson = callingReq.requestJson,
                    isCreate = true,
                    i18n = i18n,
                ) ?: return

                val created = PasskeyCrypto.createPasskeyCredential(
                    requestJson = callingReq.requestJson,
                    callingOriginOrPkg = originOrPkg,
                    clientDataHash = callingReq.clientDataHash,
                    callingPackageName = pkg,
                    userVerified = userVerified,
                )
                val newCred = created.credential
                val rpIdLower = newCred.rpId.lowercase(Locale.ROOT)

                val existing = snapshot.items.firstOrNull { item ->
                    val login = item.login
                    item.cipherType == "Login" &&
                        item.archivedDate.isNullOrBlank() &&
                        item.deletedDate.isNullOrBlank() &&
                        login != null &&
                        loginMatchesRpId(login, rpIdLower) &&
                        (
                            newCred.userName.isBlank() ||
                                login.username.isBlank() ||
                                login.username.equals(newCred.userName, ignoreCase = true)
                            )
                }

                if (existing?.reprompt == true) {
                    onRequireRepromptOverwrite(
                        PendingRepromptOverwrite.PasskeyOverwrite(
                            targetItem = existing,
                            created = created,
                        ),
                    )
                    return
                }

                persistNewPasskeyAndFinish(
                    existing = existing,
                    created = created,
                    pkg = pkg,
                    isBrowserRequest = callingReq.clientDataHash != null,
                )
            }

            else -> {
                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialException(
                    resultIntent,
                    CreateCredentialUnsupportedException("Unsupported credential request type"),
                )
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }
        }
    }

    private suspend fun completeAuthorizedOverwrite(
        pending: PendingRepromptOverwrite,
        authorizedItem: VaultItem,
    ) {
        when (pending) {
            is PendingRepromptOverwrite.PasswordOverwrite -> {
                val baseLogin = authorizedItem.login ?: DecryptedLogin()
                val toSave = authorizedItem.copy(
                    login = baseLogin.copy(
                        username = pending.username,
                        password = pending.password,
                    ),
                )
                NativeBridge.saveItem(toSave)
                val resultIntent = Intent()
                PendingIntentHandler.setCreateCredentialResponse(resultIntent, CreatePasswordResponse())
                setResult(Activity.RESULT_OK, resultIntent)
                finish()
            }

            is PendingRepromptOverwrite.PasskeyOverwrite -> {
                val providerReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                val pkg = providerReq?.callingAppInfo?.packageName.orEmpty()
                val isBrowser = (providerReq?.callingRequest as? CreatePublicKeyCredentialRequest)?.clientDataHash != null
                persistNewPasskeyAndFinish(
                    existing = authorizedItem,
                    created = pending.created,
                    pkg = pkg,
                    isBrowserRequest = isBrowser,
                )
            }
        }
    }

    private suspend fun persistNewPasskeyAndFinish(
        existing: VaultItem?,
        created: PasskeyCrypto.CreatedPasskeyResult,
        pkg: String,
        isBrowserRequest: Boolean,
    ) {
        val newCred = created.credential
        val toSave = if (existing != null && existing.login != null) {
            val prevCreds = existing.login.fido2Credentials.filterNot { c ->
                c.rpId.equals(newCred.rpId, ignoreCase = true) &&
                    c.userHandle.isNotBlank() &&
                    c.userHandle == newCred.userHandle
            }
            val rpUri = "https://${newCred.rpId}"
            val mergedUris = if (existing.login.uris.isEmpty()) listOf(rpUri) else existing.login.uris
            val mergedUriItems = if (existing.login.uriItems.isEmpty()) {
                mergedUris.map { DecryptedUri(uri = it) }
            } else {
                existing.login.uriItems
            }
            existing.copy(
                login = existing.login.copy(
                    username = existing.login.username.ifBlank { newCred.userName },
                    uris = mergedUris,
                    uriItems = mergedUriItems,
                    hasPasskey = true,
                    fido2Credentials = prevCreds + newCred,
                    fido2CredentialsModified = true,
                ),
            )
        } else {
            val rpUri = "https://${newCred.rpId}"
            val uris = buildList {
                add(rpUri)
                if (pkg.isNotBlank() && !isBrowserRequest) {
                    add("androidapp://$pkg")
                }
            }
            VaultItem(
                cipherType = "Login",
                name = newCred.rpName.ifBlank { newCred.rpId },
                login = DecryptedLogin(
                    username = newCred.userName,
                    uris = uris,
                    uriItems = uris.map { DecryptedUri(uri = it) },
                    hasPasskey = true,
                    fido2Credentials = listOf(newCred),
                    fido2CredentialsModified = true,
                ),
            )
        }

        val savedSnapshot = NativeBridge.saveItem(toSave)
        val savedItemId = savedSnapshot.items.firstOrNull { item ->
            item.deletedDate.isNullOrBlank() &&
                (existing == null || existing.id.isBlank() || existing.id.startsWith("local-") || item.id == existing.id) &&
                item.login?.fido2Credentials?.any { it.credentialId == newCred.credentialId } == true
        }?.id ?: existing?.id?.takeIf { it.isNotBlank() }

        val diskCheck = NativeBridge.verifyPersistedPasskey(savedItemId, newCred.credentialId).getOrNull()
        if (diskCheck == null || !diskCheck.persisted) {
            finishWithError("Failed to verify passkey persistence on disk")
            return
        }

        val resultIntent = Intent()
        PendingIntentHandler.setCreateCredentialResponse(
            resultIntent,
            CreatePublicKeyCredentialResponse(created.registrationResponseJson),
        )
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private suspend fun verifyAndResolveCallerOrigin(
        callingInfo: CallingAppInfo,
        rpId: String,
        requestJson: String,
        clientDataHash: ByteArray?,
    ): String? {
        val browserOrigin = runCatching {
            callingInfo.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSER_ALLOWLIST_JSON)
        }.getOrNull()?.takeIf { PasskeyCrypto.extractHttpsOriginHost(it) != null }

        if (browserOrigin != null && clientDataHash != null) {
            return PasskeyCrypto.resolveCallingOrigin(
                packageName = callingInfo.packageName,
                signingInfo = callingInfo.signingInfo,
                requestJson = requestJson,
                clientDataHash = clientDataHash,
                privilegedOrigin = browserOrigin,
            )
        }

        val pkg = callingInfo.packageName.trim()
        if (pkg.isEmpty()) return null
        val certDigests = BrowserAllowlist.extractSigningCertSha256(callingInfo.signingInfo)
        if (certDigests.isEmpty()) return null
        if (!AssetLinksVerifier.default.verify(rpId, pkg, certDigests)) {
            return null
        }
        return PasskeyCrypto.resolveCallingOrigin(
            packageName = pkg,
            signingInfo = callingInfo.signingInfo,
            requestJson = requestJson,
            clientDataHash = null,
            privilegedOrigin = null,
        )
    }

    private fun loginMatchesRpId(login: DecryptedLogin, rpIdLower: String): Boolean {
        if (login.fido2Credentials.any { it.rpId.equals(rpIdLower, ignoreCase = true) }) {
            return true
        }
        return login.uris.any { rawUri ->
            val host = extractHostLower(rawUri)
            host == rpIdLower || host.endsWith(".$rpIdLower")
        }
    }

    private fun extractHostLower(rawUri: String): String {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) return ""
        val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
        return runCatching { URI(withScheme).host?.lowercase(Locale.ROOT).orEmpty() }.getOrDefault("")
    }

    private fun finishWithCancellation() {
        val resultIntent = Intent()
        if (isCreateFlow) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialCancellationException(),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialCancellationException(),
            )
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private fun finishWithCreateException(exception: CreateCredentialException) {
        val resultIntent = Intent()
        PendingIntentHandler.setCreateCredentialException(resultIntent, exception)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private fun finishWithError(message: String) {
        val resultIntent = Intent()
        if (isCreateFlow) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialUnknownException(message),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialUnknownException(message),
            )
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    companion object {
        const val ACTION_UNLOCK_GET = "dev.asterwarden.android.credman.ACTION_UNLOCK_GET"
        const val ACTION_GET_PASSWORD = "dev.asterwarden.android.credman.ACTION_GET_PASSWORD"
        const val ACTION_GET_PASSKEY = "dev.asterwarden.android.credman.ACTION_GET_PASSKEY"
        const val ACTION_CREATE_CREDENTIAL = "dev.asterwarden.android.credman.ACTION_CREATE_CREDENTIAL"

        const val EXTRA_ITEM_ID = "extra_credman_item_id"
        const val EXTRA_CREDENTIAL_ID = "extra_credman_credential_id"

        internal sealed interface UserVerificationDecision {
            data class Ready(val userVerified: Boolean) : UserVerificationDecision
            data object RequirePrompt : UserVerificationDecision
            data class Reject(val message: String) : UserVerificationDecision
        }

        internal fun decideUserVerification(
            uvPolicy: String,
            unlockedDuringSession: Boolean,
            canAuthenticateWithBiometricOrCredential: Boolean,
        ): UserVerificationDecision {
            return when (uvPolicy) {
                "discouraged" -> UserVerificationDecision.Ready(userVerified = unlockedDuringSession)
                "required" -> when {
                    unlockedDuringSession -> UserVerificationDecision.Ready(userVerified = true)
                    canAuthenticateWithBiometricOrCredential -> UserVerificationDecision.RequirePrompt
                    else -> UserVerificationDecision.Reject("User verification is required")
                }
                else -> when {
                    unlockedDuringSession -> UserVerificationDecision.Ready(userVerified = true)
                    canAuthenticateWithBiometricOrCredential -> UserVerificationDecision.RequirePrompt
                    else -> UserVerificationDecision.Ready(userVerified = false)
                }
            }
        }

        internal fun isPasskeyCredentialMatch(
            cred: DecryptedFido2Credential,
            credId: String?,
            rpId: String,
        ): Boolean {
            if (rpId.isBlank() || !cred.rpId.equals(rpId, ignoreCase = true)) {
                return false
            }
            if (!credId.isNullOrBlank() && cred.credentialId != credId) {
                return false
            }
            return true
        }

        internal fun isVaultReadOnlyForCreate(snapshot: VaultSnapshot): Boolean =
            snapshot.readOnly || (snapshot.encryptionVersion == 2 && !snapshot.v2Write)

        internal fun resolveCreatePasswordTarget(
            browserOrigin: String?,
            packageName: String?,
            fallbackUsername: String,
        ): Pair<String, String>? {
            val originHost = PasskeyCrypto.extractHttpsOriginHost(browserOrigin)
            if (originHost != null && !browserOrigin.isNullOrBlank()) {
                return browserOrigin.trim() to originHost
            }
            val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            if (pkg in BrowserAllowlist.TRUSTED_BROWSER_CERT_SHA256) {
                return null
            }
            return "androidapp://$pkg" to pkg.ifBlank { fallbackUsername }
        }
    }
}
