package dev.asterwarden.android.service

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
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
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.asterwarden.android.core.*
import dev.asterwarden.android.ui.AsterWardenTheme
import kotlinx.coroutines.launch
import java.net.URI

/**
 * Android 14+ Credential Manager interactive Activity handling all 4 PendingIntent flows:
 * 1. [ACTION_UNLOCK_GET]: Unlock vault and return populated [BeginGetCredentialResponse].
 * 2. [ACTION_GET_PASSWORD]: Return selected [PasswordCredential] (plus optional auto-copy TOTP).
 * 3. [ACTION_GET_PASSKEY]: Sign WebAuthn assertion and return [PublicKeyCredential].
 * 4. [ACTION_CREATE_CREDENTIAL]: Save new Password or generate & save new Passkey to vault.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class AsterCredentialProviderActivity : FragmentActivity() {

    private val requestAction: String
        get() = intent?.action.orEmpty()

    private val isCreateFlow: Boolean
        get() = requestAction == ACTION_CREATE_CREDENTIAL

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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

            val i18n = remember(prefs.language) { AppI18n(prefs.language) }

            BackHandler {
                finishWithCancellation()
            }

            LaunchedEffect(Unit) {
                prefs = NativeBridge.loadPrefs()
                snapshot = runCatching { NativeBridge.enforceAutoLock() }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
                usePin = snapshot.pinEnabled
                initialized = true
            }

            LaunchedEffect(initialized, snapshot.status) {
                if (!initialized) return@LaunchedEffect
                when (snapshot.status) {
                    "unlocked" -> {
                        if (!processing) {
                            processing = true
                            executeUnlockedFlow(snapshot, prefs, i18n)
                        }
                    }
                    "locked" -> {
                        if (!biometricPrompted && BiometricKeystoreManager.isEnrolled(this@AsterCredentialProviderActivity)) {
                            biometricPrompted = true
                            BiometricKeystoreManager.unlockWithPrompt(
                                activity = this@AsterCredentialProviderActivity,
                                title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                subtitle = flowSubtitle(i18n),
                                cancelText = i18n.l("使用主密码", "Use Master Password"),
                                onSuccess = { key ->
                                    lifecycleScope.launch {
                                        unlocking = true
                                        runCatching { NativeBridge.unlockWithKey(key) }
                                            .onSuccess { snapshot = it }
                                            .onFailure { error = i18n.localizeError(it.message) }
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

                                if (BiometricKeystoreManager.isEnrolled(this@AsterCredentialProviderActivity)) {
                                    Button(
                                        onClick = {
                                            BiometricKeystoreManager.unlockWithPrompt(
                                                activity = this@AsterCredentialProviderActivity,
                                                title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                                subtitle = flowSubtitle(i18n),
                                                cancelText = i18n.l("取消", "Cancel"),
                                                onSuccess = { key ->
                                                    lifecycleScope.launch {
                                                        unlocking = true
                                                        runCatching { NativeBridge.unlockWithKey(key) }
                                                            .onSuccess { snapshot = it }
                                                            .onFailure { error = i18n.localizeError(it.message) }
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
                                            val result = if (snapshot.pinEnabled && usePin) {
                                                runCatching { NativeBridge.unlockPin(pin) }
                                            } else {
                                                runCatching { NativeBridge.unlock(password) }
                                            }
                                            result
                                                .onSuccess { snapshot = it }
                                                .onFailure { error = i18n.localizeError(it.message) }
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
    ) {
        try {
            when (requestAction) {
                ACTION_UNLOCK_GET -> handleUnlockGet(snapshot, i18n)
                ACTION_GET_PASSWORD -> handleGetPassword(snapshot, prefs, i18n)
                ACTION_GET_PASSKEY -> handleGetPasskey(snapshot)
                ACTION_CREATE_CREDENTIAL -> handleCreateCredential(snapshot)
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

    private fun handleGetPasskey(snapshot: VaultSnapshot) {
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

        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val credId = intent.getStringExtra(EXTRA_CREDENTIAL_ID)
        val rpId = PasskeyCrypto.extractRequestRpId(pkOption.requestJson)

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
            (!credId.isNullOrBlank() && cred.credentialId == credId) ||
                (!rpId.isNullOrBlank() && cred.rpId.equals(rpId, ignoreCase = true))
        }
        if (credential == null) {
            finishWithError("Selected passkey is no longer available")
            return
        }

        val callingInfo = providerReq.callingAppInfo
        val originOrPkg = PasskeyCrypto.resolveCallingOrigin(
            packageName = callingInfo.packageName,
            signingInfo = callingInfo.signingInfo,
            requestJson = pkOption.requestJson,
            clientDataHash = pkOption.clientDataHash,
        )
        val assertionJson = PasskeyCrypto.signPasskeyAssertion(
            requestJson = pkOption.requestJson,
            credential = credential,
            callingOriginOrPkg = originOrPkg,
            clientDataHash = pkOption.clientDataHash,
            callingPackageName = callingInfo.packageName,
        )

        val response = GetCredentialResponse(PublicKeyCredential(assertionJson))
        val resultIntent = Intent()
        PendingIntentHandler.setGetCredentialResponse(resultIntent, response)
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private suspend fun handleCreateCredential(snapshot: VaultSnapshot) {
        val providerReq = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        if (providerReq == null) {
            finishWithError("Missing ProviderCreateCredentialRequest")
            return
        }

        val callingInfo = providerReq.callingAppInfo
        val pkg = callingInfo.packageName

        when (val callingReq = providerReq.callingRequest) {
            is CreatePasswordRequest -> {
                val uri = "androidapp://$pkg"
                val existing = snapshot.items.firstOrNull { item ->
                    item.cipherType == "Login" &&
                        item.archivedDate.isNullOrBlank() &&
                        item.deletedDate.isNullOrBlank() &&
                        item.login != null &&
                        item.login.username.equals(callingReq.id, ignoreCase = true) &&
                        item.login.uris.any { it.equals(uri, ignoreCase = true) }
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
                        name = pkg.ifBlank { callingReq.id },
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
                val originOrPkg = PasskeyCrypto.resolveCallingOrigin(
                    packageName = pkg,
                    signingInfo = callingInfo.signingInfo,
                    requestJson = callingReq.requestJson,
                    clientDataHash = callingReq.clientDataHash,
                )
                val created = PasskeyCrypto.createPasskeyCredential(
                    requestJson = callingReq.requestJson,
                    callingOriginOrPkg = originOrPkg,
                    clientDataHash = callingReq.clientDataHash,
                    callingPackageName = pkg,
                )
                val newCred = created.credential
                val rpIdLower = newCred.rpId.lowercase()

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
                        if (pkg.isNotBlank() && callingReq.clientDataHash == null) {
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
        return runCatching { URI(withScheme).host?.lowercase().orEmpty() }.getOrDefault("")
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
    }
}
