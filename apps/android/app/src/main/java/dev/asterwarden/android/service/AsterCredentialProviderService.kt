package dev.asterwarden.android.service

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.asterwarden.android.core.AppI18n
import dev.asterwarden.android.core.I18nCatalog
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.PasskeyCrypto
import dev.asterwarden.android.core.VaultSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 14+ (API 34+) System Credential Manager & Passkey Provider Service.
 *
 * Supports full Password + Passkey (FIDO2/WebAuthn) Get and Create flows via
 * [AsterCredentialProviderActivity] and enforces monotonic-clock auto-lock on every entry.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class AsterCredentialProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        NativeBridge.ensureInitialized(applicationContext)
        I18nCatalog.ensureInitialized(applicationContext)
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        scope.launch {
            try {
                val snapshot = runCatching { NativeBridge.enforceAutoLock() }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
                val prefs = NativeBridge.loadPrefs()
                val i18n = AppI18n(prefs.language)

                if (snapshot.status != "unlocked") {
                    val builder = BeginGetCredentialResponse.Builder()
                    if (snapshot.status == "locked") {
                        val unlockIntent = Intent(
                            applicationContext,
                            AsterCredentialProviderActivity::class.java,
                        ).apply {
                            action = AsterCredentialProviderActivity.ACTION_UNLOCK_GET
                            data = Uri.parse("asterwarden://credman/unlock/${nextRequestCode()}")
                        }
                        val pi = PendingIntent.getActivity(
                            applicationContext,
                            nextRequestCode(),
                            unlockIntent,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                        )
                        builder.addAuthenticationAction(
                            AuthenticationAction(
                                title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                pendingIntent = pi,
                            ),
                        )
                    }
                    callback.onResult(builder.build())
                    return@launch
                }

                val response = buildUnlockedBeginGetResponse(
                    context = applicationContext,
                    request = request,
                    snapshot = snapshot,
                    i18n = i18n,
                )
                callback.onResult(response)
            } catch (e: Exception) {
                callback.onError(GetCredentialUnknownException(e.message))
            }
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        scope.launch {
            try {
                val snapshot = runCatching { NativeBridge.enforceAutoLock() }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
                val prefs = NativeBridge.loadPrefs()
                val i18n = AppI18n(prefs.language)

                if (snapshot.status == "logged_out") {
                    callback.onError(
                        CreateCredentialUnsupportedException(
                            i18n.l("请先登录 Aster Warden", "Sign in to Aster Warden first"),
                        ),
                    )
                    return@launch
                }

                val accountName = snapshot.account?.email?.ifBlank { "Aster Warden" } ?: "Aster Warden"

                val (kind, description) = when (request) {
                    is BeginCreatePasswordCredentialRequest -> {
                        "password" to i18n.l("保存密码到 Aster Warden", "Save password to Aster Warden")
                    }
                    is BeginCreatePublicKeyCredentialRequest -> {
                        "passkey" to i18n.l("保存通行密钥到 Aster Warden", "Save passkey to Aster Warden")
                    }
                    else -> {
                        callback.onError(CreateCredentialUnsupportedException("Unsupported credential type"))
                        return@launch
                    }
                }

                val createIntent = Intent(
                    applicationContext,
                    AsterCredentialProviderActivity::class.java,
                ).apply {
                    action = AsterCredentialProviderActivity.ACTION_CREATE_CREDENTIAL
                    data = Uri.parse("asterwarden://credman/create/$kind/${nextRequestCode()}")
                }
                val pi = PendingIntent.getActivity(
                    applicationContext,
                    nextRequestCode(),
                    createIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )

                val entry = CreateEntry.Builder(accountName, pi)
                    .setDescription(description)
                    .build()

                callback.onResult(
                    BeginCreateCredentialResponse.Builder()
                        .addCreateEntry(entry)
                        .build(),
                )
            } catch (e: Exception) {
                callback.onError(CreateCredentialUnsupportedException(e.message))
            }
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        private val requestCodeSeq = AtomicInteger(4100)

        internal fun nextRequestCode(): Int {
            val next = requestCodeSeq.incrementAndGet()
            return if (next > 100_000) {
                requestCodeSeq.set(4100)
                4100
            } else {
                next
            }
        }

        internal suspend fun buildUnlockedBeginGetResponse(
            context: Context,
            request: BeginGetCredentialRequest,
            snapshot: VaultSnapshot,
            i18n: AppI18n,
        ): BeginGetCredentialResponse {
            val builder = BeginGetCredentialResponse.Builder()
            val pkg = request.callingAppInfo?.packageName
            val hintRpId = request.beginGetCredentialOptions
                .filterIsInstance<BeginGetPublicKeyCredentialOption>()
                .firstNotNullOfOrNull { PasskeyCrypto.extractRequestRpId(it.requestJson) }

            for (option in request.beginGetCredentialOptions) {
                when (option) {
                    is BeginGetPasswordOption -> {
                        val matchRes = runCatching {
                            NativeBridge.matchForOrigin(hintRpId, pkg)
                        }.getOrNull()
                        val allowedIds = option.allowedUserIds
                        val matchedEntries = matchRes?.matches.orEmpty()
                            .filter { entry ->
                                val item = entry.item
                                val login = item.login
                                !item.reprompt &&
                                    item.archivedDate.isNullOrBlank() &&
                                    item.deletedDate.isNullOrBlank() &&
                                    login != null &&
                                    login.username.isNotBlank() &&
                                    (allowedIds.isEmpty() || login.username in allowedIds)
                            }
                            .take(10)

                        for (entry in matchedEntries) {
                            val item = entry.item
                            val login = item.login ?: continue
                            val getIntent = Intent(
                                context,
                                AsterCredentialProviderActivity::class.java,
                            ).apply {
                                action = AsterCredentialProviderActivity.ACTION_GET_PASSWORD
                                data = Uri.parse("asterwarden://credman/password/${item.id}/${nextRequestCode()}")
                                putExtra(AsterCredentialProviderActivity.EXTRA_ITEM_ID, item.id)
                            }
                            val pi = PendingIntent.getActivity(
                                context,
                                nextRequestCode(),
                                getIntent,
                                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                            )
                            builder.addCredentialEntry(
                                PasswordCredentialEntry.Builder(
                                    context = context,
                                    username = login.username,
                                    pendingIntent = pi,
                                    beginGetPasswordOption = option,
                                )
                                    .setDisplayName(item.name.ifBlank { login.username })
                                    .build(),
                            )
                        }
                    }

                    is BeginGetPublicKeyCredentialOption -> {
                        val rpId = PasskeyCrypto.extractRequestRpId(option.requestJson)
                        val allowIds = PasskeyCrypto.extractAllowCredentialIds(option.requestJson)

                        val passkeyPairs = snapshot.items
                            .asSequence()
                            .filter { !it.reprompt && it.archivedDate.isNullOrBlank() && it.deletedDate.isNullOrBlank() }
                            .flatMap { item ->
                                item.login?.fido2Credentials.orEmpty().asSequence().map { cred -> item to cred }
                            }
                            .filter { (_, cred) ->
                                cred.keyValue.isNotBlank() &&
                                    (rpId.isNullOrBlank() || cred.rpId.equals(rpId, ignoreCase = true)) &&
                                    (allowIds.isEmpty() || PasskeyCrypto.normalizedCredentialId(cred.credentialId) in allowIds)
                            }
                            .take(10)
                            .toList()

                        for ((item, cred) in passkeyPairs) {
                            val entryUsername = cred.userName
                                .ifBlank { item.login?.username.orEmpty() }
                                .ifBlank { item.name }
                                .ifBlank { i18n.l("通行密钥", "Passkey") }
                            val displayName = cred.userDisplayName
                                .ifBlank { item.name }
                                .ifBlank { cred.rpName }
                                .ifBlank { cred.rpId }

                            val getIntent = Intent(
                                context,
                                AsterCredentialProviderActivity::class.java,
                            ).apply {
                                action = AsterCredentialProviderActivity.ACTION_GET_PASSKEY
                                data = Uri.parse("asterwarden://credman/passkey/${item.id}/${cred.credentialId}/${nextRequestCode()}")
                                putExtra(AsterCredentialProviderActivity.EXTRA_ITEM_ID, item.id)
                                putExtra(AsterCredentialProviderActivity.EXTRA_CREDENTIAL_ID, cred.credentialId)
                            }
                            val pi = PendingIntent.getActivity(
                                context,
                                nextRequestCode(),
                                getIntent,
                                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                            )
                            builder.addCredentialEntry(
                                PublicKeyCredentialEntry.Builder(
                                    context = context,
                                    username = entryUsername,
                                    pendingIntent = pi,
                                    beginGetPublicKeyCredentialOption = option,
                                )
                                    .setDisplayName(displayName)
                                    .build(),
                            )
                        }
                    }
                }
            }

            return builder.build()
        }
    }
}
