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
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.asterwarden.android.core.AppI18n
import dev.asterwarden.android.core.AssetLinksVerifier
import dev.asterwarden.android.core.BrowserAllowlist
import dev.asterwarden.android.core.DecryptedFido2Credential
import dev.asterwarden.android.core.I18nCatalog
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OriginMatchEntry
import dev.asterwarden.android.core.OriginMatchResponse
import dev.asterwarden.android.core.PasskeyCrypto
import dev.asterwarden.android.core.VaultItem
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
 * Security invariants (AW-138-C03):
 * - Cross-option isolation: `BeginGetPublicKeyCredentialOption.rpId` NEVER leaks into `BeginGetPasswordOption`.
 * - Privileged browsers are verified via `CallingAppInfo.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSER_ALLOWLIST_JSON)`.
 * - Native apps require valid `signingInfo` + Digital Asset Links verification (`AssetLinksVerifier`).
 * - Blank/missing/public-suffix/IP-literal `rpId` values are rejected (never enumerate all passkeys).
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
                if (snapshot.readOnly || (snapshot.encryptionVersion == 2 && !snapshot.v2Write)) {
                    callback.onError(
                        CreateCredentialUnsupportedException(
                            i18n.l("当前加密库为只读模式，无法保存新凭据", "Vault is read-only; cannot save new credentials"),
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

        internal data class CallerContext(
            val packageName: String?,
            val privilegedHttpsOrigin: String?,
            val certSha256List: List<String>,
        )

        internal sealed interface BeginGetOptionInput {
            data class Password(val allowedUserIds: Set<String>) : BeginGetOptionInput
            data class PublicKey(val requestJson: String) : BeginGetOptionInput
        }

        internal data class PlannedBeginGetResults(
            val passwordEntries: List<Pair<BeginGetOptionInput.Password, List<OriginMatchEntry>>>,
            val passkeyEntries: List<Pair<BeginGetOptionInput.PublicKey, List<Pair<VaultItem, DecryptedFido2Credential>>>>,
        )

        internal fun extractCallerContext(callingAppInfo: CallingAppInfo?): CallerContext {
            if (callingAppInfo == null) {
                return CallerContext(
                    packageName = null,
                    privilegedHttpsOrigin = null,
                    certSha256List = emptyList(),
                )
            }
            val rawBrowserOrigin = runCatching {
                callingAppInfo.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSER_ALLOWLIST_JSON)
            }.getOrNull()
            val verifiedHttpsOrigin = rawBrowserOrigin?.takeIf {
                PasskeyCrypto.extractHttpsOriginHost(it) != null
            }
            val certs = BrowserAllowlist.extractSigningCertSha256(callingAppInfo.signingInfo)
            return CallerContext(
                packageName = callingAppInfo.packageName,
                privilegedHttpsOrigin = verifiedHttpsOrigin,
                certSha256List = certs,
            )
        }

        /**
         * Resolves the `(webOrigin, androidPackage)` query for [BeginGetPasswordOption] strictly from
         * [caller], completely isolated from any sibling [BeginGetPublicKeyCredentialOption].
         */
        internal fun resolveBeginGetPasswordMatchQuery(caller: CallerContext): Pair<String?, String?> {
            val browserOrigin = caller.privilegedHttpsOrigin
                ?.takeIf { PasskeyCrypto.extractHttpsOriginHost(it) != null }
            if (browserOrigin != null) {
                return browserOrigin to null
            }
            val pkg = caller.packageName?.trim()?.takeIf { it.isNotEmpty() }
            return if (pkg != null) null to pkg else null to null
        }

        internal suspend fun isCallerAuthorizedForRpId(
            caller: CallerContext,
            rpId: String,
            assetLinksVerifier: AssetLinksVerifier = AssetLinksVerifier.default,
        ): Boolean {
            val cleanRpId = rpId.trim()
            if (cleanRpId.isEmpty() || !PasskeyCrypto.isValidRpIdForHost(cleanRpId, cleanRpId)) {
                return false
            }
            val browserOrigin = caller.privilegedHttpsOrigin
            if (browserOrigin != null) {
                val originHost = PasskeyCrypto.extractHttpsOriginHost(browserOrigin) ?: return false
                return PasskeyCrypto.isValidRpIdForHost(cleanRpId, originHost)
            }
            val pkg = caller.packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
            if (caller.certSha256List.isEmpty()) return false
            return assetLinksVerifier.verify(cleanRpId, pkg, caller.certSha256List)
        }

        internal suspend fun filterPasskeysForOption(
            caller: CallerContext,
            requestJson: String,
            items: List<VaultItem>,
            assetLinksVerifier: AssetLinksVerifier = AssetLinksVerifier.default,
        ): List<Pair<VaultItem, DecryptedFido2Credential>> {
            val rpId = PasskeyCrypto.extractRequestRpId(requestJson)?.trim()
                ?.takeIf { it.isNotEmpty() } ?: return emptyList()
            if (!isCallerAuthorizedForRpId(caller, rpId, assetLinksVerifier)) {
                return emptyList()
            }
            val allowIds = PasskeyCrypto.extractAllowCredentialIds(requestJson)
            return items
                .asSequence()
                .filter { !it.reprompt && it.archivedDate.isNullOrBlank() && it.deletedDate.isNullOrBlank() }
                .flatMap { item ->
                    item.login?.fido2Credentials.orEmpty().asSequence().map { cred -> item to cred }
                }
                .filter { (_, cred) ->
                    cred.keyValue.isNotBlank() &&
                        cred.rpId.equals(rpId, ignoreCase = true) &&
                        (allowIds.isEmpty() || PasskeyCrypto.normalizedCredentialId(cred.credentialId) in allowIds)
                }
                .take(10)
                .toList()
        }

        internal suspend fun planUnlockedBeginGetEntries(
            caller: CallerContext,
            options: List<BeginGetOptionInput>,
            items: List<VaultItem>,
            matchForOrigin: suspend (String?, String?) -> OriginMatchResponse?,
            assetLinksVerifier: AssetLinksVerifier = AssetLinksVerifier.default,
        ): PlannedBeginGetResults {
            val passwordResults = ArrayList<Pair<BeginGetOptionInput.Password, List<OriginMatchEntry>>>()
            val passkeyResults = ArrayList<Pair<BeginGetOptionInput.PublicKey, List<Pair<VaultItem, DecryptedFido2Credential>>>>()

            for (option in options) {
                when (option) {
                    is BeginGetOptionInput.Password -> {
                        val (webOrigin, androidPkg) = resolveBeginGetPasswordMatchQuery(caller)
                        val matchRes = if (webOrigin != null || androidPkg != null) {
                            runCatching { matchForOrigin(webOrigin, androidPkg) }.getOrNull()
                        } else {
                            null
                        }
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
                        passwordResults.add(option to matchedEntries)
                    }

                    is BeginGetOptionInput.PublicKey -> {
                        val passkeyPairs = filterPasskeysForOption(
                            caller = caller,
                            requestJson = option.requestJson,
                            items = items,
                            assetLinksVerifier = assetLinksVerifier,
                        )
                        passkeyResults.add(option to passkeyPairs)
                    }
                }
            }

            return PlannedBeginGetResults(passwordResults, passkeyResults)
        }

        internal suspend fun buildUnlockedBeginGetResponse(
            context: Context,
            request: BeginGetCredentialRequest,
            snapshot: VaultSnapshot,
            i18n: AppI18n,
            assetLinksVerifier: AssetLinksVerifier = AssetLinksVerifier.default,
        ): BeginGetCredentialResponse {
            val builder = BeginGetCredentialResponse.Builder()
            val caller = extractCallerContext(request.callingAppInfo)

            for (option in request.beginGetCredentialOptions) {
                when (option) {
                    is BeginGetPasswordOption -> {
                        val (webOrigin, androidPkg) = resolveBeginGetPasswordMatchQuery(caller)
                        val matchRes = if (webOrigin != null || androidPkg != null) {
                            runCatching { NativeBridge.matchForOrigin(webOrigin, androidPkg) }.getOrNull()
                        } else {
                            null
                        }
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
                        val passkeyPairs = filterPasskeysForOption(
                            caller = caller,
                            requestJson = option.requestJson,
                            items = snapshot.items,
                            assetLinksVerifier = assetLinksVerifier,
                        )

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
