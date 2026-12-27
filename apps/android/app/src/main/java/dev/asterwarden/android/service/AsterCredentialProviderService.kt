package dev.asterwarden.android.service

import android.app.PendingIntent
import android.content.Intent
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
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import dev.asterwarden.android.MainActivity
import dev.asterwarden.android.core.AppI18n
import dev.asterwarden.android.core.NativeBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android 14+ (API 34+) System Credential Manager & Passkey Provider Service.
 *
 * Registers Aster Warden alongside Google Password Manager in:
 * Settings -> Passwords, passkeys & accounts.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class AsterCredentialProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        NativeBridge.ensureInitialized(applicationContext)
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
                val prefs = NativeBridge.loadPrefs()
                val i18n = AppI18n(prefs.language)
                val pkg = request.callingAppInfo?.packageName
                val matchRes = NativeBridge.matchForOrigin(null, pkg)

                val builder = BeginGetCredentialResponse.Builder()

                if (matchRes.status != "unlocked") {
                    val unlockIntent = Intent(applicationContext, MainActivity::class.java)
                    val pi = PendingIntent.getActivity(
                        applicationContext,
                        4001,
                        unlockIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    )
                    builder.addAuthenticationAction(
                        AuthenticationAction(
                            title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                            pendingIntent = pi,
                        ),
                    )
                    callback.onResult(builder.build())
                    return@launch
                }

                for (option in request.beginGetCredentialOptions) {
                    when (option) {
                        is BeginGetPasswordOption -> {
                            for ((idx, entry) in matchRes.matches.take(5).withIndex()) {
                                val login = entry.item.login ?: continue
                                if (login.username.isBlank()) continue
                                val pi = PendingIntent.getActivity(
                                    applicationContext,
                                    4100 + idx,
                                    Intent(applicationContext, MainActivity::class.java),
                                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                                )
                                builder.addCredentialEntry(
                                    PasswordCredentialEntry.Builder(
                                        context = applicationContext,
                                        username = login.username,
                                        pendingIntent = pi,
                                        beginGetPasswordOption = option,
                                    )
                                        .setDisplayName(entry.item.name)
                                        .build(),
                                )
                            }
                        }
                        is BeginGetPublicKeyCredentialOption -> {
                            // Surface Passkey-capable logins for this origin/app
                            val passkeyMatches = matchRes.matches.filter { it.item.login?.hasPasskey == true }
                            if (passkeyMatches.isNotEmpty()) {
                                val pi = PendingIntent.getActivity(
                                    applicationContext,
                                    4200,
                                    Intent(applicationContext, MainActivity::class.java),
                                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                                )
                                builder.addAuthenticationAction(
                                    AuthenticationAction(
                                        title = i18n.l(
                                            "使用 Aster Warden 通行密钥 (${passkeyMatches.size})",
                                            "Use Aster Warden Passkey (${passkeyMatches.size})",
                                        ),
                                        pendingIntent = pi,
                                    ),
                                )
                            }
                        }
                    }
                }

                callback.onResult(builder.build())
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
        callback.onError(CreateCredentialUnsupportedException("Use Aster Warden app to save credentials"))
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }
}
