package dev.asterwarden.android.service

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import dev.asterwarden.android.R
import dev.asterwarden.android.core.AppI18n
import dev.asterwarden.android.core.DecryptedLogin
import dev.asterwarden.android.core.DecryptedUri
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OtpClipboardNotifier
import dev.asterwarden.android.core.VaultItem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Aster Warden System AutofillService:
 * - Detects login fields (username, password, OTP) across browsers and native Android apps.
 * - Matches credentials via native Rust `match_for_origin(webDomain, androidPackage)`.
 * - Supports one-tap unlock via AsterAutofillAuthActivity when locked.
 * - Automatically copies live TOTP & shows a high-priority OTP notification when a TOTP-enabled login is filled!
 */
class AsterAutofillService : AutofillService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        NativeBridge.ensureInitialized(applicationContext)
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = parseStructure(structure)
        val anchorId = parsed.usernameId ?: parsed.passwordId ?: parsed.otpId
        if (anchorId == null) {
            callback.onSuccess(null)
            return
        }

        scope.launch {
            try {
                runCatching { NativeBridge.enforceAutoLock() }
                val prefs = NativeBridge.loadPrefs()
                val i18n = AppI18n(prefs.language)
                val matchRes = NativeBridge.matchForOrigin(parsed.webDomain, parsed.packageName)

                val responseBuilder = FillResponse.Builder()

                if (matchRes.status != "unlocked") {
                    // Vault is locked -> present Unlock prompt
                    val authIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                        putExtra(AsterAutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
                        putExtra(AsterAutofillAuthActivity.EXTRA_PACKAGE, parsed.packageName)
                        putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                        putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                        putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                    }
                    val sender = PendingIntent.getActivity(
                        applicationContext,
                        2001,
                        authIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    ).intentSender

                    val presentation = buildPresentation(
                        title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                        subtitle = parsed.webDomain ?: parsed.packageName ?: "Aster Warden",
                    )

                    val ids = listOfNotNull(parsed.usernameId, parsed.passwordId, parsed.otpId).toTypedArray()
                    @Suppress("DEPRECATION")
                    responseBuilder.setAuthentication(ids, sender, presentation)
                    callback.onSuccess(responseBuilder.build())
                    return@launch
                }

                // Vault is unlocked -> add matched Datasets
                var addedCount = 0
                for ((idx, entry) in matchRes.matches.take(8).withIndex()) {
                    val item = entry.item
                    val login = item.login ?: continue
                    val presentation = buildPresentation(
                        title = item.name,
                        subtitle = buildString {
                            append(login.username.ifBlank { i18n.l("无用户名", "No username") })
                            if (item.reprompt) {
                                append(" · ")
                                append(i18n.l("需验证主密码", "Master password required"))
                            } else {
                                if (!login.totp.isNullOrBlank()) append(" · 2FA")
                                if (login.hasPasskey) append(" · Passkey")
                            }
                        },
                    )

                    if (item.reprompt) {
                        val repromptIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                            putExtra(AsterAutofillAuthActivity.EXTRA_DIRECT_ITEM_ID, item.id)
                            putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                            putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                            putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                        }
                        val sender = PendingIntent.getActivity(
                            applicationContext,
                            3000 + idx,
                            repromptIntent,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                        ).intentSender
                        @Suppress("DEPRECATION")
                        val repromptDs = Dataset.Builder()
                            .setValue(anchorId, null, presentation)
                            .setAuthentication(sender)
                            .build()
                        responseBuilder.addDataset(repromptDs)
                        addedCount++
                        continue
                    }

                    // If item has TOTP and we are filling username/password (not directly an OTP field),
                    // route through a lightweight zero-UI confirmation intent OR fill directly & trigger OTP copy!
                    val dsBuilder = Dataset.Builder()
                    var hasField = false

                    if (parsed.otpId != null && !entry.totpCode.isNullOrBlank()) {
                        @Suppress("DEPRECATION")
                        dsBuilder.setValue(parsed.otpId, AutofillValue.forText(entry.totpCode), presentation)
                        hasField = true
                    } else {
                        if (parsed.usernameId != null && login.username.isNotBlank()) {
                            @Suppress("DEPRECATION")
                            dsBuilder.setValue(parsed.usernameId, AutofillValue.forText(login.username), presentation)
                            hasField = true
                        }
                        if (parsed.passwordId != null && login.password.isNotBlank()) {
                            @Suppress("DEPRECATION")
                            dsBuilder.setValue(parsed.passwordId, AutofillValue.forText(login.password), presentation)
                            hasField = true
                        }
                        // Route items with TOTP through instant transparent fill activity so OTP is copied & notified
                        // at the exact moment the user taps this dataset!
                        if (hasField && !login.totp.isNullOrBlank() && prefs.autoCopyOtpOnFill) {
                            val fillIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                                putExtra(AsterAutofillAuthActivity.EXTRA_DIRECT_ITEM_ID, item.id)
                                putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                                putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                                putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                            }
                            val sender = PendingIntent.getActivity(
                                applicationContext,
                                3000 + idx,
                                fillIntent,
                                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                            ).intentSender
                            dsBuilder.setAuthentication(sender)
                        }
                    }

                    if (hasField) {
                        responseBuilder.addDataset(dsBuilder.build())
                        addedCount++
                    }
                }

                // Always add "Search in Aster Warden" fallback entry
                val pickerIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                    putExtra(AsterAutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
                    putExtra(AsterAutofillAuthActivity.EXTRA_PACKAGE, parsed.packageName)
                    putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                    putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                    putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                }
                val pickerSender = PendingIntent.getActivity(
                    applicationContext,
                    2099,
                    pickerIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                ).intentSender
                val pickerPresentation = buildPresentation(
                    title = i18n.l("在 Aster Warden 中搜索...", "Search Aster Warden..."),
                    subtitle = parsed.webDomain ?: parsed.packageName ?: "",
                )
                @Suppress("DEPRECATION")
                val pickerDs = Dataset.Builder()
                    .setValue(anchorId, null, pickerPresentation)
                    .setAuthentication(pickerSender)
                    .build()
                responseBuilder.addDataset(pickerDs)

                // Register SaveInfo so Android prompts to save new logins!
                if (parsed.passwordId != null) {
                    val saveIds = listOfNotNull(parsed.usernameId, parsed.passwordId).toTypedArray()
                    val saveTypes = if (parsed.usernameId != null) {
                        SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                    } else {
                        SaveInfo.SAVE_DATA_TYPE_PASSWORD
                    }
                    responseBuilder.setSaveInfo(SaveInfo.Builder(saveTypes, saveIds).build())
                }

                callback.onSuccess(responseBuilder.build())
            } catch (_: Exception) {
                callback.onSuccess(null)
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val parsed = parseStructure(structure)
        val user = parsed.usernameValue.orEmpty()
        val pass = parsed.passwordValue.orEmpty()
        if (pass.isBlank()) {
            callback.onSuccess()
            return
        }

        scope.launch {
            try {
                val lockSnap = runCatching { NativeBridge.enforceAutoLock() }.getOrNull()
                if (lockSnap != null && lockSnap.status != "unlocked") {
                    return@launch
                }
                val uri = when {
                    !parsed.webDomain.isNullOrBlank() -> "https://${parsed.webDomain}"
                    !parsed.packageName.isNullOrBlank() -> "androidapp://${parsed.packageName}"
                    else -> ""
                }
                val title = parsed.webDomain ?: parsed.packageName ?: "Saved Login"
                val uris = if (uri.isNotBlank()) listOf(uri) else emptyList()
                val newItem = VaultItem(
                    cipherType = "Login",
                    name = title,
                    login = DecryptedLogin(
                        username = user,
                        password = pass,
                        uris = uris,
                        uriItems = uris.map { DecryptedUri(uri = it) },
                    ),
                )
                NativeBridge.saveItem(newItem)
            } catch (_: Exception) {
            } finally {
                callback.onSuccess()
            }
        }
    }

    private fun buildPresentation(title: String, subtitle: String): RemoteViews {
        return RemoteViews(packageName, R.layout.autofill_suggestion_item).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
        }
    }

    data class ParsedAutofillFields(
        val webDomain: String?,
        val packageName: String?,
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val otpId: AutofillId?,
        val usernameValue: String?,
        val passwordValue: String?,
    )

    private fun parseStructure(structure: AssistStructure): ParsedAutofillFields {
        var webDomain: String? = null
        val pkgName = structure.activityComponent?.packageName
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var otpId: AutofillId? = null
        var usernameVal: String? = null
        var passwordVal: String? = null

        fun visit(node: AssistStructure.ViewNode) {
            if (!node.webDomain.isNullOrBlank() && webDomain == null) {
                webDomain = node.webDomain
            }
            val afId = node.autofillId
            if (afId != null) {
                val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
                val hintText = listOfNotNull(
                    node.hint,
                    node.idEntry,
                    node.contentDescription?.toString(),
                    node.htmlInfo?.attributes?.joinToString(" ") { "${it.first}=${it.second}" },
                ).joinToString(" ").lowercase()

                val inputType = node.inputType
                val isPasswordInput =
                    (inputType and InputType.TYPE_TEXT_VARIATION_PASSWORD) == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        (inputType and InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        (inputType and InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD

                val isOtp = hints.any { it.contains("otp") || it.contains("sms") || it.contains("2fa") } ||
                    hintText.contains("one-time-code") || hintText.contains("totp") ||
                    hintText.contains("验证码") || hintText.contains("authenticator")

                val isPass = hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD.lowercase()) || it.contains("password") } ||
                    isPasswordInput || hintText.contains("password") || hintText.contains("密码")

                val isUser = hints.any {
                    it.contains(View.AUTOFILL_HINT_USERNAME.lowercase()) ||
                        it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase()) ||
                        it.contains("email") || it.contains("user")
                } || hintText.contains("email") || hintText.contains("username") ||
                    hintText.contains("账号") || hintText.contains("邮箱")

                when {
                    isOtp && otpId == null -> otpId = afId
                    isPass && passwordId == null -> {
                        passwordId = afId
                        passwordVal = node.autofillValue?.textValue?.toString()
                    }
                    isUser && usernameId == null -> {
                        usernameId = afId
                        usernameVal = node.autofillValue?.textValue?.toString()
                    }
                }
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i).rootViewNode)
        }

        return ParsedAutofillFields(
            webDomain = webDomain,
            packageName = pkgName,
            usernameId = usernameId,
            passwordId = passwordId,
            otpId = otpId,
            usernameValue = usernameVal,
            passwordValue = passwordVal,
        )
    }
}
