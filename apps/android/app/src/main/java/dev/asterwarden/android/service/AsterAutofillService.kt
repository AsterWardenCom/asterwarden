package dev.asterwarden.android.service

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.net.Uri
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
import dev.asterwarden.android.core.BrowserAllowlist
import dev.asterwarden.android.core.DecryptedLogin
import dev.asterwarden.android.core.DecryptedUri
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OriginMatchEntry
import dev.asterwarden.android.core.PublicSuffixMatcher
import dev.asterwarden.android.core.VaultItem
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.URI
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/**
 * Aster Warden System AutofillService:
 * - Detects login fields (username, password, OTP) across browsers and native Android apps.
 * - Verifies trusted browsers via APK signing certificate allowlist before reading `webDomain`/`webScheme` (AW-138-C02).
 * - Masks `InputType` with `TYPE_MASK_CLASS` / `TYPE_MASK_VARIATION` & respects `htmlInfo` `type` (AW-138-H01).
 * - Matches credentials via native Rust `match_for_origin(origin, androidPackage)` with HTTP downgrade protection.
 * - Supports one-tap unlock via AsterAutofillAuthActivity when locked.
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
                val matchRes = NativeBridge.matchForOrigin(parsed.webOrigin, parsed.packageName)

                val responseBuilder = FillResponse.Builder()

                if (matchRes.status != "unlocked") {
                    // Vault is locked -> present Unlock prompt
                    val reqCode = nextRequestCode()
                    val authIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                        data = Uri.parse("asterwarden://autofill/unlock/$reqCode")
                        putExtra(AsterAutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webOrigin)
                        putExtra(AsterAutofillAuthActivity.EXTRA_PACKAGE, parsed.packageName)
                        putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                        putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                        putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                    }
                    val sender = PendingIntent.getActivity(
                        applicationContext,
                        reqCode,
                        authIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    ).intentSender

                    val presentation = buildPresentation(
                        title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                        subtitle = parsed.webOrigin ?: parsed.packageName ?: "Aster Warden",
                    )

                    val ids = listOfNotNull(parsed.usernameId, parsed.passwordId, parsed.otpId).toTypedArray()
                    @Suppress("DEPRECATION")
                    responseBuilder.setAuthentication(ids, sender, presentation)
                    callback.onSuccess(responseBuilder.build())
                    return@launch
                }

                // Filter out HTTPS-only credentials when the active browser page is plaintext HTTP
                val filteredMatches = filterMatchesForScheme(
                    matches = matchRes.matches,
                    webScheme = parsed.webScheme,
                    webDomain = parsed.webDomain,
                    packageName = parsed.packageName,
                )

                // Vault is unlocked -> add matched Datasets
                for ((idx, entry) in filteredMatches.take(8).withIndex()) {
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
                                if (login.totp.isNotBlank()) append(" · 2FA")
                                if (login.hasPasskey) append(" · Passkey")
                            }
                        },
                    )

                    if (shouldDeferDatasetToAuthActivity(item, parsed.otpId != null, prefs.autoCopyOtpOnFill)) {
                        val reqCode = nextRequestCode()
                        val directIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                            data = Uri.parse("asterwarden://autofill/direct/${item.id}/$reqCode")
                            putExtra(AsterAutofillAuthActivity.EXTRA_DIRECT_ITEM_ID, item.id)
                            putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                            putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                            putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                        }
                        val sender = PendingIntent.getActivity(
                            applicationContext,
                            reqCode,
                            directIntent,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                        ).intentSender
                        @Suppress("DEPRECATION")
                        val deferredDs = Dataset.Builder()
                            .setValue(anchorId, null, presentation)
                            .setAuthentication(sender)
                            .build()
                        responseBuilder.addDataset(deferredDs)
                        continue
                    }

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
                    }

                    if (hasField) {
                        responseBuilder.addDataset(dsBuilder.build())
                    }
                }

                // Always add "Search in Aster Warden" fallback entry
                val pickerReqCode = nextRequestCode()
                val pickerIntent = Intent(applicationContext, AsterAutofillAuthActivity::class.java).apply {
                    data = Uri.parse("asterwarden://autofill/picker/$pickerReqCode")
                    putExtra(AsterAutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webOrigin)
                    putExtra(AsterAutofillAuthActivity.EXTRA_PACKAGE, parsed.packageName)
                    putExtra(AsterAutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
                    putExtra(AsterAutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
                    putExtra(AsterAutofillAuthActivity.EXTRA_OTP_ID, parsed.otpId)
                }
                val pickerSender = PendingIntent.getActivity(
                    applicationContext,
                    pickerReqCode,
                    pickerIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                ).intentSender
                val pickerPresentation = buildPresentation(
                    title = i18n.l("在 Aster Warden 中搜索...", "Search Aster Warden..."),
                    subtitle = parsed.webOrigin ?: parsed.packageName ?: "",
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
                val uri = buildSaveUri(parsed)
                val title = buildSaveTitle(parsed)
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
        val trustedBrowser: Boolean,
        val webDomainConflict: Boolean,
        val webDomain: String?,
        val webScheme: String?,
        val webOrigin: String?,
        val packageName: String?,
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val otpId: AutofillId?,
        val usernameValue: String?,
        val passwordValue: String?,
    )

    private fun parseStructure(structure: AssistStructure): ParsedAutofillFields {
        val pkgName = structure.activityComponent?.packageName
        val trustedBrowser = BrowserAllowlist.isTrustedBrowser(packageManager, pkgName)
        val observedWebNodes = ArrayList<Pair<String?, String?>>()
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var otpId: AutofillId? = null
        var usernameVal: String? = null
        var passwordVal: String? = null

        fun visit(node: AssistStructure.ViewNode) {
            // Only read ViewNode.webDomain / ViewNode.webScheme from verified trusted browsers!
            if (trustedBrowser) {
                val nodeDomain = node.webDomain
                if (!nodeDomain.isNullOrBlank()) {
                    observedWebNodes.add(nodeDomain to node.webScheme)
                }
            }
            val afId = node.autofillId
            if (afId != null) {
                val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) }.orEmpty()
                val htmlAttrs = node.htmlInfo?.attributes
                val htmlTypeAttr = htmlAttrs
                    ?.firstOrNull { it.first.equals("type", ignoreCase = true) }
                    ?.second
                val hintText = listOfNotNull(
                    node.hint,
                    node.idEntry,
                    node.contentDescription?.toString(),
                    htmlAttrs?.joinToString(" ") { "${it.first}=${it.second}" },
                ).joinToString(" ").lowercase(Locale.ROOT)

                when (classifyFieldKind(hints, hintText, node.inputType, htmlTypeAttr)) {
                    AutofillFieldKind.OTP -> if (otpId == null) {
                        otpId = afId
                    }
                    AutofillFieldKind.PASSWORD -> if (passwordId == null) {
                        passwordId = afId
                        passwordVal = node.autofillValue?.textValue?.toString()
                    }
                    AutofillFieldKind.USERNAME -> if (usernameId == null) {
                        usernameId = afId
                        usernameVal = node.autofillValue?.textValue?.toString()
                    }
                    AutofillFieldKind.NONE -> {}
                }
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i).rootViewNode)
        }

        val webRes = resolveAutofillWebOrigin(trustedBrowser, observedWebNodes)
        return ParsedAutofillFields(
            trustedBrowser = trustedBrowser,
            webDomainConflict = webRes.webDomainConflict,
            webDomain = webRes.webDomain,
            webScheme = webRes.webScheme,
            webOrigin = webRes.webOrigin,
            packageName = pkgName,
            usernameId = usernameId,
            passwordId = passwordId,
            otpId = otpId,
            usernameValue = usernameVal,
            passwordValue = passwordVal,
        )
    }

    companion object {
        private val requestCodeSeq = AtomicInteger(2100)

        internal fun nextRequestCode(): Int {
            val next = requestCodeSeq.incrementAndGet()
            return if (next > 100_000) {
                requestCodeSeq.set(2100)
                2100
            } else {
                next
            }
        }

        internal fun shouldDeferDatasetToAuthActivity(
            item: VaultItem,
            otpFieldPresent: Boolean,
            autoCopyOtpOnFill: Boolean,
        ): Boolean {
            if (item.reprompt) return true
            val login = item.login ?: return false
            return !otpFieldPresent && login.totp.isNotBlank() && autoCopyOtpOnFill
        }

        internal fun hasFillableAutofillField(
            login: DecryptedLogin?,
            hasUsernameId: Boolean,
            hasPasswordId: Boolean,
            hasOtpId: Boolean,
            totpCode: String?,
        ): Boolean {
            if (login == null) return false
            return (hasUsernameId && login.username.isNotBlank()) ||
                (hasPasswordId && login.password.isNotBlank()) ||
                (hasOtpId && !totpCode.isNullOrBlank())
        }

        internal enum class AutofillFieldKind {
            NONE,
            OTP,
            PASSWORD,
            USERNAME,
        }

        internal data class WebOriginResolution(
            val trustedBrowser: Boolean,
            val webDomain: String?,
            val webScheme: String?,
            val webDomainConflict: Boolean,
        ) {
            val webOrigin: String?
                get() = if (
                    trustedBrowser &&
                    !webDomainConflict &&
                    !webDomain.isNullOrBlank() &&
                    (webScheme == "http" || webScheme == "https")
                ) {
                    "$webScheme://$webDomain"
                } else {
                    null
                }
        }

        internal fun isPasswordInputType(inputType: Int): Boolean {
            val inputClass = inputType and InputType.TYPE_MASK_CLASS
            val variation = inputType and InputType.TYPE_MASK_VARIATION
            return when (inputClass) {
                InputType.TYPE_CLASS_TEXT ->
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                InputType.TYPE_CLASS_NUMBER ->
                    variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                else -> false
            }
        }

        internal fun classifyFieldKind(
            autofillHints: List<String>,
            hintText: String,
            inputType: Int,
            htmlTypeAttr: String?,
        ): AutofillFieldKind {
            val hints = autofillHints.map { it.lowercase(Locale.ROOT) }
            val lowerHint = hintText.lowercase(Locale.ROOT)
            val htmlType = htmlTypeAttr?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }

            val isOtp = hints.any { it.contains("otp") || it.contains("sms") || it.contains("2fa") } ||
                lowerHint.contains("one-time-code") ||
                lowerHint.contains("totp") ||
                lowerHint.contains("验证码") ||
                lowerHint.contains("authenticator")
            if (isOtp) return AutofillFieldKind.OTP

            val isHtmlPassword = htmlType == "password"
            val isHtmlNonPassword = htmlType in setOf("email", "text", "search", "tel", "url")
            val isPasswordInput = isPasswordInputType(inputType)

            val isPass = when {
                isHtmlPassword -> true
                isHtmlNonPassword -> false
                else -> hints.any {
                    it.contains(View.AUTOFILL_HINT_PASSWORD.lowercase(Locale.ROOT)) ||
                        it.contains("password")
                } ||
                    isPasswordInput ||
                    lowerHint.contains("password") ||
                    lowerHint.contains("密码")
            }
            if (isPass) return AutofillFieldKind.PASSWORD

            val isUser = htmlType == "email" ||
                hints.any {
                    it.contains(View.AUTOFILL_HINT_USERNAME.lowercase(Locale.ROOT)) ||
                        it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase(Locale.ROOT)) ||
                        it.contains("email") ||
                        it.contains("user")
                } ||
                lowerHint.contains("email") ||
                lowerHint.contains("username") ||
                lowerHint.contains("账号") ||
                lowerHint.contains("邮箱")
            if (isUser) return AutofillFieldKind.USERNAME

            return AutofillFieldKind.NONE
        }

        internal fun resolveAutofillWebOrigin(
            trustedBrowser: Boolean,
            observedNodes: List<Pair<String?, String?>>,
        ): WebOriginResolution {
            if (!trustedBrowser) {
                return WebOriginResolution(
                    trustedBrowser = false,
                    webDomain = null,
                    webScheme = null,
                    webDomainConflict = false,
                )
            }

            var resolvedDomain: String? = null
            var resolvedScheme: String? = null

            for ((rawDomain, rawScheme) in observedNodes) {
                val domain = rawDomain?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)
                    ?.takeIf { it.isNotEmpty() } ?: continue

                if (domain.any { it.isWhitespace() || it == '@' || it == '/' || it == ':' || it == '?' || it == '#' || it == '\\' }) {
                    return WebOriginResolution(
                        trustedBrowser = true,
                        webDomain = null,
                        webScheme = null,
                        webDomainConflict = true,
                    )
                }

                val scheme = when {
                    rawScheme == null -> "https"
                    else -> {
                        val s = rawScheme.trim().lowercase(Locale.ROOT)
                        if (s == "http" || s == "https") s else {
                            return WebOriginResolution(
                                trustedBrowser = true,
                                webDomain = null,
                                webScheme = null,
                                webDomainConflict = true,
                            )
                        }
                    }
                }

                if (resolvedDomain == null) {
                    resolvedDomain = domain
                    resolvedScheme = scheme
                } else if (resolvedDomain != domain || resolvedScheme != scheme) {
                    return WebOriginResolution(
                        trustedBrowser = true,
                        webDomain = null,
                        webScheme = null,
                        webDomainConflict = true,
                    )
                }
            }

            return WebOriginResolution(
                trustedBrowser = true,
                webDomain = resolvedDomain,
                webScheme = resolvedScheme,
                webDomainConflict = false,
            )
        }

        internal fun filterMatchesForScheme(
            matches: List<OriginMatchEntry>,
            webScheme: String?,
            webDomain: String?,
            packageName: String?,
        ): List<OriginMatchEntry> {
            if (!webScheme.equals("http", ignoreCase = true)) {
                return matches
            }
            val expectedPkgUri = packageName?.trim()?.takeIf { it.isNotEmpty() }
                ?.let { "androidapp://${it.lowercase(Locale.ROOT)}" }
            val targetHost = webDomain?.trim()?.let(PublicSuffixMatcher::normalizeHost)
                ?.takeIf { it.isNotEmpty() }
            val targetRegDomain = targetHost?.let(PublicSuffixMatcher::registrableDomain)

            return matches.filter { entry ->
                val login = entry.item.login ?: return@filter false
                val candidates = if (login.uriItems.isNotEmpty()) {
                    login.uriItems
                } else {
                    login.uris.map { DecryptedUri(uri = it) }
                }
                candidates.any { candidate ->
                    if (candidate.matchType == 5) return@any false
                    val raw = candidate.uri.trim()
                    if (raw.isEmpty()) return@any false
                    val lower = raw.lowercase(Locale.ROOT)
                    if (expectedPkgUri != null && lower == expectedPkgUri) {
                        return@any true
                    }
                    if (lower.startsWith("androidapp://")) {
                        return@any false
                    }
                    // Reject URIs that explicitly specify https:// when the current page is plaintext http://
                    if (lower.startsWith("https://")) {
                        return@any false
                    }
                    if (candidate.matchType == 4) {
                        // Regex match without explicit https:// scheme
                        return@any true
                    }
                    if (targetHost == null) {
                        return@any false
                    }
                    val withScheme = if ("://" in raw) raw else "http://$raw"
                    val parsedUri = runCatching { URI(withScheme) }.getOrNull() ?: return@any false
                    if (!parsedUri.scheme.equals("http", ignoreCase = true)) {
                        return@any false
                    }
                    val storedHost = parsedUri.host?.let(PublicSuffixMatcher::normalizeHost)
                        ?.takeIf { it.isNotEmpty() } ?: return@any false
                    if (storedHost == targetHost) {
                        return@any true
                    }
                    val storedReg = PublicSuffixMatcher.registrableDomain(storedHost)
                    targetRegDomain != null && storedReg == targetRegDomain
                }
            }
        }

        internal fun buildSaveUri(parsed: ParsedAutofillFields): String = when {
            parsed.trustedBrowser &&
                !parsed.webDomainConflict &&
                !parsed.webDomain.isNullOrBlank() &&
                (parsed.webScheme == "http" || parsed.webScheme == "https") ->
                "${parsed.webScheme}://${parsed.webDomain}"
            !parsed.packageName.isNullOrBlank() ->
                "androidapp://${parsed.packageName}"
            else -> ""
        }

        internal fun buildSaveTitle(parsed: ParsedAutofillFields): String = when {
            parsed.trustedBrowser &&
                !parsed.webDomainConflict &&
                !parsed.webDomain.isNullOrBlank() ->
                parsed.webDomain
            !parsed.packageName.isNullOrBlank() ->
                parsed.packageName
            else -> "Saved Login"
        }
    }
}
