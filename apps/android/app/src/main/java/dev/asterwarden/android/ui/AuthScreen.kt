package dev.asterwarden.android.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import dev.asterwarden.android.WebAuthnCallbackResult
import dev.asterwarden.android.core.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URLEncoder

internal const val WEBAUTHN_CALLBACK_TTL_MS = 5 * 60 * 1000L

internal fun shouldAcceptWebAuthnCallback(
    waitingWebAuthn: Boolean,
    initiatedAtMs: Long?,
    nowMs: Long = System.currentTimeMillis(),
): Boolean {
    if (!waitingWebAuthn || initiatedAtMs == null) return false
    val elapsed = nowMs - initiatedAtMs
    return elapsed in 0L..WEBAUTHN_CALLBACK_TTL_MS
}

internal fun sanitizeWebAuthnCallbackError(i18n: AppI18n): String =
    i18n.l("Passkey 验证未完成，请重试", "Passkey verification failed, please retry")

@Composable
fun AuthScreen(
    activity: FragmentActivity,
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    webAuthnCallback: WebAuthnCallbackResult? = null,
    onConsumeWebAuthnCallback: () -> Unit = {},
    onSnapshotUpdated: (VaultSnapshot) -> Unit,
    onToast: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val isLocked = snapshot.status == "locked" && snapshot.account != null
    val bioEnrolled = remember(snapshot.status, snapshot.accountId) {
        BiometricKeystoreManager.isEnrolled(activity, snapshot.accountId)
    }

    val authPrefs = remember { activity.getSharedPreferences("aw_auth_prefs", Context.MODE_PRIVATE) }
    var authTab by remember { mutableStateOf("password") } // "password" | "device" | "apikey"
    var preset by remember {
        mutableStateOf(
            authPrefs.getString("server_preset", "us")?.takeIf { it == "us" || it == "eu" || it == "custom" } ?: "us",
        )
    }
    var customUrl by remember { mutableStateOf(authPrefs.getString("server_url", "") ?: "") }
    var serverMenuOpen by remember { mutableStateOf(false) }
    var showPasskeyHelp by remember { mutableStateOf(false) }
    LaunchedEffect(preset, customUrl) {
        authPrefs.edit()
            .putString("server_preset", preset)
            .apply { if (preset == "custom") putString("server_url", customUrl) }
            .apply()
    }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var apiClientId by remember { mutableStateOf("") }
    var apiClientSecret by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var unlockWithPin by remember { mutableStateOf(false) }
    var showPwd by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var showLogoutConfirm by remember { mutableStateOf(false) }
    LaunchedEffect(snapshot.status, snapshot.account?.email) {
        if (snapshot.status == "logged_out") snapshot.account?.let {
            preset = it.server.preset
            customUrl = it.server.baseUrl.orEmpty()
            email = it.email
            password = ""
            unlockWithPin = false
        }
    }

    // 2FA challenge state (supports Passkey/WebAuthn=7, TOTP=0, Email=1, New Device)
    var twoFaProviders by remember { mutableStateOf<List<Int>>(emptyList()) }
    var twoFaProviders2 by remember { mutableStateOf<JsonElement?>(null) }
    var selectedProvider by remember { mutableIntStateOf(7) }
    var remember2fa by remember { mutableStateOf(true) }
    var otpCode by remember { mutableStateOf("") }
    var newDeviceMessage by remember { mutableStateOf<String?>(null) }
    var waitingWebAuthn by remember { mutableStateOf(false) }
    var webAuthnInitiatedAtMs by remember { mutableStateOf<Long?>(null) }

    // Login with Device (Push approval from another client + seamless 2FA continuation + local 2FA trust status)
    var deviceReq by remember { mutableStateOf<AuthRequestState?>(null) }
    var pendingDevice2faReq by remember { mutableStateOf<AuthRequestState?>(null) }
    var hasRemembered2fa by remember { mutableStateOf(false) }

    fun currentServerConfig(): ServerConfig =
        if (preset == "custom") ServerConfig(preset = "custom", baseUrl = customUrl.trim())
        else ServerConfig(preset = preset)

    fun resolveWebVaultBase(server: ServerConfig): String = when (server.preset) {
        "eu" -> "https://vault.bitwarden.eu"
        "custom" -> {
            val raw = (server.baseUrl ?: "").trim().trimEnd('/')
            when {
                raw.isBlank() -> ""
                raw.startsWith("https://", ignoreCase = true) || raw.startsWith("http://", ignoreCase = true) -> raw
                else -> "https://$raw"
            }
        }
        else -> "https://vault.bitwarden.com"
    }

    fun dismissKeyboard() {
        focusManager.clearFocus()
        keyboardController?.hide()
    }

    fun triggerBiometricUnlock() {
        val accountId = snapshot.accountId?.trim().orEmpty()
        if (accountId.isEmpty()) {
            error = i18n.l("账号信息缺失，请使用主密码解锁", "Missing account ID. Please unlock with Master Password.")
            return
        }
        BiometricKeystoreManager.unlockWithPrompt(
            activity = activity,
            expectedAccountId = accountId,
            title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
            subtitle = snapshot.account?.email ?: "",
            cancelText = i18n.l("使用主密码", "Use Master Password"),
            onSuccess = { keyB64 ->
                scope.launch {
                    busy = true
                    error = null
                    val activeAccountId = snapshot.accountId?.trim().orEmpty()
                    if (activeAccountId.isEmpty()) {
                        error = i18n.l("账号信息缺失，请使用主密码解锁", "Missing account ID. Please unlock with Master Password.")
                    } else {
                        runCatching { NativeBridge.unlockWithKey(keyB64, activeAccountId) }
                            .onSuccess { onSnapshotUpdated(it) }
                            .onFailure { error = i18n.localizeError(it.message) }
                    }
                    busy = false
                }
            },
            onError = { msg -> error = msg },
        )
    }

    LaunchedEffect(isLocked, bioEnrolled, snapshot.accountId) {
        if (isLocked && bioEnrolled && !snapshot.accountId.isNullOrBlank()) {
            triggerBiometricUnlock()
        }
    }

    LaunchedEffect(authTab, preset, customUrl, email) {
        if (authTab == "device" && email.contains("@")) {
            hasRemembered2fa = NativeBridge.hasRemembered2fa(currentServerConfig(), email.trim())
        } else {
            hasRemembered2fa = false
        }
    }

    fun submitLogin(override2faProvider: Int? = null, override2faToken: String? = null) {
        val activeDeviceReq = pendingDevice2faReq
        if (busy) return
        if (activeDeviceReq == null && (email.isBlank() || password.isBlank())) {
            error = i18n.l("登录会话状态已重置，请重新输入主密码后再试", "Login session reset. Please re-enter master password.")
            return
        }
        dismissKeyboard()
        val server = currentServerConfig()
        val effProvider = override2faProvider ?: if (twoFaProviders.isNotEmpty()) selectedProvider else null
        val effToken = override2faToken ?: if (twoFaProviders.isNotEmpty()) otpCode.trim() else null

        scope.launch {
            busy = true
            error = null
            if (activeDeviceReq != null) {
                // Seamless 2FA completion for an already-approved Login-with-Device request (no Master Password needed!)
                runCatching {
                    NativeBridge.pollDeviceLogin(
                        server = server,
                        email = email.trim(),
                        request = activeDeviceReq,
                        twoFactorProvider = effProvider,
                        twoFactorToken = effToken,
                        remember2fa = remember2fa,
                    )
                }.onSuccess { res ->
                    when (res.status) {
                        "approved" -> {
                            pendingDevice2faReq = null
                            twoFaProviders = emptyList()
                            twoFaProviders2 = null
                            otpCode = ""
                            waitingWebAuthn = false
                            webAuthnInitiatedAtMs = null
                            res.snapshot?.let(onSnapshotUpdated)
                            onToast(
                                if (remember2fa) i18n.l("已登录并记住本机 2FA 信任", "Signed in & remembered this device")
                                else i18n.l("已通过其他设备批准登录", "Approved via another device"),
                            )
                        }
                        "two_factor_required" -> {
                            twoFaProviders = res.providers
                            twoFaProviders2 = res.providers2
                            waitingWebAuthn = false
                            webAuthnInitiatedAtMs = null
                            error = i18n.l("两步验证未通过，请重试", "Two-step verification failed, please retry")
                        }
                        else -> {
                            pendingDevice2faReq = null
                            twoFaProviders = emptyList()
                            twoFaProviders2 = null
                            waitingWebAuthn = false
                            webAuthnInitiatedAtMs = null
                            error = i18n.l("设备授权已失效，请重新发起推送", "Device approval expired, please request again")
                        }
                    }
                }.onFailure {
                    waitingWebAuthn = false
                    webAuthnInitiatedAtMs = null
                    error = i18n.localizeError(it.message)
                }
                busy = false
                return@launch
            }

            runCatching {
                NativeBridge.login(
                    server = server,
                    email = email.trim(),
                    password = password,
                    twoFactorProvider = effProvider,
                    twoFactorToken = effToken,
                    remember2fa = remember2fa,
                    newDeviceOtp = if (newDeviceMessage != null) otpCode.trim() else null,
                )
            }.onSuccess { res ->
                when (res.outcome) {
                    "authenticated" -> {
                        res.snapshot?.let(onSnapshotUpdated)
                        password = ""
                        otpCode = ""
                        twoFaProviders = emptyList()
                        twoFaProviders2 = null
                        newDeviceMessage = null
                        waitingWebAuthn = false
                        webAuthnInitiatedAtMs = null
                    }
                    "two_factor_required" -> {
                        twoFaProviders = res.providers
                        twoFaProviders2 = res.providers2
                        // Prefer Passkey/WebAuthn (7) when bound, otherwise Authenticator (0) or first available
                        selectedProvider = when {
                            res.providers.contains(7) -> 7
                            res.providers.contains(0) -> 0
                            else -> res.providers.firstOrNull() ?: 0
                        }
                        otpCode = ""
                        waitingWebAuthn = false
                        webAuthnInitiatedAtMs = null
                        if (!effToken.isNullOrBlank()) {
                            error = res.message?.takeIf { it.isNotBlank() }?.let { i18n.localizeError(it) }
                                ?: i18n.l("两步验证未通过或已过期，请重试", "Two-step verification failed or expired, please retry")
                        }
                    }
                    "new_device_required" -> {
                        newDeviceMessage = res.message ?: i18n.l(
                            "请输入邮箱收到的新设备验证码",
                            "Enter the new device verification code sent to your email",
                        )
                        otpCode = ""
                    }
                    else -> error = i18n.l("未知登录响应", "Unexpected login response")
                }
            }.onFailure {
                waitingWebAuthn = false
                webAuthnInitiatedAtMs = null
                error = i18n.localizeError(it.message)
            }
            busy = false
        }
    }

    // Receive WebAuthn / Passkey 2FA deep-link callback from Custom Tab / System Browser
    LaunchedEffect(webAuthnCallback?.id) {
        val cb = webAuthnCallback ?: return@LaunchedEffect
        val accepting = shouldAcceptWebAuthnCallback(waitingWebAuthn, webAuthnInitiatedAtMs)
        if (!accepting) {
            waitingWebAuthn = false
            webAuthnInitiatedAtMs = null
            onConsumeWebAuthnCallback()
            return@LaunchedEffect
        }
        waitingWebAuthn = false
        webAuthnInitiatedAtMs = null
        if (!cb.token.isNullOrBlank()) {
            onToast(i18n.l("已收到 Passkey 授权，正在完成登录...", "Passkey verified, completing sign-in..."))
            submitLogin(override2faProvider = 7, override2faToken = cb.token)
        } else if (!cb.error.isNullOrBlank()) {
            error = sanitizeWebAuthnCallbackError(i18n)
        }
        onConsumeWebAuthnCallback()
    }

    // Poll Login with Device approval every 2.5 seconds while waiting
    LaunchedEffect(deviceReq?.id) {
        val req = deviceReq ?: return@LaunchedEffect
        val server = currentServerConfig()
        val mail = email.trim()
        while (deviceReq?.id == req.id) {
            delay(2500)
            val result = runCatching { NativeBridge.pollDeviceLogin(server, mail, req) }
            result.onSuccess { res ->
                when (res.status) {
                    "approved" -> {
                        deviceReq = null
                        res.snapshot?.let(onSnapshotUpdated)
                        onToast(i18n.l("已通过其他设备批准登录", "Approved via another device"))
                    }
                    "denied" -> {
                        deviceReq = null
                        error = i18n.l("另一台设备拒绝了本次登录请求（或请求已过期）", "Login request was denied or expired")
                    }
                    "two_factor_required" -> {
                        // Seamless continuation: device approval succeeded! Transition straight to 2FA without Master Password!
                        deviceReq = null
                        pendingDevice2faReq = req
                        twoFaProviders = res.providers
                        twoFaProviders2 = res.providers2
                        selectedProvider = when {
                            res.providers.contains(7) -> 7
                            res.providers.contains(0) -> 0
                            else -> res.providers.firstOrNull() ?: 0
                        }
                        otpCode = ""
                        waitingWebAuthn = false
                        webAuthnInitiatedAtMs = null
                        onToast(i18n.l("另一台设备已批准，请完成本次两步验证（完成后自动记住本机）", "Device approved! Complete 2FA once to trust this device"))
                    }
                }
            }.onFailure { err ->
                // Stop polling immediately on server/2FA/rate-limit error so we never spin or spam 429!
                deviceReq = null
                error = i18n.localizeError(err.message)
            }
            if (deviceReq?.id != req.id) break
        }
    }

    fun launchWebAuthnConnector() {
        val p2Obj = twoFaProviders2 as? JsonObject
        val p7 = p2Obj?.get("7")
        val rawChallengeJson = when (p7) {
            is JsonPrimitive -> p7.content
            is JsonObject -> p7.toString()
            else -> null
        }
        if (rawChallengeJson.isNullOrBlank()) {
            error = i18n.l("服务器未返回 Passkey 挑战参数", "Server did not return WebAuthn challenge")
            return
        }

        val webBase = resolveWebVaultBase(currentServerConfig())
        if (webBase.isBlank()) {
            error = i18n.l("请先填写有效的 HTTPS 服务器地址", "Please enter a valid HTTPS server URL")
            return
        }

        // Use clean ASCII strings for connector button text to avoid Bitwarden's upstream UTF-8 atob bug
        val connectorPayload = buildJsonObject {
            put("data", rawChallengeJson)
            put("btnText", "Authenticate Passkey")
            put("btnReturnText", "Return to Aster Warden")
            put("headerText", "Passkey / Security Key Verification")
            put("mobile", true)
        }.toString()

        val b64 = Base64.encodeToString(connectorPayload.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val encoded = URLEncoder.encode(b64, "UTF-8")
        val connectorUrl = "$webBase/webauthn-mobile-connector.html?data=$encoded"

        waitingWebAuthn = true
        webAuthnInitiatedAtMs = System.currentTimeMillis()
        error = null
        (activity.application as? dev.asterwarden.android.AsterWardenApp)?.setTransientExternalFlowActive(true)
        val parsedUri = Uri.parse(connectorUrl)
        try {
            // Use Chrome Custom Tabs (runs inside Aster Warden's task so MIUI/HyperOS won't
            // intercept the return callback with a cross-app permission dialog that drops the URI!)
            val customTabs = CustomTabsIntent.Builder()
                .setShowTitle(true)
                .build()
            customTabs.launchUrl(activity, parsedUri)
        } catch (_: Exception) {
            try {
                val intent = Intent(Intent.ACTION_VIEW, parsedUri)
                activity.startActivity(intent)
            } catch (e: Exception) {
                (activity.application as? dev.asterwarden.android.AsterWardenApp)?.setTransientExternalFlowActive(false)
                waitingWebAuthn = false
                webAuthnInitiatedAtMs = null
                error = i18n.localizeError(e.message)
            }
        }
    }

    fun startDevicePushLogin() {
        if (busy || email.isBlank()) {
            error = i18n.l("请先输入您的 Bitwarden 邮箱", "Please enter your email first")
            return
        }
        dismissKeyboard()
        val server = currentServerConfig()
        scope.launch {
            busy = true
            error = null
            runCatching { NativeBridge.startDeviceLogin(server, email.trim()) }
                .onSuccess { req ->
                    deviceReq = req
                    onToast(i18n.l("已向其他设备发送登录推送通知", "Login request pushed to your other devices"))
                }
                .onFailure {
                    error = i18n.localizeError(it.message)
                }
            busy = false
        }
    }

    fun submitApiKeyLogin() {
        if (busy || apiClientId.isBlank() || apiClientSecret.isBlank() || password.isBlank()) return
        dismissKeyboard()
        val server = currentServerConfig()
        scope.launch {
            busy = true
            error = null
            runCatching {
                NativeBridge.loginApiKey(
                    server = server,
                    clientId = apiClientId.trim(),
                    clientSecret = apiClientSecret.trim(),
                    password = password,
                )
            }.onSuccess { snap ->
                password = ""
                apiClientSecret = ""
                onSnapshotUpdated(snap)
                onToast(i18n.l("API Key 登录成功，已自动注册本设备", "Signed in via API Key"))
            }.onFailure {
                error = i18n.localizeError(it.message)
            }
            busy = false
        }
    }

    fun submitUnlock() {
        if (busy) return
        dismissKeyboard()
        val attemptedPin = unlockWithPin && snapshot.pinEnabled
        scope.launch {
            busy = true
            error = null
            runCatching {
                if (attemptedPin) NativeBridge.unlockPin(pin)
                else NativeBridge.unlock(password)
            }.onSuccess {
                password = ""
                pin = ""
                onSnapshotUpdated(it)
            }.onFailure { err ->
                error = i18n.localizeError(err.message)
                if (attemptedPin) {
                    val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                    if (latest != null) {
                        onSnapshotUpdated(latest)
                        if (!latest.pinEnabled) {
                            unlockWithPin = false
                            pin = ""
                        }
                    }
                }
            }
            busy = false
        }
    }

    // Swipe-right / Back gesture returns from 2FA, Device-Push, or secondary auth views cleanly
    BackHandler(
        enabled = !isLocked && (
            twoFaProviders.isNotEmpty() || newDeviceMessage != null || deviceReq != null || authTab != "password"
        ),
    ) {
        if (twoFaProviders.isNotEmpty() || newDeviceMessage != null || deviceReq != null) {
            waitingWebAuthn = false
            webAuthnInitiatedAtMs = null
            deviceReq = null
            pendingDevice2faReq = null
            twoFaProviders = emptyList()
            twoFaProviders2 = null
            newDeviceMessage = null
            error = null
        } else {
            authTab = "password"
            error = null
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .pointerInput(Unit) {
                detectTapGestures(onTap = { dismissKeyboard() })
            }
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
            .padding(horizontal = 20.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.SpaceBetween,
    ) {
        // Top Brand Strip
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
            AsterLogo(size = 20.dp)
            Text(
                text = "Aster Warden",
                fontSize = 12.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // Scrollable Auth Content (auto-lifts cleanly above IME keyboard!)
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(vertical = 8.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            AsterLogo(size = 46.dp)
            Spacer(Modifier.height(10.dp))
            Text(
                text = when {
                    isLocked -> i18n.l("欢迎回来", "Welcome Back")
                    twoFaProviders.isNotEmpty() -> i18n.l("两步验证", "Two-Step Verification")
                    newDeviceMessage != null -> i18n.l("新设备验证", "New Device Verification")
                    else -> i18n.l("登录 Aster", "Sign in to Aster")
                },
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.height(4.dp))
            val subtitleText = if (isLocked) {
                val acc = snapshot.account!!
                val srv = acc.server.baseUrl ?: acc.server.preset.uppercase()
                "${acc.email} · $srv"
            } else {
                i18n.l("零知识加密 · Bitwarden / Vaultwarden", "Zero-Knowledge · Bitwarden / Vaultwarden")
            }
            Text(
                text = subtitleText,
                fontSize = 11.5.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(14.dp))

            if (isLocked) {
                if (snapshot.pinEnabled) {
                    CompactSegmentedRow(
                        options = listOf("pwd" to i18n.l("主密码", "Password"), "pin" to i18n.l("PIN 码", "PIN")),
                        selectedKey = if (unlockWithPin) "pin" else "pwd",
                        onSelect = { unlockWithPin = it == "pin" },
                    )
                    Spacer(Modifier.height(10.dp))
                }

                OutlinedTextField(
                    value = if (unlockWithPin && snapshot.pinEnabled) pin else password,
                    onValueChange = {
                        if (unlockWithPin && snapshot.pinEnabled) pin = it else password = it
                        error = null
                    },
                    placeholder = {
                        Text(
                            if (unlockWithPin && snapshot.pinEnabled) i18n.l("输入本地 PIN 码", "Enter local PIN")
                            else i18n.l("输入主密码", "Enter master password"),
                        )
                    },
                    leadingIcon = { Icon(Icons.Default.Key, null) },
                    trailingIcon = {
                        IconButton(onClick = { showPwd = !showPwd }) {
                            Icon(if (showPwd) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                        }
                    },
                    visualTransformation = if (showPwd) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(onDone = { submitUnlock() }),
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(12.dp))

                if (error != null) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    )
                }

                Button(
                    onClick = { submitUnlock() },
                    enabled = !busy && (if (unlockWithPin) pin.isNotBlank() else password.isNotBlank()),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color.White)
                    } else {
                        Icon(Icons.Default.LockOpen, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(i18n.l("解锁密码库", "Unlock Vault"), fontWeight = FontWeight.SemiBold)
                    }
                }

                // Biometric Quick Unlock placed below Master Password unlock
                if (bioEnrolled) {
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { triggerBiometricUnlock() },
                        enabled = !busy,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = AsterBlue.copy(alpha = 0.16f),
                            contentColor = AsterBlue,
                        ),
                        border = androidx.compose.foundation.BorderStroke(1.dp, AsterBlue.copy(alpha = 0.42f)),
                        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                    ) {
                        Icon(Icons.Default.Fingerprint, null, tint = AsterBlue)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            i18n.l("使用生物识别一键解锁", "Unlock with Biometrics"),
                            fontWeight = FontWeight.SemiBold,
                            color = AsterBlue,
                        )
                    }
                }
            } else if (twoFaProviders.isNotEmpty() || newDeviceMessage != null) {
                // 2FA Challenge Screen: Native Passkey/WebAuthn (7) OR TOTP/Email/New Device
                if (newDeviceMessage != null) {
                    Text(newDeviceMessage!!, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 12.dp))
                } else if (twoFaProviders.size > 2) {
                    var twoFaMenuOpen by remember { mutableStateOf(false) }
                    fun providerLabel(p: Int) = when (p) {
                        7 -> "Passkey"
                        0 -> "TOTP"
                        1 -> i18n.l("邮箱验证码", "Email")
                        3 -> "YubiKey"
                        else -> "2FA ($p)"
                    }
                    Box(modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)) {
                        OutlinedButton(
                            onClick = { twoFaMenuOpen = true },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                "${i18n.l("验证方式", "Method")}: ${providerLabel(selectedProvider)}",
                                modifier = Modifier.weight(1f),
                                textAlign = TextAlign.Start,
                            )
                            Icon(Icons.Default.ArrowDropDown, null)
                        }
                        DropdownMenu(
                            expanded = twoFaMenuOpen,
                            onDismissRequest = { twoFaMenuOpen = false },
                        ) {
                            twoFaProviders.forEach { p ->
                                DropdownMenuItem(
                                    text = { Text(providerLabel(p)) },
                                    trailingIcon = if (selectedProvider == p) {
                                        { Icon(Icons.Default.Check, null, tint = AsterBlue) }
                                    } else null,
                                    onClick = {
                                        selectedProvider = p
                                        error = null
                                        twoFaMenuOpen = false
                                    },
                                )
                            }
                        }
                    }
                } else if (twoFaProviders.size == 2) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(bottom = 12.dp),
                    ) {
                        twoFaProviders.forEach { p ->
                            val lbl = when (p) {
                                7 -> "Passkey"
                                0 -> "TOTP"
                                1 -> i18n.l("邮箱", "Email")
                                3 -> "YubiKey"
                                else -> "2FA ($p)"
                            }
                            FilterChip(
                                selected = selectedProvider == p,
                                onClick = { selectedProvider = p; error = null },
                                label = { Text(lbl) },
                            )
                        }
                    }
                }

                if (newDeviceMessage == null && selectedProvider == 7) {
                    // Passkey / WebAuthn 2FA Flow via Server's official webauthn-mobile-connector.html
                    ElevatedCard(
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Default.Fingerprint, null, tint = AsterBlue, modifier = Modifier.size(36.dp))
                            Text(
                                text = i18n.l("Passkey / 安全密钥验证", "Passkey / Security Key Verification"),
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp,
                            )
                            Text(
                                text = i18n.l(
                                    "将在浏览器打开验证页调用通行密钥，完成后点击返回即可解锁。",
                                    "Opens your browser to verify Passkey, then returns to unlock.",
                                ),
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )

                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Brush.horizontalGradient(listOf(AsterBlue, AsterIndigo))),
                            ) {
                                Button(
                                    onClick = { launchWebAuthnConnector() },
                                    enabled = !busy,
                                    colors = ButtonDefaults.buttonColors(containerColor = Color.Transparent),
                                    modifier = Modifier.fillMaxWidth().height(48.dp),
                                ) {
                                    if (waitingWebAuthn || busy) {
                                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color.White)
                                        Spacer(Modifier.width(8.dp))
                                        Text(
                                            i18n.l("等待浏览器完成 Passkey 验证...", "Waiting for Passkey..."),
                                            color = Color.White,
                                        )
                                    } else {
                                        Icon(Icons.Default.VpnKey, null, tint = Color.White, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(8.dp))
                                        Text(
                                            i18n.l("使用 Passkey / 安全密钥验证", "Authenticate with Passkey"),
                                            color = Color.White,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                    }
                                }
                            }

                            TextButton(
                                onClick = { showPasskeyHelp = !showPasskeyHelp },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            ) {
                                Text(
                                    if (showPasskeyHelp) i18n.l("收起帮助", "Hide help")
                                    else i18n.l("验证遇到问题？", "Having trouble?"),
                                    fontSize = 11.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (showPasskeyHelp) {
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = i18n.l(
                                            "跨机扫码需开启蓝牙与定位；若授权后未自动跳回，请点页面上的「Return to Aster Warden」。",
                                            "Cross-device QR requires Bluetooth & Location. If it does not redirect back, tap 'Return to Aster Warden'.",
                                        ),
                                        fontSize = 10.5.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(8.dp),
                                    )
                                }
                            }

                            if (waitingWebAuthn) {
                                TextButton(onClick = {
                                    waitingWebAuthn = false
                                    webAuthnInitiatedAtMs = null
                                }) {
                                    Text(i18n.l("取消等待 / 重新发起", "Cancel & Retry"), fontSize = 12.sp)
                                }
                            }
                        }
                    }

                    if (error != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(error!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                    ) {
                        Checkbox(checked = remember2fa, onCheckedChange = { remember2fa = it })
                        Text(
                            text = i18n.l("记住此设备（30 天内免两步验证）", "Remember this device (skip 2FA for 30 days)"),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }

                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            waitingWebAuthn = false
                            webAuthnInitiatedAtMs = null
                            pendingDevice2faReq = null
                            twoFaProviders = emptyList()
                            twoFaProviders2 = null
                            error = null
                        },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(i18n.l("返回登录页", "Back to Sign In")) }
                } else {
                    // TOTP / Email / New Device OTP input
                    OutlinedTextField(
                        value = otpCode,
                        onValueChange = { otpCode = it; error = null },
                        label = {
                            Text(
                                if (newDeviceMessage != null || selectedProvider == 1) {
                                    i18n.l("输入 6-8 位邮箱验证码", "Enter 6-8 digit email code")
                                } else {
                                    i18n.l("输入 6 位验证码", "Enter 6-digit code")
                                }
                            )
                        },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submitLogin() }),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (newDeviceMessage == null && selectedProvider == 1) {
                        TextButton(onClick = {
                            scope.launch {
                                runCatching { NativeBridge.sendEmail2fa(currentServerConfig(), email.trim(), password) }
                                    .onSuccess { onToast(i18n.l("已发送邮箱验证码", "Verification email sent")) }
                                    .onFailure { error = it.message }
                            }
                        }) {
                            Text(i18n.l("发送邮箱验证码", "Send Email Code"))
                        }
                    }
                    if (error != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(error!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                    if (newDeviceMessage == null) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        ) {
                            Checkbox(checked = remember2fa, onCheckedChange = { remember2fa = it })
                            Text(
                                text = i18n.l("记住此设备（30 天内免两步验证）", "Remember this device (skip 2FA for 30 days)"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                pendingDevice2faReq = null
                                twoFaProviders = emptyList()
                                twoFaProviders2 = null
                                newDeviceMessage = null
                                error = null
                            },
                            shape = RoundedCornerShape(14.dp),
                        ) { Text(i18n.l("返回", "Back")) }
                        Button(
                            onClick = { submitLogin() },
                            enabled = !busy && otpCode.isNotBlank(),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(i18n.l("验证并登录", "Verify & Sign In"))
                        }
                    }
                }
            } else {
                // Clean Single-Page Sign-In with Progressive Disclosure
                if (authTab != "password") {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        TextButton(
                            onClick = {
                                authTab = "password"
                                deviceReq = null
                                error = null
                            },
                            contentPadding = PaddingValues(horizontal = 4.dp, vertical = 0.dp),
                        ) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(i18n.l("返回密码登录", "Back to password login"), fontSize = 12.sp)
                        }
                        Text(
                            text = if (authTab == "device") i18n.l("其他设备批准登录", "Log in with device") else "API Key",
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = AsterBlue,
                        )
                    }
                }

                if (authTab != "apikey") {
                    OutlinedTextField(
                        value = email,
                        onValueChange = { email = it; error = null },
                        label = { Text(i18n.l("电子邮箱", "Email")) },
                        leadingIcon = { Icon(Icons.Default.Email, null) },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Email,
                            imeAction = if (authTab == "device") ImeAction.Done else ImeAction.Next,
                        ),
                        keyboardActions = KeyboardActions(
                            onDone = { if (authTab == "device") startDevicePushLogin() },
                        ),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                }

                // Compact Single-Row Server Selector (defaults to bitwarden.com; remembers last choice)
                val serverShortLabel = when (preset) {
                    "eu" -> i18n.l("bitwarden.eu (官方 EU)", "bitwarden.eu (EU)")
                    "custom" -> i18n.l("自托管 (Vaultwarden)", "Self-Hosted (Vaultwarden)")
                    else -> i18n.l("bitwarden.com (官方 US)", "bitwarden.com (US)")
                }
                val serverSelectorBlock: @Composable () -> Unit = {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Icon(
                                    Icons.Default.Language,
                                    null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(15.dp),
                                )
                                Text(
                                    i18n.l("服务器", "Server"),
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Box {
                                Surface(
                                    onClick = { serverMenuOpen = true },
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            serverShortLabel,
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.Medium,
                                            color = MaterialTheme.colorScheme.onSurface,
                                        )
                                        Icon(
                                            Icons.Default.KeyboardArrowDown,
                                            null,
                                            modifier = Modifier.size(15.dp),
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                                DropdownMenu(
                                    expanded = serverMenuOpen,
                                    onDismissRequest = { serverMenuOpen = false },
                                ) {
                                    listOf(
                                        "us" to i18n.l("bitwarden.com (官方 US)", "bitwarden.com (US)"),
                                        "eu" to i18n.l("bitwarden.eu (官方 EU)", "bitwarden.eu (EU)"),
                                        "custom" to i18n.l("自托管 (Vaultwarden / Bitwarden)", "Self-Hosted (Vaultwarden)"),
                                    ).forEach { (key, lbl) ->
                                        val isSel = preset == key
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    lbl,
                                                    fontSize = 13.sp,
                                                    fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                                    color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                                )
                                            },
                                            trailingIcon = if (isSel) {
                                                { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                            } else null,
                                            onClick = {
                                                preset = key
                                                serverMenuOpen = false
                                            },
                                        )
                                    }
                                }
                            }
                        }
                        if (preset == "custom") {
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = customUrl,
                                onValueChange = { customUrl = it },
                                label = { Text(i18n.l("服务器地址 (HTTPS)", "Server URL (HTTPS)")) },
                                placeholder = { Text("https://vault.example.com") },
                                leadingIcon = { Icon(Icons.Default.Language, null) },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }

                if (authTab == "apikey") {
                    serverSelectorBlock()
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = i18n.l(
                            "网页版「设置 → 安全 → 密钥」获取 client_id 与 client_secret，免 2FA 直接登录。",
                            "Get client_id & client_secret in Web Vault → Security → Keys. Signs in without 2FA.",
                        ),
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = apiClientId,
                        onValueChange = { apiClientId = it; error = null },
                        label = { Text("client_id") },
                        placeholder = { Text("user.xxxxxxxx-xxxx-...") },
                        leadingIcon = { Icon(Icons.Default.Badge, null) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = apiClientSecret,
                        onValueChange = { apiClientSecret = it; error = null },
                        label = { Text("client_secret") },
                        leadingIcon = { Icon(Icons.Default.VpnKey, null) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; error = null },
                        label = { Text(i18n.l("主密码（仅用于本地零知识解密）", "Master Password (local decryption only)")) },
                        leadingIcon = { Icon(Icons.Default.Key, null) },
                        trailingIcon = {
                            IconButton(onClick = { showPwd = !showPwd }) {
                                Icon(if (showPwd) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                            }
                        },
                        visualTransformation = if (showPwd) VisualTransformation.None else PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submitApiKeyLogin() }),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(14.dp))
                    if (error != null) {
                        Text(
                            text = error!!,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp),
                        )
                    }
                    Button(
                        onClick = { submitApiKeyLogin() },
                        enabled = !busy && apiClientId.isNotBlank() && apiClientSecret.isNotBlank() && password.isNotBlank(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                    ) {
                        if (busy) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color.White)
                        } else {
                            Icon(Icons.Default.VpnKey, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(i18n.l("使用 API Key 安全登录", "Sign in with API Key"), fontWeight = FontWeight.SemiBold)
                        }
                    }
                } else if (authTab == "password") {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; error = null },
                        label = { Text(i18n.l("主密码", "Master Password")) },
                        leadingIcon = { Icon(Icons.Default.Key, null) },
                        trailingIcon = {
                            IconButton(onClick = { showPwd = !showPwd }) {
                                Icon(if (showPwd) Icons.Default.VisibilityOff else Icons.Default.Visibility, null)
                            }
                        },
                        visualTransformation = if (showPwd) VisualTransformation.None else PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { submitLogin() }),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    serverSelectorBlock()
                    Spacer(Modifier.height(14.dp))

                    if (error != null) {
                        Text(
                            text = error!!,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp),
                        )
                    }

                    if (error?.let { it.contains("更新的客户端") || it.contains("newer client") } == true) {
                        val input = when (preset) {
                            "us" -> "https://vault.bitwarden.com/"
                            "eu" -> "https://vault.bitwarden.eu/"
                            else -> customUrl.trim().let { if ("://" in it) it else "https://$it" }
                        }
                        val link = Uri.parse(input)
                        if (link.scheme == "https" && link.host != null && link.userInfo == null &&
                            link.query == null && link.fragment == null && !input.contains('\\')) {
                            TextButton(onClick = {
                                password = ""
                                runCatching { CustomTabsIntent.Builder().build().launchUrl(activity, link) }
                                    .onFailure { error = i18n.l("请先安装浏览器", "No browser available") }
                            }) { Text(i18n.l("使用网页版登录", "Continue in web vault") + " · " + link.host) }
                        }
                    }
                    Button(
                        onClick = { submitLogin() },
                        enabled = !busy && email.isNotBlank() && password.isNotBlank(),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(50.dp),
                    ) {
                        if (busy) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color.White)
                        } else {
                            Icon(Icons.Default.Shield, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(i18n.l("登录", "Sign in"), fontWeight = FontWeight.SemiBold)
                        }
                    }

                    // Secondary Login Methods tucked neatly below primary action
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            authTab = "device"
                            deviceReq = null
                            error = null
                        },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                    ) {
                        Icon(Icons.Default.Devices, null, modifier = Modifier.size(16.dp), tint = AsterBlue)
                        Spacer(Modifier.width(6.dp))
                        Text(i18n.l("使用其他设备批准登录", "Log in with device"), fontSize = 13.sp)
                    }
                    TextButton(
                        onClick = {
                            authTab = "apikey"
                            deviceReq = null
                            error = null
                        },
                    ) {
                        Text(
                            i18n.l("使用 API Key 登录", "Log in with API Key"),
                            fontSize = 11.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    serverSelectorBlock()
                    Spacer(Modifier.height(10.dp))
                    // Login with Device (Push Notification Approval from another client — zero 2FA!)
                    if (deviceReq != null) {
                        ElevatedCard(
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.elevatedCardColors(
                                containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.5.dp)
                                Text(
                                    text = i18n.l(
                                        "请在另一台已登录的 Bitwarden / Vaultwarden 客户端中核对指纹短语并点击「批准」：",
                                        "Verify this fingerprint phrase on your other logged-in Bitwarden client and tap Approve:",
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    textAlign = TextAlign.Center,
                                )
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.surface,
                                ) {
                                    Text(
                                        text = deviceReq!!.fingerprintPhrase,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        color = AsterBlue,
                                        fontSize = 14.sp,
                                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                    )
                                }
                                TextButton(onClick = { deviceReq = null }) {
                                    Text(i18n.l("取消等待", "Cancel"), color = AsterRose)
                                }
                            }
                        }
                    } else {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (hasRemembered2fa) {
                                AsterEmerald.copy(alpha = 0.12f)
                            } else {
                                MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = if (hasRemembered2fa) Icons.Default.VerifiedUser else Icons.Default.Info,
                                    contentDescription = null,
                                    tint = if (hasRemembered2fa) AsterEmerald else AsterBlue,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = if (hasRemembered2fa) {
                                        i18n.l(
                                            "本机已记住 2FA · 批准后免密直接登录",
                                            "2FA remembered · instant login after approval",
                                        )
                                    } else {
                                        i18n.l(
                                            "免输主密码；首次登录批准后需完成一次 2FA",
                                            "Passwordless; first login requires 2FA once",
                                        )
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (hasRemembered2fa) AsterEmerald else MaterialTheme.colorScheme.onSecondaryContainer,
                                )
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        if (error != null) {
                            Text(
                                text = error!!,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp),
                            )
                        }
                        Button(
                            onClick = { startDevicePushLogin() },
                            enabled = !busy && email.isNotBlank(),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth().height(50.dp),
                        ) {
                            if (busy) {
                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color.White)
                            } else {
                                Icon(Icons.Default.Devices, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(i18n.l("发送设备推送登录请求", "Request Approval from Device"), fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }
        }

        if (showLogoutConfirm) {
            val pendingSyncCount = maxOf(snapshot.syncStatus.pendingCount, snapshot.unconfirmedPendingOps.size)
            val hasUnsynced = pendingSyncCount > 0
            var acknowledgeUnsyncedLoss by remember { mutableStateOf(false) }
            AlertDialog(
                onDismissRequest = { showLogoutConfirm = false },
                title = {
                    Text(
                        if (hasUnsynced) {
                            i18n.l("存在未同步更改，仍要退出？", "Unsynced Changes Will Be Lost")
                        } else {
                            i18n.l("退出当前账号", "Sign Out")
                        },
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (hasUnsynced) AsterRose else MaterialTheme.colorScheme.onSurface,
                    )
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        if (hasUnsynced) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = AsterRose.copy(alpha = 0.12f),
                                border = BorderStroke(1.dp, AsterRose.copy(alpha = 0.35f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    verticalAlignment = Alignment.Top,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(
                                        Icons.Default.Warning,
                                        contentDescription = null,
                                        tint = AsterRose,
                                        modifier = Modifier.size(18.dp).padding(top = 1.dp),
                                    )
                                    Text(
                                        i18n.l(
                                            "当前有 {n} 项本地更改（可能包含离线保存的通行密钥或编辑）尚未同步到服务器。建议先解锁并同步，若直接退出这些更改将被永久删除。",
                                            "You have {n} unsynced local changes (including any offline-saved passkeys or edits) not yet uploaded. Unlock and sync first, or signing out will permanently erase them.",
                                        ).replace("{n}", pendingSyncCount.toString()),
                                        fontSize = 12.sp,
                                        lineHeight = 16.5.sp,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                }
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { acknowledgeUnsyncedLoss = !acknowledgeUnsyncedLoss }
                                    .padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Checkbox(
                                    checked = acknowledgeUnsyncedLoss,
                                    onCheckedChange = { acknowledgeUnsyncedLoss = it },
                                    modifier = Modifier.size(20.dp),
                                )
                                Text(
                                    i18n.l(
                                        "我已知晓退出将永久丢失 {n} 项未同步本地更改",
                                        "I understand {n} unsynced local changes will be permanently lost",
                                    ).replace("{n}", pendingSyncCount.toString()),
                                    fontSize = 11.5.sp,
                                    lineHeight = 15.5.sp,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        } else {
                            Text(
                                i18n.l("退出后将清除本机加密缓存与生物识别绑定，下次需重新登录验证。", "Local encrypted cache and biometric binding will be cleared. You will need to sign in again."),
                                fontSize = 12.5.sp,
                            )
                        }
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            showLogoutConfirm = false
                            scope.launch {
                                BiometricKeystoreManager.clearEnrollment(activity)
                                runCatching { NativeBridge.logout() }.onSuccess(onSnapshotUpdated)
                            }
                        },
                        enabled = !hasUnsynced || acknowledgeUnsyncedLoss,
                        colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(
                            if (hasUnsynced) i18n.l("仍要退出并丢弃", "Sign Out & Lose Changes")
                            else i18n.l("确认退出", "Sign Out"),
                            fontSize = 12.5.sp,
                        )
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showLogoutConfirm = false }) {
                        Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                    }
                },
            )
        }

        // Bottom Footer (Sign Out above divider, Security Footer below — unified with Desktop & Extension!)
        Column(modifier = Modifier.fillMaxWidth()) {
            if (isLocked) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(
                        onClick = { showLogoutConfirm = true },
                        colors = ButtonDefaults.textButtonColors(contentColor = AsterRose),
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Logout, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(i18n.l("退出此账号", "Sign out"), fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.6f))
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Default.VerifiedUser, null, tint = AsterEmerald, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    text = i18n.l("Rust 零知识核心 · 硬件 Keystore · 零明文落盘", "Rust Zero-Knowledge · Hardware Keystore"),
                    fontSize = 10.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
