package dev.asterwarden.android.service

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.asterwarden.android.R
import dev.asterwarden.android.core.*
import dev.asterwarden.android.ui.AsterWardenTheme
import kotlinx.coroutines.launch

/**
 * Handles two autofill flows seamlessly:
 * 1. Direct TOTP-enabled dataset tap (`EXTRA_DIRECT_ITEM_ID`): instantly returns credentials AND
 *    auto-copies live TOTP + fires the OTP notification banner with zero visible friction!
 * 2. Locked or "Search Aster Warden" flow: unlocks via BiometricPrompt / Master Password and lets
 *    the user pick any item to fill (also auto-copying OTP + firing notification if present!).
 */
class AsterAutofillAuthActivity : FragmentActivity() {

    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var otpId: AutofillId? = null

    @Suppress("DEPRECATION")
    private fun getAutofillIdExtra(key: String): AutofillId? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, AutofillId::class.java)
        } else {
            intent.getParcelableExtra(key)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        NativeBridge.ensureInitialized(applicationContext)

        usernameId = getAutofillIdExtra(EXTRA_USERNAME_ID)
        passwordId = getAutofillIdExtra(EXTRA_PASSWORD_ID)
        otpId = getAutofillIdExtra(EXTRA_OTP_ID)

        val directItemId = intent.getStringExtra(EXTRA_DIRECT_ITEM_ID)
        val webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val pkgName = intent.getStringExtra(EXTRA_PACKAGE)

        val initialQuery = webDomain?.let { raw ->
            if ("://" in raw) runCatching { java.net.URI(raw).host }.getOrNull() ?: raw else raw
        } ?: ""

        setContent {
            var prefs by remember { mutableStateOf(MobilePrefs()) }
            var snapshot by remember { mutableStateOf(VaultSnapshot()) }
            var query by remember { mutableStateOf(initialQuery) }
            var password by remember { mutableStateOf("") }
            var pin by remember { mutableStateOf("") }
            var usePin by remember { mutableStateOf(false) }
            var unlocking by remember { mutableStateOf(false) }
            var error by remember { mutableStateOf<String?>(null) }
            var pendingRepromptItem by remember { mutableStateOf<VaultItem?>(null) }
            var repromptPassword by remember { mutableStateOf("") }
            var repromptError by remember { mutableStateOf<String?>(null) }
            var repromptVerifying by remember { mutableStateOf(false) }

            val i18n = remember(prefs.language) { AppI18n(prefs.language) }

            LaunchedEffect(Unit) {
                prefs = NativeBridge.loadPrefs()
                snapshot = runCatching { NativeBridge.enforceAutoLock() }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
                BiometricKeystoreManager.syncAccountState(
                    this@AsterAutofillAuthActivity,
                    snapshot.status,
                    snapshot.accountId,
                )
                usePin = snapshot.pinEnabled
                if (!directItemId.isNullOrBlank()) {
                    val directItem = if (snapshot.status == "unlocked") {
                        snapshot.items.find {
                            it.id == directItemId &&
                                it.archivedDate.isNullOrBlank() &&
                                it.deletedDate.isNullOrBlank()
                        }
                    } else {
                        null
                    }
                    when {
                        directItem == null -> {
                            setResult(Activity.RESULT_CANCELED)
                            finish()
                            return@LaunchedEffect
                        }
                        directItem.reprompt -> {
                            pendingRepromptItem = directItem
                            return@LaunchedEffect
                        }
                        else -> {
                            completeFillWithItem(directItem)
                            return@LaunchedEffect
                        }
                    }
                }
                val accountId = snapshot.accountId?.trim().orEmpty()
                if (
                    snapshot.status == "locked" &&
                    accountId.isNotEmpty() &&
                    BiometricKeystoreManager.isEnrolled(this@AsterAutofillAuthActivity, accountId)
                ) {
                    BiometricKeystoreManager.unlockWithPrompt(
                        activity = this@AsterAutofillAuthActivity,
                        expectedAccountId = accountId,
                        title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                        subtitle = webDomain ?: pkgName ?: "Autofill",
                        cancelText = i18n.l("使用主密码", "Use Master Password"),
                        onSuccess = { key ->
                            lifecycleScope.launch {
                                val currentAccountId = snapshot.accountId?.trim().orEmpty()
                                if (currentAccountId.isEmpty()) {
                                    error = i18n.l(
                                        "账号信息缺失，请使用主密码解锁",
                                        "Missing account ID. Please unlock with Master Password.",
                                    )
                                } else {
                                    runCatching { NativeBridge.unlockWithKey(key, currentAccountId) }
                                        .onSuccess { snapshot = it }
                                        .onFailure { error = i18n.localizeError(it.message) }
                                }
                            }
                        },
                        onError = { /* fallback to password input */ },
                    )
                }
            }

            AsterWardenTheme(themePref = prefs.theme) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    if (pendingRepromptItem != null) {
                        val targetItem = pendingRepromptItem!!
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
                                text = targetItem.name,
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
                                        if (!directItemId.isNullOrBlank()) {
                                            setResult(Activity.RESULT_CANCELED)
                                            finish()
                                        } else {
                                            pendingRepromptItem = null
                                            repromptPassword = ""
                                            repromptError = null
                                        }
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
                                            runCatching { NativeBridge.authorizeItemReprompt(targetItem.id, pwd) }
                                                .onSuccess { fullItem ->
                                                    repromptPassword = ""
                                                    completeFillWithItem(fullItem)
                                                }
                                                .onFailure { err ->
                                                    repromptError = i18n.localizeError(err.message)
                                                }
                                            repromptVerifying = false
                                        }
                                    },
                                    enabled = repromptPassword.isNotEmpty() && !repromptVerifying,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Text(i18n.l("验证并填充", "Verify & Fill"))
                                }
                            }
                        }
                    } else if (snapshot.status != "unlocked") {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            verticalArrangement = Arrangement.Center,
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                text = i18n.l("解锁以自动填充", "Unlock to Autofill"),
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = webDomain ?: pkgName ?: "Aster Warden",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(20.dp))
                            val accountIdForBio = snapshot.accountId?.trim().orEmpty()
                            if (
                                accountIdForBio.isNotEmpty() &&
                                BiometricKeystoreManager.isEnrolled(this@AsterAutofillAuthActivity, accountIdForBio)
                            ) {
                                Button(
                                    onClick = {
                                        BiometricKeystoreManager.unlockWithPrompt(
                                            activity = this@AsterAutofillAuthActivity,
                                            expectedAccountId = accountIdForBio,
                                            title = i18n.l("解锁 Aster Warden", "Unlock Aster Warden"),
                                            subtitle = webDomain ?: pkgName ?: "Autofill",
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
                                                            .onSuccess { snapshot = it }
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
                                Text(error!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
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
                                            .onSuccess { snapshot = it }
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
                                Text(i18n.l("解锁密码库", "Unlock Vault"))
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
                        }
                    } else {
                        val logins = remember(snapshot.items, query) {
                            val q = query.trim().lowercase()
                            snapshot.items.filter {
                                it.cipherType == "Login" &&
                                    it.archivedDate.isNullOrBlank() &&
                                    it.deletedDate.isNullOrBlank()
                            }.filter {
                                q.isBlank() ||
                                    it.name.lowercase().contains(q) ||
                                    (it.login?.username?.lowercase()?.contains(q) == true) ||
                                    (it.login?.uris?.any { u -> u.lowercase().contains(q) } == true)
                            }
                        }

                        Column(modifier = Modifier.fillMaxSize().statusBarsPadding().padding(16.dp)) {
                            OutlinedTextField(
                                value = query,
                                onValueChange = { query = it },
                                leadingIcon = { Icon(Icons.Default.Search, null) },
                                placeholder = { Text(i18n.l("搜索要填充的账号...", "Search login to fill...")) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(14.dp),
                            )
                            Spacer(Modifier.height(12.dp))
                            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(logins, key = { it.id }) { item ->
                                    ElevatedCard(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable {
                                                if (item.reprompt) {
                                                    pendingRepromptItem = item
                                                    repromptPassword = ""
                                                    repromptError = null
                                                } else {
                                                    lifecycleScope.launch { completeFillWithItem(item) }
                                                }
                                            },
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Column(Modifier.padding(14.dp)) {
                                            Text(item.name, fontWeight = FontWeight.SemiBold)
                                            Text(
                                                item.subtitle(i18n),
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun completeFillWithItem(item: VaultItem) {
        val login = item.login
        if (login == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        val prefs = NativeBridge.loadPrefs()
        val i18n = AppI18n(prefs.language)

        // Auto-copy live OTP & trigger local notification banner on login fill!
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

        val presentation = RemoteViews(packageName, R.layout.autofill_suggestion_item).apply {
            setTextViewText(R.id.autofill_title, item.name)
            setTextViewText(R.id.autofill_subtitle, login.username)
        }

        val dsBuilder = Dataset.Builder()
        var hasField = false
        if (usernameId != null && login.username.isNotBlank()) {
            @Suppress("DEPRECATION")
            dsBuilder.setValue(usernameId!!, AutofillValue.forText(login.username), presentation)
            hasField = true
        }
        if (passwordId != null && login.password.isNotBlank()) {
            @Suppress("DEPRECATION")
            dsBuilder.setValue(passwordId!!, AutofillValue.forText(login.password), presentation)
            hasField = true
        }
        if (otpId != null && login.totp.isNotBlank()) {
            val totp = runCatching { NativeBridge.generateTotp(login.totp) }.getOrNull()
            if (totp != null) {
                @Suppress("DEPRECATION")
                dsBuilder.setValue(otpId!!, AutofillValue.forText(totp.code), presentation)
                hasField = true
            }
        }

        if (!hasField) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        val reply = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dsBuilder.build())
        }
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    companion object {
        const val EXTRA_WEB_DOMAIN = "extra_web_domain"
        const val EXTRA_PACKAGE = "extra_package"
        const val EXTRA_USERNAME_ID = "extra_username_id"
        const val EXTRA_PASSWORD_ID = "extra_password_id"
        const val EXTRA_OTP_ID = "extra_otp_id"
        const val EXTRA_DIRECT_ITEM_ID = "extra_direct_item_id"
    }
}
