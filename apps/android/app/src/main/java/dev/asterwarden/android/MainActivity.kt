package dev.asterwarden.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.asterwarden.android.core.*
import dev.asterwarden.android.ui.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class WebAuthnCallbackResult(
    val id: Long = System.nanoTime(),
    val token: String? = null,
    val error: String? = null,
)

private enum class SettingsSubRoute {
    Account,
    Appearance,
    Security,
    Watchtower,
    DeviceRequests,
}

private sealed class ScreenRoute(val depth: Int, val routeKey: String) {
    data object Auth : ScreenRoute(0, "auth")
    data object MainTabs : ScreenRoute(0, "main_tabs")
    data class VaultBucket(val bucket: dev.asterwarden.android.ui.VaultBucket) : ScreenRoute(1, "vault_bucket")
    data object AccountSettings : ScreenRoute(1, "settings_account")
    data object AppearanceSettings : ScreenRoute(1, "settings_appearance")
    data object SecuritySettings : ScreenRoute(1, "settings_security")
    data object Watchtower : ScreenRoute(1, "settings_watchtower")
    data object DeviceRequests : ScreenRoute(1, "settings_device_requests")
    data class ItemDetail(val item: VaultItem) : ScreenRoute(2, "item_detail")
    data class ItemEditor(
        val initial: VaultItem?,
        val defaultCipherType: String = "Login",
        val defaultTemplateId: String? = null,
        val defaultOrganizationId: String? = null,
        val defaultCollectionIds: List<String> = emptyList(),
    ) : ScreenRoute(3, "item_editor")
}

private data class AuthorizedRepromptEntry(
    val accountId: String?,
    val revisionDate: String?,
    val localVersion: Long?,
    val item: VaultItem,
)

private sealed interface PendingTrashRepromptAction {
    val item: VaultItem

    data class Restore(override val item: VaultItem) : PendingTrashRepromptAction
    data class PermanentDelete(override val item: VaultItem) : PendingTrashRepromptAction
}

internal fun isRepromptRequiredError(message: String?): Boolean {
    val lower = message?.lowercase().orEmpty()
    return "reprompt_required" in lower || "master password verification required" in lower
}

private const val MAX_IMPORT_FILE_BYTES = 50L * 1024L * 1024L // 50 MiB

private suspend fun readBoundedTextFromUri(
    contentResolver: android.content.ContentResolver,
    uri: Uri,
    maxBytes: Long,
    cannotReadMsg: String,
    tooLargeMsg: String,
): String = withContext(Dispatchers.IO) {
    val reportedSize = runCatching {
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(android.provider.OpenableColumns.SIZE)
                if (idx >= 0 && !c.isNull(idx)) c.getLong(idx) else null
            } else {
                null
            }
        }
    }.getOrNull()
    if (reportedSize != null && reportedSize > maxBytes) {
        throw java.io.IOException(tooLargeMsg)
    }

    val input = contentResolver.openInputStream(uri)
        ?: throw java.io.IOException(cannotReadMsg)
    input.use { stream ->
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            ensureActive()
            val n = stream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw java.io.IOException(tooLargeMsg)
            }
            out.write(buf, 0, n)
        }
        out.toString(Charsets.UTF_8.name())
    }
}

private fun isPasswordProtectedBitwardenJson(raw: String): Boolean {
    val trimmed = raw.trimStart()
    if (!trimmed.startsWith("{")) return false
    return runCatching {
        val obj = org.json.JSONObject(trimmed)
        obj.optBoolean("encrypted", false) && obj.optBoolean("passwordProtected", false)
    }.getOrDefault(false)
}

class MainActivity : FragmentActivity() {

    private val webAuthnCallbackFlow = MutableStateFlow<WebAuthnCallbackResult?>(null)

    private fun handleDeepLinkIntent(intent: Intent?) {
        val uri: Uri = intent?.data ?: return
        val scheme = uri.scheme?.lowercase() ?: return
        val host = uri.host?.lowercase() ?: return
        if ((scheme == "bitwarden" || scheme == "asterwarden") && host == "webauthn-callback") {
            val data = uri.getQueryParameter("data")
            val err = uri.getQueryParameter("error")
            if (!data.isNullOrBlank()) {
                webAuthnCallbackFlow.value = WebAuthnCallbackResult(token = data)
            } else if (!err.isNullOrBlank()) {
                webAuthnCallbackFlow.value = WebAuthnCallbackResult(error = err)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleDeepLinkIntent(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        NativeBridge.ensureInitialized(applicationContext)
        TempCacheCleaner.sweepSensitiveTempFiles(cacheDir)
        handleDeepLinkIntent(intent)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1001)
            }
        }

        setContent {
            val scope = rememberCoroutineScope()
            val snackbarHostState = remember { SnackbarHostState() }
            val webAuthnCallback by webAuthnCallbackFlow.collectAsState()

            var savingItem by remember { mutableStateOf(false) }
            var snapshot by remember { mutableStateOf(VaultSnapshot()) }
            var prefs by remember { mutableStateOf(MobilePrefs()) }
            var tab by remember { mutableStateOf("vault") }
            var selectedItem by remember { mutableStateOf<VaultItem?>(null) }
            var editingItem by remember { mutableStateOf<VaultItem?>(null) }
            var authorizedRepromptItems by remember { mutableStateOf<Map<String, AuthorizedRepromptEntry>>(emptyMap()) }
            var isCreating by remember { mutableStateOf(false) }
            var createDefaultType by remember { mutableStateOf("Login") }
            var createDefaultTemplateId by remember { mutableStateOf<String?>(null) }
            var createDefaultOrgId by remember { mutableStateOf<String?>(null) }
            var createDefaultCollectionIds by remember { mutableStateOf<List<String>>(emptyList()) }
            var activeVaultBucket by remember { mutableStateOf<VaultBucket?>(null) }
            var settingsSubRoute by remember { mutableStateOf<SettingsSubRoute?>(null) }
            var syncing by remember { mutableStateOf(false) }
            var prefsLoaded by remember { mutableStateOf(false) }

            // Pending export choice for Android SAF CreateDocument launcher
            var pendingExportFormat by remember { mutableStateOf("encrypted_json") }
            var pendingExportPassword by remember { mutableStateOf("") }
            var pendingExportMasterPassword by remember { mutableStateOf("") }

            // Pending Trash restore/permanent-delete reprompt dialog state
            var pendingTrashReprompt by remember { mutableStateOf<PendingTrashRepromptAction?>(null) }
            var trashRepromptPwd by remember { mutableStateOf("") }
            var trashRepromptError by remember { mutableStateOf<String?>(null) }
            var trashRepromptBusy by remember { mutableStateOf(false) }

            // Pending password-protected encrypted JSON import dialog state
            var pendingEncryptedImportRaw by remember { mutableStateOf<String?>(null) }
            var importPasswordInput by remember { mutableStateOf("") }
            var importPasswordVisible by remember { mutableStateOf(false) }
            var importPasswordError by remember { mutableStateOf<String?>(null) }
            var importingEncrypted by remember { mutableStateOf(false) }

            val i18n = remember(prefs.language) { AppI18n(prefs.language) }
            val iconBaseUrl = remember(snapshot.account?.server) {
                FaviconCache.resolveIconsBase(snapshot.account?.server)
            }
            val lifecycleOwner = LocalLifecycleOwner.current

            fun clearSensitiveUiState() {
                selectedItem = null
                editingItem = null
                authorizedRepromptItems = emptyMap()
                isCreating = false
                activeVaultBucket = null
                settingsSubRoute = null
                pendingExportPassword = ""
                pendingExportMasterPassword = ""
                pendingTrashReprompt = null
                trashRepromptPwd = ""
                trashRepromptError = null
                trashRepromptBusy = false
                pendingEncryptedImportRaw = null
                importPasswordInput = ""
                importPasswordError = null
                FaviconCache.clear()
                TempCacheCleaner.sweepSensitiveTempFiles(cacheDir)
            }

            fun toast(msg: String) {
                scope.launch {
                    snackbarHostState.currentSnackbarData?.dismiss()
                    snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short)
                }
            }

            fun doSync(silent: Boolean = false) {
                if (syncing) return
                scope.launch {
                    syncing = true
                    val before = snapshot
                    runCatching { NativeBridge.sync() }
                        .onSuccess {
                            if (snapshot === before) snapshot = it
                            if (!silent) toast(i18n.l("同步完成", "Synced"))
                        }
                        .onFailure {
                            val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                            if (latest != null && (snapshot === before || latest.status != "unlocked")) snapshot = latest
                            if (!silent || latest?.status == "logged_out") toast(i18n.localizeError(it.message))
                        }
                    syncing = false
                }
            }

            var prevStatus by remember { mutableStateOf("") }
            LaunchedEffect(snapshot.status, snapshot.accountId) {
                BiometricKeystoreManager.syncAccountState(
                    this@MainActivity,
                    snapshot.status,
                    snapshot.accountId,
                )
                val wasUnlocked = prevStatus == "unlocked"
                prevStatus = snapshot.status
                if (snapshot.status != "unlocked") {
                    clearSensitiveUiState()
                    NativeBridge.stopRealtime()
                } else if (!wasUnlocked) {
                    authorizedRepromptItems = emptyMap()
                    // Vault just unlocked: start SignalR foreground push & immediately pull fresh updates if cache > 5s old
                    NativeBridge.startRealtime()
                    val nowSec = System.currentTimeMillis() / 1000L
                    val lastSyncSec = snapshot.syncStatus.lastSync ?: 0L
                    if (snapshot.account?.isDemo != true && nowSec - lastSyncSec >= 5L) {
                        doSync(true)
                    }
                }
            }

            LaunchedEffect(Unit) {
                val app = application as? AsterWardenApp ?: return@LaunchedEffect
                app.lockEvents.collect { lockedSnap ->
                    snapshot = lockedSnap
                    clearSensitiveUiState()
                    if (lockedSnap.status == "logged_out") {
                        BiometricKeystoreManager.clearEnrollment(this@MainActivity)
                    }
                }
            }

            // Immediately clear or prune reprompt authorizations on account switch, lock, or revision change
            LaunchedEffect(snapshot.status, snapshot.accountId, snapshot.items, snapshot.trashedItems) {
                if (snapshot.status != "unlocked") {
                    if (authorizedRepromptItems.isNotEmpty()) authorizedRepromptItems = emptyMap()
                    return@LaunchedEffect
                }
                if (authorizedRepromptItems.isEmpty()) return@LaunchedEffect
                val allById = HashMap<String, VaultItem>(snapshot.items.size + snapshot.trashedItems.size).apply {
                    snapshot.items.forEach { put(it.id, it) }
                    snapshot.trashedItems.forEach { put(it.id, it) }
                }
                val filtered = authorizedRepromptItems.filter { (id, entry) ->
                    val current = allById[id]
                    current != null &&
                        current.reprompt &&
                        entry.accountId == snapshot.accountId &&
                        entry.revisionDate == current.revisionDate &&
                        entry.localVersion == current.localVersion
                }
                if (filtered.size != authorizedRepromptItems.size) {
                    authorizedRepromptItems = filtered
                }
            }

            LaunchedEffect(snapshot.status, snapshot.account?.email) {
                if (snapshot.status != "unlocked") return@LaunchedEffect
                var lastSeq = NativeBridge.realtimeSeq()
                var ticks = 0
                while (snapshot.status == "unlocked") {
                    kotlinx.coroutines.delay(2_000L)
                    ticks++
                    if (!lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) continue
                    val curSeq = NativeBridge.realtimeSeq()
                    if (curSeq != lastSeq) {
                        lastSeq = curSeq
                        val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                        if (latest != null) snapshot = latest
                    } else if (ticks >= 5) {
                        // Every 10s: ~13-byte revision-date check catches org/collection changes without SignalR frames
                        ticks = 0
                        if (snapshot.status == "unlocked" && snapshot.syncStatus.pendingCount == 0 && !syncing) {
                            val updated = NativeBridge.checkRevisionAndSync()
                            if (updated != null) snapshot = updated
                        }
                    }
                }
            }

            // Flush after returning the local save to the UI. Pause while unconfirmed creates await review (B07).
            LaunchedEffect(
                snapshot.status,
                snapshot.account?.email,
                snapshot.syncStatus.pendingCount,
                snapshot.unconfirmedPendingOps.isNotEmpty(),
            ) {
                while (
                    snapshot.status == "unlocked" &&
                    snapshot.syncStatus.pendingCount > 0 &&
                    snapshot.unconfirmedPendingOps.isEmpty()
                ) {
                    if (!syncing) {
                        val before = snapshot
                        runCatching { NativeBridge.flushPending() }.onSuccess { latest ->
                            if (snapshot === before || latest.status != "unlocked") snapshot = latest
                        }
                    }
                    kotlinx.coroutines.delay(15_000L)
                }
            }

            // Foreground SignalR/Sync Lifecycle & Reactive Auto-Lock UI Refresh
            // Process-wide background/foreground auto-lock timing is owned by AsterWardenApp.
            DisposableEffect(lifecycleOwner, prefs.autoLockMinutes, prefsLoaded) {
                val obs = LifecycleEventObserver { _, event ->
                    when (event) {
                        Lifecycle.Event.ON_STOP -> {
                            val app = application as? AsterWardenApp
                            val externalFlowActive = app?.lifecycleTracker?.isTransientExternalFlowActive() == true
                            if (prefsLoaded && prefs.autoLockMinutes == 0 && !externalFlowActive && snapshot.status == "unlocked") {
                                snapshot = snapshot.copy(
                                    status = "locked",
                                    items = emptyList(),
                                    trashedItems = emptyList(),
                                    sends = emptyList(),
                                )
                                clearSensitiveUiState()
                            }
                            scope.launch {
                                NativeBridge.stopRealtime()
                            }
                        }
                        Lifecycle.Event.ON_RESUME -> {
                            if (prefsLoaded) {
                                scope.launch {
                                    (application as? AsterWardenApp)?.awaitPendingLifecycleTransitions()
                                    val updated = runCatching {
                                        NativeBridge.notifyForegrounded(prefs.autoLockMinutes)
                                    }.getOrNull()
                                    if (updated != null) {
                                        snapshot = updated
                                        if (updated.status != "unlocked") {
                                            selectedItem = null
                                            editingItem = null
                                            authorizedRepromptItems = emptyMap()
                                            isCreating = false
                                            activeVaultBucket = null
                                            settingsSubRoute = null
                                        } else {
                                            NativeBridge.startRealtime()
                                            if (updated.account?.isDemo != true && updated.syncStatus.pendingCount == 0) {
                                                val synced = NativeBridge.checkRevisionAndSync()
                                                if (synced != null) snapshot = synced
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        else -> {}
                    }
                }
                lifecycleOwner.lifecycle.addObserver(obs)
                onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
            }

            // Unified multi-format Export & Import via Android SAF Document Contracts
            val exportVaultLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("*/*"),
            ) { uri ->
                (application as? AsterWardenApp)?.setTransientExternalFlowActive(false)
                val fmt = pendingExportFormat
                val pwd = pendingExportPassword
                val masterPwd = pendingExportMasterPassword
                pendingExportPassword = ""
                pendingExportMasterPassword = ""
                if (uri == null) return@rememberLauncherForActivityResult
                if (masterPwd.isEmpty()) {
                    toast(i18n.l("导出需要验证主密码", "Master password is required to export"))
                    return@rememberLauncherForActivityResult
                }
                scope.launch {
                    try {
                        val res = NativeBridge.exportVault(fmt, pwd, masterPwd)
                        withContext(Dispatchers.IO) {
                            val bytes = if (res.isBase64) {
                                android.util.Base64.decode(res.content, android.util.Base64.DEFAULT)
                            } else {
                                res.content.toByteArray(Charsets.UTF_8)
                            }
                            val out = contentResolver.openOutputStream(uri)
                                ?: throw java.io.IOException("Failed to open output stream")
                            out.use { stream ->
                                stream.write(bytes)
                                stream.flush()
                            }
                        }
                        val msg = if (fmt == "cxf" && res.lossReport?.hasLosses() == true) {
                            i18n.l(
                                "已导出 {n} 项凭证（CXF 不含密码历史及部分 Bitwarden 元数据，完整备份请使用 Bitwarden 加密 JSON）",
                                "Exported {n} items (CXF omits password history & some Bitwarden metadata; use Bitwarden Encrypted JSON for full backups)",
                            ).replace("{n}", res.count.toString())
                        } else if (res.skippedCount > 0) {
                            i18n.l(
                                "已导出 {n} 项凭证（跳过 {s} 项非登录条目）",
                                "Exported {n} items ({s} skipped)",
                            )
                                .replace("{n}", res.count.toString())
                                .replace("{s}", res.skippedCount.toString())
                        } else {
                            i18n.l("已导出 {n} 项凭证", "Exported {n} items")
                                .replace("{n}", res.count.toString())
                        }
                        toast(msg)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        toast(i18n.localizeError(e.message))
                    } finally {
                        pendingExportPassword = ""
                        pendingExportMasterPassword = ""
                    }
                }
            }

            val importVaultLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument(),
            ) { uri ->
                (application as? AsterWardenApp)?.setTransientExternalFlowActive(false)
                if (uri == null) return@rememberLauncherForActivityResult
                scope.launch {
                    try {
                        val cannotReadMsg = i18n.l("无法读取所选文件", "Cannot read selected file")
                        val tooLargeMsg = i18n.l("导入文件超过 50 MB 大小限制", "Import file exceeds 50 MB size limit")
                        val (raw, isPwdProtected) = withContext(Dispatchers.IO) {
                            val text = readBoundedTextFromUri(
                                contentResolver = contentResolver,
                                uri = uri,
                                maxBytes = MAX_IMPORT_FILE_BYTES,
                                cannotReadMsg = cannotReadMsg,
                                tooLargeMsg = tooLargeMsg,
                            )
                            text to isPasswordProtectedBitwardenJson(text)
                        }
                        if (isPwdProtected) {
                            pendingEncryptedImportRaw = raw
                            importPasswordInput = ""
                            importPasswordVisible = false
                            importPasswordError = null
                        } else {
                            val res = NativeBridge.importVault(raw)
                            snapshot = res.snapshot
                            toast(
                                if (res.failed > 0 || res.unconfirmed > 0) {
                                    "${i18n.l("导入完成", "Import finished")}: ${res.imported} · ${i18n.l("失败", "Failed")}: ${res.failed} · ${i18n.l("待确认", "Unconfirmed")}: ${res.unconfirmed}"
                                } else {
                                    i18n.l("已导入 ${res.imported} 项凭证并后台同步", "Imported ${res.imported} items")
                                },
                            )
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        toast(i18n.localizeError(e.message))
                    }
                }
            }

            var pendingUploadCipherId by remember { mutableStateOf<String?>(null) }
            var pendingDownloadAttachment by remember { mutableStateOf<Pair<String, String>?>(null) }

            val uploadAttachmentLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.OpenDocument(),
            ) { uri ->
                (application as? AsterWardenApp)?.setTransientExternalFlowActive(false)
                val cipherId = pendingUploadCipherId
                pendingUploadCipherId = null
                if (uri == null || cipherId.isNullOrBlank()) return@rememberLauncherForActivityResult
                scope.launch {
                    val tempFile = java.io.File(cacheDir, "aw_att_up_${System.currentTimeMillis()}")
                    try {
                        val cannotReadMsg = i18n.l("无法读取所选文件", "Cannot read selected file")
                        val tooLargeMsg = i18n.l("附件大小超过 100 MB 限制", "Attachment exceeds 100 MB size limit")
                        val reportedSize = withContext(Dispatchers.IO) {
                            TempCacheCleaner.queryContentSizeBytes(contentResolver, uri)
                        }
                        if (!TempCacheCleaner.isWithinSizeLimit(reportedSize, TempCacheCleaner.MAX_ATTACHMENT_OR_SEND_BYTES)) {
                            throw java.io.IOException(tooLargeMsg)
                        }
                        val displayName = withContext(Dispatchers.IO) {
                            var resolvedName = "attachment.bin"
                            contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                                if (c.moveToFirst()) {
                                    val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                                    if (idx >= 0) resolvedName = c.getString(idx) ?: resolvedName
                                }
                            }
                            contentResolver.openInputStream(uri)?.use { input ->
                                tempFile.outputStream().use { output ->
                                    val buf = ByteArray(16 * 1024)
                                    var total = 0L
                                    while (true) {
                                        ensureActive()
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        total += n
                                        if (total > TempCacheCleaner.MAX_ATTACHMENT_OR_SEND_BYTES) {
                                            throw java.io.IOException(tooLargeMsg)
                                        }
                                        output.write(buf, 0, n)
                                    }
                                    output.flush()
                                }
                            } ?: throw RuntimeException(cannotReadMsg)
                            resolvedName
                        }
                        val snap = NativeBridge.uploadAttachment(cipherId, displayName, tempFile.absolutePath)
                        snapshot = snap
                        toast(i18n.l("附件已端到端加密上传", "Attachment encrypted & uploaded"))
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        toast(i18n.localizeError(e.message))
                    } finally {
                        withContext(NonCancellable + Dispatchers.IO) {
                            tempFile.delete()
                        }
                    }
                }
            }

            val downloadAttachmentLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("*/*"),
            ) { uri ->
                (application as? AsterWardenApp)?.setTransientExternalFlowActive(false)
                val req = pendingDownloadAttachment
                pendingDownloadAttachment = null
                if (uri == null || req == null) return@rememberLauncherForActivityResult
                val (cipherId, attachmentId) = req
                scope.launch {
                    val tempFile = java.io.File(cacheDir, "aw_att_dl_${System.currentTimeMillis()}")
                    try {
                        val (fileName, _) = NativeBridge.downloadAttachmentToPath(cipherId, attachmentId, tempFile.absolutePath)
                        withContext(Dispatchers.IO) {
                            val out = contentResolver.openOutputStream(uri)
                                ?: throw java.io.IOException("Failed to open output stream")
                            out.use { output ->
                                tempFile.inputStream().use { input ->
                                    val buf = ByteArray(16 * 1024)
                                    while (true) {
                                        ensureActive()
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        output.write(buf, 0, n)
                                    }
                                }
                                output.flush()
                            }
                        }
                        toast(i18n.l("已解密保存附件「$fileName」", "Decrypted & saved \"$fileName\""))
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        toast(i18n.localizeError(e.message))
                    } finally {
                        withContext(NonCancellable + Dispatchers.IO) {
                            tempFile.delete()
                        }
                    }
                }
            }

            LaunchedEffect(Unit) {
                val loadedPrefs = NativeBridge.loadPrefs()
                prefs = loadedPrefs
                prefsLoaded = true
                runCatching { NativeBridge.setAutoLockMinutes(loadedPrefs.autoLockMinutes) }
                snapshot = runCatching { NativeBridge.notifyForegrounded(loadedPrefs.autoLockMinutes) }
                    .getOrElse { runCatching { NativeBridge.getSnapshot() }.getOrDefault(VaultSnapshot()) }
            }

            // System Back / Swipe-Right Gesture Navigation (never jump straight to home screen!)
            BackHandler(enabled = snapshot.status == "unlocked" && !isCreating && editingItem == null && selectedItem != null) {
                selectedItem = null
            }
            BackHandler(enabled = snapshot.status == "unlocked" && !isCreating && editingItem == null && selectedItem == null && activeVaultBucket != null) {
                activeVaultBucket = null
            }
            BackHandler(enabled = snapshot.status == "unlocked" && !isCreating && editingItem == null && selectedItem == null && activeVaultBucket == null && settingsSubRoute != null) {
                settingsSubRoute = null
            }
            BackHandler(enabled = snapshot.status == "unlocked" && !isCreating && editingItem == null && selectedItem == null && activeVaultBucket == null && settingsSubRoute == null && tab != "vault") {
                tab = "vault"
            }

            val currentRoute: ScreenRoute = when {
                snapshot.status != "unlocked" -> ScreenRoute.Auth
                isCreating || editingItem != null -> ScreenRoute.ItemEditor(
                    initial = editingItem,
                    defaultCipherType = createDefaultType,
                    defaultTemplateId = createDefaultTemplateId,
                    defaultOrganizationId = if (editingItem == null) createDefaultOrgId else null,
                    defaultCollectionIds = if (editingItem == null) createDefaultCollectionIds else emptyList(),
                )
                selectedItem != null -> ScreenRoute.ItemDetail(selectedItem!!)
                activeVaultBucket != null -> ScreenRoute.VaultBucket(activeVaultBucket!!)
                settingsSubRoute == SettingsSubRoute.Account -> ScreenRoute.AccountSettings
                settingsSubRoute == SettingsSubRoute.Appearance -> ScreenRoute.AppearanceSettings
                settingsSubRoute == SettingsSubRoute.Security -> ScreenRoute.SecuritySettings
                settingsSubRoute == SettingsSubRoute.Watchtower -> ScreenRoute.Watchtower
                settingsSubRoute == SettingsSubRoute.DeviceRequests -> ScreenRoute.DeviceRequests
                else -> ScreenRoute.MainTabs
            }

            AsterWardenTheme(themePref = prefs.theme) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    Box(modifier = Modifier.fillMaxSize()) {
                        // Unified Native Push / Pop Horizontal Slide Transitions for ALL Vault & Settings pages
                        AnimatedContent(
                            targetState = currentRoute,
                            contentKey = { it.routeKey },
                            label = "aster_route_transition",
                            transitionSpec = {
                                val animSpec = tween<androidx.compose.ui.unit.IntOffset>(240, easing = FastOutSlowInEasing)
                                val fadeSpec = tween<Float>(240, easing = FastOutSlowInEasing)
                                when {
                                    targetState.depth > initialState.depth -> {
                                        // Push deeper: new solid page slides in on top from right, previous shifts slightly left
                                        ContentTransform(
                                            targetContentEnter = slideInHorizontally(animSpec) { it },
                                            initialContentExit = slideOutHorizontally(animSpec) { -it / 4 } + fadeOut(fadeSpec, targetAlpha = 0.88f),
                                            targetContentZIndex = targetState.depth.toFloat(),
                                        )
                                    }
                                    targetState.depth < initialState.depth -> {
                                        // Pop back: exiting page stays on top sliding out right, previous glides out from underneath
                                        ContentTransform(
                                            targetContentEnter = slideInHorizontally(animSpec) { -it / 4 } + fadeIn(fadeSpec, initialAlpha = 0.88f),
                                            initialContentExit = slideOutHorizontally(animSpec) { it },
                                            targetContentZIndex = targetState.depth.toFloat(),
                                        )
                                    }
                                    else -> {
                                        ContentTransform(
                                            targetContentEnter = fadeIn(tween(180)),
                                            initialContentExit = fadeOut(tween(140)),
                                            targetContentZIndex = targetState.depth.toFloat(),
                                        )
                                    }
                                }
                            },
                        ) { route ->
                            when (route) {
                                ScreenRoute.Auth -> {
                                    AuthScreen(
                                        activity = this@MainActivity,
                                        snapshot = snapshot,
                                        i18n = i18n,
                                        webAuthnCallback = webAuthnCallback,
                                        onConsumeWebAuthnCallback = { webAuthnCallbackFlow.value = null },
                                        onSnapshotUpdated = { snapshot = it },
                                        onToast = ::toast,
                                    )
                                }
                                is ScreenRoute.ItemEditor -> {
                                    ItemEditorScreen(
                                        usernameOptions = remember(snapshot.items) {
                                            snapshot.items.asSequence().filter {
                                                !it.reprompt && it.archivedDate.isNullOrBlank() && it.deletedDate.isNullOrBlank()
                                            }.mapNotNull { it.login?.username?.trim()?.takeIf(String::isNotEmpty) }
                                                .groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.map { it.key }
                                        },
                                        initial = route.initial,
                                        saving = savingItem,
                                        defaultCipherType = route.defaultCipherType,
                                        defaultTemplateId = route.defaultTemplateId,
                                        defaultOrganizationId = route.defaultOrganizationId,
                                        defaultCollectionIds = route.defaultCollectionIds,
                                        templates = VaultTemplates.allTemplates(snapshot.items),
                                        folders = snapshot.folders,
                                        organizations = snapshot.organizations,
                                        collections = snapshot.collections,
                                        i18n = i18n,
                                        onCancel = {
                                            isCreating = false
                                            editingItem = null
                                            createDefaultTemplateId = null
                                            createDefaultOrgId = null
                                            createDefaultCollectionIds = emptyList()
                                        },
                                        onSave = { built ->
                                            if (!savingItem) {
                                                savingItem = true
                                                scope.launch {
                                                runCatching { NativeBridge.saveItem(built, deferSync = true) }
                                                    .onSuccess { snap ->
                                                        snapshot = snap
                                                        selectedItem = snap.items.find { it.id == built.id } ?: selectedItem
                                                        isCreating = false
                                                        editingItem = null
                                                        createDefaultTemplateId = null
                                                        createDefaultOrgId = null
                                                        createDefaultCollectionIds = emptyList()
                                                        toast(if (snap.syncStatus.pendingCount > 0)
                                                            i18n.l("已保存到本机，等待同步", "Saved locally. Sync pending.")
                                                        else i18n.l("已加密保存", "Saved securely"))
                                                    }
                                                    .onFailure { toast(i18n.localizeError(it.message)) }
                                                savingItem = false
                                                }
                                            }
                                        },
                                    )
                                }
                                is ScreenRoute.ItemDetail -> {
                                    val latest = snapshot.items.find { it.id == route.item.id }
                                        ?: snapshot.trashedItems.find { it.id == route.item.id }
                                        ?: route.item
                                    val authorizedEntry = authorizedRepromptItems[latest.id]
                                    val isRepromptAuthorized = !latest.reprompt || (
                                        authorizedEntry != null &&
                                            authorizedEntry.accountId == snapshot.accountId &&
                                            authorizedEntry.revisionDate == latest.revisionDate &&
                                            authorizedEntry.localVersion == latest.localVersion
                                    )
                                    val displayItem = if (latest.reprompt && isRepromptAuthorized) {
                                        authorizedEntry!!.item
                                    } else {
                                        latest
                                    }
                                    val isV2ReadOnly = snapshot.readOnly || (snapshot.encryptionVersion == 2 && !snapshot.v2Write)
                                    ItemDetailScreen(
                                        item = displayItem,
                                        requiresReprompt = latest.reprompt && !isRepromptAuthorized,
                                        onAuthorizeReprompt = { masterPwd ->
                                            runCatching {
                                                val full = NativeBridge.authorizeItemReprompt(latest.id, masterPwd)
                                                authorizedRepromptItems = authorizedRepromptItems + (
                                                    latest.id to AuthorizedRepromptEntry(
                                                        accountId = snapshot.accountId,
                                                        revisionDate = latest.revisionDate,
                                                        localVersion = latest.localVersion,
                                                        item = full,
                                                    )
                                                )
                                                full
                                            }
                                        },
                                        readOnly = isV2ReadOnly,
                                        hasPremium = snapshot.hasPremium,
                                        folders = snapshot.folders,
                                        organizations = snapshot.organizations,
                                        collections = snapshot.collections,
                                        i18n = i18n,
                                        iconBaseUrl = iconBaseUrl,
                                        showFavicons = prefs.showFavicons,
                                        onBack = { selectedItem = null },
                                        onEdit = {
                                            if (!latest.reprompt || isRepromptAuthorized) {
                                                editingItem = displayItem
                                            }
                                        },
                                        onShareToOrg = { orgId, colIds ->
                                            scope.launch {
                                                runCatching { NativeBridge.shareItemToOrg(latest.id, orgId, colIds) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        toast(i18n.l("已共享到组织", "Shared to organization"))
                                                    }
                                                    .onFailure { toast(i18n.localizeError(it.message)) }
                                            }
                                        },
                                        onUpdateCollections = { colIds ->
                                            scope.launch {
                                                runCatching { NativeBridge.updateItemCollections(latest.id, colIds) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        toast(i18n.l("已更新组织集合", "Updated collections"))
                                                    }
                                                    .onFailure { toast(i18n.localizeError(it.message)) }
                                            }
                                        },
                                        onToggleFavorite = {
                                            scope.launch {
                                                runCatching { NativeBridge.toggleFavorite(latest.id) }
                                                    .onSuccess { snapshot = it }
                                            }
                                        },
                                        onArchive = {
                                            scope.launch {
                                                runCatching { NativeBridge.setArchived(latest.id, latest.archivedDate.isNullOrBlank()) }
                                                    .onSuccess { snapshot = it; selectedItem = null }
                                                    .onFailure { toast(i18n.localizeError(it.message)) }
                                            }
                                        },
                                        onDelete = {
                                            scope.launch {
                                                runCatching { NativeBridge.deleteItem(latest.id) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        selectedItem = null
                                                        toast(i18n.l("已移入回收站", "Moved to Trash"))
                                                    }
                                            }
                                        },
                                        onUploadAttachment = {
                                            pendingUploadCipherId = latest.id
                                            (application as? AsterWardenApp)?.setTransientExternalFlowActive(true)
                                            uploadAttachmentLauncher.launch(arrayOf("*/*"))
                                        },
                                        onDownloadAttachment = { att ->
                                            pendingDownloadAttachment = latest.id to att.id
                                            (application as? AsterWardenApp)?.setTransientExternalFlowActive(true)
                                            downloadAttachmentLauncher.launch(att.fileName.ifBlank { "attachment.bin" })
                                        },
                                        onDeleteAttachment = { attId ->
                                            scope.launch {
                                                runCatching { NativeBridge.deleteAttachment(latest.id, attId) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        toast(i18n.l("附件已删除", "Attachment deleted"))
                                                    }
                                                    .onFailure { toast(i18n.localizeError(it.message)) }
                                            }
                                        },
                                        onCopySecret = { label, value ->
                                            OtpClipboardNotifier.copySensitive(
                                                applicationContext,
                                                OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL,
                                                value,
                                                prefs.clipboardClearSeconds,
                                            )
                                            toast(
                                                if (prefs.clipboardClearSeconds > 0) i18n.l("已复制$label（${prefs.clipboardClearSeconds}秒后清空）", "Copied $label (${prefs.clipboardClearSeconds}s)")
                                                else i18n.l("已复制$label", "Copied $label"),
                                            )
                                        },
                                    )
                                }
                                is ScreenRoute.VaultBucket -> {
                                    VaultBucketScreen(
                                        bucket = route.bucket,
                                        snapshot = snapshot,
                                        i18n = i18n,
                                        iconBaseUrl = iconBaseUrl,
                                        showFavicons = prefs.showFavicons,
                                        onBack = { activeVaultBucket = null },
                                        onSelectItem = { selectedItem = it },
                                        onCreateInBucket = { ct, tplId, orgId, colIds ->
                                            editingItem = null
                                            createDefaultType = ct
                                            createDefaultTemplateId = tplId
                                            createDefaultOrgId = orgId
                                            createDefaultCollectionIds = colIds
                                            isCreating = true
                                        },
                                        onRestoreItem = { id ->
                                            scope.launch {
                                                runCatching { NativeBridge.restoreItem(id) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        toast(i18n.l("已从回收站恢复", "Restored from Trash"))
                                                    }
                                                    .onFailure { err ->
                                                        if (isRepromptRequiredError(err.message)) {
                                                            val target = snapshot.trashedItems.find { it.id == id }
                                                                ?: VaultItem(id = id, reprompt = true)
                                                            trashRepromptPwd = ""
                                                            trashRepromptError = null
                                                            pendingTrashReprompt = PendingTrashRepromptAction.Restore(target)
                                                        } else {
                                                            toast(i18n.localizeError(err.message))
                                                        }
                                                    }
                                            }
                                        },
                                        onPermanentDeleteItem = { id ->
                                            scope.launch {
                                                runCatching { NativeBridge.permanentDeleteItem(id) }
                                                    .onSuccess {
                                                        snapshot = it
                                                        toast(i18n.l("已彻底删除", "Deleted permanently"))
                                                    }
                                                    .onFailure { err ->
                                                        if (isRepromptRequiredError(err.message)) {
                                                            val target = snapshot.trashedItems.find { it.id == id }
                                                                ?: VaultItem(id = id, reprompt = true)
                                                            trashRepromptPwd = ""
                                                            trashRepromptError = null
                                                            pendingTrashReprompt = PendingTrashRepromptAction.PermanentDelete(target)
                                                        } else {
                                                            toast(i18n.localizeError(err.message))
                                                        }
                                                    }
                                            }
                                        },
                                    )
                                }
                                ScreenRoute.AccountSettings -> {
                                    AccountSettingsScreen(
                                        snapshot = snapshot,
                                        i18n = i18n,
                                        syncing = syncing,
                                        onBack = { settingsSubRoute = null },
                                        onSync = { doSync() },
                                        onExportFormat = { fmt, pwd, masterPwd ->
                                            pendingExportFormat = fmt
                                            pendingExportPassword = pwd
                                            pendingExportMasterPassword = masterPwd
                                            val fileName = when (fmt) {
                                                "encrypted_json" -> "asterwarden-export.encrypted.json"
                                                "csv" -> "asterwarden-bitwarden.csv"
                                                "1pux" -> "asterwarden-1password.1pux"
                                                "1password_csv" -> "asterwarden-1password.csv"
                                                "chrome_csv" -> "asterwarden-chrome.csv"
                                                "cxf" -> "asterwarden-exchange.cxf.json"
                                                else -> "asterwarden-export.json"
                                            }
                                            (application as? AsterWardenApp)?.setTransientExternalFlowActive(true)
                                            exportVaultLauncher.launch(fileName)
                                        },
                                        onImportVault = {
                                            (application as? AsterWardenApp)?.setTransientExternalFlowActive(true)
                                            importVaultLauncher.launch(arrayOf("application/json", "*/*"))
                                        },
                                        onLogout = {
                                            scope.launch {
                                                BiometricKeystoreManager.clearEnrollment(this@MainActivity)
                                                clearSensitiveUiState()
                                                runCatching { NativeBridge.logout() }.onSuccess {
                                                    snapshot = it
                                                }
                                            }
                                        },
                                        onToast = ::toast,
                                    )
                                }
                                ScreenRoute.AppearanceSettings -> {
                                    AppearanceSettingsScreen(
                                        prefs = prefs,
                                        i18n = i18n,
                                        onBack = { settingsSubRoute = null },
                                        onUpdatePrefs = { next ->
                                            prefs = next
                                            scope.launch { runCatching { NativeBridge.savePrefs(next) } }
                                        },
                                    )
                                }
                                ScreenRoute.SecuritySettings -> {
                                    SecuritySettingsScreen(
                                        activity = this@MainActivity,
                                        accountId = snapshot.accountId.orEmpty(),
                                        pinEnabled = snapshot.pinEnabled,
                                        onSnapshotUpdate = { snapshot = it },
                                        prefs = prefs,
                                        i18n = i18n,
                                        onBack = { settingsSubRoute = null },
                                        onUpdatePrefs = { next ->
                                            val autoLockChanged = next.autoLockMinutes != prefs.autoLockMinutes
                                            prefs = next
                                            scope.launch {
                                                runCatching { NativeBridge.savePrefs(next) }
                                                if (autoLockChanged) {
                                                    runCatching { NativeBridge.setAutoLockMinutes(next.autoLockMinutes) }
                                                }
                                            }
                                        },
                                        onToast = ::toast,
                                    )
                                }
                                ScreenRoute.Watchtower -> {
                                    WatchtowerScreen(
                                        snapshot = snapshot,
                                        i18n = i18n,
                                        iconBaseUrl = iconBaseUrl,
                                        showFavicons = prefs.showFavicons,
                                        onBack = { settingsSubRoute = null },
                                        onSelectItem = { item -> selectedItem = item },
                                        onToast = ::toast,
                                    )
                                }
                                ScreenRoute.DeviceRequests -> {
                                    DeviceRequestsScreen(
                                        i18n = i18n,
                                        onBack = { settingsSubRoute = null },
                                        onToast = ::toast,
                                    )
                                }
                                ScreenRoute.MainTabs -> {
                                    Scaffold(
                                        containerColor = MaterialTheme.colorScheme.background,
                                        bottomBar = {
                                            NavigationBar(
                                                containerColor = MaterialTheme.colorScheme.surface,
                                                tonalElevation = 0.dp,
                                            ) {
                                                val navColors = NavigationBarItemDefaults.colors(
                                                    selectedIconColor = AsterBlue,
                                                    selectedTextColor = AsterBlue,
                                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                                NavigationBarItem(
                                                    selected = tab == "vault",
                                                    onClick = { tab = "vault" },
                                                    icon = { Icon(Icons.Default.Key, null, modifier = Modifier.size(20.dp)) },
                                                    label = { Text(i18n.l("密码库", "Vault"), fontSize = 10.5.sp) },
                                                    colors = navColors,
                                                )
                                                NavigationBarItem(
                                                    selected = tab == "generator",
                                                    onClick = { tab = "generator" },
                                                    icon = { Icon(Icons.Default.Casino, null, modifier = Modifier.size(20.dp)) },
                                                    label = { Text(i18n.l("生成器", "Generator"), fontSize = 10.5.sp) },
                                                    colors = navColors,
                                                )
                                                NavigationBarItem(
                                                    selected = tab == "send",
                                                    onClick = { tab = "send" },
                                                    icon = { Icon(Icons.AutoMirrored.Filled.Send, null, modifier = Modifier.size(20.dp)) },
                                                    label = { Text("Send", fontSize = 10.5.sp) },
                                                    colors = navColors,
                                                )
                                                NavigationBarItem(
                                                    selected = tab == "settings",
                                                    onClick = { tab = "settings" },
                                                    icon = { Icon(Icons.Default.Settings, null, modifier = Modifier.size(20.dp)) },
                                                    label = { Text(i18n.l("设置", "Settings"), fontSize = 10.5.sp) },
                                                    colors = navColors,
                                                )
                                            }
                                        },
                                    ) { tabPadding ->
                                        Box(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .padding(bottom = tabPadding.calculateBottomPadding()),
                                        ) {
                                            AnimatedContent(
                                                targetState = tab,
                                                label = "aster_tab_transition",
                                                transitionSpec = {
                                                    fadeIn(tween(150)).togetherWith(fadeOut(tween(120)))
                                                },
                                            ) { curTab ->
                                                when (curTab) {
                                                    "generator" -> {
                                                        GeneratorScreen(
                                                            i18n = i18n,
                                                            defaultEmail = snapshot.account?.email ?: "",
                                                            onCopySecret = { label, value ->
                                                                OtpClipboardNotifier.copySensitive(
                                                                    applicationContext,
                                                                    OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL,
                                                                    value,
                                                                    prefs.clipboardClearSeconds,
                                                                )
                                                                toast(i18n.l("已复制$label", "Copied $label"))
                                                            },
                                                            onToast = ::toast,
                                                        )
                                                    }
                                                    "send" -> {
                                                        SendScreen(
                                                            snapshot = snapshot,
                                                            i18n = i18n,
                                                            onSnapshotUpdated = { snapshot = it },
                                                            onCopySecret = { label, value ->
                                                                OtpClipboardNotifier.copySensitive(
                                                                    applicationContext,
                                                                    OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL,
                                                                    value,
                                                                    prefs.clipboardClearSeconds,
                                                                )
                                                                toast(
                                                                    if (prefs.clipboardClearSeconds > 0) i18n.l("已复制$label（${prefs.clipboardClearSeconds}秒后清空）", "Copied $label")
                                                                    else i18n.l("已复制$label", "Copied $label"),
                                                                )
                                                            },
                                                            onToast = ::toast,
                                                        )
                                                    }
                                                    "settings" -> {
                                                        SettingsScreen(
                                                            activity = this@MainActivity,
                                                            snapshot = snapshot,
                                                            prefs = prefs,
                                                            i18n = i18n,
                                                            syncing = syncing,
                                                            onSync = { doSync() },
                                                            onOpenAccount = { settingsSubRoute = SettingsSubRoute.Account },
                                                            onOpenAppearance = { settingsSubRoute = SettingsSubRoute.Appearance },
                                                            onOpenSecurity = { settingsSubRoute = SettingsSubRoute.Security },
                                                            onOpenWatchtower = { settingsSubRoute = SettingsSubRoute.Watchtower },
                                                            onOpenDeviceRequests = { settingsSubRoute = SettingsSubRoute.DeviceRequests },
                                                            onLock = {
                                                                scope.launch {
                                                                    clearSensitiveUiState()
                                                                    runCatching { NativeBridge.lock() }.onSuccess {
                                                                        snapshot = it
                                                                    }
                                                                }
                                                            },
                                                        )
                                                    }
                                                    else -> {
                                                        VaultListScreen(
                                                            snapshot = snapshot,
                                                            i18n = i18n,
                                                            iconBaseUrl = iconBaseUrl,
                                                            showFavicons = prefs.showFavicons,
                                                            syncing = syncing,
                                                            onSync = { doSync() },
                                                            onClearUnconfirmedWrites = {
                                                                scope.launch {
                                                                    runCatching { NativeBridge.clearUnconfirmedWrites() }
                                                                        .onSuccess { snap ->
                                                                            snapshot = snap
                                                                            toast(i18n.l("已清除待确认写入提醒", "Marked unconfirmed writes as checked"))
                                                                        }
                                                                        .onFailure { toast(i18n.localizeError(it.message)) }
                                                                }
                                                            },
                                                            onInspectUnconfirmedCreate = { seq ->
                                                                withContext(Dispatchers.IO) {
                                                                    NativeBridge.inspectUnconfirmedCreate(seq)
                                                                }
                                                            },
                                                            onResolveUnconfirmedOp = { seq, discard, matchedRemoteId, matchedRemoteRevision, expectedAttempts, expectedDecisionToken ->
                                                                scope.launch {
                                                                    syncing = true
                                                                    runCatching {
                                                                        NativeBridge.resolveUnconfirmedOp(
                                                                            seq = seq,
                                                                            discard = discard,
                                                                            matchedRemoteId = matchedRemoteId,
                                                                            matchedRemoteRevision = matchedRemoteRevision,
                                                                            expectedAttempts = expectedAttempts,
                                                                            expectedDecisionToken = expectedDecisionToken,
                                                                        )
                                                                    }
                                                                        .onSuccess { snap ->
                                                                            snapshot = snap
                                                                            when {
                                                                                discard && !matchedRemoteId.isNullOrBlank() -> {
                                                                                    if (snap.syncStatus.pendingCount == 0) {
                                                                                        toast(i18n.l("已关联服务器项目并同步本地修改", "Linked to server item and synced local edits"))
                                                                                    } else {
                                                                                        toast(i18n.l("已关联服务器项目，本地修改等待同步", "Linked to server item. Local edits pending sync."))
                                                                                    }
                                                                                }
                                                                                discard -> {
                                                                                    toast(i18n.l("已永久丢弃待确认操作", "Permanently discarded pending operation"))
                                                                                }
                                                                                else -> {
                                                                                    if (snap.unconfirmedPendingOps.any { it.seq == seq }) {
                                                                                        toast(i18n.l("重试结果仍未确认，请再次检查服务器", "Retry result still unconfirmed. Please check the server again."))
                                                                                    } else if (snap.unconfirmedPendingOps.isEmpty()) {
                                                                                        runCatching { NativeBridge.sync() }
                                                                                            .onSuccess { synced ->
                                                                                                snapshot = synced
                                                                                                toast(i18n.l("已重试并同步", "Retried and synced"))
                                                                                            }
                                                                                            .onFailure { err ->
                                                                                                val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                                                                                                if (latest != null) snapshot = latest
                                                                                                toast(i18n.localizeError(err.message))
                                                                                            }
                                                                                    } else {
                                                                                        toast(i18n.l("已重新上传，仍有其他项目等待核对", "Retried upload. Other items still need review."))
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        .onFailure { err ->
                                                                            val isStale = err.message?.contains("Stale decision", ignoreCase = true) == true
                                                                            if (isStale) {
                                                                                val latest = runCatching { NativeBridge.getSnapshot() }.getOrNull()
                                                                                if (latest != null) snapshot = latest
                                                                                toast(i18n.l("该待确认操作状态已变化，已自动刷新最新状态", "This operation has already changed. Status refreshed."))
                                                                            } else {
                                                                                toast(i18n.localizeError(err.message))
                                                                            }
                                                                        }
                                                                    syncing = false
                                                                }
                                                            },
                                                            onLock = {
                                                                scope.launch {
                                                                    clearSensitiveUiState()
                                                                    runCatching { NativeBridge.lock() }.onSuccess {
                                                                        snapshot = it
                                                                    }
                                                                }
                                                            },
                                                            onOpenBucket = { activeVaultBucket = it },
                                                            onSelectItem = { selectedItem = it },
                                                            onCreateItem = { cType, tplId ->
                                                                createDefaultType = cType
                                                                createDefaultTemplateId = tplId
                                                                createDefaultOrgId = null
                                                                createDefaultCollectionIds = emptyList()
                                                                editingItem = null
                                                                isCreating = true
                                                            },
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (pendingEncryptedImportRaw != null) {
                            AlertDialog(
                                onDismissRequest = {
                                    if (!importingEncrypted) {
                                        pendingEncryptedImportRaw = null
                                        importPasswordInput = ""
                                        importPasswordError = null
                                    }
                                },
                                title = {
                                    Text(
                                        i18n.l("输入加密备份密码", "Enter Import Password"),
                                        fontSize = 15.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text(
                                            i18n.l(
                                                "此 Bitwarden 加密 JSON 文件受密码保护，请输入导出时设置的密码进行解密导入。",
                                                "This Bitwarden encrypted JSON file is password-protected. Enter the export password to decrypt and import it.",
                                            ),
                                            fontSize = 12.5.sp,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        OutlinedTextField(
                                            value = importPasswordInput,
                                            onValueChange = {
                                                importPasswordInput = it
                                                importPasswordError = null
                                            },
                                            label = {
                                                Text(
                                                    i18n.l("导出密码", "Export Password"),
                                                    fontSize = 12.sp,
                                                )
                                            },
                                            visualTransformation = if (importPasswordVisible) {
                                                VisualTransformation.None
                                            } else {
                                                PasswordVisualTransformation()
                                            },
                                            trailingIcon = {
                                                IconButton(onClick = { importPasswordVisible = !importPasswordVisible }) {
                                                    Icon(
                                                        if (importPasswordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                                        contentDescription = null,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                }
                                            },
                                            singleLine = true,
                                            enabled = !importingEncrypted,
                                            isError = importPasswordError != null,
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        if (importPasswordError != null) {
                                            Text(
                                                importPasswordError!!,
                                                color = MaterialTheme.colorScheme.error,
                                                fontSize = 11.5.sp,
                                            )
                                        }
                                    }
                                },
                                confirmButton = {
                                    Button(
                                        onClick = {
                                            val raw = pendingEncryptedImportRaw ?: return@Button
                                            val pwd = importPasswordInput
                                            if (pwd.isEmpty() || importingEncrypted) return@Button
                                            importingEncrypted = true
                                            importPasswordError = null
                                            scope.launch {
                                                runCatching {
                                                    NativeBridge.importVault(raw, password = pwd, format = "encrypted_json")
                                                }.onSuccess { res ->
                                                    snapshot = res.snapshot
                                                    pendingEncryptedImportRaw = null
                                                    importPasswordInput = ""
                                                    importPasswordError = null
                                                    toast(
                                                        if (res.failed > 0 || res.unconfirmed > 0) {
                                                            "${i18n.l("导入完成", "Import finished")}: ${res.imported} · ${i18n.l("失败", "Failed")}: ${res.failed} · ${i18n.l("待确认", "Unconfirmed")}: ${res.unconfirmed}"
                                                        } else {
                                                            i18n.l("已导入 ${res.imported} 项凭证并后台同步", "Imported ${res.imported} items")
                                                        },
                                                    )
                                                }.onFailure { err ->
                                                    importPasswordError = i18n.localizeError(err.message)
                                                }
                                                importingEncrypted = false
                                            }
                                        },
                                        enabled = importPasswordInput.isNotEmpty() && !importingEncrypted,
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        if (importingEncrypted) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(14.dp),
                                                strokeWidth = 2.dp,
                                                color = MaterialTheme.colorScheme.onPrimary,
                                            )
                                        } else {
                                            Text(i18n.l("解密并导入", "Decrypt & Import"), fontSize = 12.5.sp)
                                        }
                                    }
                                },
                                dismissButton = {
                                    TextButton(
                                        onClick = {
                                            pendingEncryptedImportRaw = null
                                            importPasswordInput = ""
                                            importPasswordError = null
                                        },
                                        enabled = !importingEncrypted,
                                    ) {
                                        Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                                    }
                                },
                            )
                        }

                        if (pendingTrashReprompt != null) {
                            val action = pendingTrashReprompt!!
                            val isRestore = action is PendingTrashRepromptAction.Restore
                            AlertDialog(
                                onDismissRequest = {
                                    if (!trashRepromptBusy) {
                                        pendingTrashReprompt = null
                                        trashRepromptPwd = ""
                                        trashRepromptError = null
                                    }
                                },
                                title = {
                                    Text(
                                        i18n.l("需要验证主密码", "Master Password Required"),
                                        fontSize = 15.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text(
                                            if (isRestore) {
                                                i18n.l(
                                                    "恢复受主密码保护的项目「${action.item.name}」前需要验证主密码。",
                                                    "Verify your master password to restore protected item \"${action.item.name}\".",
                                                )
                                            } else {
                                                i18n.l(
                                                    "彻底删除受主密码保护的项目「${action.item.name}」前需要验证主密码。",
                                                    "Verify your master password to permanently delete protected item \"${action.item.name}\".",
                                                )
                                            },
                                            fontSize = 12.5.sp,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        OutlinedTextField(
                                            value = trashRepromptPwd,
                                            onValueChange = {
                                                trashRepromptPwd = it
                                                trashRepromptError = null
                                            },
                                            label = { Text(i18n.l("主密码", "Master Password"), fontSize = 12.sp) },
                                            visualTransformation = PasswordVisualTransformation(),
                                            singleLine = true,
                                            enabled = !trashRepromptBusy,
                                            isError = trashRepromptError != null,
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        if (trashRepromptError != null) {
                                            Text(
                                                trashRepromptError!!,
                                                color = MaterialTheme.colorScheme.error,
                                                fontSize = 11.5.sp,
                                            )
                                        }
                                    }
                                },
                                confirmButton = {
                                    Button(
                                        onClick = {
                                            val pwd = trashRepromptPwd
                                            if (pwd.isEmpty() || trashRepromptBusy) return@Button
                                            trashRepromptBusy = true
                                            trashRepromptError = null
                                            scope.launch {
                                                try {
                                                    NativeBridge.authorizeItemReprompt(action.item.id, pwd)
                                                    val updated = when (action) {
                                                        is PendingTrashRepromptAction.Restore ->
                                                            NativeBridge.restoreItem(action.item.id)
                                                        is PendingTrashRepromptAction.PermanentDelete ->
                                                            NativeBridge.permanentDeleteItem(action.item.id)
                                                    }
                                                    snapshot = updated
                                                    pendingTrashReprompt = null
                                                    trashRepromptError = null
                                                    toast(
                                                        if (isRestore) i18n.l("已从回收站恢复", "Restored from Trash")
                                                        else i18n.l("已彻底删除", "Deleted permanently"),
                                                    )
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (err: Throwable) {
                                                    trashRepromptError = i18n.localizeError(err.message)
                                                } finally {
                                                    trashRepromptPwd = ""
                                                    trashRepromptBusy = false
                                                }
                                            }
                                        },
                                        enabled = trashRepromptPwd.isNotEmpty() && !trashRepromptBusy,
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        if (trashRepromptBusy) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(14.dp),
                                                strokeWidth = 2.dp,
                                                color = MaterialTheme.colorScheme.onPrimary,
                                            )
                                        } else {
                                            Text(
                                                if (isRestore) i18n.l("验证并恢复", "Verify & Restore")
                                                else i18n.l("验证并彻底删除", "Verify & Delete"),
                                                fontSize = 12.5.sp,
                                            )
                                        }
                                    }
                                },
                                dismissButton = {
                                    TextButton(
                                        onClick = {
                                            pendingTrashReprompt = null
                                            trashRepromptPwd = ""
                                            trashRepromptError = null
                                        },
                                        enabled = !trashRepromptBusy,
                                    ) {
                                        Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                                    }
                                },
                            )
                        }

                        SnackbarHost(
                            hostState = snackbarHostState,
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .navigationBarsPadding()
                                .padding(bottom = if (currentRoute is ScreenRoute.MainTabs) 82.dp else 12.dp),
                        )
                    }
                }
            }
        }
    }
}
