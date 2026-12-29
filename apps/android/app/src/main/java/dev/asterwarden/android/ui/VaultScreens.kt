package dev.asterwarden.android.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.asterwarden.android.core.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Date
import java.util.Locale

private fun formatUnconfirmedTimestamp(ts: Long): String? {
    if (ts <= 0L) return null
    return runCatching {
        val ms = if (ts > 1_000_000_000_000L) ts else ts * 1000L
        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(ms))
    }.getOrNull()
}

private fun formatIsoTimestampShort(raw: String?): String? {
    val trimmed = raw?.trim().orEmpty()
    if (trimmed.isEmpty()) return null
    val noFrac = trimmed.substringBefore('.').removeSuffix("Z")
    return if (noFrac.length >= 16) noFrac.take(16).replace('T', ' ') else noFrac.replace('T', ' ')
}

private fun resolveUnconfirmedDisplayName(op: UnconfirmedPendingOp, snapshot: VaultSnapshot): String {
    op.itemName?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    op.targetId?.let { tid ->
        snapshot.items.firstOrNull { it.id == tid }?.name?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        snapshot.folders.firstOrNull { it.id == tid }?.name?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        if (tid.isNotBlank()) return tid
    }
    return "#${op.seq}"
}

sealed class VaultBucket {
    data object Favorites : VaultBucket()
    data class Type(val cipherType: String) : VaultBucket()
    data class Template(val templateId: String, val title: String) : VaultBucket()
    data class Folder(val folderId: String, val folderName: String) : VaultBucket()
    data class Collection(val collectionId: String, val collectionName: String) : VaultBucket()
    data class CollectionGroup(val title: String, val collectionIds: List<String>) : VaultBucket()
    data class Organization(val orgId: String, val orgName: String) : VaultBucket()
    data object NoFolder : VaultBucket()
    data object Archive : VaultBucket()
    data object Trash : VaultBucket()
}

@Composable
fun VaultListScreen(
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    iconBaseUrl: String,
    showFavicons: Boolean,
    syncing: Boolean,
    onSync: () -> Unit,
    onClearUnconfirmedWrites: () -> Unit = {},
    onInspectUnconfirmedCreate: suspend (Long) -> Result<UnconfirmedCreateCheckResult> = {
        Result.failure(UnsupportedOperationException("Not configured"))
    },
    onResolveUnconfirmedOp: (
        seq: Long,
        discard: Boolean,
        matchedRemoteId: String?,
        matchedRemoteRevision: String?,
        expectedAttempts: Long?,
        expectedDecisionToken: String?,
    ) -> Unit = { _, _, _, _, _, _ -> },
    onLock: () -> Unit,
    onOpenBucket: (VaultBucket) -> Unit,
    onSelectItem: (VaultItem) -> Unit,
    onCreateItem: (cipherType: String, templateId: String?) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val coroutineScope = rememberCoroutineScope()

    var inspectTargetOp by remember { mutableStateOf<UnconfirmedPendingOp?>(null) }
    var inspectingServer by remember { mutableStateOf(false) }
    var inspectResult by remember { mutableStateOf<UnconfirmedCreateCheckResult?>(null) }
    var inspectError by remember { mutableStateOf<String?>(null) }
    var pendingRetryDialog by remember { mutableStateOf<Triple<UnconfirmedPendingOp, Long, String?>?>(null) }
    var pendingDiscardOp by remember { mutableStateOf<UnconfirmedPendingOp?>(null) }

    fun runInspectServer(op: UnconfirmedPendingOp) {
        inspectTargetOp = op
        inspectingServer = true
        inspectResult = null
        inspectError = null
        coroutineScope.launch {
            val res = onInspectUnconfirmedCreate(op.seq)
            if (inspectTargetOp?.seq == op.seq) {
                res.onSuccess { check ->
                    inspectResult = check
                    inspectError = null
                }.onFailure { err ->
                    inspectResult = null
                    inspectError = i18n.localizeError(err.message)
                }
                inspectingServer = false
            }
        }
    }

    var isSearchMode by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var sortMode by androidx.compose.runtime.saveable.rememberSaveable { mutableIntStateOf(0) }
    var foldersExpanded by remember { mutableStateOf(true) }
    var orgsExpanded by remember { mutableStateOf(true) }
    var collapsedOrgIds by remember { mutableStateOf(setOf<String>()) }
    var expandedColKeys by remember { mutableStateOf(setOf<String>()) }
    var hiddenExpanded by remember { mutableStateOf(false) }
    var dismissAutofillGuide by remember { mutableStateOf(false) }
    val searchFocusRequester = remember { FocusRequester() }

    BackHandler(enabled = isSearchMode) {
        isSearchMode = false
        query = ""
        focusManager.clearFocus()
        keyboardController?.hide()
    }

    LaunchedEffect(isSearchMode) {
        if (isSearchMode) {
            delay(60)
            runCatching { searchFocusRequester.requestFocus() }
            keyboardController?.show()
        }
    }

    fun checkAutofillEnabled(): Boolean {
        val afm = context.getSystemService(AutofillManager::class.java)
        return afm?.hasEnabledAutofillServices() == true
    }

    var isSystemAutofillEnabled by remember { mutableStateOf(checkAutofillEnabled()) }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                isSystemAutofillEnabled = checkAutofillEnabled()
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    // Single-pass counts for blazing-fast directory overview (even with 1,000+ items!)
    var templatesExpanded by remember { mutableStateOf(true) }
    val allTemplates = remember(snapshot.items) { VaultTemplates.allTemplates(snapshot.items) }
    val stats = remember(snapshot.items) {
        var fav = 0; var login = 0; var card = 0; var identity = 0; var note = 0; var ssh = 0; var noFolder = 0; var archived = 0
        val folderCounts = mutableMapOf<String, Int>()
        val templateCounts = mutableMapOf<String, Int>()
        for (it in snapshot.items) {
            if (VaultTemplates.isTemplateDefinition(it)) continue
            if (!it.archivedDate.isNullOrBlank()) {
                archived++
                continue
            }
            if (it.favorite) fav++
            val tplId = VaultTemplates.resolveTemplateId(it)
            if (tplId != null) {
                templateCounts[tplId] = (templateCounts[tplId] ?: 0) + 1
            } else {
                when (it.cipherType) {
                    "Login" -> login++
                    "Card" -> card++
                    "Identity" -> identity++
                    "SshKey" -> ssh++
                    else -> note++
                }
            }
            val fid = it.folderId
            if (fid.isNullOrBlank()) noFolder++ else folderCounts[fid] = (folderCounts[fid] ?: 0) + 1
        }
        Triple(
            mapOf(
                "fav" to fav, "Login" to login, "Card" to card,
                "Identity" to identity, "SecureNote" to note, "SshKey" to ssh,
                "noFolder" to noFolder, "archived" to archived,
            ),
            folderCounts,
            templateCounts,
        )
    }
    val typeCounts = stats.first
    val folderCounts = stats.second
    val templateCounts = stats.third

    val orgTree = remember(snapshot.organizations, snapshot.collections, snapshot.items, i18n.locale) {
        CollectionTreeBuilder.build(
            organizations = snapshot.organizations,
            collections = snapshot.collections,
            items = snapshot.items,
            fallbackOrgName = i18n.l("组织", "Organization"),
        )
    }

    val searchResults = remember(snapshot.items, query, sortMode, i18n.locale) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) emptyList()
        else snapshot.items.filter { item ->
            item.archivedDate.isNullOrBlank() && !VaultTemplates.isTemplateDefinition(item) && (
                item.name.lowercase().contains(q) ||
                    item.subtitle(i18n).lowercase().contains(q) ||
                    item.notes.lowercase().contains(q) ||
                    item.fields.any { !it.name.startsWith("aw:") && it.value.lowercase().contains(q) } ||
                    (item.login?.uris?.any { it.lowercase().contains(q) } == true)
                )
        }.sortedWith(vaultOrder(sortMode))
    }

    val favoriteQuickPicks = remember(snapshot.items) {
        snapshot.items
            .filter { it.archivedDate.isNullOrBlank() && it.favorite }
            .sortedBy { it.name.lowercase() }
            .take(8)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            if (!isSearchMode) {
                var showCreateMenu by remember { mutableStateOf(false) }
                Box {
                    FloatingActionButton(
                        onClick = { showCreateMenu = true },
                        containerColor = AsterBlue,
                        contentColor = Color.White,
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Icon(Icons.Default.Add, i18n.l("新建项目", "New item"))
                    }
                    DropdownMenu(
                        expanded = showCreateMenu,
                        onDismissRequest = { showCreateMenu = false },
                        modifier = Modifier.widthIn(min = 196.dp).heightIn(max = 420.dp),
                    ) {
                        listOf(
                            Triple("Login", i18n.l("登录账号", "Login"), Icons.Default.Language),
                            Triple("Card", i18n.l("支付卡", "Card"), Icons.Default.CreditCard),
                            Triple("Identity", i18n.l("身份资料", "Identity"), Icons.Default.Badge),
                            Triple("SecureNote", i18n.l("安全笔记", "Secure Note"), Icons.Default.Description),
                            Triple("SshKey", i18n.l("SSH 密钥", "SSH Key"), Icons.Default.Key),
                        ).forEach { (ct, lbl, ico) ->
                            DropdownMenuItem(
                                text = { Text(lbl, fontSize = 13.5.sp) },
                                leadingIcon = { Icon(ico, null, tint = AsterBlue, modifier = Modifier.size(18.dp)) },
                                onClick = {
                                    showCreateMenu = false
                                    onCreateItem(ct, null)
                                },
                            )
                        }
                        if (allTemplates.isNotEmpty()) {
                            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                            allTemplates.forEach { tpl ->
                                val accent = tpl.accentColor()
                                DropdownMenuItem(
                                    text = { Text(tpl.displayName(i18n), fontSize = 13.5.sp) },
                                    leadingIcon = {
                                        Box(
                                            modifier = Modifier
                                                .size(26.dp)
                                                .clip(RoundedCornerShape(7.dp))
                                                .background(accent.copy(alpha = 0.14f)),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Icon(tpl.iconVector(), null, tint = accent, modifier = Modifier.size(16.dp))
                                        }
                                    },
                                    onClick = {
                                        showCreateMenu = false
                                        onCreateItem("SecureNote", tpl.id)
                                    },
                                )
                            }
                        }
                    }
                }
            }
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .statusBarsPadding()
                .pointerInput(Unit) {
                    detectTapGestures(onTap = {
                        focusManager.clearFocus()
                        keyboardController?.hide()
                    })
                },
        ) {
            // Keep search and sync visible even when the directory scrolls.
            if (isSearchMode) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    IconButton(
                        onClick = {
                            isSearchMode = false
                            query = ""
                            focusManager.clearFocus()
                            keyboardController?.hide()
                        },
                        modifier = Modifier.size(38.dp),
                    ) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = i18n.l("返回", "Back"),
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Surface(
                        modifier = Modifier.weight(1f).height(42.dp),
                        shape = RoundedCornerShape(21.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.2.dp, AsterBlue.copy(alpha = 0.55f)),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(Icons.Default.Search, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                            Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                                if (query.isEmpty()) {
                                    Text(
                                        text = i18n.l("搜索 ${snapshot.items.size} 个项目...", "Search ${snapshot.items.size} items..."),
                                        fontSize = 14.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                BasicTextField(
                                    value = query,
                                    onValueChange = { query = it },
                                    singleLine = true,
                                    textStyle = TextStyle(
                                        fontSize = 14.sp,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    ),
                                    cursorBrush = SolidColor(AsterBlue),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .focusRequester(searchFocusRequester),
                                )
                            }
                            if (query.isNotEmpty()) {
                                Icon(
                                    Icons.Default.Clear,
                                    contentDescription = i18n.l("清空", "Clear"),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(17.dp).clickable { query = "" },
                                )
                            }
                        }
                    }
                }
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                ) {
                    Surface(
                        onClick = { isSearchMode = true },
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                        modifier = Modifier.fillMaxWidth().padding(end = 104.dp).heightIn(min = 48.dp),
                    ) {
                        Row(Modifier.padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Search, null, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(i18n.l("搜索密码库", "Search vault"), fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    // Top-Right Sync & Lock
                    Row(
                        modifier = Modifier.align(Alignment.CenterEnd),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        IconButton(onClick = onSync, enabled = !syncing, modifier = Modifier.size(48.dp)) {
                            if (syncing) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                            else Icon(Icons.Default.Sync, contentDescription = i18n.l("同步", "Sync"), modifier = Modifier.size(19.dp))
                        }
                        IconButton(onClick = onLock, modifier = Modifier.size(48.dp)) {
                            Icon(Icons.Default.Lock, contentDescription = i18n.l("锁定", "Lock"), modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            val pending = snapshot.syncStatus.pendingCount
            val needsAttention = snapshot.syncStatus.state == "needs_attention" || snapshot.unconfirmedPendingOps.isNotEmpty()
            val isOffline = !needsAttention && snapshot.syncStatus.state == "offline"
            val isError = !needsAttention && snapshot.syncStatus.state == "error"
            if (!isSearchMode && (needsAttention || pending > 0 || isOffline || isError)) {
                val pillBg = when {
                    needsAttention -> AsterAmber.copy(alpha = 0.14f)
                    isError -> AsterRose.copy(alpha = 0.12f)
                    isOffline -> AsterAmber.copy(alpha = 0.12f)
                    else -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f)
                }
                val pillBorder = when {
                    needsAttention -> AsterAmber.copy(alpha = 0.45f)
                    isError -> AsterRose.copy(alpha = 0.4f)
                    isOffline -> AsterAmber.copy(alpha = 0.4f)
                    else -> AsterBlue.copy(alpha = 0.28f)
                }
                val pillTint = when {
                    needsAttention -> AsterAmber
                    isError -> AsterRose
                    isOffline -> AsterAmber
                    else -> AsterBlue
                }
                val pillIcon = when {
                    needsAttention -> Icons.Default.Warning
                    isError -> Icons.Default.SyncProblem
                    isOffline -> Icons.Default.CloudOff
                    else -> Icons.Default.CloudUpload
                }
                val pillText = when {
                    needsAttention -> "${i18n.l("等待核对", "Needs Review")} · ${i18n.l("队列已暂停，请在下方核对服务器", "Queue paused · Review pending creates below")}"
                    isError && pending > 0 -> i18n.l("同步失败 · {n} 项本地更改待同步，点击重试", "Sync failed · {n} local changes pending, tap to retry").replace("{n}", pending.toString())
                    isError -> i18n.l("同步失败，点击重试", "Sync failed. Tap to retry")
                    isOffline && pending > 0 -> i18n.l("离线 · {n} 项本地更改待同步（点击重试）", "Offline · {n} local changes waiting to sync (tap to retry)").replace("{n}", pending.toString())
                    isOffline -> i18n.l("离线模式 · 点击重试同步", "Offline · Tap to retry sync")
                    else -> i18n.l("本地已保存 · {n} 项更改待同步", "Saved locally · {n} changes waiting to sync").replace("{n}", pending.toString())
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = pillBg,
                    border = BorderStroke(1.dp, pillBorder),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 2.dp)
                        .let { mod ->
                            if (!needsAttention && !syncing) mod.clickable { onSync() } else mod
                        },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(pillIcon, contentDescription = null, tint = pillTint, modifier = Modifier.size(16.dp))
                        Text(
                            text = pillText,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
            }

            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = PaddingValues(start = 12.dp, end = 12.dp, bottom = 76.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (isSearchMode) {
                    if (query.isNotBlank()) {
                        // Instant Search Results Mode
                        item(key = "search_sort") { VaultSortMenu(sortMode, i18n) { sortMode = it } }
                        item(key = "search_header") {
                            Text(
                                i18n.l("搜索结果 · ${searchResults.size}", "Search Results · ${searchResults.size}"),
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 4.dp),
                            )
                        }
                        if (searchResults.isEmpty()) {
                            item(key = "search_empty") {
                                Box(Modifier.fillMaxWidth().padding(vertical = 48.dp), contentAlignment = Alignment.Center) {
                                    Text(i18n.l("暂无匹配项目", "No matching items"), fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        } else {
                            items(searchResults, key = { it.id }) { item ->
                                VaultItemRow(
                                    item = item,
                                    i18n = i18n,
                                    iconBaseUrl = iconBaseUrl,
                                    showFavicons = showFavicons,
                                    onClick = { onSelectItem(item) },
                                )
                            }
                        }
                    } else if (favoriteQuickPicks.isNotEmpty()) {
                        item(key = "search_fav_header") {
                            Text(
                                i18n.l("收藏快捷访问", "Favorites"),
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 4.dp),
                            )
                        }
                        items(favoriteQuickPicks, key = { "fav_${it.id}" }) { item ->
                            VaultItemRow(
                                item = item,
                                i18n = i18n,
                                iconBaseUrl = iconBaseUrl,
                                showFavicons = showFavicons,
                                onClick = { onSelectItem(item) },
                            )
                        }
                    } else {
                        item(key = "search_hint") {
                            Box(Modifier.fillMaxWidth().padding(vertical = 48.dp), contentAlignment = Alignment.Center) {
                                Text(
                                    i18n.l("输入名称、账号或网址快速查找", "Type a name, username, or URL to search"),
                                    fontSize = 12.5.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                } else {
                    if (snapshot.unconfirmedPendingOps.isNotEmpty()) {
                        item(key = "unconfirmed_pending_ops_warning") {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = AsterAmber.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.45f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.Top,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(
                                            Icons.Default.Warning,
                                            contentDescription = null,
                                            tint = AsterAmber,
                                            modifier = Modifier.size(18.dp).padding(top = 1.dp),
                                        )
                                        Column(
                                            modifier = Modifier.weight(1f),
                                            verticalArrangement = Arrangement.spacedBy(2.dp),
                                        ) {
                                            Text(
                                                text = "${i18n.l("待确认的新建操作", "Pending Create Needs Verification")} (${snapshot.unconfirmedPendingOps.size})",
                                                fontSize = 12.5.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                color = MaterialTheme.colorScheme.onSurface,
                                            )
                                            Text(
                                                text = i18n.l(
                                                    "新建同步结果未知，请先检查服务器确认是否已创建，再决定重试或丢弃。",
                                                    "A pending create may already exist on the server. Check the server before retrying or discarding.",
                                                ),
                                                fontSize = 11.5.sp,
                                                lineHeight = 15.5.sp,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    snapshot.unconfirmedPendingOps.forEach { op ->
                                        val opLabel = when (op.opType) {
                                            "create_cipher" -> i18n.l("新建项目", "Create Item")
                                            "create_org_cipher" -> i18n.l("新建组织项目", "Create Org Item")
                                            "create_folder" -> i18n.l("新建文件夹", "Create Folder")
                                            else -> op.opType.ifBlank { i18n.l("新建操作", "Create Operation") }
                                        }
                                        val displayName = resolveUnconfirmedDisplayName(op, snapshot)
                                        val createdStr = formatUnconfirmedTimestamp(op.createdAt)
                                        HorizontalDivider(color = AsterAmber.copy(alpha = 0.25f))
                                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                                Text(
                                                    text = "$opLabel · $displayName",
                                                    fontSize = 12.5.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = MaterialTheme.colorScheme.onSurface,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                Row(
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    if (createdStr != null) {
                                                        Text(
                                                            text = i18n.l("创建于 {t}", "Created {t}").replace("{t}", createdStr),
                                                            fontSize = 11.sp,
                                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        )
                                                    }
                                                    if (op.dependentEditCount > 0) {
                                                        Surface(
                                                            shape = RoundedCornerShape(6.dp),
                                                            color = AsterAmber.copy(alpha = 0.22f),
                                                        ) {
                                                            Text(
                                                                text = i18n.l("含 {n} 项后续本地修改", "Includes {n} subsequent local edits")
                                                                    .replace("{n}", op.dependentEditCount.toString()),
                                                                fontSize = 10.5.sp,
                                                                fontWeight = FontWeight.SemiBold,
                                                                color = MaterialTheme.colorScheme.onSurface,
                                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                                            )
                                                        }
                                                    }
                                                }
                                            }
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                            ) {
                                                OutlinedButton(
                                                    onClick = { runInspectServer(op) },
                                                    enabled = !syncing,
                                                    shape = RoundedCornerShape(8.dp),
                                                    border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.65f)),
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    modifier = Modifier.height(32.dp),
                                                ) {
                                                    Icon(Icons.Default.Search, null, tint = AsterAmber, modifier = Modifier.size(14.dp))
                                                    Spacer(Modifier.width(4.dp))
                                                    Text(
                                                        i18n.l("检查服务器", "Check Server"),
                                                        fontSize = 11.5.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        color = MaterialTheme.colorScheme.onSurface,
                                                    )
                                                }
                                                OutlinedButton(
                                                    onClick = { pendingRetryDialog = Triple(op, op.attempts, op.decisionToken.ifBlank { null }) },
                                                    enabled = !syncing,
                                                    shape = RoundedCornerShape(8.dp),
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    modifier = Modifier.height(32.dp),
                                                ) {
                                                    Text(
                                                        i18n.l("重新上传", "Retry Upload"),
                                                        fontSize = 11.5.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        color = MaterialTheme.colorScheme.primary,
                                                    )
                                                }
                                            }
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.End,
                                                verticalAlignment = Alignment.CenterVertically,
                                            ) {
                                                TextButton(
                                                    onClick = { pendingDiscardOp = op },
                                                    enabled = !syncing,
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                    modifier = Modifier.height(28.dp),
                                                ) {
                                                    Text(
                                                        i18n.l("永久丢弃", "Permanently Discard"),
                                                        fontSize = 11.sp,
                                                        fontWeight = FontWeight.Medium,
                                                        color = MaterialTheme.colorScheme.error,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (snapshot.unconfirmedWrites.isNotEmpty()) {
                        item(key = "unconfirmed_writes_warning") {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = AsterAmber.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.45f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.Top,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(
                                            Icons.Default.Warning,
                                            contentDescription = null,
                                            tint = AsterAmber,
                                            modifier = Modifier.size(18.dp).padding(top = 1.dp),
                                        )
                                        Text(
                                            text = "${i18n.l("有未确认的写入操作，请先同步并检查项目，避免重复提交。", "Unconfirmed write operation detected. Sync and inspect your vault before retrying.")} (${snapshot.unconfirmedWrites.size})",
                                            fontSize = 12.sp,
                                            lineHeight = 16.sp,
                                            color = MaterialTheme.colorScheme.onSurface,
                                            modifier = Modifier.weight(1f),
                                        )
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.End,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        TextButton(
                                            onClick = onSync,
                                            enabled = !syncing,
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                                            modifier = Modifier.height(30.dp),
                                        ) {
                                            Text(
                                                i18n.l("同步并检查", "Sync & Inspect"),
                                                fontSize = 11.5.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                color = AsterAmber,
                                            )
                                        }
                                        TextButton(
                                            onClick = onClearUnconfirmedWrites,
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                                            modifier = Modifier.height(30.dp),
                                        ) {
                                            Text(
                                                i18n.l("标记已检查", "Mark Checked"),
                                                fontSize = 11.5.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (snapshot.partialDecryptCount > 0) {
                        item(key = "partial_decrypt_warning") {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = AsterAmber.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.45f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(
                                        Icons.Default.Warning,
                                        contentDescription = null,
                                        tint = AsterAmber,
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Text(
                                        text = "${i18n.l("部分项目未能解密，请勿将当前视图作为完整备份导出。", "Some items failed to decrypt. Do not treat this view as a complete backup.")} (${snapshot.partialDecryptCount})",
                                        fontSize = 12.sp,
                                        lineHeight = 16.sp,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(
                                        onClick = onSync,
                                        enabled = !syncing,
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                        modifier = Modifier.height(30.dp),
                                    ) {
                                        Text(
                                            i18n.l("同步", "Sync"),
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = AsterAmber,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Directory Home Mode (Matches Reference Screenshot 1!)
                    if (!isSystemAutofillEnabled && !dismissAutofillGuide) {
                        item(key = "autofill_guide") {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.7f),
                                border = BorderStroke(1.dp, AsterBlue.copy(alpha = 0.22f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(Icons.Default.AutoFixHigh, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            i18n.l("设为系统默认密码管理器", "Set as System Password Manager"),
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 12.5.sp,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                        )
                                        Text(
                                            i18n.l("自动填充 App 与浏览器的密码和通行密钥", "Autofill passwords & passkeys"),
                                            fontSize = 10.5.sp,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    TextButton(
                                        onClick = {
                                            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                            runCatching { context.startActivity(intent) }.onFailure {
                                                context.startActivity(Intent(Settings.ACTION_SETTINGS))
                                            }
                                        },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                        modifier = Modifier.height(28.dp),
                                    ) {
                                        Text(i18n.l("去开启", "Enable"), fontSize = 11.5.sp, fontWeight = FontWeight.Bold, color = AsterBlue)
                                    }
                                    Icon(
                                        Icons.Default.Close,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.6f),
                                        modifier = Modifier.size(15.dp).clickable { dismissAutofillGuide = true },
                                    )
                                }
                            }
                        }
                    }

                    // 0.5 Collapsible Organizations & Nested Collections Section (Above Categories, Collapsed by Default)
                    if (orgTree.isNotEmpty()) {
                        item(key = "orgs_section") {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                SectionCollapseHeader(
                                    title = i18n.l("组织", "Organizations"),
                                    count = orgTree.size,
                                    expanded = orgsExpanded,
                                    onToggle = { orgsExpanded = !orgsExpanded },
                                )
                                AnimatedVisibility(visible = orgsExpanded) {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        orgTree.forEach { org ->
                                            val hasCols = org.collections.isNotEmpty()
                                            val isOrgExpanded = org.organizationId !in collapsedOrgIds
                                            CompactCard {
                                                Column {
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .heightIn(min = 58.dp)
                                                            .clickable {
                                                                onOpenBucket(
                                                                    VaultBucket.Organization(
                                                                        org.organizationId,
                                                                        org.organizationName,
                                                                    ),
                                                                )
                                                            }
                                                            .padding(start = 10.dp, end = 16.dp, top = 12.dp, bottom = 12.dp),
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                    ) {
                                                        if (hasCols) {
                                                            IconButton(
                                                                onClick = {
                                                                    collapsedOrgIds = if (isOrgExpanded) {
                                                                        collapsedOrgIds + org.organizationId
                                                                    } else {
                                                                        collapsedOrgIds - org.organizationId
                                                                    }
                                                                },
                                                                modifier = Modifier.size(32.dp),
                                                            ) {
                                                                Icon(
                                                                    if (isOrgExpanded) Icons.Default.KeyboardArrowDown else Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                                                    contentDescription = null,
                                                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                                    modifier = Modifier.size(20.dp),
                                                                )
                                                            }
                                                        } else {
                                                            Spacer(Modifier.width(6.dp))
                                                        }
                                                        Box(
                                                            modifier = Modifier
                                                                .size(32.dp)
                                                                .clip(RoundedCornerShape(9.dp))
                                                                .background(AsterBlue.copy(alpha = 0.13f)),
                                                            contentAlignment = Alignment.Center,
                                                        ) {
                                                            Icon(
                                                                Icons.Default.Business,
                                                                null,
                                                                tint = AsterBlue,
                                                                modifier = Modifier.size(18.dp),
                                                            )
                                                        }
                                                        Text(
                                                            text = org.organizationName,
                                                            fontSize = 15.5.sp,
                                                            fontWeight = FontWeight.SemiBold,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                            modifier = Modifier.weight(1f),
                                                        )
                                                        Text(
                                                            text = org.itemCount.toString(),
                                                            fontSize = 14.sp,
                                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        )
                                                    }
                                                    if (hasCols && isOrgExpanded) {
                                                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                                        org.collections.forEach { node ->
                                                            AndroidCollectionTreeRows(
                                                                node = node,
                                                                expandedKeys = expandedColKeys,
                                                                onToggleExpand = { k ->
                                                                    expandedColKeys = if (k in expandedColKeys) {
                                                                        expandedColKeys - k
                                                                    } else {
                                                                        expandedColKeys + k
                                                                    }
                                                                },
                                                                onOpenBucket = onOpenBucket,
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

                    // 1. Item Types Directory Card (with clear Categories header)
                    item(key = "types_card") {
                        val totalTyped = (typeCounts["Login"] ?: 0) +
                            (typeCounts["Card"] ?: 0) +
                            (typeCounts["Identity"] ?: 0) +
                            (typeCounts["SecureNote"] ?: 0) +
                            (typeCounts["SshKey"] ?: 0)
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    i18n.l("分类", "Categories"),
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    "$totalTyped",
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            CompactCard {
                            Column {
                                val favCount = typeCounts["fav"] ?: 0
                                if (favCount > 0) {
                                    DirectoryRow(
                                        icon = Icons.Default.Star,
                                        iconTint = AsterAmber,
                                        label = i18n.l("收藏", "Favorites"),
                                        count = favCount,
                                        onClick = { onOpenBucket(VaultBucket.Favorites) },
                                    )
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                }
                                DirectoryRow(
                                    icon = Icons.Default.Language,
                                    label = i18n.l("登录", "Login"),
                                    count = typeCounts["Login"] ?: 0,
                                    onClick = { onOpenBucket(VaultBucket.Type("Login")) },
                                )
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                DirectoryRow(
                                    icon = Icons.Default.CreditCard,
                                    label = i18n.l("支付卡", "Card"),
                                    count = typeCounts["Card"] ?: 0,
                                    onClick = { onOpenBucket(VaultBucket.Type("Card")) },
                                )
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                DirectoryRow(
                                    icon = Icons.Default.Badge,
                                    label = i18n.l("身份", "Identity"),
                                    count = typeCounts["Identity"] ?: 0,
                                    onClick = { onOpenBucket(VaultBucket.Type("Identity")) },
                                )
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                DirectoryRow(
                                    icon = Icons.Default.Description,
                                    label = i18n.l("安全笔记", "Secure Note"),
                                    count = typeCounts["SecureNote"] ?: 0,
                                    onClick = { onOpenBucket(VaultBucket.Type("SecureNote")) },
                                )
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                DirectoryRow(
                                    icon = Icons.Default.Key,
                                    label = i18n.l("SSH 密钥", "SSH Key"),
                                    count = typeCounts["SshKey"] ?: 0,
                                    onClick = { onOpenBucket(VaultBucket.Type("SshKey")) },
                                )
                            }
                            }
                        }
                    }

                    // 1.5 Collapsible Smart Templates Section
                    item(key = "templates_section") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            SectionCollapseHeader(
                                title = i18n.l("扩展模板", "Templates"),
                                count = allTemplates.size,
                                expanded = templatesExpanded,
                                onToggle = { templatesExpanded = !templatesExpanded },
                            )
                            AnimatedVisibility(visible = templatesExpanded) {
                                CompactCard {
                                    Column {
                                        allTemplates.forEachIndexed { idx, tpl ->
                                            if (idx > 0) {
                                                HorizontalDivider(
                                                    color = MaterialTheme.colorScheme.outlineVariant,
                                                    modifier = Modifier.padding(start = 48.dp),
                                                )
                                            }
                                            val accent = tpl.accentColor()
                                            DirectoryRow(
                                                icon = tpl.iconVector(),
                                                label = tpl.displayName(i18n),
                                                count = templateCounts[tpl.id] ?: 0,
                                                iconTint = accent,
                                                tintedBadge = true,
                                                onClick = {
                                                    onOpenBucket(VaultBucket.Template(tpl.id, tpl.displayName(i18n)))
                                                },
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2. Collapsible Folders Section
                    item(key = "folders_section") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            SectionCollapseHeader(
                                title = i18n.l("文件夹", "Folders"),
                                count = snapshot.folders.size + 1,
                                expanded = foldersExpanded,
                                onToggle = { foldersExpanded = !foldersExpanded },
                            )
                            AnimatedVisibility(visible = foldersExpanded) {
                                CompactCard {
                                    Column {
                                        snapshot.folders.forEach { folder ->
                                            DirectoryRow(
                                                icon = Icons.Default.FolderOpen,
                                                label = folder.name,
                                                count = folderCounts[folder.id] ?: 0,
                                                onClick = { onOpenBucket(VaultBucket.Folder(folder.id, folder.name)) },
                                            )
                                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 48.dp))
                                        }
                                        DirectoryRow(
                                            icon = Icons.Default.FolderOpen,
                                            label = i18n.l("无文件夹", "No Folder"),
                                            count = typeCounts["noFolder"] ?: 0,
                                            onClick = { onOpenBucket(VaultBucket.NoFolder) },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // 3. Collapsible Hidden Items Section (Archive + Trash — matches official Bitwarden!)
                    item(key = "hidden_section") {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            SectionCollapseHeader(
                                title = i18n.l("隐藏的项目", "Hidden Items"),
                                count = 2,
                                expanded = hiddenExpanded,
                                onToggle = { hiddenExpanded = !hiddenExpanded },
                            )
                            AnimatedVisibility(visible = hiddenExpanded) {
                                CompactCard {
                                    Column {
                                        DirectoryRow(
                                            icon = Icons.Default.Archive,
                                            label = i18n.l("归档", "Archive"),
                                            count = typeCounts["archived"] ?: 0,
                                            onClick = { onOpenBucket(VaultBucket.Archive) },
                                        )
                                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(start = 52.dp))
                                        DirectoryRow(
                                            icon = Icons.Default.DeleteOutline,
                                            label = i18n.l("回收站", "Trash"),
                                            count = snapshot.trashedItems.size,
                                            onClick = { onOpenBucket(VaultBucket.Trash) },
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

    inspectTargetOp?.let { targetOp ->
        val localTitle = inspectResult?.localName?.takeIf { it.isNotBlank() }
            ?: resolveUnconfirmedDisplayName(targetOp, snapshot)
        AlertDialog(
            onDismissRequest = {
                if (!inspectingServer) {
                    inspectTargetOp = null
                    inspectResult = null
                    inspectError = null
                }
            },
            title = {
                Text(
                    i18n.l("检查服务器", "Check Server"),
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 400.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = i18n.l("本地项目：{name}", "Local item: {name}").replace("{name}", localTitle),
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    when {
                        inspectingServer -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                Text(
                                    i18n.l(
                                        "正在只读查询服务器，不会修改本地数据或同步队列...",
                                        "Checking server (read-only). Local items and sync queue will not be modified...",
                                    ),
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }

                        inspectError != null -> {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = AsterRose.copy(alpha = 0.1f),
                                border = BorderStroke(1.dp, AsterRose.copy(alpha = 0.35f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        inspectError!!,
                                        fontSize = 12.sp,
                                        color = AsterRose,
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        i18n.l(
                                            "本地项目与同步队列未被修改。",
                                            "Your local item and sync queue were not modified.",
                                        ),
                                        fontSize = 11.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }

                        inspectResult != null -> {
                            val result = inspectResult!!
                            if (result.dependentEditCount > 0) {
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = AsterAmber.copy(alpha = 0.16f),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = i18n.l(
                                            "此项目有 {n} 项后续本地修改。关联服务器项目后将自动保留并上传。",
                                            "This item has {n} subsequent local edits. Linking keeps and syncs them.",
                                        ).replace("{n}", result.dependentEditCount.toString()),
                                        fontSize = 11.5.sp,
                                        lineHeight = 15.5.sp,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                    )
                                }
                            }

                            if (result.candidates.isNotEmpty()) {
                                val summaryText = when {
                                    result.status == "matched" ->
                                        i18n.l(
                                            "在服务器找到已核对的匹配项目。请核对网址、用户名、文件夹和时间后，再点击「关联并保留本地修改」。",
                                            "Found a verified matching item on the server. Verify website, username, folder, and timestamps before choosing \"Link & Keep Local Edits\".",
                                        )
                                    result.status == "ambiguous" && result.candidates.size == 1 ->
                                        i18n.l(
                                            "在服务器找到 1 个相似但未验证的项目。请勿仅凭名称或用户名直接关联，请仔细核对网址、文件夹和创建时间后再决定。",
                                            "Found 1 similar (unverified) item on the server. Do not link based on name or username alone — verify website, folder, and timestamps carefully.",
                                        )
                                    else ->
                                        i18n.l(
                                            "在服务器找到多个可能相似的项目，请仔细核对网址、用户名、文件夹和时间后再选择要关联的项目。",
                                            "Multiple possible matches found on the server. Carefully verify website, username, folder, and timestamps before linking.",
                                        )
                                }
                                Text(
                                    text = summaryText,
                                    fontSize = 12.sp,
                                    lineHeight = 16.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )

                                result.candidates.forEach { candidate ->
                                    val websiteText = candidate.website?.trim().orEmpty()
                                    val subtitleText = candidate.subtitle.trim()
                                    val normalizedWebsite = websiteText
                                        .removePrefix("https://")
                                        .removePrefix("http://")
                                        .trimEnd('/')
                                    val normalizedSubtitle = subtitleText
                                        .removePrefix("https://")
                                        .removePrefix("http://")
                                        .trimEnd('/')
                                    val showSubtitle = subtitleText.isNotEmpty() &&
                                        (normalizedWebsite.isEmpty() || !normalizedSubtitle.equals(normalizedWebsite, ignoreCase = true))
                                    val folderText = candidate.folderName?.trim().orEmpty()
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                        border = BorderStroke(
                                            1.dp,
                                            if (candidate.exactMatch) AsterEmerald.copy(alpha = 0.55f)
                                            else AsterAmber.copy(alpha = 0.45f),
                                        ),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(10.dp),
                                            verticalArrangement = Arrangement.spacedBy(5.dp),
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                Text(
                                                    text = candidate.name.ifBlank { i18n.l("未命名项目", "Untitled") },
                                                    fontSize = 12.5.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = MaterialTheme.colorScheme.onSurface,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f),
                                                )
                                                Surface(
                                                    shape = RoundedCornerShape(5.dp),
                                                    color = if (candidate.exactMatch) AsterEmerald.copy(alpha = 0.18f) else AsterAmber.copy(alpha = 0.18f),
                                                ) {
                                                    Text(
                                                        if (candidate.exactMatch) {
                                                            i18n.l("已验证匹配", "Verified Match")
                                                        } else {
                                                            i18n.l("待核对", "Needs Verification")
                                                        },
                                                        fontSize = 10.sp,
                                                        fontWeight = FontWeight.SemiBold,
                                                        color = if (candidate.exactMatch) AsterEmerald else AsterAmber,
                                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                                    )
                                                }
                                            }
                                            if (websiteText.isNotEmpty()) {
                                                Text(
                                                    text = i18n.l("网址：{v}", "Website: {v}").replace("{v}", websiteText),
                                                    fontSize = 11.5.sp,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                            if (showSubtitle) {
                                                Text(
                                                    text = if (websiteText.isNotEmpty()) {
                                                        i18n.l("用户名：{v}", "Username: {v}").replace("{v}", subtitleText)
                                                    } else {
                                                        subtitleText
                                                    },
                                                    fontSize = 11.5.sp,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                            if (folderText.isNotEmpty()) {
                                                Text(
                                                    text = i18n.l("文件夹：{v}", "Folder: {v}").replace("{v}", folderText),
                                                    fontSize = 11.5.sp,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                            val creShort = formatIsoTimestampShort(candidate.creationDate)
                                            val revShort = formatIsoTimestampShort(candidate.revisionDate)
                                            val tsText = buildList {
                                                if (creShort != null) {
                                                    add(i18n.l("创建：{t}", "Created: {t}").replace("{t}", creShort))
                                                }
                                                if (revShort != null && revShort != creShort) {
                                                    add(i18n.l("更新：{t}", "Updated: {t}").replace("{t}", revShort))
                                                }
                                                if (candidate.id.isNotBlank()) {
                                                    add("ID: ${candidate.id.take(8)}")
                                                }
                                            }.joinToString(" · ")
                                            if (tsText.isNotEmpty()) {
                                                Text(
                                                    text = tsText,
                                                    fontSize = 10.5.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                            Button(
                                                onClick = {
                                                    val seq = targetOp.seq
                                                    val attempts = result.attempts
                                                    val decisionToken = result.decisionToken
                                                        .ifBlank { targetOp.decisionToken }
                                                        .ifBlank { null }
                                                    inspectTargetOp = null
                                                    inspectResult = null
                                                    inspectError = null
                                                    onResolveUnconfirmedOp(
                                                        seq,
                                                        true,
                                                        candidate.id,
                                                        candidate.revisionDate,
                                                        attempts,
                                                        decisionToken,
                                                    )
                                                },
                                                enabled = !syncing,
                                                shape = RoundedCornerShape(8.dp),
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .height(34.dp),
                                            ) {
                                                Text(
                                                    i18n.l("关联并保留本地修改", "Link & Keep Local Edits"),
                                                    fontSize = 12.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                )
                                            }
                                        }
                                    }
                                }
                            } else {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = i18n.l(
                                            "未在服务器找到对应项目。您可以重新上传此新建项目以继续同步。",
                                            "No matching item was found on the server. You can retry uploading this item to resume sync.",
                                        ),
                                        fontSize = 12.sp,
                                        lineHeight = 16.5.sp,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.padding(10.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                when {
                    inspectingServer -> {}
                    inspectError != null -> {
                        Button(
                            onClick = { runInspectServer(targetOp) },
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(i18n.l("重新检查", "Check Again"), fontSize = 12.5.sp)
                        }
                    }
                    inspectResult != null && inspectResult!!.candidates.isEmpty() -> {
                        Button(
                            onClick = {
                                val attempts = inspectResult!!.attempts
                                val decisionToken = inspectResult!!.decisionToken
                                    .ifBlank { targetOp.decisionToken }
                                    .ifBlank { null }
                                inspectTargetOp = null
                                inspectResult = null
                                inspectError = null
                                pendingRetryDialog = Triple(targetOp, attempts, decisionToken)
                            },
                            enabled = !syncing,
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(i18n.l("重新上传", "Retry Upload"), fontSize = 12.5.sp)
                        }
                    }
                    inspectResult != null && inspectResult!!.candidates.isNotEmpty() -> {
                        TextButton(
                            onClick = {
                                val attempts = inspectResult!!.attempts
                                val decisionToken = inspectResult!!.decisionToken
                                    .ifBlank { targetOp.decisionToken }
                                    .ifBlank { null }
                                inspectTargetOp = null
                                inspectResult = null
                                inspectError = null
                                pendingRetryDialog = Triple(targetOp, attempts, decisionToken)
                            },
                            enabled = !syncing,
                        ) {
                            Text(i18n.l("均不匹配，重新上传", "None Match — Retry Upload"), fontSize = 12.sp)
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        inspectTargetOp = null
                        inspectResult = null
                        inspectError = null
                    },
                    enabled = !inspectingServer,
                ) {
                    Text(i18n.l("关闭", "Close"), fontSize = 12.5.sp)
                }
            },
        )
    }

    pendingRetryDialog?.let { (retryOp, expectedAttempts, expectedDecisionToken) ->
        val displayName = resolveUnconfirmedDisplayName(retryOp, snapshot)
        AlertDialog(
            onDismissRequest = { pendingRetryDialog = null },
            title = {
                Text(
                    i18n.l("确认重新上传", "Confirm Retry Upload"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    text = i18n.l(
                        "如果服务器其实已创建「{name}」，重新上传可能会产生重复项目。若尚未核对，建议先使用「检查服务器」。",
                        "If \"{name}\" already exists on the server, retrying upload may create a duplicate item. Use \"Check Server\" first if you have not verified yet.",
                    ).replace("{name}", displayName),
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingRetryDialog = null
                        onResolveUnconfirmedOp(
                            retryOp.seq,
                            false,
                            null,
                            null,
                            expectedAttempts,
                            expectedDecisionToken,
                        )
                    },
                    enabled = !syncing,
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(i18n.l("重新上传", "Retry Upload"), fontSize = 12.5.sp)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRetryDialog = null }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    pendingDiscardOp?.let { discardOp ->
        val displayName = resolveUnconfirmedDisplayName(discardOp, snapshot)
        AlertDialog(
            onDismissRequest = { pendingDiscardOp = null },
            title = {
                Text(
                    i18n.l("永久丢弃本地项目？", "Permanently Discard Local Item?"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = AsterRose,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = i18n.l("项目：{name}", "Item: {name}").replace("{name}", displayName),
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (discardOp.dependentEditCount > 0) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AsterRose.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, AsterRose.copy(alpha = 0.38f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = i18n.l(
                                    "警告：此操作还将永久删除该项目上的 {n} 项后续本地修改（不可撤销）。",
                                    "Warning: This will also permanently delete {n} subsequent local edits on this item (cannot be undone).",
                                ).replace("{n}", discardOp.dependentEditCount.toString()),
                                fontSize = 12.sp,
                                lineHeight = 16.sp,
                                color = AsterRose,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    } else {
                        Text(
                            text = i18n.l(
                                "此本地未确认的新建项目将被永久删除且无法恢复。",
                                "This local unconfirmed item will be permanently deleted and cannot be undone.",
                            ),
                            fontSize = 12.sp,
                            lineHeight = 16.5.sp,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = AsterAmber.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = i18n.l(
                                "如果该项目已存在于服务器，请勿丢弃！请先使用「检查服务器」→「关联并保留本地修改」。",
                                "If this item already exists on the server, do NOT discard! Use \"Check Server\" → \"Link & Keep Local Edits\" instead.",
                            ),
                            fontSize = 11.5.sp,
                            lineHeight = 15.5.sp,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(9.dp),
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingDiscardOp = null
                        onResolveUnconfirmedOp(
                            discardOp.seq,
                            true,
                            null,
                            null,
                            discardOp.attempts,
                            discardOp.decisionToken.ifBlank { null },
                        )
                    },
                    enabled = !syncing,
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(i18n.l("永久丢弃", "Permanently Discard"), fontSize = 12.5.sp)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDiscardOp = null }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }
}

@Composable
private fun AndroidCollectionTreeRows(
    node: CollectionTreeNode,
    expandedKeys: Set<String>,
    onToggleExpand: (String) -> Unit,
    onOpenBucket: (VaultBucket) -> Unit,
) {
    val hasChildren = node.children.isNotEmpty()
    val isExpanded = node.key in expandedKeys
    val displayCount = if (node.collectionId != null) node.directCount else node.totalCount
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.28f))
            .clickable {
                if (node.collectionId != null) {
                    onOpenBucket(VaultBucket.Collection(node.collectionId, node.fullPath))
                } else {
                    onOpenBucket(VaultBucket.CollectionGroup(node.fullPath, node.descendantCollectionIds))
                }
            }
            .padding(start = (18 + node.depth * 18).dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (hasChildren) {
            IconButton(
                onClick = { onToggleExpand(node.key) },
                modifier = Modifier.size(28.dp),
            ) {
                Icon(
                    if (isExpanded) Icons.Default.KeyboardArrowDown else Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }
        } else {
            Spacer(Modifier.width(28.dp))
        }
        Icon(
            Icons.Default.Layers,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.75f),
            modifier = Modifier.size(17.dp),
        )
        Text(
            text = node.label,
            fontSize = 13.5.sp,
            fontWeight = FontWeight.Normal,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.86f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = displayCount.toString(),
            fontSize = 13.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    if (hasChildren && isExpanded) {
        node.children.forEach { child ->
            HorizontalDivider(
                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f),
                modifier = Modifier.padding(start = (42 + child.depth * 18).dp),
            )
            AndroidCollectionTreeRows(
                node = child,
                expandedKeys = expandedKeys,
                onToggleExpand = onToggleExpand,
                onOpenBucket = onOpenBucket,
            )
        }
    }
}

@Composable
private fun DirectoryRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    count: Int,
    iconTint: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    tintedBadge: Boolean = false,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 62.dp)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 18.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (tintedBadge) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(iconTint.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = iconTint, modifier = Modifier.size(18.dp))
            }
        } else {
            Icon(icon, null, tint = iconTint, modifier = Modifier.size(22.dp))
        }
        Text(
            text = label,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = count.toString(),
            fontSize = 14.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SectionCollapseHeader(
    title: String,
    count: Int,
    expanded: Boolean,
    onToggle: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onToggle)
            .padding(horizontal = 6.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(title, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("$count", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Icon(
                if (expanded) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultBucketScreen(
    bucket: VaultBucket,
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    iconBaseUrl: String,
    showFavicons: Boolean,
    onBack: () -> Unit,
    onSelectItem: (VaultItem) -> Unit,
    onCreateInBucket: ((cipherType: String, templateId: String?, orgId: String?, colIds: List<String>) -> Unit)? = null,
    onRestoreItem: (String) -> Unit,
    onPermanentDeleteItem: (String) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var sortMode by androidx.compose.runtime.saveable.rememberSaveable { mutableIntStateOf(0) }
    var confirmPermDelete by remember { mutableStateOf<VaultItem?>(null) }

    val title = when (bucket) {
        VaultBucket.Favorites -> i18n.l("收藏", "Favorites")
        is VaultBucket.Type -> when (bucket.cipherType) {
            "Login" -> i18n.l("登录", "Login")
            "Card" -> i18n.l("支付卡", "Card")
            "Identity" -> i18n.l("身份", "Identity")
            "SshKey" -> i18n.l("SSH 密钥", "SSH Key")
            else -> i18n.l("安全笔记", "Secure Note")
        }
        is VaultBucket.Template -> bucket.title
        is VaultBucket.Folder -> bucket.folderName
        is VaultBucket.Collection -> bucket.collectionName
        is VaultBucket.CollectionGroup -> bucket.title
        is VaultBucket.Organization -> bucket.orgName
        VaultBucket.NoFolder -> i18n.l("无文件夹", "No Folder")
        VaultBucket.Archive -> i18n.l("归档", "Archive")
        VaultBucket.Trash -> i18n.l("回收站", "Trash")
    }

    val items = remember(snapshot.items, snapshot.trashedItems, bucket, query, sortMode, i18n.locale) {
        val base = when (bucket) {
            VaultBucket.Trash -> snapshot.trashedItems.filter { !VaultTemplates.isTemplateDefinition(it) }
            VaultBucket.Archive -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && !it.archivedDate.isNullOrBlank() }
            VaultBucket.Favorites -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && it.favorite }
            is VaultBucket.Template -> snapshot.items.filter {
                it.archivedDate.isNullOrBlank() && VaultTemplates.resolveTemplateId(it) == bucket.templateId
            }
            is VaultBucket.Type -> snapshot.items.filter {
                !VaultTemplates.isTemplateDefinition(it) &&
                    it.archivedDate.isNullOrBlank() &&
                    it.cipherType == bucket.cipherType &&
                    (bucket.cipherType != "SecureNote" || VaultTemplates.resolveTemplateId(it) == null)
            }
            is VaultBucket.Folder -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && it.folderId == bucket.folderId }
            is VaultBucket.Collection -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && bucket.collectionId in it.collectionIds }
            is VaultBucket.CollectionGroup -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && it.collectionIds.any { cid -> cid in bucket.collectionIds } }
            is VaultBucket.Organization -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && it.organizationId == bucket.orgId }
            VaultBucket.NoFolder -> snapshot.items.filter { !VaultTemplates.isTemplateDefinition(it) && it.archivedDate.isNullOrBlank() && it.folderId.isNullOrBlank() }
        }
        val q = query.trim().lowercase()
        val list = if (q.isEmpty()) base else base.filter { item ->
            item.name.lowercase().contains(q) ||
                item.subtitle(i18n).lowercase().contains(q) ||
                (item.login?.uris?.any { it.lowercase().contains(q) } == true)
        }
        list.sortedWith(vaultOrder(sortMode))
    }

    confirmPermDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmPermDelete = null },
            title = { Text(i18n.l("彻底删除项目", "Delete Permanently"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    i18n.l("确定永久删除「${target.name}」吗？此操作不可撤销。", "Permanently delete \"${target.name}\"? This cannot be undone."),
                    fontSize = 12.5.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmPermDelete = null
                        onPermanentDeleteItem(target.id)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("彻底删除", "Delete"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { confirmPermDelete = null }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    val bucketOrgContext: Pair<String?, List<String>> = remember(bucket, snapshot.collections) {
        when (bucket) {
            is VaultBucket.Organization -> {
                val first = snapshot.collections.firstOrNull { it.organizationId == bucket.orgId }
                bucket.orgId to listOfNotNull(first?.id)
            }
            is VaultBucket.Collection -> {
                val col = snapshot.collections.firstOrNull { it.id == bucket.collectionId }
                col?.organizationId to listOfNotNull(col?.id)
            }
            is VaultBucket.CollectionGroup -> {
                val first = snapshot.collections.firstOrNull { it.id in bucket.collectionIds }
                first?.organizationId to listOfNotNull(first?.id)
            }
            else -> null to emptyList()
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            if (onCreateInBucket != null && bucket != VaultBucket.Trash && bucket != VaultBucket.Archive) {
                var showBucketCreateMenu by remember { mutableStateOf(false) }
                val allTemplates = remember(snapshot.items) { VaultTemplates.allTemplates(snapshot.items) }
                Box {
                    FloatingActionButton(
                        onClick = { showBucketCreateMenu = true },
                        containerColor = AsterBlue,
                        contentColor = Color.White,
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Icon(Icons.Default.Add, i18n.l("新建项目", "New item"))
                    }
                    DropdownMenu(
                        expanded = showBucketCreateMenu,
                        onDismissRequest = { showBucketCreateMenu = false },
                        modifier = Modifier.widthIn(min = 196.dp).heightIn(max = 420.dp),
                    ) {
                        listOf(
                            Triple("Login", i18n.l("登录账号", "Login"), Icons.Default.Language),
                            Triple("Card", i18n.l("支付卡", "Card"), Icons.Default.CreditCard),
                            Triple("Identity", i18n.l("身份资料", "Identity"), Icons.Default.Badge),
                            Triple("SecureNote", i18n.l("安全笔记", "Secure Note"), Icons.Default.Description),
                            Triple("SshKey", i18n.l("SSH 密钥", "SSH Key"), Icons.Default.Key),
                        ).forEach { (ct, lbl, ico) ->
                            DropdownMenuItem(
                                text = { Text(lbl, fontSize = 13.5.sp) },
                                leadingIcon = { Icon(ico, null, tint = AsterBlue, modifier = Modifier.size(18.dp)) },
                                onClick = {
                                    showBucketCreateMenu = false
                                    onCreateInBucket(ct, null, bucketOrgContext.first, bucketOrgContext.second)
                                },
                            )
                        }
                        if (allTemplates.isNotEmpty()) {
                            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                            allTemplates.forEach { tpl ->
                                val accent = tpl.accentColor()
                                DropdownMenuItem(
                                    text = { Text(tpl.displayName(i18n), fontSize = 13.5.sp) },
                                    leadingIcon = {
                                        Box(
                                            modifier = Modifier
                                                .size(26.dp)
                                                .clip(RoundedCornerShape(7.dp))
                                                .background(accent.copy(alpha = 0.14f)),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Icon(tpl.iconVector(), null, tint = accent, modifier = Modifier.size(16.dp))
                                        }
                                    },
                                    onClick = {
                                        showBucketCreateMenu = false
                                        onCreateInBucket("SecureNote", tpl.id, bucketOrgContext.first, bucketOrgContext.second)
                                    },
                                )
                            }
                        }
                    }
                }
            }
        },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                actions = { VaultSortMenu(sortMode, i18n) { sortMode = it } },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(title, fontSize = 16.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${items.size}", fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                },
            )
        },
    ) { pad ->
        Column(modifier = Modifier.fillMaxSize().padding(pad)) {
            // Compact in-category search bar
            Surface(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp).height(38.dp),
                shape = RoundedCornerShape(19.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            ) {
                Row(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Default.Search, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(16.dp))
                    Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                        if (query.isEmpty()) {
                            Text(i18n.l("在「$title」中搜索...", "Search in $title..."), fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        BasicTextField(
                            value = query,
                            onValueChange = { query = it },
                            singleLine = true,
                            textStyle = TextStyle(fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface),
                            cursorBrush = SolidColor(AsterBlue),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (query.isNotEmpty()) {
                        Icon(Icons.Default.Clear, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(15.dp).clickable { query = "" })
                    }
                }
            }

            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (items.isEmpty()) {
                    item(key = "empty") {
                        Box(Modifier.fillMaxWidth().padding(vertical = 48.dp), contentAlignment = Alignment.Center) {
                            Text(i18n.l("暂无项目", "No items"), fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                } else {
                    items(items, key = { it.id }) { item ->
                        if (bucket == VaultBucket.Trash) {
                            CompactCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    VaultItemIcon(item = item, iconBaseUrl = iconBaseUrl, showFavicons = showFavicons, size = 32.dp)
                                    Column(Modifier.weight(1f)) {
                                        Text(item.name, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(item.subtitle(i18n), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                    IconButton(onClick = { onRestoreItem(item.id) }, modifier = Modifier.size(34.dp)) {
                                        Icon(Icons.Default.RestoreFromTrash, i18n.l("恢复", "Restore"), tint = AsterBlue, modifier = Modifier.size(18.dp))
                                    }
                                    val isReadOnly = snapshot.readOnly || (snapshot.encryptionVersion == 2 && !snapshot.v2Write)
                                    if (!isReadOnly) {
                                        IconButton(onClick = { confirmPermDelete = item }, modifier = Modifier.size(34.dp)) {
                                            Icon(Icons.Default.DeleteForever, i18n.l("彻底删除", "Delete"), tint = AsterRose, modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                            }
                        } else {
                            VaultItemRow(
                                item = item,
                                i18n = i18n,
                                iconBaseUrl = iconBaseUrl,
                                showFavicons = showFavicons,
                                onClick = { onSelectItem(item) },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultItemRow(
    item: VaultItem,
    i18n: AppI18n,
    iconBaseUrl: String,
    showFavicons: Boolean,
    onClick: () -> Unit,
) {
    // Clean, compact 1Password-style list row — tap into Detail for full actions!
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            VaultItemIcon(
                item = item,
                iconBaseUrl = iconBaseUrl,
                showFavicons = showFavicons,
                size = 34.dp,
            )

            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = item.name,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (item.favorite) {
                        Icon(Icons.Default.Star, null, tint = AsterAmber, modifier = Modifier.size(12.dp))
                    }
                    if (!item.login?.totp.isNullOrBlank()) {
                        SmallBadge("2FA", AsterEmerald)
                    }
                    if (item.login?.hasPasskey == true) {
                        SmallBadge("Passkey", AsterBlue)
                    }
                }
                Text(
                    text = item.subtitle(i18n),
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f),
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
private fun SmallBadge(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(5.dp))
            .background(color.copy(alpha = 0.13f))
            .padding(horizontal = 4.dp, vertical = 1.dp),
    ) {
        Text(text, fontSize = 8.5.sp, fontWeight = FontWeight.Bold, color = color)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(
    item: VaultItem,
    folders: List<VaultFolder>,
    i18n: AppI18n,
    iconBaseUrl: String,
    showFavicons: Boolean,
    onBack: () -> Unit,
    onEdit: () -> Unit,
    onArchive: () -> Unit,
    onToggleFavorite: () -> Unit,
    onDelete: () -> Unit,
    onUploadAttachment: () -> Unit,
    onDownloadAttachment: (DecryptedAttachment) -> Unit,
    onDeleteAttachment: (String) -> Unit,
    onCopySecret: (String, String) -> Unit,
    readOnly: Boolean = false,
    hasPremium: Boolean = true,
    organizations: List<VaultOrganization> = emptyList(),
    collections: List<VaultCollection> = emptyList(),
    onShareToOrg: ((String, List<String>) -> Unit)? = null,
    onUpdateCollections: ((List<String>) -> Unit)? = null,
    requiresReprompt: Boolean = false,
    onAuthorizeReprompt: (suspend (String) -> Result<VaultItem>)? = null,
) {
    val scope = rememberCoroutineScope()
    var repromptPassword by remember(item.id, requiresReprompt) { mutableStateOf("") }
    var repromptPasswordVisible by remember(item.id, requiresReprompt) { mutableStateOf(false) }
    var repromptVerifying by remember(item.id, requiresReprompt) { mutableStateOf(false) }
    var repromptError by remember(item.id, requiresReprompt) { mutableStateOf<String?>(null) }
    var revealPwd by remember(item.id) { mutableStateOf(false) }
    var revealCardNum by remember(item.id) { mutableStateOf(false) }
    var revealCardCvv by remember(item.id) { mutableStateOf(false) }
    var revealSshPriv by remember(item.id) { mutableStateOf(false) }
    var revealedHiddenKeys by remember(item.id) { mutableStateOf(setOf<String>()) }
    var totp by remember(item.id) { mutableStateOf<TotpResult?>(null) }
    var showDeleteConfirm by remember(item.id) { mutableStateOf(false) }
    var showMoreMenu by remember(item.id) { mutableStateOf(false) }
    var confirmDeleteAtt by remember(item.id) { mutableStateOf<DecryptedAttachment?>(null) }
    var showShareOrgDialog by remember(item.id) { mutableStateOf(false) }
    var shareOrgId by remember(item.id) { mutableStateOf(item.organizationId ?: organizations.firstOrNull()?.id.orEmpty()) }
    var shareColIds by remember(item.id) { mutableStateOf(item.collectionIds.toSet()) }

    val folderName = remember(folders, item.folderId) {
        folders.find { it.id == item.folderId }?.name
    }
    val orgName = remember(organizations, item.organizationId) {
        organizations.find { it.id == item.organizationId }?.name
    }

    if (showShareOrgDialog && organizations.isNotEmpty()) {
        val orgCollections = collections.filter { it.organizationId == shareOrgId }
        AlertDialog(
            onDismissRequest = { showShareOrgDialog = false },
            title = {
                Text(
                    if (!item.organizationId.isNullOrBlank()) i18n.l("管理组织集合", "Manage Collections")
                    else i18n.l("共享到组织", "Share to Organization"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (item.organizationId.isNullOrBlank()) {
                        SelectionRow(
                            label = i18n.l("目标组织", "Organization"),
                            selectedKey = shareOrgId,
                            options = organizations.map { it.id to it.name },
                            onSelect = { newOrg ->
                                shareOrgId = newOrg
                                val firstCol = collections.firstOrNull { it.organizationId == newOrg }
                                shareColIds = if (firstCol != null) setOf(firstCol.id) else emptySet()
                            },
                        )
                    }
                    Text(i18n.l("分配集合 (Collections)", "Collections"), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        orgCollections.forEach { col ->
                            val checked = col.id in shareColIds
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable {
                                        shareColIds = if (checked) shareColIds - col.id else shareColIds + col.id
                                    }
                                    .padding(horizontal = 4.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(checked = checked, onCheckedChange = { c ->
                                    shareColIds = if (c) shareColIds + col.id else shareColIds - col.id
                                })
                                Spacer(Modifier.width(6.dp))
                                Text(col.name, fontSize = 13.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showShareOrgDialog = false
                        val cols = shareColIds.toList()
                        if (!item.organizationId.isNullOrBlank()) {
                            onUpdateCollections?.invoke(cols)
                        } else if (shareOrgId.isNotBlank()) {
                            onShareToOrg?.invoke(shareOrgId, cols)
                        }
                    },
                    enabled = shareColIds.isNotEmpty(),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("保存", "Save"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { showShareOrgDialog = false }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text(i18n.l("移入回收站", "Move to Trash"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    i18n.l("确定将「${item.name}」移入回收站吗？您稍后可在回收站中恢复。", "Move \"${item.name}\" to Trash? You can restore it later."),
                    fontSize = 12.5.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        onDelete()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("确认删除", "Move to Trash"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    confirmDeleteAtt?.let { targetAtt ->
        AlertDialog(
            onDismissRequest = { confirmDeleteAtt = null },
            title = { Text(i18n.l("删除附件", "Delete Attachment"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    i18n.l("确定永久删除附件「${targetAtt.fileName}」吗？此操作不可撤销。", "Permanently delete attachment \"${targetAtt.fileName}\"?"),
                    fontSize = 12.5.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val id = targetAtt.id
                        confirmDeleteAtt = null
                        onDeleteAttachment(id)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("确认删除", "Delete"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteAtt = null }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    LaunchedEffect(item.id, item.login?.totp, requiresReprompt) {
        if (requiresReprompt) {
            totp = null
            return@LaunchedEffect
        }
        val secret = item.login?.totp
        if (secret.isNullOrBlank()) {
            totp = null
            return@LaunchedEffect
        }
        while (true) {
            totp = runCatching { NativeBridge.generateTotp(secret) }.getOrNull()
            delay(1000)
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        VaultItemIcon(item = item, iconBaseUrl = iconBaseUrl, showFavicons = showFavicons, size = 26.dp)
                        Text(item.name, fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                },
                actions = {
                    if (!readOnly && !requiresReprompt) {
                    IconButton(onClick = onToggleFavorite, modifier = Modifier.size(36.dp)) {
                        Icon(
                            if (item.favorite) Icons.Default.Star else Icons.Default.StarBorder,
                            null,
                            tint = if (item.favorite) AsterAmber else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(19.dp),
                        )
                    }
                    if (item.deletedDate.isNullOrBlank()) {
                        IconButton(onClick = onEdit, modifier = Modifier.size(36.dp)) {
                            Icon(Icons.Default.Edit, i18n.l("编辑", "Edit"), modifier = Modifier.size(18.dp))
                        }
                        Box {
                            IconButton(onClick = { showMoreMenu = true }, modifier = Modifier.size(36.dp)) {
                                Icon(Icons.Default.MoreVert, i18n.l("更多操作", "More actions"), modifier = Modifier.size(19.dp))
                            }
                            DropdownMenu(
                                expanded = showMoreMenu,
                                onDismissRequest = { showMoreMenu = false },
                            ) {
                                if (organizations.isNotEmpty() && (onShareToOrg != null || onUpdateCollections != null)) {
                                    DropdownMenuItem(
                                        leadingIcon = { Icon(Icons.Default.Business, null, tint = AsterBlue, modifier = Modifier.size(18.dp)) },
                                        text = {
                                            Text(
                                                if (!item.organizationId.isNullOrBlank()) i18n.l("管理组织集合…", "Manage Collections…")
                                                else i18n.l("分配到组织集合…", "Assign to Organization…"),
                                                fontSize = 13.5.sp,
                                            )
                                        },
                                        onClick = {
                                            showMoreMenu = false
                                            val targetOrg = item.organizationId ?: organizations.first().id
                                            shareOrgId = targetOrg
                                            val existing = item.collectionIds.toSet()
                                            shareColIds = if (existing.isNotEmpty()) existing else {
                                                val firstCol = collections.firstOrNull { it.organizationId == targetOrg }
                                                if (firstCol != null) setOf(firstCol.id) else emptySet()
                                            }
                                            showShareOrgDialog = true
                                        },
                                    )
                                }
                                val archived = !item.archivedDate.isNullOrBlank()
                                DropdownMenuItem(
                                    leadingIcon = {
                                        Icon(
                                            if (archived) Icons.Default.Unarchive else Icons.Default.Archive,
                                            null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    },
                                    text = { Text(if (archived) i18n.l("取消归档", "Unarchive") else i18n.l("归档", "Archive"), fontSize = 13.5.sp) },
                                    onClick = {
                                        showMoreMenu = false
                                        onArchive()
                                    },
                                )
                                HorizontalDivider()
                                DropdownMenuItem(
                                    leadingIcon = { Icon(Icons.Default.DeleteOutline, null, tint = AsterRose, modifier = Modifier.size(18.dp)) },
                                    text = { Text(i18n.l("移入回收站", "Move to Trash"), fontSize = 13.5.sp, color = AsterRose) },
                                    onClick = {
                                        showMoreMenu = false
                                        showDeleteConfirm = true
                                    },
                                )
                            }
                        }
                    }
                    }
                },
            )
        },
    ) { pad ->
        if (requiresReprompt) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(pad)
                    .imePadding()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 20.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                CompactCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = AsterBlue.copy(alpha = 0.12f),
                            modifier = Modifier.size(48.dp),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    Icons.Default.Lock,
                                    contentDescription = null,
                                    tint = AsterBlue,
                                    modifier = Modifier.size(24.dp),
                                )
                            }
                        }
                        Text(
                            i18n.l("需要验证主密码", "Master Password Required"),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            i18n.l(
                                "此项目已启用主密码二次确认，请输入主密码以查看、复制或编辑敏感内容。",
                                "This item requires master password verification before viewing, copying, or editing sensitive details.",
                            ),
                            fontSize = 12.5.sp,
                            lineHeight = 17.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedTextField(
                            value = repromptPassword,
                            onValueChange = {
                                repromptPassword = it
                                repromptError = null
                            },
                            label = { Text(i18n.l("主密码", "Master Password"), fontSize = 12.sp) },
                            visualTransformation = if (repromptPasswordVisible) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            trailingIcon = {
                                IconButton(onClick = { repromptPasswordVisible = !repromptPasswordVisible }) {
                                    Icon(
                                        if (repromptPasswordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            },
                            singleLine = true,
                            enabled = !repromptVerifying,
                            isError = repromptError != null,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (repromptError != null) {
                            Text(
                                repromptError!!,
                                color = MaterialTheme.colorScheme.error,
                                fontSize = 12.sp,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = onBack,
                                enabled = !repromptVerifying,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f).height(40.dp),
                            ) {
                                Text(i18n.l("取消", "Cancel"), fontSize = 13.sp)
                            }
                            Button(
                                onClick = {
                                    val pwd = repromptPassword
                                    if (pwd.isEmpty() || repromptVerifying || onAuthorizeReprompt == null) return@Button
                                    repromptVerifying = true
                                    repromptError = null
                                    scope.launch {
                                        val res = onAuthorizeReprompt(pwd)
                                        res.onSuccess {
                                            repromptPassword = ""
                                            repromptError = null
                                        }.onFailure { err ->
                                            repromptError = i18n.localizeError(err.message)
                                        }
                                        repromptVerifying = false
                                    }
                                },
                                enabled = repromptPassword.isNotEmpty() && !repromptVerifying && onAuthorizeReprompt != null,
                                colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f).height(40.dp),
                            ) {
                                if (repromptVerifying) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.dp,
                                        color = Color.White,
                                    )
                                } else {
                                    Text(i18n.l("验证并查看", "Verify & View"), fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Metadata tags row (Org + Folder + Reprompt)
            if (!orgName.isNullOrBlank() || !folderName.isNullOrBlank() || item.reprompt) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (!orgName.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AsterBlue.copy(alpha = 0.12f),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Icon(Icons.Default.Business, null, tint = AsterBlue, modifier = Modifier.size(12.dp))
                                Text(orgName, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = AsterBlue)
                            }
                        }
                    }
                    if (!folderName.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant,
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Icon(Icons.Default.FolderOpen, null, modifier = Modifier.size(13.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(folderName, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    if (item.reprompt) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AsterBlue.copy(alpha = 0.12f),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Icon(Icons.Default.Lock, null, modifier = Modifier.size(12.dp), tint = AsterBlue)
                                Text(i18n.l("主密码二次确认", "Reprompt"), fontSize = 11.sp, color = AsterBlue, fontWeight = FontWeight.Medium)
                            }
                        }
                    }
                }
            }

            // LOGIN DETAILS
            item.login?.let { login ->
                if (login.username.isNotBlank()) {
                    DetailCopyCard(
                        label = i18n.l("用户名", "Username"),
                        value = login.username,
                        onCopy = { onCopySecret(i18n.l("用户名", "Username"), login.username) },
                    )
                }
                if (login.password.isNotBlank()) {
                    CompactCard {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(i18n.l("密码", "Password"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Spacer(Modifier.height(2.dp))
                                if (revealPwd) ColoredPasswordText(login.password, fontSize = 13.5.sp)
                                else Text("••••••••••••", fontFamily = FontFamily.Monospace, fontSize = 13.5.sp)
                            }
                            IconButton(onClick = { revealPwd = !revealPwd }, modifier = Modifier.size(34.dp)) {
                                Icon(if (revealPwd) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, modifier = Modifier.size(18.dp))
                            }
                            IconButton(onClick = { onCopySecret(i18n.l("密码", "Password"), login.password) }, modifier = Modifier.size(34.dp)) {
                                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(17.dp))
                            }
                        }
                    }
                }
                totp?.let { t ->
                    CompactCard(onClick = { onCopySecret(i18n.l("一次性验证码", "OTP"), t.code) }) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column {
                                Text(i18n.l("一次性验证码 (TOTP)", "One-Time Password"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    text = t.formatted,
                                    fontSize = 20.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace,
                                    color = if (t.remainingSeconds <= 5) AsterRose else AsterBlue,
                                )
                            }
                            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(34.dp)) {
                                CircularProgressIndicator(
                                    progress = { t.remainingSeconds.toFloat() / t.period.coerceAtLeast(1) },
                                    modifier = Modifier.size(32.dp),
                                    strokeWidth = 2.5.dp,
                                    color = if (t.remainingSeconds <= 5) AsterRose else AsterBlue,
                                )
                                Text("${t.remainingSeconds}", fontSize = 10.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
                if (login.hasPasskey) {
                    CompactCard {
                        Row(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Default.Fingerprint, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                            Text(i18n.l("已绑定 Passkey 通行密钥", "Passkey (FIDO2) Stored"), fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                }
                val uriDisplayList = if (login.uriItems.isNotEmpty()) login.uriItems else login.uris.map { DecryptedUri(it, null) }
                if (uriDisplayList.isNotEmpty()) {
                    CompactCard {
                        Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(i18n.l("关联网站 / App", "Websites / Apps"), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            uriDisplayList.forEach { u ->
                                Row(
                                    modifier = Modifier.fillMaxWidth().clickable { onCopySecret(i18n.l("网址", "URL"), u.uri) },
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(u.uri, fontSize = 12.5.sp, color = AsterBlue, modifier = Modifier.weight(1f))
                                    Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(14.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
            }

            // CARD DETAILS
            item.card?.let { c ->
                if (c.cardholderName.isNotBlank()) {
                    DetailCopyCard(i18n.l("持卡人", "Cardholder"), c.cardholderName) {
                        onCopySecret(i18n.l("持卡人", "Cardholder"), c.cardholderName)
                    }
                }
                if (c.brand.isNotBlank()) {
                    DetailCopyCard(i18n.l("发卡组织", "Brand"), c.brand) {
                        onCopySecret(i18n.l("发卡组织", "Brand"), c.brand)
                    }
                }
                if (c.number.isNotBlank()) {
                    DetailSecretCopyCard(
                        label = i18n.l("卡号", "Card Number"),
                        value = c.number,
                        revealed = revealCardNum,
                        onToggleReveal = { revealCardNum = !revealCardNum },
                        onCopy = { onCopySecret(i18n.l("卡号", "Card Number"), c.number) },
                        mono = true,
                    )
                }
                if (c.expMonth.isNotBlank() || c.expYear.isNotBlank()) {
                    val exp = "${c.expMonth}/${c.expYear}"
                    DetailCopyCard(i18n.l("有效期", "Expiration"), exp) {
                        onCopySecret(i18n.l("有效期", "Expiration"), exp)
                    }
                }
                if (c.code.isNotBlank()) {
                    DetailSecretCopyCard(
                        label = i18n.l("安全码 (CVV)", "Security Code (CVV)"),
                        value = c.code,
                        revealed = revealCardCvv,
                        onToggleReveal = { revealCardCvv = !revealCardCvv },
                        onCopy = { onCopySecret("CVV", c.code) },
                        mono = true,
                    )
                }
            }

            // FULL 18-FIELD IDENTITY DETAILS (FIX #2!)
            if (item.cipherType == "Identity" || item.identity != null) {
                val id = item.identity
                val fullName = listOfNotNull(
                    id?.title?.takeIf { it.isNotBlank() },
                    id?.firstName?.takeIf { it.isNotBlank() },
                    id?.middleName?.takeIf { it.isNotBlank() },
                    id?.lastName?.takeIf { it.isNotBlank() },
                ).joinToString(" ")
                val fullAddress = listOfNotNull(
                    id?.address1?.takeIf { it.isNotBlank() },
                    id?.address2?.takeIf { it.isNotBlank() },
                    id?.address3?.takeIf { it.isNotBlank() },
                    id?.city?.takeIf { it.isNotBlank() },
                    id?.state?.takeIf { it.isNotBlank() },
                    id?.postalCode?.takeIf { it.isNotBlank() },
                    id?.country?.takeIf { it.isNotBlank() },
                ).joinToString(", ")

                val idRows = buildList<Triple<String, String, Boolean>> {
                    if (fullName.isNotBlank()) add(Triple(i18n.l("姓名", "Full Name"), fullName, false))
                    id?.username?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("用户名", "Username"), it, false)) }
                    id?.company?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("公司 / 组织", "Company"), it, false)) }
                    id?.email?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("电子邮箱", "Email"), it, false)) }
                    id?.phone?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("联系电话", "Phone"), it, false)) }
                    if (fullAddress.isNotBlank()) add(Triple(i18n.l("地址", "Address"), fullAddress, false))
                    id?.ssn?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("社保号 (SSN)", "SSN"), it, true)) }
                    id?.passportNumber?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("护照号", "Passport Number"), it, true)) }
                    id?.licenseNumber?.takeIf { it.isNotBlank() }?.let { add(Triple(i18n.l("驾照号", "License Number"), it, true)) }
                }

                if (idRows.isEmpty()) {
                    CompactCard {
                        Text(
                            i18n.l("此身份项目暂无详细信息，点击右上角编辑添加", "No identity details yet. Tap Edit to add."),
                            fontSize = 12.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                } else {
                    idRows.forEach { (lbl, value, isSecret) ->
                        if (isSecret) {
                            val key = "id_$lbl"
                            val rev = key in revealedHiddenKeys
                            DetailSecretCopyCard(
                                label = lbl,
                                value = value,
                                revealed = rev,
                                onToggleReveal = {
                                    revealedHiddenKeys = if (rev) revealedHiddenKeys - key else revealedHiddenKeys + key
                                },
                                onCopy = { onCopySecret(lbl, value) },
                                mono = true,
                            )
                        } else {
                            DetailCopyCard(lbl, value) { onCopySecret(lbl, value) }
                        }
                    }
                }
            }

            // SSH KEY DETAILS (with Private Key Reveal + Copy — FIX #3!)
            item.sshKey?.let { s ->
                if (s.keyFingerprint.isNotBlank()) {
                    DetailCopyCard(i18n.l("SSH 指纹 (Fingerprint)", "SSH Fingerprint"), s.keyFingerprint, mono = true) {
                        onCopySecret(i18n.l("SSH 指纹", "SSH Fingerprint"), s.keyFingerprint)
                    }
                }
                if (s.publicKey.isNotBlank()) {
                    DetailCopyCard(i18n.l("SSH 公钥 (Public Key)", "SSH Public Key"), s.publicKey, mono = true) {
                        onCopySecret(i18n.l("SSH 公钥", "SSH Public Key"), s.publicKey)
                    }
                    val itemSshAgentAllowed = VaultTemplates.isSshAgentEnabled(item.fields)
                    CompactCard {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(
                                    Icons.Default.Terminal,
                                    null,
                                    tint = if (itemSshAgentAllowed) AsterEmerald else AsterAmber,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    if (itemSshAgentAllowed) i18n.l("允许桌面端 SSH Agent 托管", "Allowed in SSH Agent")
                                    else i18n.l("已停用 SSH Agent 托管", "Excluded from SSH Agent"),
                                    fontSize = 11.5.sp,
                                    color = if (itemSshAgentAllowed) AsterEmerald else AsterAmber,
                                )
                            }
                            TextButton(
                                onClick = {
                                    onCopySecret(
                                        i18n.l("SSH Config 片段", "SSH Config snippet"),
                                        VaultTemplates.formatSshConfigSnippet(item.name),
                                    )
                                },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                modifier = Modifier.height(28.dp),
                            ) {
                                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(13.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(i18n.l("复制 SSH Config", "Copy SSH Config"), fontSize = 11.sp)
                            }
                        }
                    }
                }
                if (s.privateKey.isNotBlank()) {
                    CompactCard {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    i18n.l("SSH 私钥 (OpenSSH PEM)", "SSH Private Key (OpenSSH PEM)"),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    IconButton(onClick = { revealSshPriv = !revealSshPriv }, modifier = Modifier.size(32.dp)) {
                                        Icon(
                                            if (revealSshPriv) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                            contentDescription = i18n.l("显示/隐藏私钥", "Toggle private key"),
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                    Button(
                                        onClick = { onCopySecret(i18n.l("SSH 私钥", "SSH Private Key"), s.privateKey) },
                                        colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                                        shape = RoundedCornerShape(9.dp),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                        modifier = Modifier.height(30.dp),
                                    ) {
                                        Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(13.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text(i18n.l("复制私钥", "Copy Key"), fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = if (revealSshPriv) s.privateKey else "••••••••••••••••••••••••••••••••••••",
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    lineHeight = 16.sp,
                                    maxLines = if (revealSshPriv) 12 else 2,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                    }
                }
            }

            // TEMPLATE QUICK ACTIONS (Database URI / Server SSH)
            val resolvedTplId = VaultTemplates.resolveTemplateId(item)
            val quickDbUri = if (resolvedTplId == "database") VaultTemplates.formatDatabaseUri(item) else null
            val quickSshCmd = if (resolvedTplId == "server") VaultTemplates.formatServerSsh(item) else null
            if (quickDbUri != null || quickSshCmd != null) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (quickDbUri != null) {
                        Button(
                            onClick = { onCopySecret(i18n.l("连接 URI", "Connection URI"), quickDbUri) },
                            colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                            shape = RoundedCornerShape(10.dp),
                        ) { Text(i18n.l("复制连接 URI", "Copy URI"), fontSize = 12.sp) }
                    }
                    if (quickSshCmd != null) {
                        Button(
                            onClick = { onCopySecret(i18n.l("SSH 命令", "SSH Command"), quickSshCmd) },
                            colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                            shape = RoundedCornerShape(10.dp),
                        ) { Text(quickSshCmd, fontSize = 11.5.sp, fontFamily = FontFamily.Monospace) }
                    }
                }
            }

            // SECURE NOTE / NOTES (FIX #2: SecureNote always renders clearly!)
            if ((item.cipherType == "SecureNote" && resolvedTplId == null) || item.notes.isNotBlank()) {
                val noteTitle = if (item.cipherType == "SecureNote" && resolvedTplId == null) i18n.l("安全笔记", "Secure Note") else i18n.l("备注", "Notes")
                if (item.notes.isNotBlank()) {
                    DetailCopyCard(noteTitle, item.notes) { onCopySecret(noteTitle, item.notes) }
                } else {
                    CompactCard {
                        Text(
                            i18n.l("暂无笔记内容，点击右上角编辑添加", "Empty note. Tap Edit to write content."),
                            fontSize = 12.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                }
            }

            // CUSTOM & TEMPLATE FIELDS (hides internal `aw:` metadata keys; renders numbered grid for Seed Phrase)
            val displayFields = item.fields.filter { !it.name.startsWith("aw:") }
            val resolvedBuiltinTpl = resolvedTplId?.let { tid -> VaultTemplates.builtins.firstOrNull { it.id == tid } }
            if (displayFields.isNotEmpty()) {
                CompactCard {
                    Column(Modifier.padding(vertical = 4.dp)) {
                        Text(
                            if (resolvedTplId != null) {
                                resolvedBuiltinTpl?.displayName(i18n) ?: i18n.l("模板字段", "Template Fields")
                            } else {
                                i18n.l("自定义字段 (${displayFields.size})", "Custom Fields (${displayFields.size})")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                        displayFields.forEachIndexed { idx, f ->
                            if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, modifier = Modifier.padding(horizontal = 12.dp))
                            val isHidden = f.fieldType == 1 || f.hidden
                            val isBool = f.fieldType == 2
                            val isLinked = f.fieldType == 3
                            val fKey = "field_$idx"
                            val isRev = !isHidden || (fKey in revealedHiddenKeys)
                            val isSeed = resolvedTplId == "crypto_wallet" && f.name.equals("Seed Phrase", ignoreCase = true) && f.value.isNotBlank()
                            if (isSeed) {
                                val words = f.value.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
                                Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
                                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            i18n.l("助记词 (${words.size} 词)", "Seed Phrase (${words.size} words)"),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.weight(1f),
                                        )
                                        IconButton(
                                            onClick = {
                                                revealedHiddenKeys = if (isRev) revealedHiddenKeys - fKey else revealedHiddenKeys + fKey
                                            },
                                            modifier = Modifier.size(30.dp),
                                        ) {
                                            Icon(if (isRev) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, modifier = Modifier.size(17.dp))
                                        }
                                        IconButton(
                                            onClick = { onCopySecret(i18n.l("助记词", "Seed Phrase"), f.value) },
                                            modifier = Modifier.size(30.dp),
                                        ) {
                                            Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp))
                                        }
                                    }
                                    Spacer(Modifier.height(6.dp))
                                    words.chunked(3).forEachIndexed { rowIdx, chunk ->
                                        Row(Modifier.fillMaxWidth().padding(bottom = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            chunk.forEachIndexed { ci, word ->
                                                val num = rowIdx * 3 + ci + 1
                                                Surface(
                                                    modifier = Modifier.weight(1f),
                                                    shape = RoundedCornerShape(8.dp),
                                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                                ) {
                                                    Text(
                                                        "$num. ${if (isRev) word else "••••"}",
                                                        fontSize = 11.5.sp,
                                                        fontFamily = FontFamily.Monospace,
                                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                                                        maxLines = 1,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                val fieldLabel = resolvedBuiltinTpl?.fields
                                    ?.firstOrNull { it.name.equals(f.name, ignoreCase = true) }
                                    ?.let { VaultTemplates.resolveFieldPresentation(resolvedTplId, it, item.fields).displayLabel(i18n) }
                                    ?: f.name.ifBlank { i18n.l("自定义字段 #${idx + 1}", "Field #${idx + 1}") }
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable(enabled = !isLinked) {
                                            onCopySecret(fieldLabel, f.value)
                                        }
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            fieldLabel,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Spacer(Modifier.height(2.dp))
                                        Text(
                                            text = when {
                                                isBool -> if (f.value == "true") i18n.l("已开启 (true)", "Enabled (true)") else i18n.l("未开启 (false)", "Disabled (false)")
                                                isLinked -> i18n.l("关联字段 (ID: ${f.linkedId ?: "—"})", "Linked (ID: ${f.linkedId ?: "—"})")
                                                isRev -> f.value
                                                else -> "••••••••••••"
                                            },
                                            fontSize = 13.5.sp,
                                            fontFamily = if (isHidden || f.name.equals("Address", true) || f.name.equals("Public Key", true)) FontFamily.Monospace else FontFamily.Default,
                                        )
                                    }
                                    if (isHidden) {
                                        IconButton(
                                            onClick = {
                                                revealedHiddenKeys = if (isRev) revealedHiddenKeys - fKey else revealedHiddenKeys + fKey
                                            },
                                            modifier = Modifier.size(32.dp),
                                        ) {
                                            Icon(if (isRev) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, modifier = Modifier.size(17.dp))
                                        }
                                    }
                                    if (!isLinked) {
                                        IconButton(
                                            onClick = { onCopySecret(fieldLabel, f.value) },
                                            modifier = Modifier.size(32.dp),
                                        ) {
                                            Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // ENCRYPTED ATTACHMENTS (Upload + Decrypt Download + Delete — Desktop Parity!)
            if (item.deletedDate.isNullOrBlank() && (!readOnly || item.attachments.isNotEmpty())) {
                val canUploadAttachment = !readOnly && (hasPremium || !item.organizationId.isNullOrBlank())
                val uploadTint = if (canUploadAttachment) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
                CompactCard {
                    Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Icon(Icons.Default.AttachFile, null, tint = AsterBlue, modifier = Modifier.size(16.dp))
                                Text(
                                    i18n.l("加密附件 (${item.attachments.size})", "Attachments (${item.attachments.size})"),
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                            if (!readOnly) {
                                TextButton(
                                    onClick = onUploadAttachment,
                                    enabled = canUploadAttachment,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                                    modifier = Modifier.height(30.dp),
                                ) {
                                    Icon(Icons.Default.Upload, null, modifier = Modifier.size(15.dp), tint = uploadTint)
                                    Spacer(Modifier.width(4.dp))
                                    Text(i18n.l("上传附件", "Upload"), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = uploadTint)
                                }
                            }
                        }

                        if (!readOnly && !canUploadAttachment) {
                            Surface(
                                shape = RoundedCornerShape(9.dp),
                                color = AsterAmber.copy(alpha = 0.12f),
                                border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.25f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(Icons.Default.Lock, null, tint = AsterAmber, modifier = Modifier.size(14.dp))
                                    Text(
                                        i18n.l("非 Bitwarden Premium / Vaultwarden 自托管用户无法使用此功能", "Requires Bitwarden Premium or self-hosted Vaultwarden to upload attachments"),
                                        fontSize = 11.5.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        } else if (!readOnly && item.attachments.isEmpty() && resolvedTplId == "code_signing") {
                            Text(
                                i18n.l("支持加密上传签名证书文件（.jks / .p12 / .p8 / .pfx / .mobileprovision）", "Upload encrypted signing files (.jks, .p12, .p8, .pfx, .mobileprovision)"),
                                fontSize = 11.5.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }

                        if (item.attachments.isNotEmpty()) {
                            item.attachments.forEach { att ->
                                Surface(
                                    shape = RoundedCornerShape(9.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(Icons.Default.Description, null, tint = AsterBlue, modifier = Modifier.size(16.dp))
                                        Column(Modifier.weight(1f)) {
                                            Text(att.fileName, fontSize = 12.5.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                            if (att.sizeName.isNotBlank()) {
                                                Text(att.sizeName, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            }
                                        }
                                        IconButton(onClick = { onDownloadAttachment(att) }, modifier = Modifier.size(32.dp)) {
                                            Icon(Icons.Default.Download, i18n.l("下载", "Download"), tint = AsterBlue, modifier = Modifier.size(17.dp))
                                        }
                                        if (!readOnly) {
                                            IconButton(onClick = { confirmDeleteAtt = att }, modifier = Modifier.size(32.dp)) {
                                                Icon(Icons.Default.DeleteOutline, i18n.l("删除", "Delete"), tint = AsterRose, modifier = Modifier.size(17.dp))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (item.passwordHistory.isNotEmpty()) {
                CompactCard {
                    Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            i18n.l("密码修改历史 (${item.passwordHistory.size}/5)", "Password History (${item.passwordHistory.size}/5)"),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        item.passwordHistory.forEach { h ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(h.lastUsedDate.take(19).replace("T", " "), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                TextButton(
                                    onClick = { onCopySecret(i18n.l("历史密码", "Old Password"), h.password) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                    modifier = Modifier.height(28.dp),
                                ) {
                                    Text(i18n.l("复制", "Copy"), fontSize = 11.5.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun CompactCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    if (onClick != null) {
        Surface(
            onClick = onClick,
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = modifier.fillMaxWidth(),
            content = content,
        )
    } else {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = modifier.fillMaxWidth(),
            content = content,
        )
    }
}

@Composable
private fun DetailCopyCard(
    label: String,
    value: String,
    mono: Boolean = false,
    onCopy: () -> Unit,
) {
    CompactCard(onClick = onCopy) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(2.dp))
                Text(
                    value,
                    fontSize = if (mono) 12.sp else 13.5.sp,
                    fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                )
            }
            IconButton(onClick = onCopy, modifier = Modifier.size(34.dp)) {
                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@Composable
private fun DetailSecretCopyCard(
    label: String,
    value: String,
    revealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopy: () -> Unit,
    mono: Boolean = false,
) {
    CompactCard {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(2.dp))
                Text(
                    text = if (revealed) value else "••••••••••••",
                    fontSize = 13.5.sp,
                    fontFamily = if (mono || !revealed) FontFamily.Monospace else FontFamily.Default,
                )
            }
            IconButton(onClick = onToggleReveal, modifier = Modifier.size(34.dp)) {
                Icon(if (revealed) Icons.Default.VisibilityOff else Icons.Default.Visibility, null, modifier = Modifier.size(18.dp))
            }
            IconButton(onClick = onCopy, modifier = Modifier.size(34.dp)) {
                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemEditorScreen(
    usernameOptions: List<String>,
    initial: VaultItem?,
    defaultCipherType: String = "Login",
    defaultTemplateId: String? = null,
    defaultOrganizationId: String? = null,
    defaultCollectionIds: List<String> = emptyList(),
    templates: List<VaultTemplateBlueprint> = VaultTemplates.builtins,
    folders: List<VaultFolder>,
    organizations: List<VaultOrganization> = emptyList(),
    collections: List<VaultCollection> = emptyList(),
    i18n: AppI18n,
    onCancel: () -> Unit,
    saving: Boolean,
    onSave: (VaultItem) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val editKey = "${initial?.id ?: "new"}:$defaultCipherType:${defaultTemplateId ?: ""}:${defaultOrganizationId ?: ""}:${defaultCollectionIds.joinToString(",")}"
    val initTplId = initial?.let { VaultTemplates.resolveTemplateId(it) } ?: defaultTemplateId
    val initTpl = templates.firstOrNull { it.id == initTplId }
    var cipherType by remember(editKey) {
        mutableStateOf(initial?.cipherType ?: if (initTpl != null) "SecureNote" else defaultCipherType)
    }
    var name by remember(editKey) { mutableStateOf(initial?.name ?: "") }
    var folderId by remember(editKey) { mutableStateOf(initial?.folderId ?: "") }
    var organizationId by remember(editKey) { mutableStateOf(initial?.organizationId ?: defaultOrganizationId ?: "") }
    var selectedCollectionIds by remember(editKey) {
        val initOrg = initial?.organizationId ?: defaultOrganizationId ?: ""
        val initCols = when {
            initial != null -> initial.collectionIds.toSet()
            initOrg.isBlank() -> emptySet()
            else -> {
                val valid = defaultCollectionIds.filter { cid -> collections.any { it.id == cid && it.organizationId == initOrg } }.toSet()
                if (valid.isNotEmpty()) valid
                else collections.firstOrNull { it.organizationId == initOrg }?.let { setOf(it.id) } ?: emptySet()
            }
        }
        mutableStateOf(initCols)
    }
    var showOwnerMenu by remember { mutableStateOf(false) }
    var favorite by remember(editKey) { mutableStateOf(initial?.favorite ?: false) }
    var reprompt by remember(editKey) { mutableStateOf(initial?.reprompt ?: false) }
    var notes by remember(editKey) { mutableStateOf(initial?.notes ?: "") }
    var showFolderPicker by remember { mutableStateOf(false) }
    var showTypeMenu by remember { mutableStateOf(false) }
    val nameFocusRequester = remember { FocusRequester() }
    LaunchedEffect(editKey) {
        if (initial == null) {
            delay(120)
            runCatching { nameFocusRequester.requestFocus() }
        }
    }

    // Login state (Multi-URI + per-URI matchType)
    var username by remember(editKey) { mutableStateOf(initial?.login?.username ?: "") }
    var password by remember(editKey) { mutableStateOf(initial?.login?.password ?: "") }
    var totp by remember(editKey) { mutableStateOf(initial?.login?.totp ?: "") }
    var uriItems by remember(editKey) {
        val list = when {
            !initial?.login?.uriItems.isNullOrEmpty() -> initial!!.login!!.uriItems
            !initial?.login?.uris.isNullOrEmpty() -> initial!!.login!!.uris.map { DecryptedUri(it, null) }
            else -> listOf(DecryptedUri("", null))
        }
        mutableStateOf(list)
    }
    var uriMatchPickerIdx by remember { mutableStateOf<Int?>(null) }

    // Card state
    var cardholderName by remember(editKey) { mutableStateOf(initial?.card?.cardholderName ?: "") }
    var cardBrand by remember(editKey) { mutableStateOf(initial?.card?.brand ?: "") }
    var cardNumber by remember(editKey) { mutableStateOf(initial?.card?.number ?: "") }
    var cardExpMonth by remember(editKey) { mutableStateOf(initial?.card?.expMonth ?: "") }
    var cardExpYear by remember(editKey) { mutableStateOf(initial?.card?.expYear ?: "") }
    var cardCode by remember(editKey) { mutableStateOf(initial?.card?.code ?: "") }

    // Full 18-field Identity state
    var idTitle by remember(editKey) { mutableStateOf(initial?.identity?.title ?: "") }
    var idFirst by remember(editKey) { mutableStateOf(initial?.identity?.firstName ?: "") }
    var idMiddle by remember(editKey) { mutableStateOf(initial?.identity?.middleName ?: "") }
    var idLast by remember(editKey) { mutableStateOf(initial?.identity?.lastName ?: "") }
    var idCompany by remember(editKey) { mutableStateOf(initial?.identity?.company ?: "") }
    var idEmail by remember(editKey) { mutableStateOf(initial?.identity?.email ?: "") }
    var idPhone by remember(editKey) { mutableStateOf(initial?.identity?.phone ?: "") }
    var idUsername by remember(editKey) { mutableStateOf(initial?.identity?.username ?: "") }
    var idAddr1 by remember(editKey) { mutableStateOf(initial?.identity?.address1 ?: "") }
    var idAddr2 by remember(editKey) { mutableStateOf(initial?.identity?.address2 ?: "") }
    var idAddr3 by remember(editKey) { mutableStateOf(initial?.identity?.address3 ?: "") }
    var idCity by remember(editKey) { mutableStateOf(initial?.identity?.city ?: "") }
    var idState by remember(editKey) { mutableStateOf(initial?.identity?.state ?: "") }
    var idPostal by remember(editKey) { mutableStateOf(initial?.identity?.postalCode ?: "") }
    var idCountry by remember(editKey) { mutableStateOf(initial?.identity?.country ?: "") }
    var idSsn by remember(editKey) { mutableStateOf(initial?.identity?.ssn ?: "") }
    var idPassport by remember(editKey) { mutableStateOf(initial?.identity?.passportNumber ?: "") }
    var idLicense by remember(editKey) { mutableStateOf(initial?.identity?.licenseNumber ?: "") }
    var showAdvancedId by remember(editKey) {
        mutableStateOf(
            !initial?.identity?.middleName.isNullOrBlank() ||
                !initial?.identity?.address2.isNullOrBlank() ||
                !initial?.identity?.ssn.isNullOrBlank() ||
                !initial?.identity?.passportNumber.isNullOrBlank() ||
                !initial?.identity?.licenseNumber.isNullOrBlank(),
        )
    }

    // SSH Key state (Editable PEM / Pub / Fingerprint + 1-click Generator!)
    var sshPriv by remember(editKey) { mutableStateOf(initial?.sshKey?.privateKey ?: "") }
    var sshPub by remember(editKey) { mutableStateOf(initial?.sshKey?.publicKey ?: "") }
    var sshFp by remember(editKey) { mutableStateOf(initial?.sshKey?.keyFingerprint ?: "") }
    var sshAgentAllowed by remember(editKey) {
        mutableStateOf(VaultTemplates.isSshAgentEnabled(initial?.fields ?: emptyList()))
    }
    var sshGenBusy by remember { mutableStateOf<String?>(null) }

    // Custom Fields state (Text / Hidden / Boolean / Linked) + Smart Templates & Crypto Wallet Generator
    var customFields by remember(editKey) {
        mutableStateOf(
            when {
                initial != null -> initial.fields
                initTpl != null -> VaultTemplates.buildInitialFields(initTpl)
                else -> emptyList()
            },
        )
    }
    var selectedTemplateId by remember(editKey) { mutableStateOf(initTplId) }
    var walletChain by remember { mutableStateOf("evm") }
    var walletWords by remember { mutableStateOf(12) }
    var walletPassphrase by remember { mutableStateOf("") }
    var walletBusy by remember { mutableStateOf(false) }
    var showChainMenu by remember { mutableStateOf(false) }
    var showWordsMenu by remember { mutableStateOf(false) }
    var openTplDropdownField by remember { mutableStateOf<String?>(null) }
    var openTplDateField by remember { mutableStateOf<Pair<String, String>?>(null) }
    var fieldTypePickerIdx by remember { mutableStateOf<Int?>(null) }

    // Inline configurable password generator options
    // null = closed, "login" = Login password, "tpl:<Field Name>" = template password field
    var genTarget by remember { mutableStateOf<String?>(null) }
    var genMode by remember { mutableStateOf("password") }
    var genLength by remember { mutableFloatStateOf(20f) }
    var genWords by remember { mutableFloatStateOf(5f) }
    var genUpper by remember { mutableStateOf(true) }
    var genLower by remember { mutableStateOf(true) }
    var genNumbers by remember { mutableStateOf(true) }
    var genSymbols by remember { mutableStateOf(true) }

    val draft = listOf(
        cipherType, selectedTemplateId, name, folderId, organizationId, selectedCollectionIds, favorite, notes, username, password, totp,
        uriItems, customFields, cardholderName, cardBrand, cardNumber, cardExpMonth, cardExpYear, cardCode,
        idTitle, idFirst, idMiddle, idLast, idCompany, idEmail, idPhone, idUsername, idAddr1, idAddr2,
        idAddr3, idCity, idState, idPostal, idCountry, idSsn, idPassport, idLicense, sshPriv, sshPub, sshFp, sshAgentAllowed,
    )
    val baseline = remember(editKey) { draft }
    var confirmDiscard by remember(editKey) { mutableStateOf(false) }
    fun tryLeave() {
        if (saving) return
        if (draft == baseline) onCancel() else confirmDiscard = true
    }
    BackHandler { tryLeave() }
    if (confirmDiscard) {
        AlertDialog(
            onDismissRequest = { confirmDiscard = false },
            title = { Text(i18n.l("放弃未保存的修改？", "Discard unsaved changes?")) },
            text = { Text(i18n.l("离开后将无法恢复本次修改，包括新生成的密码。", "Leaving will discard your changes, including any newly generated password.")) },
            dismissButton = { TextButton(onClick = { confirmDiscard = false }) { Text(i18n.l("继续编辑", "Keep editing")) } },
            confirmButton = {
                TextButton(onClick = { confirmDiscard = false; onCancel() }) {
                    Text(i18n.l("放弃修改", "Discard"), color = MaterialTheme.colorScheme.error)
                }
            },
        )
    }

    fun upsertTemplateField(fieldName: String, value: String, fieldType: Int) {
        val idx = customFields.indexOfFirst { it.name.equals(fieldName, ignoreCase = true) }
        customFields = if (idx >= 0) {
            customFields.mapIndexed { i, f -> if (i == idx) f.copy(value = value) else f }
        } else {
            customFields + DecryptedField(name = fieldName, value = value, hidden = fieldType == 1, fieldType = fieldType, linkedId = null)
        }
    }

    fun generateIntoPassword(target: String? = genTarget ?: "login") {
        scope.launch {
            runCatching {
                NativeBridge.generateSecret(
                    mode = genMode,
                    length = if (genMode == "pin") genLength.toInt().coerceIn(4, 12) else genLength.toInt(),
                    uppercase = genUpper,
                    lowercase = genLower,
                    numbers = genNumbers,
                    symbols = genSymbols,
                    wordCount = genWords.toInt(),
                )
            }.onSuccess { res ->
                if (target != null && target.startsWith("tpl:")) {
                    upsertTemplateField(target.removePrefix("tpl:"), res.first, 1)
                } else {
                    password = res.first
                }
            }
        }
    }

    val genOptionsPanel: @Composable () -> Unit = {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "password" to i18n.l("随机密码", "Password"),
                                    "passphrase" to i18n.l("短语", "Phrase"),
                                    "pin" to "PIN",
                                ).forEach { (m, lbl) ->
                                    val active = genMode == m
                                    Surface(
                                        onClick = { genMode = m; generateIntoPassword() },
                                        shape = RoundedCornerShape(8.dp),
                                        color = if (active) AsterBlue else MaterialTheme.colorScheme.surface,
                                    ) {
                                        Text(
                                            lbl,
                                            fontSize = 11.sp,
                                            color = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                        )
                                    }
                                }
                            }
                            TextButton(
                                onClick = { generateIntoPassword() },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                modifier = Modifier.height(26.dp),
                            ) {
                                Icon(Icons.Default.Refresh, null, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(3.dp))
                                Text(i18n.l("换一个", "Refresh"), fontSize = 11.sp)
                            }
                        }

                        if (genMode == "passphrase") {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("${i18n.l("词数", "Words")}: ${genWords.toInt()}", fontSize = 11.5.sp, modifier = Modifier.width(56.dp))
                                Slider(
                                    value = genWords,
                                    onValueChange = { genWords = it },
                                    onValueChangeFinished = { generateIntoPassword() },
                                    valueRange = 3f..8f,
                                    steps = 4,
                                    modifier = Modifier.weight(1f).height(24.dp),
                                )
                            }
                        } else {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("${i18n.l("长度", "Len")}: ${genLength.toInt()}", fontSize = 11.5.sp, modifier = Modifier.width(56.dp))
                                Slider(
                                    value = genLength,
                                    onValueChange = { genLength = it },
                                    onValueChangeFinished = { generateIntoPassword() },
                                    valueRange = if (genMode == "pin") 4f..12f else 8f..48f,
                                    modifier = Modifier.weight(1f).height(24.dp),
                                )
                            }
                        }

                        if (genMode == "password") {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    Triple("A-Z", genUpper) { v: Boolean -> genUpper = v },
                                    Triple("a-z", genLower) { v: Boolean -> genLower = v },
                                    Triple("0-9", genNumbers) { v: Boolean -> genNumbers = v },
                                    Triple("!@#", genSymbols) { v: Boolean -> genSymbols = v },
                                ).forEach { (lbl, checked, setter) ->
                                    Surface(
                                        onClick = {
                                            val activeCount = listOf(genUpper, genLower, genNumbers, genSymbols).count { it }
                                            if (checked && activeCount <= 1) return@Surface
                                            setter(!checked)
                                            generateIntoPassword()
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        color = if (checked) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
                                        border = if (checked) BorderStroke(1.dp, AsterBlue.copy(alpha = 0.4f)) else null,
                                    ) {
                                        Text(
                                            lbl,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = if (checked) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
    }

    val uriMatchLabels = listOf(
        null to i18n.l("默认检测", "Default"),
        0 to i18n.l("基础域名", "Base Domain"),
        1 to i18n.l("主机名", "Host"),
        2 to i18n.l("开头匹配", "Starts With"),
        3 to i18n.l("精确匹配", "Exact"),
        4 to i18n.l("正则", "RegEx"),
        5 to i18n.l("永不填充", "Never"),
    )

    val fieldTypeLabels = listOf(
        0 to i18n.l("文本", "Text"),
        1 to i18n.l("隐藏", "Hidden"),
        2 to i18n.l("布尔", "Boolean"),
        3 to i18n.l("关联", "Linked"),
    )

    uriMatchPickerIdx?.let { idx ->
        ModalBottomSheet(onDismissRequest = { uriMatchPickerIdx = null }) {
            Column(Modifier.padding(bottom = 24.dp)) {
                Text(
                    i18n.l("URI 匹配规则", "URI Match Detection"),
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                val current = uriItems.getOrNull(idx)?.matchType
                uriMatchLabels.forEach { (mt, label) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                uriItems = uriItems.mapIndexed { i, row -> if (i == idx) row.copy(matchType = mt) else row }
                                uriMatchPickerIdx = null
                            }
                            .padding(horizontal = 20.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(label, fontSize = 14.5.sp, color = if (current == mt) AsterBlue else MaterialTheme.colorScheme.onSurface)
                        if (current == mt) Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }

    openTplDateField?.let { (fieldName, currentVal) ->
        val initialMillis = runCatching {
            val cleaned = currentVal.trim().replace('/', '-')
            if (cleaned.length >= 10) {
                LocalDate.parse(cleaned.take(10)).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()
            } else null
        }.getOrNull()
        val datePickerState = rememberDatePickerState(initialSelectedDateMillis = initialMillis)
        DatePickerDialog(
            onDismissRequest = { openTplDateField = null },
            confirmButton = {
                TextButton(
                    onClick = {
                        datePickerState.selectedDateMillis?.let { millis ->
                            val formatted = Instant.ofEpochMilli(millis).atZone(ZoneOffset.UTC).toLocalDate().toString()
                            upsertTemplateField(fieldName, formatted, 0)
                        }
                        openTplDateField = null
                    },
                ) {
                    Text(i18n.l("确定", "OK"))
                }
            },
            dismissButton = {
                TextButton(onClick = { openTplDateField = null }) {
                    Text(i18n.l("取消", "Cancel"))
                }
            },
        ) {
            DatePicker(state = datePickerState)
        }
    }

    fieldTypePickerIdx?.let { idx ->
        ModalBottomSheet(onDismissRequest = { fieldTypePickerIdx = null }) {
            Column(Modifier.padding(bottom = 24.dp)) {
                Text(
                    i18n.l("字段类型", "Field Type"),
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                val current = customFields.getOrNull(idx)?.fieldType ?: 0
                fieldTypeLabels.forEach { (ft, label) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                customFields = customFields.mapIndexed { i, row ->
                                    if (i == idx) row.copy(
                                        fieldType = ft,
                                        hidden = ft == 1,
                                        value = if (ft == 2) "true" else row.value,
                                        linkedId = if (ft == 3) 100 else null,
                                    ) else row
                                }
                                fieldTypePickerIdx = null
                            }
                            .padding(horizontal = 20.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(label, fontSize = 14.5.sp, color = if (current == ft) AsterBlue else MaterialTheme.colorScheme.onSurface)
                        if (current == ft) Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = { IconButton(onClick = ::tryLeave, enabled = !saving) { Icon(Icons.Default.Close, i18n.l("取消", "Cancel"), modifier = Modifier.size(20.dp)) } },
                title = {
                    Text(
                        if (initial == null) i18n.l("新建项目", "New Item") else i18n.l("编辑「${initial.name}」", "Edit \"${initial.name}\""),
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                actions = {
                    Button(
                        enabled = name.isNotBlank() && !saving && !walletBusy && sshGenBusy == null &&
                            (initial != null || organizationId.isBlank() || selectedCollectionIds.isNotEmpty()),
                        onClick = {
                            if (name.isBlank()) return@Button
                            if (initial == null && organizationId.isNotBlank() && selectedCollectionIds.isEmpty()) return@Button
                            val cleanUriItems = uriItems
                                .map { it.copy(uri = it.uri.trim()) }
                                .filter { it.uri.isNotBlank() }
                            val cleanFields = customFields
                                .filter { !it.name.equals(SSH_AGENT_FIELD_KEY, ignoreCase = true) }
                                .filter { it.name.isNotBlank() || it.value.isNotBlank() || it.fieldType == 3 }
                                .let { list ->
                                    if (cipherType == "SshKey" && !sshAgentAllowed) {
                                        list + DecryptedField(
                                            name = SSH_AGENT_FIELD_KEY,
                                            value = "false",
                                            hidden = false,
                                            fieldType = 0,
                                            linkedId = null,
                                        )
                                    } else {
                                        list
                                    }
                                }
                            val built = VaultItem(
                                id = initial?.id ?: "",
                                organizationId = if (initial == null) organizationId.ifBlank { null } else initial.organizationId,
                                folderId = folderId.ifBlank { null },
                                collectionIds = if (initial == null) {
                                    if (organizationId.isNotBlank()) selectedCollectionIds.toList() else emptyList()
                                } else initial.collectionIds,
                                cipherType = cipherType,
                                name = name.trim(),
                                notes = notes,
                                favorite = favorite,
                                reprompt = reprompt,
                                login = if (cipherType == "Login") DecryptedLogin(
                                    username = username.trim(),
                                    password = password,
                                    totp = totp.trim(),
                                    uris = cleanUriItems.map { it.uri },
                                    uriItems = cleanUriItems,
                                    hasPasskey = initial?.login?.hasPasskey ?: false,
                                    passwordRevisionDate = initial?.login?.passwordRevisionDate,
                                ) else null,
                                card = if (cipherType == "Card") DecryptedCard(
                                    cardholderName = cardholderName.trim(),
                                    brand = cardBrand.trim(),
                                    number = cardNumber.trim(),
                                    expMonth = cardExpMonth.trim(),
                                    expYear = cardExpYear.trim(),
                                    code = cardCode.trim(),
                                ) else null,
                                identity = if (cipherType == "Identity") DecryptedIdentity(
                                    title = idTitle.trim(),
                                    firstName = idFirst.trim(),
                                    middleName = idMiddle.trim(),
                                    lastName = idLast.trim(),
                                    company = idCompany.trim(),
                                    email = idEmail.trim(),
                                    phone = idPhone.trim(),
                                    address1 = idAddr1.trim(),
                                    address2 = idAddr2.trim(),
                                    address3 = idAddr3.trim(),
                                    city = idCity.trim(),
                                    state = idState.trim(),
                                    postalCode = idPostal.trim(),
                                    country = idCountry.trim(),
                                    ssn = idSsn.trim(),
                                    username = idUsername.trim(),
                                    passportNumber = idPassport.trim(),
                                    licenseNumber = idLicense.trim(),
                                ) else null,
                                sshKey = if (cipherType == "SshKey") DecryptedSshKey(
                                    privateKey = sshPriv,
                                    publicKey = sshPub.trim(),
                                    keyFingerprint = sshFp.trim(),
                                ) else null,
                                fields = cleanFields,
                                passwordHistory = initial?.passwordHistory ?: emptyList(),
                                attachments = initial?.attachments ?: emptyList(),
                                creationDate = initial?.creationDate,
                                revisionDate = initial?.revisionDate,
                                deletedDate = null,
                                archivedDate = initial?.archivedDate,
                                localVersion = initial?.localVersion,
                            )
                            onSave(built)
                        },
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                        modifier = Modifier.height(34.dp).padding(end = 8.dp),
                    ) {
                        Text(if (saving) i18n.l("保存中…", "Saving…") else i18n.l("保存", "Save"), fontSize = 12.5.sp)
                    }
                },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // CARD 1: Basic Info (Name -> Item Type -> Folder & Favorite)
            CompactCard {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // 1. TOP BLOCK: Item Name (auto-focused on new item)
                    EditorField(
                        label = i18n.l("项目名称 *", "Item Name *"),
                        value = name,
                        onValueChange = { name = it },
                        placeholder = i18n.l("例如：GitHub、招商银行、主钱包", "e.g. GitHub, Main Wallet"),
                        focusRequester = nameFocusRequester,
                    )

                    // 2. SECOND BLOCK: Compact Material 3 Dropdown for Item Type & Templates
                    if (initial == null) {
                        val activeTpl = selectedTemplateId?.let { tid -> templates.firstOrNull { it.id == tid } }
                        val activeTypeLabel = activeTpl?.displayName(i18n) ?: when (cipherType) {
                            "Card" -> i18n.l("支付卡", "Card")
                            "Identity" -> i18n.l("身份资料", "Identity")
                            "SecureNote" -> i18n.l("安全笔记", "Secure Note")
                            "SshKey" -> i18n.l("SSH 密钥", "SSH Key")
                            else -> i18n.l("登录账号", "Login")
                        }
                        EditorDropdownField(
                            label = i18n.l("项目类型", "Item Type"),
                            value = activeTypeLabel,
                            expanded = showTypeMenu,
                            onExpandedChange = { showTypeMenu = it },
                            menuModifier = Modifier.heightIn(max = 360.dp),
                        ) {
                            listOf(
                                Triple("Login", i18n.l("登录账号", "Login"), Icons.Default.Key),
                                Triple("Card", i18n.l("支付卡", "Card"), Icons.Default.CreditCard),
                                Triple("Identity", i18n.l("身份资料", "Identity"), Icons.Default.Person),
                                Triple("SecureNote", i18n.l("安全笔记", "Secure Note"), Icons.Default.Description),
                                Triple("SshKey", i18n.l("SSH 密钥", "SSH Key"), Icons.Default.Terminal),
                            ).forEach { (ct, lbl, icon) ->
                                val isSel = selectedTemplateId == null && cipherType == ct
                                DropdownMenuItem(
                                    leadingIcon = {
                                        Icon(icon, null, modifier = Modifier.size(17.dp), tint = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant)
                                    },
                                    text = {
                                        Text(
                                            lbl,
                                            fontSize = 13.5.sp,
                                            fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                            color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                        )
                                    },
                                    trailingIcon = if (isSel) {
                                        { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                    } else null,
                                    onClick = {
                                        selectedTemplateId = null
                                        cipherType = ct
                                        customFields = customFields.filter { it.name != TEMPLATE_FIELD_KEY }
                                        showTypeMenu = false
                                    },
                                )
                            }
                            if (templates.isNotEmpty()) {
                                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                                templates.forEach { tpl ->
                                    val isSel = selectedTemplateId == tpl.id
                                    val tplIcon = tpl.iconVector()
                                    DropdownMenuItem(
                                        leadingIcon = {
                                            Icon(tplIcon, null, modifier = Modifier.size(17.dp), tint = if (isSel) AsterBlue else MaterialTheme.colorScheme.primary)
                                        },
                                        text = {
                                            Text(
                                                tpl.displayName(i18n),
                                                fontSize = 13.5.sp,
                                                fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                                color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                            )
                                        },
                                        trailingIcon = if (isSel) {
                                            { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                        } else null,
                                        onClick = {
                                            selectedTemplateId = tpl.id
                                            cipherType = "SecureNote"
                                            customFields = VaultTemplates.buildInitialFields(tpl)
                                            showTypeMenu = false
                                        },
                                    )
                                }
                            }
                        }
                    }

                    // Ownership & Collections Selector (when creating and organizations exist)
                    if (initial == null && organizations.isNotEmpty()) {
                        val curOwnerName = organizations.firstOrNull { it.id == organizationId }?.name
                            ?: i18n.l("个人密码库", "My Vault")
                        EditorDropdownField(
                            label = i18n.l("所属保险库", "Owner"),
                            value = curOwnerName,
                            expanded = showOwnerMenu,
                            onExpandedChange = { showOwnerMenu = it },
                        ) {
                            DropdownMenuItem(
                                leadingIcon = { Icon(Icons.Default.Person, null, modifier = Modifier.size(17.dp), tint = if (organizationId.isBlank()) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant) },
                                text = {
                                    Text(
                                        i18n.l("个人密码库", "My Vault"),
                                        fontSize = 13.5.sp,
                                        fontWeight = if (organizationId.isBlank()) FontWeight.SemiBold else FontWeight.Normal,
                                        color = if (organizationId.isBlank()) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                    )
                                },
                                trailingIcon = if (organizationId.isBlank()) {
                                    { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                } else null,
                                onClick = {
                                    organizationId = ""
                                    selectedCollectionIds = emptySet()
                                    showOwnerMenu = false
                                },
                            )
                            organizations.forEach { org ->
                                val isSel = organizationId == org.id
                                DropdownMenuItem(
                                    leadingIcon = { Icon(Icons.Default.Business, null, modifier = Modifier.size(17.dp), tint = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant) },
                                    text = {
                                        Text(
                                            org.name,
                                            fontSize = 13.5.sp,
                                            fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                            color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                        )
                                    },
                                    trailingIcon = if (isSel) {
                                        { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                    } else null,
                                    onClick = {
                                        organizationId = org.id
                                        val first = collections.firstOrNull { it.organizationId == org.id }
                                        selectedCollectionIds = if (first != null) setOf(first.id) else emptySet()
                                        showOwnerMenu = false
                                    },
                                )
                            }
                        }

                        if (organizationId.isNotBlank()) {
                            val orgCols = collections.filter { it.organizationId == organizationId }
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    i18n.l("分配到集合 *", "Collections *"),
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (orgCols.isEmpty()) {
                                    Text(
                                        i18n.l("该组织暂无可用集合", "No collections available in this organization"),
                                        fontSize = 12.sp,
                                        color = AsterAmber,
                                    )
                                } else {
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    ) {
                                        Column(Modifier.padding(vertical = 4.dp)) {
                                            orgCols.forEach { col ->
                                                val checked = col.id in selectedCollectionIds
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clickable {
                                                            selectedCollectionIds = if (checked) {
                                                                selectedCollectionIds - col.id
                                                            } else {
                                                                selectedCollectionIds + col.id
                                                            }
                                                        }
                                                        .padding(horizontal = 8.dp, vertical = 4.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    Checkbox(
                                                        checked = checked,
                                                        onCheckedChange = { c ->
                                                            selectedCollectionIds = if (c) selectedCollectionIds + col.id else selectedCollectionIds - col.id
                                                        },
                                                    )
                                                    Spacer(Modifier.width(4.dp))
                                                    Text(col.name, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Folder Dropdown + Favorite Toggle (same compact height row)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Bottom,
                    ) {
                        val curFolderName = folders.firstOrNull { it.id == folderId }?.name ?: i18n.l("无文件夹", "No Folder")
                        EditorDropdownField(
                            label = i18n.l("所属文件夹", "Folder"),
                            value = curFolderName,
                            expanded = showFolderPicker,
                            onExpandedChange = { showFolderPicker = it },
                            modifier = Modifier.weight(1.45f),
                        ) {
                            (listOf("" to i18n.l("无文件夹", "No Folder")) + folders.map { it.id to it.name }).forEach { (id, lbl) ->
                                val isSel = folderId == id
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            lbl,
                                            fontSize = 13.5.sp,
                                            color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                            fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                        )
                                    },
                                    trailingIcon = if (isSel) {
                                        { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                    } else null,
                                    onClick = {
                                        folderId = id
                                        showFolderPicker = false
                                    },
                                )
                            }
                        }

                        Surface(
                            onClick = { favorite = !favorite },
                            shape = RoundedCornerShape(10.dp),
                            color = if (favorite) AsterAmber.copy(alpha = 0.16f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                            border = BorderStroke(1.dp, if (favorite) AsterAmber.copy(alpha = 0.5f) else MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier.weight(0.75f).height(40.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.Center,
                            ) {
                                Icon(
                                    if (favorite) Icons.Default.Star else Icons.Default.StarBorder,
                                    null,
                                    tint = if (favorite) AsterAmber else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    i18n.l("收藏", "Favorite"),
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = if (favorite) AsterAmber else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable { reprompt = !reprompt }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Default.Lock,
                            contentDescription = null,
                            tint = if (reprompt) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                i18n.l("主密码二次确认", "Master Password Reprompt"),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                i18n.l("查看或复制敏感信息时要求再次输入主密码", "Require master password again to view or copy secrets"),
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                lineHeight = 14.sp,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = reprompt,
                            onCheckedChange = { reprompt = it },
                        )
                    }
                }
            }

            // 3. THIRD BLOCK: Type-specific inputs (One-Click Crypto Wallet Generator)
            if (selectedTemplateId == "crypto_wallet") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            i18n.l("一键生成标准加密货币钱包 (EVM / SOL / BTC)", "Generate Crypto Wallet (EVM / SOL / BTC)"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = AsterBlue,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            val chainLabel = when (walletChain) {
                                "solana" -> "Solana (SOL)"
                                "bitcoin" -> "Bitcoin (bc1q)"
                                else -> "EVM (ETH / L2)"
                            }
                            EditorDropdownField(
                                label = i18n.l("区块链", "Chain"),
                                value = chainLabel,
                                expanded = showChainMenu,
                                onExpandedChange = { showChainMenu = it },
                                modifier = Modifier.weight(1.25f),
                            ) {
                                listOf("evm" to "EVM (ETH / L2)", "solana" to "Solana (SOL)", "bitcoin" to "Bitcoin (bc1q)").forEach { (id, lbl) ->
                                    DropdownMenuItem(
                                        text = { Text(lbl, fontSize = 13.sp) },
                                        onClick = { walletChain = id; showChainMenu = false },
                                    )
                                }
                            }
                            EditorDropdownField(
                                label = i18n.l("助记词", "Words"),
                                value = "$walletWords ${i18n.l("词", "words")}",
                                expanded = showWordsMenu,
                                onExpandedChange = { showWordsMenu = it },
                                modifier = Modifier.weight(0.85f),
                            ) {
                                listOf(12, 24).forEach { w ->
                                    DropdownMenuItem(
                                        text = { Text("$w ${i18n.l("词", "words")}", fontSize = 13.sp) },
                                        onClick = { walletWords = w; showWordsMenu = false },
                                    )
                                }
                            }
                        }
                        EditorField(
                            label = i18n.l("可选 BIP-39 密码短语", "Optional BIP-39 Passphrase"),
                            value = walletPassphrase,
                            onValueChange = { walletPassphrase = it },
                            placeholder = i18n.l("留空则不使用额外短语", "Leave empty if unused"),
                            isSensitive = true,
                        )
                        Button(
                            enabled = !walletBusy,
                            onClick = {
                                walletBusy = true
                                scope.launch {
                                    runCatching {
                                        NativeBridge.generateCryptoWallet(walletChain, walletWords, walletPassphrase)
                                    }.onSuccess { wallet ->
                                        customFields = VaultTemplates.applyWalletFields(customFields, wallet, walletPassphrase)
                                        if (name.isBlank()) name = "${wallet.network} Wallet"
                                    }
                                    walletBusy = false
                                }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth().height(38.dp),
                        ) {
                            Text(
                                if (walletBusy) i18n.l("生成中...", "Generating...") else i18n.l("立即生成钱包", "Generate Wallet"),
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }

            // LOGIN FORM CARD
            if (cipherType == "Login") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            i18n.l("登录凭据", "Login Credentials"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        EditorField(
                            label = i18n.l("用户名 / 邮箱", "Username / Email"),
                            value = username,
                            onValueChange = { username = it },
                            placeholder = "user@example.com",
                        )
                        if (initial == null) UsernameHints(username, usernameOptions) { username = it }
                        EditorField(
                            label = i18n.l("密码", "Password"),
                            value = password,
                            onValueChange = { password = it },
                            mono = true,
                            isSensitive = true,
                            trailingContent = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    IconButton(
                                        onClick = {
                                            val opening = genTarget != "login"
                                            if (opening && password.isBlank()) generateIntoPassword("login")
                                            genTarget = if (opening) "login" else null
                                        },
                                        modifier = Modifier.size(30.dp),
                                    ) {
                                        Icon(
                                            Icons.Default.Tune,
                                            i18n.l("生成选项", "Generator options"),
                                            tint = if (genTarget == "login") AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(17.dp),
                                        )
                                    }
                                    IconButton(
                                        onClick = { generateIntoPassword("login") },
                                        modifier = Modifier.size(30.dp),
                                    ) {
                                        Icon(Icons.Default.AutoAwesome, i18n.l("生成密码", "Generate"), tint = AsterBlue, modifier = Modifier.size(17.dp))
                                    }
                                }
                            },
                        )

                        AnimatedVisibility(visible = genTarget == "login") { genOptionsPanel() }

                        EditorField(
                            label = i18n.l("TOTP 密钥 (可选)", "TOTP Secret (Optional)"),
                            value = totp,
                            onValueChange = { totp = it },
                            placeholder = "JBSWY3DPEHPK3PXP / otpauth://...",
                            mono = true,
                            isSensitive = true,
                        )
                    }
                }

                // Multi-URI with Per-URI Match Detection
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(i18n.l("网站地址与匹配规则", "Websites & Match Rules"), fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            TextButton(
                                onClick = { uriItems = uriItems + DecryptedUri("", null) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                modifier = Modifier.height(28.dp),
                            ) {
                                Icon(Icons.Default.Add, null, modifier = Modifier.size(15.dp))
                                Text(i18n.l("添加网址", "Add URL"), fontSize = 11.5.sp)
                            }
                        }
                        uriItems.forEachIndexed { idx, row ->
                            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    EditorField(
                                        label = "",
                                        value = row.uri,
                                        onValueChange = { v ->
                                            uriItems = uriItems.mapIndexed { i, u -> if (i == idx) u.copy(uri = v) else u }
                                        },
                                        placeholder = "https://example.com / androidapp://pkg",
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (uriItems.size > 1) {
                                        IconButton(
                                            onClick = { uriItems = uriItems.filterIndexed { i, _ -> i != idx } },
                                            modifier = Modifier.size(32.dp),
                                        ) {
                                            Icon(Icons.Default.DeleteOutline, null, tint = AsterRose, modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                                Surface(
                                    onClick = { uriMatchPickerIdx = idx },
                                    shape = RoundedCornerShape(8.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            "${i18n.l("匹配", "Match")}: ${uriMatchLabels.find { it.first == row.matchType }?.second ?: i18n.l("默认检测", "Default")}",
                                            fontSize = 11.sp,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Icon(Icons.Default.KeyboardArrowDown, null, modifier = Modifier.size(14.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // CARD FORM CARD
            if (cipherType == "Card") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            i18n.l("支付卡信息", "Payment Card Details"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("持卡人", "Cardholder"),
                                value = cardholderName,
                                onValueChange = { cardholderName = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("卡组织", "Brand"),
                                value = cardBrand,
                                onValueChange = { cardBrand = it },
                                placeholder = "Visa / Mastercard",
                                modifier = Modifier.weight(1f),
                            )
                        }
                        EditorField(
                            label = i18n.l("卡号", "Card Number"),
                            value = cardNumber,
                            onValueChange = { cardNumber = it },
                            mono = true,
                            isSensitive = true,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("月 (MM)", "MM"),
                                value = cardExpMonth,
                                onValueChange = { cardExpMonth = it },
                                mono = true,
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("年 (YYYY)", "YYYY"),
                                value = cardExpYear,
                                onValueChange = { cardExpYear = it },
                                mono = true,
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = "CVV",
                                value = cardCode,
                                onValueChange = { cardCode = it },
                                mono = true,
                                isSensitive = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }

            // FULL 18-FIELD IDENTITY FORM CARD
            if (cipherType == "Identity") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            i18n.l("身份资料", "Identity Details"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("称谓", "Title"),
                                value = idTitle,
                                onValueChange = { idTitle = it },
                                modifier = Modifier.weight(0.7f),
                            )
                            EditorField(
                                label = i18n.l("名", "First"),
                                value = idFirst,
                                onValueChange = { idFirst = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("姓", "Last"),
                                value = idLast,
                                onValueChange = { idLast = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("公司 / 组织", "Company"),
                                value = idCompany,
                                onValueChange = { idCompany = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("用户名", "Username"),
                                value = idUsername,
                                onValueChange = { idUsername = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                        if (initial == null) UsernameHints(idUsername, usernameOptions) { idUsername = it }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("电子邮箱", "Email"),
                                value = idEmail,
                                onValueChange = { idEmail = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("联系电话", "Phone"),
                                value = idPhone,
                                onValueChange = { idPhone = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                        EditorField(
                            label = i18n.l("街道地址 1", "Address 1"),
                            value = idAddr1,
                            onValueChange = { idAddr1 = it },
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("城市", "City"),
                                value = idCity,
                                onValueChange = { idCity = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("省 / 州", "State"),
                                value = idState,
                                onValueChange = { idState = it },
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            EditorField(
                                label = i18n.l("邮编", "Postal Code"),
                                value = idPostal,
                                onValueChange = { idPostal = it },
                                modifier = Modifier.weight(1f),
                            )
                            EditorField(
                                label = i18n.l("国家", "Country"),
                                value = idCountry,
                                onValueChange = { idCountry = it },
                                modifier = Modifier.weight(1f),
                            )
                        }

                        TextButton(
                            onClick = { showAdvancedId = !showAdvancedId },
                            contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp),
                        ) {
                            Icon(
                                if (showAdvancedId) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                                null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(4.dp))
                            Text(
                                if (showAdvancedId) i18n.l("收起证件与扩展地址字段", "Hide extra ID & address fields")
                                else i18n.l("展开证件号（护照 / 驾照 / SSN / 扩展地址）", "More fields (Passport / License / SSN / Address 2-3)"),
                                fontSize = 12.sp,
                            )
                        }

                        AnimatedVisibility(visible = showAdvancedId) {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                EditorField(
                                    label = i18n.l("中间名", "Middle Name"),
                                    value = idMiddle,
                                    onValueChange = { idMiddle = it },
                                )
                                EditorField(
                                    label = i18n.l("地址 2", "Address 2"),
                                    value = idAddr2,
                                    onValueChange = { idAddr2 = it },
                                )
                                EditorField(
                                    label = i18n.l("地址 3", "Address 3"),
                                    value = idAddr3,
                                    onValueChange = { idAddr3 = it },
                                )
                                EditorField(
                                    label = i18n.l("社保号 (SSN)", "SSN"),
                                    value = idSsn,
                                    onValueChange = { idSsn = it },
                                    mono = true,
                                    isSensitive = true,
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                    EditorField(
                                        label = i18n.l("护照号", "Passport"),
                                        value = idPassport,
                                        onValueChange = { idPassport = it },
                                        mono = true,
                                        isSensitive = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                    EditorField(
                                        label = i18n.l("驾照号", "License"),
                                        value = idLicense,
                                        onValueChange = { idLicense = it },
                                        mono = true,
                                        isSensitive = true,
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // SSH KEY FORM CARD
            if (cipherType == "SshKey") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            i18n.l("一键本地生成 OpenSSH 密钥对", "Generate OpenSSH Keypair Locally"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = AsterBlue,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("ed25519" to "Ed25519", "rsa4096" to "RSA-4096", "rsa2048" to "RSA-2048").forEach { (algo, lbl) ->
                                OutlinedButton(
                                    enabled = sshGenBusy == null,
                                    onClick = {
                                        sshGenBusy = algo
                                        scope.launch {
                                            runCatching { NativeBridge.generateSshKeypair(algo) }.onSuccess {
                                                sshPriv = it.privateKey
                                                sshPub = it.publicKey
                                                sshFp = it.keyFingerprint
                                                if (name.isBlank()) name = "SSH Key ($lbl)"
                                            }
                                            sshGenBusy = null
                                        }
                                    },
                                    shape = RoundedCornerShape(9.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                    modifier = Modifier.height(32.dp),
                                ) {
                                    Text(if (sshGenBusy == algo) "..." else lbl, fontSize = 11.5.sp)
                                }
                            }
                        }
                        EditorField(
                            label = i18n.l("SSH 私钥 (OpenSSH PEM)", "Private Key (OpenSSH PEM)"),
                            value = sshPriv,
                            onValueChange = { sshPriv = it },
                            mono = true,
                            singleLine = false,
                            minLines = 4,
                            maxLines = 8,
                            isSensitive = true,
                        )
                        EditorField(
                            label = i18n.l("SSH 公钥 (Public Key)", "Public Key"),
                            value = sshPub,
                            onValueChange = { sshPub = it },
                            mono = true,
                            singleLine = false,
                            minLines = 2,
                            maxLines = 4,
                        )
                        EditorField(
                            label = i18n.l("指纹 (Fingerprint)", "Fingerprint"),
                            value = sshFp,
                            onValueChange = { sshFp = it },
                            mono = true,
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable { sshAgentAllowed = !sshAgentAllowed }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    i18n.l("允许 SSH Agent 使用", "Allow SSH Agent"),
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                                Text(
                                    i18n.l(
                                        "关闭后桌面端 SSH Agent 将跳过此密钥，避免多密钥超出服务器试探上限",
                                        "Disable to exclude this key from Desktop SSH Agent probes",
                                    ),
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    lineHeight = 14.sp,
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Switch(
                                checked = sshAgentAllowed,
                                onCheckedChange = { sshAgentAllowed = it },
                            )
                        }
                    }
                }
            }

            // TEMPLATE FIELDS CARD (structured inputs, same as Desktop / Extension)
            val activeTplSpec = selectedTemplateId?.let { tid -> templates.firstOrNull { it.id == tid } }
            val tplManagedNames = activeTplSpec?.fields?.map { it.name.lowercase() }?.toSet() ?: emptySet()
            if (activeTplSpec != null) {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            activeTplSpec.displayName(i18n),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = AsterBlue,
                        )
                        activeTplSpec.fields.forEach { tf ->
                            val cur = customFields.firstOrNull { it.name.equals(tf.name, ignoreCase = true) }?.value ?: ""
                            val pres = VaultTemplates.resolveFieldPresentation(activeTplSpec.id, tf, customFields)
                            val lbl = pres.displayLabel(i18n)
                            val ph = pres.displayPlaceholder(i18n)
                            val isPin = tf.name.contains("pin", ignoreCase = true)
                            val canGen = activeTplSpec.id != "crypto_wallet" && tf.fieldType == 1 &&
                                (tf.name.contains("password", ignoreCase = true) || isPin)
                            val key = "tpl:${tf.name}"
                            if (tf.options.isNotEmpty()) {
                                val optionList = if (cur.isNotBlank() && cur !in tf.options) {
                                    listOf(cur) + tf.options
                                } else {
                                    tf.options
                                }
                                EditorDropdownField(
                                    label = lbl,
                                    value = cur.ifBlank { tf.options.firstOrNull().orEmpty() },
                                    expanded = openTplDropdownField == tf.name,
                                    onExpandedChange = { exp ->
                                        openTplDropdownField = if (exp) tf.name else null
                                    },
                                ) {
                                    optionList.forEach { opt ->
                                        val isSel = (cur.ifBlank { tf.options.firstOrNull().orEmpty() }) == opt
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    opt,
                                                    fontSize = 13.5.sp,
                                                    fontWeight = if (isSel) FontWeight.SemiBold else FontWeight.Normal,
                                                    color = if (isSel) AsterBlue else MaterialTheme.colorScheme.onSurface,
                                                )
                                            },
                                            trailingIcon = if (isSel) {
                                                { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(16.dp)) }
                                            } else null,
                                            onClick = {
                                                upsertTemplateField(tf.name, opt, tf.fieldType)
                                                openTplDropdownField = null
                                            },
                                        )
                                    }
                                }
                            } else if (tf.fieldType == 2) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(lbl, fontSize = 12.5.sp)
                                    Switch(
                                        checked = cur == "true",
                                        onCheckedChange = { upsertTemplateField(tf.name, if (it) "true" else "false", 2) },
                                    )
                                }
                            } else {
                                val isTplSensitive = tf.fieldType == 1 ||
                                    tf.name.equals("Seed Phrase", true) ||
                                    tf.name.equals("Private Key", true) ||
                                    tf.name.equals("Mnemonic", true) ||
                                    tf.name.equals("Recovery Codes", true)
                                EditorField(
                                    label = if (tf.fieldType == 1) "$lbl · ${i18n.l("隐藏", "Hidden")}" else lbl,
                                    value = cur,
                                    onValueChange = { upsertTemplateField(tf.name, it, tf.fieldType) },
                                    placeholder = ph,
                                    mono = tf.fieldType == 1 ||
                                        tf.name.equals("Address", true) ||
                                        tf.name.equals("Public Key", true) ||
                                        tf.name.equals("SHA-256 Fingerprint", true),
                                    singleLine = !tf.multiline,
                                    minLines = if (tf.multiline) 3 else 1,
                                    maxLines = if (tf.multiline) 6 else 1,
                                    isSensitive = isTplSensitive,
                                    trailingContent = when {
                                        canGen -> {
                                            {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    IconButton(
                                                        onClick = {
                                                            val opening = genTarget != key
                                                            if (opening && isPin) { genMode = "pin"; genLength = 6f }
                                                            genTarget = if (opening) key else null
                                                        },
                                                        modifier = Modifier.size(30.dp),
                                                    ) {
                                                        Icon(
                                                            Icons.Default.Tune,
                                                            i18n.l("生成选项", "Generator options"),
                                                            tint = if (genTarget == key) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                                                            modifier = Modifier.size(17.dp),
                                                        )
                                                    }
                                                    IconButton(
                                                        onClick = {
                                                            if (isPin && genMode != "pin") { genMode = "pin"; genLength = 6f }
                                                            generateIntoPassword(key)
                                                        },
                                                        modifier = Modifier.size(30.dp),
                                                    ) {
                                                        Icon(Icons.Default.AutoAwesome, i18n.l("生成", "Generate"), tint = AsterBlue, modifier = Modifier.size(17.dp))
                                                    }
                                                }
                                            }
                                        }
                                        tf.kind == "date" -> {
                                            {
                                                IconButton(
                                                    onClick = { openTplDateField = tf.name to cur },
                                                    modifier = Modifier.size(30.dp),
                                                ) {
                                                    Icon(
                                                        Icons.Default.CalendarToday,
                                                        i18n.l("选择日期", "Pick date"),
                                                        tint = AsterBlue,
                                                        modifier = Modifier.size(16.dp),
                                                    )
                                                }
                                            }
                                        }
                                        else -> null
                                    },
                                )
                                if (initial == null && tf.fieldType == 0 && tf.name.lowercase() in listOf("username", "admin username")) {
                                    UsernameHints(cur, usernameOptions) { upsertTemplateField(tf.name, it, 0) }
                                }
                                if (canGen) {
                                    AnimatedVisibility(visible = genTarget == key) { genOptionsPanel() }
                                }
                            }
                        }
                        if (activeTplSpec.id == "code_signing") {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = Color(0xFFF97316).copy(alpha = 0.08f),
                                border = BorderStroke(1.dp, Color(0xFFF97316).copy(alpha = 0.25f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    i18n.l(
                                        "二进制证书文件（.jks / .p12 / .p8 / .pfx / .mobileprovision）可在保存后直接通过详情页「加密附件」上传。",
                                        "Binary certificate files (.jks, .p12, .p8, .pfx, .mobileprovision) can be uploaded via Encrypted Attachments in the item detail view after saving.",
                                    ),
                                    fontSize = 11.sp,
                                    color = Color(0xFFEA580C),
                                    lineHeight = 15.sp,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                )
                            }
                        }
                    }
                }
            }

            // CUSTOM / TEMPLATE FIELDS CARD
            CompactCard {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            if (activeTplSpec != null) i18n.l("额外自定义字段", "Additional Custom Fields")
                            else i18n.l("自定义字段", "Custom Fields"),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        TextButton(
                            onClick = {
                                customFields = customFields + DecryptedField(name = "", value = "", hidden = false, fieldType = 0, linkedId = null)
                            },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            modifier = Modifier.height(28.dp),
                        ) {
                            Icon(Icons.Default.Add, null, modifier = Modifier.size(15.dp))
                            Text(i18n.l("添加字段", "Add Field"), fontSize = 11.5.sp)
                        }
                    }

                    customFields.forEachIndexed { idx, field ->
                        if (field.name.startsWith("aw:")) return@forEachIndexed
                        if (field.name.lowercase() in tplManagedNames) return@forEachIndexed
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.background.copy(alpha = 0.55f),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Surface(
                                        onClick = { fieldTypePickerIdx = idx },
                                        shape = RoundedCornerShape(7.dp),
                                        color = MaterialTheme.colorScheme.surface,
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            Text(
                                                fieldTypeLabels.find { it.first == field.fieldType }?.second ?: i18n.l("文本", "Text"),
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Medium,
                                            )
                                            Icon(Icons.Default.KeyboardArrowDown, null, modifier = Modifier.size(14.dp))
                                        }
                                    }
                                    IconButton(
                                        onClick = { customFields = customFields.filterIndexed { i, _ -> i != idx } },
                                        modifier = Modifier.size(28.dp),
                                    ) {
                                        Icon(Icons.Default.DeleteOutline, null, tint = AsterRose, modifier = Modifier.size(17.dp))
                                    }
                                }
                                EditorField(
                                    label = i18n.l("字段名称", "Field Name"),
                                    value = field.name,
                                    onValueChange = { v ->
                                        customFields = customFields.mapIndexed { i, row -> if (i == idx) row.copy(name = v) else row }
                                    },
                                )
                                when (field.fieldType) {
                                    2 -> {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().padding(horizontal = 2.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                        ) {
                                            Text(i18n.l("布尔值", "Boolean Value"), fontSize = 12.5.sp)
                                            Switch(
                                                checked = field.value == "true",
                                                onCheckedChange = { checked ->
                                                    customFields = customFields.mapIndexed { i, row ->
                                                        if (i == idx) row.copy(value = if (checked) "true" else "false") else row
                                                    }
                                                },
                                            )
                                        }
                                    }
                                    3 -> {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf(100 to i18n.l("关联：用户名", "Linked: Username"), 101 to i18n.l("关联：密码", "Linked: Password")).forEach { (lid, lbl) ->
                                                val sel = (field.linkedId ?: 100) == lid
                                                Surface(
                                                    onClick = {
                                                        customFields = customFields.mapIndexed { i, row ->
                                                            if (i == idx) row.copy(linkedId = lid) else row
                                                        }
                                                    },
                                                    shape = RoundedCornerShape(8.dp),
                                                    color = if (sel) AsterBlue else MaterialTheme.colorScheme.surface,
                                                ) {
                                                    Text(
                                                        lbl,
                                                        fontSize = 11.5.sp,
                                                        color = if (sel) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    else -> {
                                        val isMultiline = field.name.equals("Seed Phrase", true) ||
                                            field.name.equals("Variables (.env)", true) ||
                                            field.name.equals("Recovery Codes", true) ||
                                            field.value.contains("\n")
                                        val isCustomSensitive = field.fieldType == 1 ||
                                            field.name.equals("Seed Phrase", true) ||
                                            field.name.equals("Recovery Codes", true) ||
                                            field.name.equals("Mnemonic", true) ||
                                            field.name.equals("Private Key", true)
                                        EditorField(
                                            label = if (field.fieldType == 1) i18n.l("隐藏值", "Hidden Value") else i18n.l("字段值", "Field Value"),
                                            value = field.value,
                                            onValueChange = { v ->
                                                customFields = customFields.mapIndexed { i, row -> if (i == idx) row.copy(value = v) else row }
                                            },
                                            mono = field.fieldType == 1 || field.name.equals("Address", true) || field.name.equals("Public Key", true),
                                            singleLine = !isMultiline,
                                            minLines = if (isMultiline) 3 else 1,
                                            maxLines = if (isMultiline) 6 else 1,
                                            isSensitive = isCustomSensitive,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // NOTES CARD
            CompactCard {
                Column(Modifier.padding(12.dp)) {
                    EditorField(
                        label = if (cipherType == "SecureNote" && selectedTemplateId == null) {
                            i18n.l("安全笔记内容", "Secure Note Content")
                        } else {
                            i18n.l("备注", "Notes")
                        },
                        value = notes,
                        onValueChange = { notes = it },
                        placeholder = i18n.l("可选备注信息...", "Optional notes..."),
                        singleLine = false,
                        minLines = if (cipherType == "SecureNote" && selectedTemplateId == null) 5 else 3,
                        maxLines = 10,
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

internal fun editorKeyboardOptions(isSensitive: Boolean): KeyboardOptions =
    if (isSensitive) {
        KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Password,
            capitalization = KeyboardCapitalization.None,
        )
    } else {
        KeyboardOptions.Default
    }

@Composable
private fun EditorField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    mono: Boolean = false,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else 6,
    focusRequester: FocusRequester? = null,
    isSensitive: Boolean = false,
    trailingContent: (@Composable () -> Unit)? = null,
) {
    var focused by remember { mutableStateOf(false) }
    Column(modifier = modifier) {
        if (label.isNotBlank()) {
            Text(
                text = label,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
                color = if (focused) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 4.dp),
            )
        }
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
            border = BorderStroke(
                width = if (focused) 1.4.dp else 1.dp,
                color = if (focused) AsterBlue else MaterialTheme.colorScheme.outlineVariant,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .then(if (singleLine) Modifier.heightIn(min = 40.dp) else Modifier),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        start = 11.dp,
                        end = if (trailingContent != null) 4.dp else 11.dp,
                        top = if (singleLine) 8.dp else 9.dp,
                        bottom = if (singleLine) 8.dp else 9.dp,
                    ),
                verticalAlignment = if (singleLine) Alignment.CenterVertically else Alignment.Top,
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    if (value.isEmpty() && placeholder.isNotEmpty()) {
                        Text(
                            text = placeholder,
                            fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f),
                            maxLines = if (singleLine) 1 else 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    BasicTextField(
                        value = value,
                        onValueChange = onValueChange,
                        singleLine = singleLine,
                        minLines = minLines,
                        maxLines = maxLines,
                        keyboardOptions = editorKeyboardOptions(isSensitive),
                        textStyle = TextStyle(
                            fontSize = if (mono) 12.5.sp else 13.5.sp,
                            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                            color = MaterialTheme.colorScheme.onSurface,
                            lineHeight = 19.sp,
                        ),
                        cursorBrush = SolidColor(AsterBlue),
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(if (focusRequester != null) Modifier.focusRequester(focusRequester) else Modifier)
                            .onFocusChanged { focused = it.isFocused },
                    )
                }
                if (trailingContent != null) {
                    Spacer(Modifier.width(4.dp))
                    trailingContent()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EditorDropdownField(
    label: String,
    value: String,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    menuModifier: Modifier = Modifier,
    menuContent: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier = modifier) {
        if (label.isNotBlank()) {
            Text(
                text = label,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
                color = if (expanded) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 4.dp),
            )
        }
        ExposedDropdownMenuBox(
            expanded = expanded,
            onExpandedChange = onExpandedChange,
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                border = BorderStroke(
                    width = if (expanded) 1.4.dp else 1.dp,
                    color = if (expanded) AsterBlue else MaterialTheme.colorScheme.outlineVariant,
                ),
                modifier = Modifier
                    .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                    .fillMaxWidth()
                    .height(40.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = value,
                        fontSize = 13.5.sp,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Icon(
                        if (expanded) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            ExposedDropdownMenu(
                expanded = expanded,
                onDismissRequest = { onExpandedChange(false) },
                modifier = menuModifier,
                content = menuContent,
            )
        }
    }
}

private fun vaultOrder(mode: Int): Comparator<VaultItem> {
    val byName = compareBy<VaultItem> { it.name.lowercase() }
    val byDate = compareBy<VaultItem> { it.revisionDate.orEmpty() }
    return when (mode) {
        1 -> byName.reversed()
        2 -> byDate.reversed().then(byName)
        3 -> byDate.then(byName)
        else -> byName
    }
}

@Composable
private fun VaultSortMenu(mode: Int, i18n: AppI18n, select: (Int) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val options = listOf(i18n.l("名称 ↑","Name ↑"), i18n.l("名称 ↓","Name ↓"),
        i18n.l("修改时间 ↓","Modified ↓"), i18n.l("修改时间 ↑","Modified ↑"))
    Box {
        TextButton(onClick = { open = true }) { Text(options[mode], fontSize = 12.sp) }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEachIndexed { index, label ->
                DropdownMenuItem(text = { Text(label) }, onClick = { select(index); open = false })
            }
        }
    }
}

@Composable
private fun UsernameHints(value: String, options: List<String>, choose: (String) -> Unit) {
    if (value.isBlank()) return
    options.asSequence().filter {
        it != value && it.contains(value.trim(), ignoreCase = true)
    }.take(5).forEach { suggestion ->
        TextButton(onClick = { choose(suggestion) }, modifier = Modifier.fillMaxWidth()) {
            Text(suggestion, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}
