package dev.asterwarden.android.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.asterwarden.android.BuildConfig
import dev.asterwarden.android.core.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
internal fun CompactSegmentedRow(
    options: List<Pair<String, String>>,
    selectedKey: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = modifier.fillMaxWidth().height(34.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxSize().padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            options.forEach { (key, label) ->
                val active = key == selectedKey
                Surface(
                    onClick = { onSelect(key) },
                    shape = RoundedCornerShape(8.dp),
                    color = if (active) MaterialTheme.colorScheme.surface else Color.Transparent,
                    shadowElevation = if (active) 1.dp else 0.dp,
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            text = label,
                            fontSize = 11.5.sp,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            color = if (active) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun StepperRow(
    label: String,
    value: Int,
    min: Int,
    max: Int,
    onChange: (Int) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Surface(
                onClick = { if (value > min) onChange(value - 1) },
                enabled = value > min,
                shape = RoundedCornerShape(999.dp),
                color = if (value > min) AsterBlue else MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.size(28.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        Icons.Default.Remove,
                        null,
                        tint = if (value > min) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
            Text(
                "$value",
                fontSize = 13.5.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.widthIn(min = 22.dp),
                textAlign = TextAlign.Center,
            )
            Surface(
                onClick = { if (value < max) onChange(value + 1) },
                enabled = value < max,
                shape = RoundedCornerShape(999.dp),
                color = if (value < max) AsterBlue else MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.size(28.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        Icons.Default.Add,
                        null,
                        tint = if (value < max) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorScreen(
    i18n: AppI18n,
    defaultEmail: String = "",
    onCopySecret: (String, String) -> Unit,
    onToast: (String) -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var hashing by remember { mutableStateOf(false) }
    var showArgon2 by remember { mutableStateOf(false) }
    var argonMemoryMib by remember { mutableIntStateOf(64) }
    var argonIterations by remember { mutableIntStateOf(3) }
    var argonParallelism by remember { mutableIntStateOf(1) }
    var argonHashLen by remember { mutableIntStateOf(32) }
    var argonSaltLen by remember { mutableIntStateOf(16) }
    var argonHash by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("password") } // password | passphrase | username
    var length by remember { mutableFloatStateOf(14f) }
    var upper by remember { mutableStateOf(true) }
    var lower by remember { mutableStateOf(true) }
    var numbers by remember { mutableStateOf(true) }
    var symbols by remember { mutableStateOf(false) }
    var minNumbers by remember { mutableIntStateOf(1) }
    var minSymbols by remember { mutableIntStateOf(1) }
    var avoidAmbiguous by remember { mutableStateOf(false) }

    var wordCount by remember { mutableIntStateOf(5) }
    var separator by remember { mutableStateOf("-") }
    var capitalize by remember { mutableStateOf(false) }
    var includeNumber by remember { mutableStateOf(false) }

    var userMode by remember { mutableStateOf("plus") }
    var baseEmail by remember(defaultEmail) { mutableStateOf(defaultEmail) }
    var catchallDomain by remember { mutableStateOf("") }
    var userCap by remember { mutableStateOf(false) }
    var userNum by remember { mutableStateOf(true) }
    var aliasApiKey by remember { mutableStateOf("") }
    var aliasDomain by remember { mutableStateOf("") }

    var generated by remember { mutableStateOf("") }
    var strengthLabel by remember { mutableStateOf("") }

    fun regen() {
        scope.launch {
            if (mode == "username") {
                runCatching {
                    NativeBridge.generateUsername(
                        mode = userMode,
                        capitalize = userCap,
                        includeNumber = userNum,
                        baseEmail = baseEmail.trim().ifBlank { null },
                        catchallDomain = catchallDomain.trim().ifBlank { null },
                        apiKey = aliasApiKey.trim().ifBlank { null },
                        aliasDomain = aliasDomain.trim().ifBlank { null },
                    )
                }.onSuccess {
                    generated = it
                    strengthLabel = ""
                }.onFailure {
                    generated = ""
                    strengthLabel = ""
                    if (userMode !in listOf("plus", "catchall")) {
                        onToast(i18n.localizeError(it.message))
                    }
                }
            } else {
                runCatching {
                    NativeBridge.generateSecret(
                        mode = mode,
                        length = length.toInt(),
                        uppercase = upper,
                        lowercase = lower,
                        numbers = numbers,
                        symbols = symbols,
                        minNumbers = minNumbers,
                        minSymbols = minSymbols,
                        avoidAmbiguous = avoidAmbiguous,
                        wordCount = wordCount,
                        separator = separator.ifEmpty { "-" },
                        capitalize = capitalize,
                        includeNumber = includeNumber,
                    )
                }.onSuccess { (sec, lbl) ->
                    generated = sec
                    strengthLabel = lbl
                }
            }
        }
    }

    LaunchedEffect(
        mode,
        length,
        upper,
        lower,
        numbers,
        symbols,
        minNumbers,
        minSymbols,
        avoidAmbiguous,
        wordCount,
        separator,
        capitalize,
        includeNumber,
        userMode,
        baseEmail,
        catchallDomain,
        userCap,
        userNum,
    ) {
        if (mode != "username" || userMode in listOf("word", "plus", "catchall")) {
            regen()
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text(i18n.l("生成器", "Generator"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            CompactSegmentedRow(
                options = listOf(
                    "password" to i18n.l("密码", "Password"),
                    "passphrase" to i18n.l("密码短语", "Passphrase"),
                    "username" to i18n.l("用户名", "Username"),
                ),
                selectedKey = mode,
                onSelect = { mode = it },
            )

            // Preview card with inline Regenerate & Copy icons
            CompactCard {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Column(Modifier.weight(1f)) {
                        if (generated.isNotBlank()) {
                            ColoredPasswordText(generated, fontSize = 15.5.sp)
                            if (strengthLabel.isNotBlank() && mode != "username") {
                                val localizedStrength = when (strengthLabel) {
                                    "极弱" -> i18n.l("极弱", "Very Weak")
                                    "较弱" -> i18n.l("较弱", "Weak")
                                    "中等" -> i18n.l("中等", "Fair")
                                    "强" -> i18n.l("强", "Strong")
                                    "极强" -> i18n.l("极强", "Excellent")
                                    "空密码" -> i18n.l("空密码", "Empty")
                                    else -> strengthLabel
                                }
                                Spacer(Modifier.height(3.dp))
                                Text(localizedStrength, fontSize = 10.5.sp, color = AsterEmerald, fontWeight = FontWeight.SemiBold)
                            }
                        } else {
                            Text(
                                i18n.l("请填写下方必填条件", "Enter required fields below"),
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    IconButton(onClick = { regen() }, modifier = Modifier.size(34.dp)) {
                        Icon(Icons.Default.Refresh, i18n.l("重新生成", "Regenerate"), modifier = Modifier.size(19.dp))
                    }
                    IconButton(
                        onClick = {
                            if (generated.isNotBlank()) {
                                onCopySecret(
                                    if (mode == "username") i18n.l("用户名", "Username") else i18n.l("生成的密码", "Password"),
                                    generated,
                                )
                            }
                        },
                        enabled = generated.isNotBlank(),
                        modifier = Modifier.size(34.dp),
                    ) {
                        Icon(Icons.Default.ContentCopy, i18n.l("复制", "Copy"), tint = AsterBlue, modifier = Modifier.size(18.dp))
                    }
                }
            }

    LaunchedEffect(generated, argonMemoryMib, argonIterations, argonParallelism, argonHashLen, argonSaltLen) {
        argonHash = ""
    }

    if (mode != "username") {
        CompactCard {
            Column(Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showArgon2 = !showArgon2 }
                        .padding(horizontal = 14.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(Icons.Default.VerifiedUser, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                        Column {
                            Text(
                                i18n.l("Argon2id PHC 哈希", "Argon2id PHC Hash"),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                "m=${argonMemoryMib}MiB · t=$argonIterations · p=$argonParallelism · ${argonHashLen}B",
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Icon(
                        if (showArgon2) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (showArgon2) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        SelectionRow(
                            label = i18n.l("内存开销 (m)", "Memory (m)"),
                            selectedKey = argonMemoryMib.toString(),
                            options = listOf(
                                "16" to "16 MiB (16384 KiB)",
                                "32" to "32 MiB (32768 KiB)",
                                "64" to "64 MiB (OWASP)",
                                "128" to "128 MiB",
                                "256" to "256 MiB",
                            ),
                            onSelect = { argonMemoryMib = it.toIntOrNull() ?: 64 },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StepperRow(i18n.l("迭代次数 (t)", "Iterations (t)"), argonIterations, 1, 10) { argonIterations = it }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StepperRow(i18n.l("并行度 (p)", "Parallelism (p)"), argonParallelism, 1, 8) { argonParallelism = it }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SelectionRow(
                            label = i18n.l("输出哈希长度", "Hash Length"),
                            selectedKey = argonHashLen.toString(),
                            options = listOf(
                                "16" to "16 Bytes (128-bit)",
                                "32" to "32 Bytes (256-bit)",
                                "64" to "64 Bytes (512-bit)",
                            ),
                            onSelect = { argonHashLen = it.toIntOrNull() ?: 32 },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        SelectionRow(
                            label = i18n.l("随机盐值长度", "Salt Length"),
                            selectedKey = argonSaltLen.toString(),
                            options = listOf(
                                "16" to "16 Bytes (128-bit)",
                                "24" to "24 Bytes (192-bit)",
                                "32" to "32 Bytes (256-bit)",
                            ),
                            onSelect = { argonSaltLen = it.toIntOrNull() ?: 16 },
                        )

                        if (argonHash.isNotBlank()) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    argonHash,
                                    fontSize = 10.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    lineHeight = 14.sp,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                enabled = !hashing && generated.isNotBlank(),
                                onClick = {
                                    val password = generated
                                    hashing = true
                                    scope.launch {
                                        try {
                                            argonHash = NativeBridge.argon2idVerifier(
                                                value = password,
                                                memoryKib = argonMemoryMib * 1024,
                                                iterations = argonIterations,
                                                parallelism = argonParallelism,
                                                hashLen = argonHashLen,
                                                saltLen = argonSaltLen,
                                            )
                                        } catch (_: Exception) {
                                            onToast(i18n.l("生成失败", "Generation failed"))
                                        } finally {
                                            hashing = false
                                        }
                                    }
                                },
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(
                                    if (hashing) "…" else if (argonHash.isNotBlank()) i18n.l("重新加盐", "Resalt") else i18n.l("生成哈希", "Generate"),
                                    fontSize = 12.sp,
                                )
                            }
                            Button(
                                enabled = !hashing && generated.isNotBlank(),
                                onClick = {
                                    if (argonHash.isNotBlank()) {
                                        onCopySecret("Argon2id PHC", argonHash)
                                    } else {
                                        val password = generated
                                        hashing = true
                                        scope.launch {
                                            try {
                                                val hash = NativeBridge.argon2idVerifier(
                                                    value = password,
                                                    memoryKib = argonMemoryMib * 1024,
                                                    iterations = argonIterations,
                                                    parallelism = argonParallelism,
                                                    hashLen = argonHashLen,
                                                    saltLen = argonSaltLen,
                                                )
                                                argonHash = hash
                                                onCopySecret("Argon2id PHC", hash)
                                            } catch (_: Exception) {
                                                onToast(i18n.l("生成失败", "Generation failed"))
                                            } finally {
                                                hashing = false
                                            }
                                        }
                                    }
                                },
                                shape = RoundedCornerShape(10.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(i18n.l("复制哈希", "Copy Hash"), fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
    }
            CompactCard {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 6.dp)) {
                    when (mode) {
                        "password" -> {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Text(i18n.l("长度", "Length"), fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                Slider(
                                    value = length,
                                    onValueChange = { length = it },
                                    valueRange = 5f..64f,
                                    modifier = Modifier.weight(1f),
                                )
                                Text("${length.toInt()}", fontSize = 13.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow("A-Z", upper) { upper = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow("a-z", lower) { lower = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow("0-9", numbers) { numbers = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow("!@#\$%^&*", symbols) { symbols = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            StepperRow(i18n.l("数字最少个数", "Min numbers"), minNumbers, 1, 9) { minNumbers = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            StepperRow(i18n.l("特殊字符最少个数", "Min symbols"), minSymbols, 1, 9) { minSymbols = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow(i18n.l("避免易混淆的字符", "Avoid ambiguous chars"), avoidAmbiguous) { avoidAmbiguous = it }
                        }
                        "passphrase" -> {
                            StepperRow(i18n.l("单词个数", "Number of words"), wordCount, 4, 20) { wordCount = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(i18n.l("单词分隔符", "Word separator"), fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                OutlinedTextField(
                                    value = separator,
                                    onValueChange = { separator = it.take(1) },
                                    singleLine = true,
                                    textStyle = TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center),
                                    shape = RoundedCornerShape(9.dp),
                                    modifier = Modifier.width(64.dp),
                                )
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow(i18n.l("首字母大写", "Capitalize"), capitalize) { capitalize = it }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ToggleRow(i18n.l("包含数字", "Include number"), includeNumber) { includeNumber = it }
                        }
                        else -> {
                            SelectionRow(
                                label = i18n.l("用户名类型", "Username Type"),
                                selectedKey = userMode,
                                options = listOf(
                                    "plus" to i18n.l("附加地址电子邮箱", "Plus-addressed email"),
                                    "catchall" to i18n.l("全收电子邮箱", "Catch-all email"),
                                    "word" to i18n.l("随机词", "Random word"),
                                    "simplelogin" to "SimpleLogin",
                                    "anonaddy" to "addy.io",
                                    "duckduckgo" to "DuckDuckGo",
                                    "fastmail" to "Fastmail",
                                ),
                                onSelect = { userMode = it },
                            )
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Spacer(Modifier.height(8.dp))
                            when (userMode) {
                                "plus" -> {
                                    OutlinedTextField(
                                        value = baseEmail,
                                        onValueChange = { baseEmail = it },
                                        label = { Text(i18n.l("电子邮箱（必填）", "Email (required)"), fontSize = 12.sp) },
                                        singleLine = true,
                                        textStyle = TextStyle(fontSize = 13.sp),
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                                    )
                                }
                                "catchall" -> {
                                    OutlinedTextField(
                                        value = catchallDomain,
                                        onValueChange = { catchallDomain = it },
                                        label = { Text(i18n.l("域名（必填）", "Domain (required)"), fontSize = 12.sp) },
                                        singleLine = true,
                                        textStyle = TextStyle(fontSize = 13.sp),
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                                    )
                                }
                                "word" -> {
                                    ToggleRow(i18n.l("首字母大写", "Capitalize"), userCap) { userCap = it }
                                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                    ToggleRow(i18n.l("包含数字", "Include number"), userNum) { userNum = it }
                                }
                                else -> {
                                    OutlinedTextField(
                                        value = aliasApiKey,
                                        onValueChange = { aliasApiKey = it },
                                        label = { Text("$userMode API Key", fontSize = 12.sp) },
                                        visualTransformation = PasswordVisualTransformation(),
                                        singleLine = true,
                                        textStyle = TextStyle(fontSize = 13.sp),
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                                    )
                                    if (userMode == "anonaddy") {
                                        OutlinedTextField(
                                            value = aliasDomain,
                                            onValueChange = { aliasDomain = it },
                                            label = { Text("addy.io Domain", fontSize = 12.sp) },
                                            singleLine = true,
                                            textStyle = TextStyle(fontSize = 13.sp),
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                                        )
                                    }
                                    Button(
                                        onClick = { regen() },
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp).height(38.dp),
                                    ) { Text(i18n.l("生成转发邮箱", "Generate Alias"), fontSize = 12.5.sp) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SendScreen(
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    onSnapshotUpdated: (VaultSnapshot) -> Unit,
    onCopySecret: (String, String) -> Unit,
    onToast: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var composerMode by remember { mutableStateOf<String?>(null) } // null | "text" | "file"
    var showTypeChooser by remember { mutableStateOf(false) }
    var showExtra by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }

    var name by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    var hidden by remember { mutableStateOf(false) }
    var deletionHours by remember { mutableStateOf("168") }
    var maxViews by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var hideEmail by remember { mutableStateOf(true) }

    var selectedFileUri by remember { mutableStateOf<Uri?>(null) }
    var selectedFileName by remember { mutableStateOf("") }
    var selectedFileSize by remember { mutableLongStateOf(0L) }

    var busy by remember { mutableStateOf(false) }
    var pendingDeleteSend by remember { mutableStateOf<VaultSend?>(null) }

    fun resetForm() {
        name = ""; text = ""; hidden = false; deletionHours = "168"
        maxViews = ""; password = ""; notes = ""; hideEmail = true
        selectedFileUri = null; selectedFileName = ""; selectedFileSize = 0L
        showExtra = false
    }

    val filePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        (context.applicationContext as? dev.asterwarden.android.AsterWardenApp)?.setTransientExternalFlowActive(false)
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val (fName, fSize) = withContext(Dispatchers.IO) {
                var resolvedName = "file"
                runCatching {
                    context.contentResolver.query(
                        uri,
                        arrayOf(OpenableColumns.DISPLAY_NAME),
                        null,
                        null,
                        null,
                    )?.use { cursor ->
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (cursor.moveToFirst() && nameIdx >= 0) {
                            resolvedName = cursor.getString(nameIdx) ?: resolvedName
                        }
                    }
                }
                val resolvedSize = TempCacheCleaner.queryContentSizeBytes(context.contentResolver, uri) ?: 0L
                resolvedName to resolvedSize
            }
            if (!TempCacheCleaner.isWithinSizeLimit(fSize, TempCacheCleaner.MAX_ATTACHMENT_OR_SEND_BYTES)) {
                onToast(i18n.l("文件大小超过 100 MB 限制", "File exceeds 100 MB limit"))
                return@launch
            }
            selectedFileUri = uri
            selectedFileName = fName
            selectedFileSize = fSize
            if (name.isBlank()) name = fName
        }
    }

    val filteredSends = remember(snapshot.sends, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) snapshot.sends
        else snapshot.sends.filter {
            it.name.lowercase().contains(q) ||
                it.fileName.lowercase().contains(q) ||
                it.notes.lowercase().contains(q)
        }
    }

    // Type Chooser Dialog (matches Screenshot 3: 文本 / 文件)
    if (showTypeChooser) {
        ModalBottomSheet(
            onDismissRequest = { showTypeChooser = false },
            containerColor = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    i18n.l("新增 Send", "New Send"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
                Surface(
                    onClick = {
                        showTypeChooser = false
                        resetForm()
                        composerMode = "text"
                    },
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Default.Description, null, tint = AsterBlue, modifier = Modifier.size(20.dp))
                        Column {
                            Text(i18n.l("文本", "Text"), fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text(i18n.l("端到端加密文本分享", "End-to-end encrypted text"), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                Surface(
                    onClick = {
                        showTypeChooser = false
                        resetForm()
                        composerMode = "file"
                    },
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Default.AttachFile, null, tint = AsterIndigo, modifier = Modifier.size(20.dp))
                        Column {
                            Text(i18n.l("文件", "File"), fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text(i18n.l("端到端加密文件分享（最大 100 MB）", "Encrypted file sharing up to 100 MB"), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }

    pendingDeleteSend?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeleteSend = null },
            title = { Text(i18n.l("删除此 Send", "Delete Send"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    i18n.l("确定删除「${target.name}」吗？删除后该分享链接将立即失效。", "Delete \"${target.name}\"? The link will immediately stop working."),
                    fontSize = 12.5.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingDeleteSend = null
                        scope.launch {
                            runCatching { NativeBridge.deleteSend(target.id) }
                                .onSuccess(onSnapshotUpdated)
                                .onFailure { onToast(i18n.localizeError(it.message)) }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("确认删除", "Delete"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteSend = null }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    // Composer Full-Screen View (Matches Screenshots 4 & 5!)
    if (composerMode != null) {
        val isFile = composerMode == "file"
        val canSubmit = !busy && name.isNotBlank() && (if (isFile) selectedFileUri != null else text.isNotBlank())
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                    navigationIcon = {
                        IconButton(onClick = { composerMode = null; resetForm() }) {
                            Icon(Icons.Default.Close, null, modifier = Modifier.size(20.dp))
                        }
                    },
                    title = {
                        Text(
                            if (isFile) i18n.l("新增文件 Send", "New File Send")
                            else i18n.l("新增文本 Send", "New Text Send"),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    },
                    actions = {
                        IconButton(
                            enabled = canSubmit,
                            onClick = {
                                scope.launch {
                                    busy = true
                                    val hrs = deletionHours.toIntOrNull() ?: 168
                                    val maxV = maxViews.trim().toIntOrNull()?.takeIf { it > 0 }
                                    val pwd = password.ifBlank { null }
                                    val nts = notes.trim().ifBlank { null }
                                    try {
                                        val snap = if (isFile) {
                                            val uri = selectedFileUri!!
                                            val maxSendBytes = TempCacheCleaner.MAX_ATTACHMENT_OR_SEND_BYTES
                                            val cannotReadMsg = i18n.l("无法读取所选文件", "Cannot read selected file")
                                            val tooLargeMsg = i18n.l("文件大小超过 100 MB 限制", "File exceeds 100 MB limit")
                                            val reportedSize = withContext(Dispatchers.IO) {
                                                TempCacheCleaner.queryContentSizeBytes(context.contentResolver, uri)
                                            }
                                            if (!TempCacheCleaner.isWithinSizeLimit(reportedSize, maxSendBytes)) {
                                                throw java.io.IOException(tooLargeMsg)
                                            }
                                            val tempFile = File(context.cacheDir, "send_upload_${System.currentTimeMillis()}.tmp")
                                            try {
                                                withContext(Dispatchers.IO) {
                                                    context.contentResolver.openInputStream(uri)?.use { input ->
                                                        tempFile.outputStream().use { output ->
                                                            val buf = ByteArray(16 * 1024)
                                                            var total = 0L
                                                            while (true) {
                                                                ensureActive()
                                                                val n = input.read(buf)
                                                                if (n < 0) break
                                                                total += n
                                                                if (total > maxSendBytes) {
                                                                    throw java.io.IOException(tooLargeMsg)
                                                                }
                                                                output.write(buf, 0, n)
                                                            }
                                                            output.flush()
                                                        }
                                                    } ?: throw RuntimeException(cannotReadMsg)
                                                }
                                                NativeBridge.createFileSend(
                                                    name = name.trim(),
                                                    fileName = selectedFileName.ifBlank { "file.bin" },
                                                    filePath = tempFile.absolutePath,
                                                    notes = nts,
                                                    hours = hrs,
                                                    maxViews = maxV,
                                                    password = pwd,
                                                    hideEmail = hideEmail,
                                                )
                                            } finally {
                                                withContext(NonCancellable + Dispatchers.IO) {
                                                    tempFile.delete()
                                                }
                                            }
                                        } else {
                                            NativeBridge.createTextSend(
                                                name = name.trim(),
                                                text = text,
                                                notes = nts,
                                                hidden = hidden,
                                                hours = hrs,
                                                maxViews = maxV,
                                                password = pwd,
                                                hideEmail = hideEmail,
                                            )
                                        }
                                        onSnapshotUpdated(snap)
                                        snap.sends.firstOrNull()?.shareUrl?.takeIf { it.isNotBlank() }?.let { url ->
                                            onCopySecret(i18n.l("Send 分享链接", "Send Link"), url)
                                        }
                                        resetForm()
                                        composerMode = null
                                        onToast(i18n.l("Send 已创建并复制链接", "Send created & link copied"))
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Throwable) {
                                        onToast(i18n.localizeError(e.message))
                                    } finally {
                                        busy = false
                                    }
                                }
                            },
                        ) {
                            if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                            else Icon(
                                Icons.Default.Check,
                                null,
                                tint = if (canSubmit) AsterBlue else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f),
                                modifier = Modifier.size(22.dp),
                            )
                        }
                    },
                )
            },
        ) { pad ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(pad)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    i18n.l("SEND 详细信息", "SEND DETAILS"),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )

                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(i18n.l("Send 名称（必填）", "Send Name (required)"), fontSize = 12.sp) },
                    textStyle = TextStyle(fontSize = 13.5.sp),
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (isFile) {
                    OutlinedButton(
                        onClick = {
                            (context.applicationContext as? dev.asterwarden.android.AsterWardenApp)?.setTransientExternalFlowActive(true)
                            filePicker.launch(arrayOf("*/*"))
                        },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.2.dp, AsterBlue),
                        modifier = Modifier.fillMaxWidth().height(44.dp),
                    ) {
                        Icon(Icons.Default.AttachFile, null, tint = AsterBlue, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (selectedFileName.isNotBlank()) {
                                val kb = (selectedFileSize / 1024).coerceAtLeast(1)
                                val sizeStr = if (kb >= 1024) String.format(Locale.US, "%.1f MB", kb / 1024.0) else "$kb KB"
                                "$selectedFileName ($sizeStr)"
                            } else {
                                i18n.l("选择文件", "Choose File")
                            },
                            color = AsterBlue,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Text(
                        i18n.l("必填。文件最大为 100 MB（本地端到端加密后上传）。", "Required. Max 100 MB (end-to-end encrypted)."),
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                } else {
                    OutlinedTextField(
                        value = text,
                        onValueChange = { text = it },
                        label = { Text(i18n.l("要分享的文本（必填）", "Text to share (required)"), fontSize = 12.sp) },
                        textStyle = TextStyle(fontSize = 13.5.sp),
                        minLines = 3,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    CompactCard {
                        Box(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
                            ToggleRow(
                                label = i18n.l("访问此 Send 时，默认隐藏文本内容", "Hide text by default when viewed"),
                                checked = hidden,
                            ) { hidden = it }
                        }
                    }
                }

                CompactCard {
                    Column(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
                        SelectionRow(
                            label = i18n.l("删除日期", "Deletion Date"),
                            selectedKey = deletionHours,
                            options = listOf(
                                "1" to i18n.l("1 小时", "1 hour"),
                                "24" to i18n.l("1 天", "1 day"),
                                "48" to i18n.l("2 天", "2 days"),
                                "72" to i18n.l("3 天", "3 days"),
                                "168" to i18n.l("7 天", "7 days"),
                                "720" to i18n.l("30 天", "30 days"),
                            ),
                            onSelect = { deletionHours = it },
                        )
                    }
                }

                TextButton(onClick = { showExtra = !showExtra }) {
                    Text(i18n.l("附加选项", "Additional options"), color = AsterBlue, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                    Icon(
                        if (showExtra) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                        null,
                        tint = AsterBlue,
                        modifier = Modifier.size(18.dp),
                    )
                }

                if (showExtra) {
                    CompactCard {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = maxViews,
                                onValueChange = { maxViews = it.filter(Char::isDigit) },
                                label = { Text(i18n.l("最大访问次数（留空不限）", "Max access count"), fontSize = 12.sp) },
                                singleLine = true,
                                textStyle = TextStyle(fontSize = 13.sp),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = password,
                                onValueChange = { password = it },
                                label = { Text(i18n.l("访问密码（选填）", "Password (optional)"), fontSize = 12.sp) },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                textStyle = TextStyle(fontSize = 13.sp),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = notes,
                                onValueChange = { notes = it },
                                label = { Text(i18n.l("私人备注（选填）", "Private notes (optional)"), fontSize = 12.sp) },
                                singleLine = true,
                                textStyle = TextStyle(fontSize = 13.sp),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            ToggleRow(
                                label = i18n.l("对接收者隐藏我的邮箱", "Hide my email from recipients"),
                                checked = hideEmail,
                            ) { hideEmail = it }
                        }
                    }
                }
            }
        }
        return
    }

    // Main Send List Screen (Matches Screenshot 2!)
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text("Send", fontSize = 16.sp, fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = {
                        scope.launch {
                            runCatching { NativeBridge.refreshSends() }
                                .onSuccess(onSnapshotUpdated)
                                .onFailure { onToast(i18n.localizeError(it.message)) }
                        }
                    }, modifier = Modifier.size(36.dp)) { Icon(Icons.Default.Refresh, null, modifier = Modifier.size(19.dp)) }
                },
            )
        },
        floatingActionButton = {
            SmallFloatingActionButton(
                onClick = { showTypeChooser = true },
                containerColor = AsterBlue,
                contentColor = Color.White,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.size(48.dp),
            ) {
                Icon(Icons.Default.Add, null, modifier = Modifier.size(22.dp))
            }
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(horizontal = 12.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Search Bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text(i18n.l("搜索", "Search"), fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Default.Search, null, modifier = Modifier.size(18.dp)) },
                singleLine = true,
                textStyle = TextStyle(fontSize = 13.sp),
                shape = RoundedCornerShape(20.dp),
                modifier = Modifier.fillMaxWidth(),
            )

            if (filteredSends.isEmpty()) {
                Box(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(horizontal = 24.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(54.dp)
                                .clip(RoundedCornerShape(16.dp))
                                .background(AsterBlue.copy(alpha = 0.10f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Default.Send, null, tint = AsterBlue, modifier = Modifier.size(26.dp))
                        }
                        Text(
                            i18n.l("安全地发送敏感信息", "Send sensitive info securely"),
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            i18n.l(
                                "在任何平台上与任何人安全地分享文件和文本。您的信息将在限制暴露的同时保持端到端加密。",
                                "Share encrypted text and files with expiration and access controls.",
                            ),
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(4.dp))
                        Button(
                            onClick = { showTypeChooser = true },
                            shape = RoundedCornerShape(999.dp),
                            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 10.dp),
                        ) {
                            Icon(Icons.Default.Add, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(i18n.l("新增 Send", "New Send"), fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    contentPadding = PaddingValues(bottom = 76.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(filteredSends, key = { it.id }) { s ->
                        CompactCard {
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(34.dp)
                                        .clip(RoundedCornerShape(9.dp))
                                        .background((if (s.isFileSend) AsterIndigo else AsterBlue).copy(alpha = 0.12f)),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Icon(
                                        if (s.isFileSend) Icons.Default.AttachFile else Icons.Default.Description,
                                        null,
                                        tint = if (s.isFileSend) AsterIndigo else AsterBlue,
                                        modifier = Modifier.size(17.dp),
                                    )
                                }
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Surface(
                                            shape = RoundedCornerShape(5.dp),
                                            color = (if (s.isFileSend) AsterIndigo else AsterBlue).copy(alpha = 0.12f),
                                        ) {
                                            Text(
                                                if (s.isFileSend) i18n.l("文件", "File") else i18n.l("文本", "Text"),
                                                fontSize = 9.5.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = if (s.isFileSend) AsterIndigo else AsterBlue,
                                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                            )
                                        }
                                        Text(s.name, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                    val detailMeta = buildString {
                                        if (s.isFileSend && s.fileName.isNotBlank()) {
                                            append(s.fileName)
                                            if (s.displayFileSize.isNotBlank()) append(" (${s.displayFileSize})")
                                            append(" · ")
                                        }
                                        append("${i18n.l("访问", "Views")}: ${s.accessCount}")
                                        s.maxAccessCount?.let { append("/$it") }
                                    }
                                    Text(
                                        detailMeta,
                                        fontSize = 11.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                IconButton(
                                    onClick = { onCopySecret(i18n.l("分享链接", "Send Link"), s.shareUrl) },
                                    modifier = Modifier.size(34.dp),
                                ) {
                                    Icon(Icons.Default.Link, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                                }
                                IconButton(
                                    onClick = { pendingDeleteSend = s },
                                    modifier = Modifier.size(34.dp),
                                ) {
                                    Icon(Icons.Default.DeleteOutline, null, tint = AsterRose, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    activity: FragmentActivity,
    snapshot: VaultSnapshot,
    prefs: MobilePrefs,
    i18n: AppI18n,
    syncing: Boolean,
    onSync: () -> Unit,
    onOpenAccount: () -> Unit,
    onOpenAppearance: () -> Unit,
    onOpenSecurity: () -> Unit,
    onOpenWatchtower: () -> Unit,
    onOpenDeviceRequests: () -> Unit,
    onLock: () -> Unit,
) {
    val bioEnrolled = remember(activity) { BiometricKeystoreManager.isEnrolled(activity) }
    var watchtowerReport by remember { mutableStateOf<WatchtowerReport?>(null) }
    var pendingRequestCount by remember { mutableIntStateOf(0) }

    LaunchedEffect(snapshot.items.size) {
        watchtowerReport = runCatching { NativeBridge.watchtower() }.getOrNull()
        pendingRequestCount = runCatching { NativeBridge.listPendingAuthRequests().size }.getOrDefault(0)
    }

    val langSummary = AppI18n.languageDisplayName(prefs.language)
        ?: i18n.l("跟随系统", "Auto")
    val themeSummary = when (prefs.theme) {
        "dark" -> i18n.l("深色", "Dark")
        "light" -> i18n.l("浅色", "Light")
        else -> i18n.l("跟随系统", "System")
    }
    val lockSummary = when (prefs.autoLockMinutes) {
        0 -> i18n.l("立即", "Immediately")
        60 -> i18n.l("1 小时", "1 hour")
        120 -> i18n.l("2 小时", "2 hours")
        240 -> i18n.l("4 小时", "4 hours")
        -1 -> i18n.l("无限", "Unlimited")
        else -> i18n.l("${prefs.autoLockMinutes} 分钟", "${prefs.autoLockMinutes}m")
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = { Text(i18n.l("设置", "Settings"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // 1. Clickable Account Summary Card -> pushes to AccountSettingsScreen
            snapshot.account?.let { acc ->
                val displayName = acc.name.ifBlank { acc.email }
                val serverLabel = when (acc.server.preset) {
                    "us" -> "Bitwarden Cloud (US)"
                    "eu" -> "Bitwarden Cloud (EU)"
                    else -> acc.server.baseUrl?.ifBlank { i18n.l("自托管", "Self-Hosted") } ?: i18n.l("自托管", "Self-Hosted")
                }

                CompactCard(onClick = onOpenAccount) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(RoundedCornerShape(11.dp))
                                .background(Brush.linearGradient(listOf(AsterBlue, Color(0xFF1D4ED8)))),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                displayName.take(1).uppercase(),
                                color = Color.White,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp,
                            )
                        }
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                            Text(displayName, fontSize = 14.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(acc.email, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(serverLabel, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        IconButton(
                            onClick = onSync,
                            enabled = !syncing,
                            modifier = Modifier.size(34.dp),
                        ) {
                            if (syncing) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 1.8.dp)
                            else Icon(Icons.Default.Sync, null, tint = AsterBlue, modifier = Modifier.size(18.dp))
                        }
                        Icon(
                            Icons.AutoMirrored.Filled.KeyboardArrowRight,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }

            // 2. Push & Security Health Group
            CompactCard {
                Column {
                    SettingsNavRow(
                        icon = Icons.Default.NotificationsActive,
                        iconTint = AsterBlue,
                        title = i18n.l("设备登录推送", "Device Login Requests"),
                        subtitle = if (pendingRequestCount > 0) {
                            i18n.l("$pendingRequestCount 条待批准请求", "$pendingRequestCount pending approval")
                        } else {
                            i18n.l("查看并批准其他设备的登录请求", "Review & approve login requests")
                        },
                        badgeCount = pendingRequestCount,
                        onClick = onOpenDeviceRequests,
                    )
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant,
                        modifier = Modifier.padding(start = 52.dp),
                    )
                    val score = watchtowerReport?.score
                    SettingsNavRow(
                        icon = Icons.Default.Security,
                        iconTint = if ((score ?: 100) >= 80) AsterEmerald else AsterAmber,
                        title = i18n.l("安全体检", "Watchtower"),
                        subtitle = watchtowerReport?.let { rep ->
                            i18n.l(
                                "弱密码 ${rep.weak_count} · 复用 ${rep.reused_count} · HTTP ${rep.http_count}",
                                "Weak ${rep.weak_count} · Reused ${rep.reused_count} · HTTP ${rep.http_count}",
                            )
                        } ?: i18n.l("密码健康度与泄露检测", "Vault health & breach check"),
                        trailingText = score?.let { "$it/100" },
                        trailingColor = if ((score ?: 100) >= 80) AsterEmerald else AsterAmber,
                        onClick = onOpenWatchtower,
                    )
                }
            }

            // 3. Preferences & Security Sub-Pages Group
            CompactCard {
                Column {
                    SettingsNavRow(
                        icon = Icons.Default.Palette,
                        iconTint = Color(0xFF0EA5E9),
                        title = i18n.l("语言与外观", "Language & Appearance"),
                        subtitle = "$langSummary · $themeSummary",
                        onClick = onOpenAppearance,
                    )
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant,
                        modifier = Modifier.padding(start = 52.dp),
                    )
                    SettingsNavRow(
                        icon = Icons.Default.VerifiedUser,
                        iconTint = Color(0xFF6366F1),
                        title = i18n.l("安全与自动填充", "Security & Autofill"),
                        subtitle = buildString {
                            append(lockSummary)
                            if (bioEnrolled) {
                                append(" · ")
                                append(i18n.l("生物识别已开", "Biometric On"))
                            }
                        },
                        onClick = onOpenSecurity,
                    )
                }
            }

            // 4. Quick Lock Button (Sign Out moved inside Account sub-page)
            OutlinedButton(
                onClick = onLock,
                modifier = Modifier.fillMaxWidth().height(40.dp),
                shape = RoundedCornerShape(11.dp),
            ) {
                Icon(Icons.Default.Lock, null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(i18n.l("立即锁定密码库", "Lock Vault Now"), fontSize = 13.sp, fontWeight = FontWeight.Medium)
            }

            // Compact Version & Compatibility Card (Client / Core / Server Compatibility)
            val resolvedServerVer = (snapshot.serverVersion ?: snapshot.account?.serverVersion)
                ?.takeIf { it.isNotBlank() }
                ?: i18n.l("未知", "Unknown")
            val encVerLabel = if (snapshot.encryptionVersion == 2 || snapshot.readOnly) "V2" else "V1"
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp, bottom = 14.dp),
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(i18n.l("客户端版本", "Client Version"), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Android v${BuildConfig.VERSION_NAME}", fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(i18n.l("核心版本", "Core Version"), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Rust Core v${BuildConfig.VERSION_NAME}", fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Text(
                            i18n.l("服务端版本", "Server Version"),
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            "$resolvedServerVer · $encVerLabel",
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            textAlign = TextAlign.End,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(i18n.l("协议支持", "Protocol Support"), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(
                            "Bitwarden V1 & V2",
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 4.dp),
                        color = MaterialTheme.colorScheme.outlineVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    activity.startActivity(
                                        Intent(Intent.ACTION_VIEW, Uri.parse("https://www.asterwarden.com"))
                                    )
                                }
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Text(i18n.l("官方网站", "Official Website"), fontSize = 11.5.sp, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                runCatching {
                                    activity.startActivity(
                                        Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/AsterWardenCom/asterwarden"))
                                    )
                                }
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Text(i18n.l("GitHub 仓库", "GitHub Repository"), fontSize = 11.5.sp, maxLines = 1)
                        }
                    }
                }
            }
        }
    }
}

internal const val MIN_ENCRYPTED_EXPORT_PASSWORD_LENGTH = 10

internal fun validateVaultExportInput(
    format: String,
    exportPassword: String,
    masterPassword: String,
): String? {
    if (format == "encrypted_json" && exportPassword.length < MIN_ENCRYPTED_EXPORT_PASSWORD_LENGTH) {
        return "export_password_too_short"
    }
    if (masterPassword.isEmpty()) {
        return "master_password_required"
    }
    return null
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountSettingsScreen(
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    syncing: Boolean,
    onBack: () -> Unit,
    onSync: () -> Unit,
    onExportFormat: (format: String, password: String, masterPassword: String) -> Unit,
    onImportVault: () -> Unit,
    onLogout: () -> Unit,
    onToast: (String) -> Unit,
) {
    var showExportPicker by remember { mutableStateOf(false) }
    var selectedExportFormat by remember { mutableStateOf("encrypted_json") }
    var exportPassword by remember { mutableStateOf("") }
    var exportMasterPassword by remember { mutableStateOf("") }
    var showLogoutConfirm by remember { mutableStateOf(false) }
    var acknowledgeUnsyncedLoss by remember { mutableStateOf(false) }

    val pendingSyncCount = maxOf(snapshot.syncStatus.pendingCount, snapshot.unconfirmedPendingOps.size)

    if (showLogoutConfirm) {
        val hasUnsynced = pendingSyncCount > 0
        AlertDialog(
            onDismissRequest = {
                showLogoutConfirm = false
                acknowledgeUnsyncedLoss = false
            },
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
                                        "当前有 {n} 项本地更改（可能包含离线保存的通行密钥或编辑）尚未同步到服务器。若在同步前退出登录，这些更改将被永久删除且无法恢复。",
                                        "You have {n} unsynced local changes (including any offline-saved passkeys or edits) that have not been uploaded yet. Signing out before syncing will permanently erase them.",
                                    ).replace("{n}", pendingSyncCount.toString()),
                                    fontSize = 12.sp,
                                    lineHeight = 16.5.sp,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }
                        if (snapshot.unconfirmedPendingOps.isEmpty()) {
                            OutlinedButton(
                                onClick = {
                                    showLogoutConfirm = false
                                    acknowledgeUnsyncedLoss = false
                                    onSync()
                                },
                                enabled = !syncing,
                                modifier = Modifier.fillMaxWidth().height(36.dp),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Icon(Icons.Default.Sync, null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(i18n.l("先立即同步", "Sync Now First"), fontSize = 12.sp)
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
                        acknowledgeUnsyncedLoss = false
                        onLogout()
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
                TextButton(
                    onClick = {
                        showLogoutConfirm = false
                        acknowledgeUnsyncedLoss = false
                    },
                ) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    if (showExportPicker) {
        val exportOptions = buildList {
            add(Triple("encrypted_json", i18n.l("Bitwarden 加密 JSON（推荐）", "Bitwarden Encrypted JSON"), i18n.l("密码加密，安全备份全部字段", "Password-protected full backup")))
            add(Triple("json", i18n.l("Bitwarden JSON（明文）", "Bitwarden JSON (Plain)"), i18n.l("完整保留所有字段与文件夹", "Full vault & folders")))
            add(Triple("csv", "Bitwarden CSV", i18n.l("Bitwarden 通用表格格式", "Standard Bitwarden CSV")))
            add(Triple("1pux", "1Password (.1pux)", i18n.l("1Password 官方完整导出格式（含 TOTP / 卡片 / 笔记）", "Native 1Password .1pux archive")))
            add(Triple("1password_csv", "1Password CSV", i18n.l("1Password 通用表格格式", "1Password CSV format")))
            add(Triple("chrome_csv", "Chrome / Edge CSV", i18n.l("兼容主流浏览器密码导入", "Compatible with Chrome / Edge")))
            add(
                Triple(
                    "cxf",
                    "FIDO CXF (JSON)",
                    i18n.l(
                        "凭证交换 JSON 格式（系统级 CXP 传输仅支持部分系统，如 Android 14+）",
                        "Credential Exchange JSON format (OS-level CXP transport is only supported on select systems such as Android 14+)",
                    ),
                ),
            )
        }
        AlertDialog(
            onDismissRequest = {
                showExportPicker = false
                exportPassword = ""
                exportMasterPassword = ""
            },
            title = { Text(i18n.l("选择导出格式", "Choose Export Format"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    exportOptions.forEach { (fmt, title, desc) ->
                        val active = selectedExportFormat == fmt
                        Surface(
                            onClick = { selectedExportFormat = fmt },
                            shape = RoundedCornerShape(10.dp),
                            color = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                            border = if (active) BorderStroke(1.dp, AsterBlue) else null,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                RadioButton(
                                    selected = active,
                                    onClick = { selectedExportFormat = fmt },
                                    modifier = Modifier.size(18.dp),
                                )
                                Column(Modifier.weight(1f)) {
                                    Text(title, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                                    Text(desc, fontSize = 10.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    if (selectedExportFormat == "cxf") {
                        Spacer(Modifier.height(2.dp))
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = AsterAmber.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.Top,
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                            ) {
                                Icon(
                                    Icons.Default.Info,
                                    contentDescription = null,
                                    tint = AsterAmber,
                                    modifier = Modifier.size(16.dp).padding(top = 1.dp),
                                )
                                Text(
                                    i18n.l(
                                        "注意：FIDO CXF 格式不含密码历史、归档状态、主密码复核标记、加密附件或身份详情等 Bitwarden 专有元数据。如需无损完整备份，请优先使用「Bitwarden 加密 JSON」。",
                                        "Note: FIDO CXF does not include password history or some Bitwarden-specific metadata (such as archive state, reprompt flags, attachments, or Identity details). Use Bitwarden Encrypted JSON for lossless full backups.",
                                    ),
                                    fontSize = 11.sp,
                                    lineHeight = 15.sp,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }
                    }
                    if (selectedExportFormat == "encrypted_json") {
                        Spacer(Modifier.height(4.dp))
                        OutlinedTextField(
                            value = exportPassword,
                            onValueChange = { exportPassword = it },
                            label = {
                                Text(
                                    i18n.l("设置导出加密密码（至少 10 位）", "Export encryption password (10+ chars)"),
                                    fontSize = 11.5.sp,
                                )
                            },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            textStyle = TextStyle(fontSize = 13.sp),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    OutlinedTextField(
                        value = exportMasterPassword,
                        onValueChange = { exportMasterPassword = it },
                        label = { Text(i18n.l("验证主密码", "Verify Master Password"), fontSize = 11.5.sp) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        textStyle = TextStyle(fontSize = 13.sp),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        when (validateVaultExportInput(selectedExportFormat, exportPassword, exportMasterPassword)) {
                            "export_password_too_short" -> {
                                onToast(
                                    i18n.l(
                                        "请设置至少 $MIN_ENCRYPTED_EXPORT_PASSWORD_LENGTH 位导出加密密码",
                                        "Please set an export password ($MIN_ENCRYPTED_EXPORT_PASSWORD_LENGTH+ chars)",
                                    ),
                                )
                                return@Button
                            }
                            "master_password_required" -> {
                                onToast(i18n.l("请输入主密码以确认导出", "Master password is required to export"))
                                return@Button
                            }
                        }
                        val fmt = selectedExportFormat
                        val pwd = exportPassword
                        val masterPwd = exportMasterPassword
                        exportPassword = ""
                        exportMasterPassword = ""
                        showExportPicker = false
                        onExportFormat(fmt, pwd, masterPwd)
                    },
                    enabled = exportMasterPassword.isNotEmpty(),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("导出", "Export"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showExportPicker = false
                        exportPassword = ""
                        exportMasterPassword = ""
                    },
                ) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                title = { Text(i18n.l("账号与数据", "Account & Data"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Account Details Card
            snapshot.account?.let { acc ->
                val displayName = acc.name.ifBlank { acc.email }
                val serverLabel = when (acc.server.preset) {
                    "us" -> "Bitwarden Cloud (US)"
                    "eu" -> "Bitwarden Cloud (EU)"
                    else -> acc.server.baseUrl?.ifBlank { i18n.l("自托管", "Self-Hosted") } ?: i18n.l("自托管", "Self-Hosted")
                }
                val lastSyncStr = acc.lastSync?.let { ts ->
                    runCatching {
                        val ms = if (ts > 1_000_000_000_000L) ts else ts * 1000L
                        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date(ms))
                    }.getOrNull()
                }
                CompactCard {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Box(
                                modifier = Modifier
                                    .size(44.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Brush.linearGradient(listOf(AsterBlue, Color(0xFF1D4ED8)))),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(displayName.take(1).uppercase(), color = Color.White, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                            }
                            Column(Modifier.weight(1f)) {
                                Text(displayName, fontSize = 14.5.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(acc.email, fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(i18n.l("服务器", "Server"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(serverLabel, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                        }
                        val resolvedServerVer = (snapshot.serverVersion ?: acc.serverVersion)?.takeIf { it.isNotBlank() }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(i18n.l("服务器版本", "Server Version"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                resolvedServerVer ?: i18n.l("未知", "Unknown"),
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                        val encVer = if (snapshot.encryptionVersion == 2 || snapshot.readOnly) 2 else 1
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(i18n.l("加密版本", "Encryption Version"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                if (encVer == 2) i18n.l("版本 2 (XAES-256-GCM)", "Version 2 (XAES-256-GCM)")
                                else i18n.l("版本 1 (AES-256-CBC)", "Version 1 (AES-256-CBC)"),
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (encVer == 2) AsterBlue else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(i18n.l("密码库条目", "Vault Items"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text("${snapshot.items.size}", fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                        }
                        val syncNeedsReview = snapshot.syncStatus.state == "needs_attention" || snapshot.unconfirmedPendingOps.isNotEmpty()
                        val syncStateLabel = when {
                            syncNeedsReview -> i18n.l("等待核对", "Needs Review")
                            snapshot.syncStatus.state == "offline" && pendingSyncCount > 0 ->
                                i18n.l("离线 · {n} 项待同步", "Offline · {n} pending").replace("{n}", pendingSyncCount.toString())
                            snapshot.syncStatus.state == "offline" -> i18n.l("离线", "Offline")
                            snapshot.syncStatus.state == "error" && pendingSyncCount > 0 ->
                                i18n.l("同步失败 · {n} 项待同步", "Sync failed · {n} pending").replace("{n}", pendingSyncCount.toString())
                            snapshot.syncStatus.state == "error" -> i18n.l("同步失败", "Sync Failed")
                            pendingSyncCount > 0 ->
                                i18n.l("{n} 项待同步", "{n} pending sync").replace("{n}", pendingSyncCount.toString())
                            else -> i18n.l("已同步", "Synced")
                        }
                        val syncStateColor = when {
                            syncNeedsReview -> AsterAmber
                            snapshot.syncStatus.state == "error" -> AsterRose
                            snapshot.syncStatus.state == "offline" || pendingSyncCount > 0 -> AsterAmber
                            else -> AsterEmerald
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(i18n.l("同步状态", "Sync Status"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(syncStateLabel, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = syncStateColor)
                        }
                        if (lastSyncStr != null) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(i18n.l("上次同步", "Last Sync"), fontSize = 11.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(lastSyncStr, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        OutlinedButton(
                            onClick = onSync,
                            enabled = !syncing,
                            modifier = Modifier.fillMaxWidth().height(38.dp),
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            if (syncing) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                            else Icon(Icons.Default.Sync, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(i18n.l("立即同步密码库", "Sync Vault Now"), fontSize = 12.5.sp)
                        }
                    }
                }
            }

            // Data Import & Export (Full V1 & V2 support!)
            CompactCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Default.SwapHoriz, null, tint = AsterBlue, modifier = Modifier.size(17.dp))
                        Text(
                            i18n.l("数据导入与导出", "Import & Export"),
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Text(
                        i18n.l("支持 Bitwarden JSON/CSV、1Password (.1pux / CSV)、Chrome CSV 与 FIDO CXF", "Bitwarden JSON/CSV, 1Password (.1pux / CSV), Chrome CSV & FIDO CXF"),
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = onImportVault,
                            modifier = Modifier.weight(1f).height(38.dp),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(0.dp),
                        ) {
                            Icon(Icons.Default.FileDownload, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(i18n.l("导入", "Import"), fontSize = 12.5.sp)
                        }
                        Button(
                            onClick = { showExportPicker = true },
                            modifier = Modifier.weight(1f).height(38.dp),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(0.dp),
                        ) {
                            Icon(Icons.Default.FileUpload, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(i18n.l("导出", "Export"), fontSize = 12.5.sp)
                        }
                    }
                }
            }

            if (snapshot.readOnly) {
                val context = LocalContext.current
                val webVaultUrl = snapshot.account?.server?.let { srv ->
                    when (srv.preset) {
                        "us" -> "https://vault.bitwarden.com/"
                        "eu" -> "https://vault.bitwarden.eu/"
                        else -> srv.baseUrl?.trim()?.trimEnd('/')?.takeIf { it.startsWith("https://") }?.plus("/")
                    }
                }
                if (webVaultUrl != null) {
                    CompactCard {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(i18n.l("网页保险库", "Web Vault"), fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                i18n.l("加密附件与账号加密版本迁移可在服务器网页保险库中管理。", "Use the web vault for encrypted attachments or account encryption migration."),
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(webVaultUrl)))
                                    }
                                },
                                modifier = Modifier.fillMaxWidth().height(38.dp),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Icon(Icons.AutoMirrored.Filled.OpenInNew, null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(i18n.l("打开网页保险库", "Open Web Vault"), fontSize = 12.5.sp)
                            }
                        }
                    }
                }
            }

            // Sign Out Danger Card
            CompactCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(i18n.l("退出登录", "Sign Out"), fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        i18n.l("退出后将清除本机加密数据库缓存与硬件生物识别密钥。", "Clears local encrypted cache and biometric key enrollment."),
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (pendingSyncCount > 0) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AsterAmber.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, AsterAmber.copy(alpha = 0.4f)),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                            ) {
                                Icon(Icons.Default.Warning, null, tint = AsterAmber, modifier = Modifier.size(15.dp))
                                Text(
                                    i18n.l(
                                        "尚有 {n} 项本地更改（含离线通行密钥）未同步，建议先同步再退出。",
                                        "{n} unsynced local changes (including offline passkeys). Sync before signing out.",
                                    ).replace("{n}", pendingSyncCount.toString()),
                                    fontSize = 11.sp,
                                    lineHeight = 14.5.sp,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                            }
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            acknowledgeUnsyncedLoss = false
                            showLogoutConfirm = true
                        },
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = AsterRose.copy(alpha = 0.08f),
                            contentColor = AsterRose,
                        ),
                        border = BorderStroke(1.dp, AsterRose.copy(alpha = 0.32f)),
                        modifier = Modifier.fillMaxWidth().height(38.dp),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Logout, null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(i18n.l("退出此账号", "Sign Out of Account"), fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppearanceSettingsScreen(
    prefs: MobilePrefs,
    i18n: AppI18n,
    onBack: () -> Unit,
    onUpdatePrefs: (MobilePrefs) -> Unit,
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                title = { Text(i18n.l("语言与外观", "Language & Appearance"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            CompactCard {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
                    SelectionRow(
                        label = i18n.l("界面语言", "Language"),
                        selectedKey = prefs.language,
                        options = listOf("auto" to i18n.l("跟随系统", "Auto")) + AppI18n.SUPPORTED_LANGUAGES,
                        onSelect = { onUpdatePrefs(prefs.copy(language = it)) },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    SelectionRow(
                        label = i18n.l("外观主题", "Theme"),
                        selectedKey = prefs.theme,
                        options = listOf(
                            "system" to i18n.l("跟随系统", "System"),
                            "dark" to i18n.l("深色", "Dark"),
                            "light" to i18n.l("浅色", "Light"),
                        ),
                        onSelect = { onUpdatePrefs(prefs.copy(theme = it)) },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Box(Modifier.padding(vertical = 4.dp)) {
                        ToggleRow(
                            label = i18n.l("显示网站图标 (Favicon)", "Show Website Icons"),
                            checked = prefs.showFavicons,
                        ) { onUpdatePrefs(prefs.copy(showFavicons = it)) }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecuritySettingsScreen(
    activity: FragmentActivity,
    accountId: String,
    prefs: MobilePrefs,
    i18n: AppI18n,
    onBack: () -> Unit,
    onUpdatePrefs: (MobilePrefs) -> Unit,
    onToast: (String) -> Unit,
    pinEnabled: Boolean = false,
    onSnapshotUpdate: (VaultSnapshot) -> Unit = {},
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    var bioEnrolled by remember(accountId) {
        mutableStateOf(BiometricKeystoreManager.isEnrolled(activity, accountId))
    }
    val bioAvailable = remember { BiometricKeystoreManager.isHardwareAvailable(activity) }
    var showBioPasswordDialog by remember { mutableStateOf(false) }
    var bioMasterPwd by remember { mutableStateOf("") }
    var bioMasterPwdError by remember { mutableStateOf<String?>(null) }
    var bioBusy by remember { mutableStateOf(false) }
    var showClear2faConfirm by remember { mutableStateOf(false) }
    var showPinDialog by remember { mutableStateOf(false) }
    var pinDraft by remember { mutableStateOf("") }
    var pinBusy by remember { mutableStateOf(false) }

    if (showBioPasswordDialog) {
        AlertDialog(
            onDismissRequest = {
                if (!bioBusy) {
                    showBioPasswordDialog = false
                    bioMasterPwd = ""
                    bioMasterPwdError = null
                }
            },
            title = {
                Text(
                    i18n.l("验证主密码以启用生物识别", "Verify Master Password"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        i18n.l(
                            "启用硬件生物识别解锁前，需要验证您的主密码以绑定当前账号密钥。",
                            "Enter your master password to authorize hardware biometric key enrollment for this account.",
                        ),
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = bioMasterPwd,
                        onValueChange = {
                            bioMasterPwd = it
                            bioMasterPwdError = null
                        },
                        label = { Text(i18n.l("主密码", "Master Password"), fontSize = 12.sp) },
                        singleLine = true,
                        enabled = !bioBusy,
                        isError = bioMasterPwdError != null,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.Password,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                    )
                    if (bioMasterPwdError != null) {
                        Text(
                            bioMasterPwdError!!,
                            color = MaterialTheme.colorScheme.error,
                            fontSize = 11.5.sp,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !bioBusy && bioMasterPwd.isNotEmpty(),
                    onClick = {
                        val pwd = bioMasterPwd
                        val cleanAccountId = accountId.trim()
                        if (pwd.isEmpty() || cleanAccountId.isEmpty() || bioBusy) return@Button
                        bioBusy = true
                        bioMasterPwdError = null
                        scope.launch {
                            try {
                                val key = NativeBridge.exportUserKeyForBiometric(pwd)
                                bioMasterPwd = ""
                                showBioPasswordDialog = false
                                BiometricKeystoreManager.enrollWithPrompt(
                                    activity = activity,
                                    accountId = cleanAccountId,
                                    userKeyB64 = key,
                                    title = i18n.l("启用生物识别解锁", "Enable Biometric Unlock"),
                                    subtitle = i18n.l("Android Keystore 硬件保护", "Hardware Keystore protection"),
                                    cancelText = i18n.l("取消", "Cancel"),
                                    onSuccess = {
                                        bioEnrolled = true
                                        onToast(i18n.l("已启用生物识别解锁", "Biometric unlock enabled"))
                                    },
                                    onError = { onToast(it) },
                                )
                            } catch (e: Throwable) {
                                bioMasterPwdError = i18n.localizeError(e.message)
                            } finally {
                                bioMasterPwd = ""
                                bioBusy = false
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    if (bioBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = Color.White,
                        )
                    } else {
                        Text(i18n.l("继续", "Continue"), fontSize = 12.5.sp)
                    }
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !bioBusy,
                    onClick = {
                        showBioPasswordDialog = false
                        bioMasterPwd = ""
                        bioMasterPwdError = null
                    },
                ) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    if (showPinDialog) {
        AlertDialog(
            onDismissRequest = {
                if (!pinBusy) {
                    showPinDialog = false
                    pinDraft = ""
                }
            },
            title = {
                Text(
                    i18n.l("本地 PIN 码解锁", "Local PIN Unlock"),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        i18n.l(
                            "设置本地 PIN 码（Argon2id 加密保护，建议 6 位以上字母或数字，连续 5 次输错将自动清除）",
                            "Set a local PIN (Argon2id protected, 6+ letters/numbers recommended; auto-wiped after 5 failed attempts)",
                        ),
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = pinDraft,
                        onValueChange = { pinDraft = it },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        placeholder = {
                            Text(i18n.l("输入 PIN 码（建议 6 位以上，至少 4 位）", "Enter PIN (6+ recommended, min 4)"), fontSize = 12.5.sp)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = !pinBusy && pinDraft.trim().length >= 4,
                    onClick = {
                        val trimmed = pinDraft.trim()
                        pinBusy = true
                        scope.launch {
                            runCatching { NativeBridge.enablePin(trimmed) }
                                .onSuccess { snap ->
                                    onSnapshotUpdate(snap)
                                    pinDraft = ""
                                    showPinDialog = false
                                    onToast(i18n.l("本地 PIN 码已启用", "Local PIN enabled"))
                                }
                                .onFailure { onToast(i18n.localizeError(it.message)) }
                            pinBusy = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("保存 PIN", "Save PIN"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(
                    enabled = !pinBusy,
                    onClick = {
                        showPinDialog = false
                        pinDraft = ""
                    },
                ) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    if (showClear2faConfirm) {
        AlertDialog(
            onDismissRequest = { showClear2faConfirm = false },
            title = { Text(i18n.l("清除本机 2FA 记住令牌", "Clear Remembered 2FA"), fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    i18n.l("清除后，下次在此手机登录该账号时服务器将重新要求进行两步验证。", "Next time you sign in on this device, two-step verification will be required again."),
                    fontSize = 12.5.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClear2faConfirm = false
                        scope.launch {
                            runCatching { NativeBridge.clearRemembered2fa() }
                                .onSuccess {
                                    onToast(i18n.l("已清除本机 2FA 信任令牌", "Cleared remembered 2FA token"))
                                }
                                .onFailure { onToast(i18n.localizeError(it.message)) }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = AsterRose, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                ) { Text(i18n.l("确认清除", "Clear Token"), fontSize = 12.5.sp) }
            },
            dismissButton = {
                TextButton(onClick = { showClear2faConfirm = false }) {
                    Text(i18n.l("取消", "Cancel"), fontSize = 12.5.sp)
                }
            },
        )
    }

    fun checkAutofill(): Boolean =
        context.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
    var isSystemAutofillEnabled by remember { mutableStateOf(checkAutofill()) }
    DisposableEffect(lifecycleOwner) {
        val obs = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) isSystemAutofillEnabled = checkAutofill()
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                title = { Text(i18n.l("安全与自动填充", "Security & Autofill"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Auto-Lock & Clipboard Selection Card
            CompactCard {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
                    SelectionRow(
                        label = i18n.l("切后台自动锁定", "Auto-Lock Timeout"),
                        selectedKey = prefs.autoLockMinutes.toString(),
                        options = listOf(
                            "0" to i18n.l("立即（切后台时）", "Immediately (on background)"),
                            "5" to i18n.l("5 分钟", "5 min"),
                            "15" to i18n.l("15 分钟", "15 min"),
                            "30" to i18n.l("30 分钟", "30 min"),
                            "60" to i18n.l("1 小时", "1 hour"),
                            "120" to i18n.l("2 小时", "2 hours"),
                            "240" to i18n.l("4 小时", "4 hours"),
                            "-1" to i18n.l("无限（不按时间锁定）", "Unlimited (never timeout)"),
                        ),
                        onSelect = { onUpdatePrefs(prefs.copy(autoLockMinutes = it.toIntOrNull() ?: 5)) },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    SelectionRow(
                        label = i18n.l("剪贴板自动清除", "Clear Clipboard After"),
                        selectedKey = prefs.clipboardClearSeconds.toString(),
                        options = listOf(
                            "15" to i18n.l("15 秒", "15s"),
                            "30" to i18n.l("30 秒", "30s"),
                            "60" to i18n.l("60 秒", "60s"),
                            "0" to i18n.l("不清除", "Never"),
                        ),
                        onSelect = { onUpdatePrefs(prefs.copy(clipboardClearSeconds = it.toIntOrNull() ?: 30)) },
                    )
                }
            }

            // Biometric & OTP Toggles Card
            CompactCard {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    ToggleRow(
                        label = i18n.l("生物识别解锁", "Biometric Unlock"),
                        checked = bioEnrolled,
                        enabled = bioAvailable || bioEnrolled,
                    ) { enable ->
                        if (enable) {
                            if (accountId.isBlank()) {
                                onToast(i18n.l("账号信息缺失，无法启用生物识别", "Missing account ID"))
                            } else {
                                bioMasterPwd = ""
                                bioMasterPwdError = null
                                showBioPasswordDialog = true
                            }
                        } else {
                            BiometricKeystoreManager.clearEnrollment(activity)
                            bioEnrolled = false
                            onToast(i18n.l("已关闭生物识别解锁", "Biometric unlock disabled"))
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                i18n.l("本地 PIN 码解锁", "Local PIN Unlock"),
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                if (pinEnabled) i18n.l("已启用（Argon2id 保护）", "Enabled (Argon2id protected)")
                                else i18n.l("未设置", "Not set"),
                                fontSize = 11.sp,
                                color = if (pinEnabled) AsterEmerald else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedButton(
                                onClick = {
                                    pinDraft = ""
                                    showPinDialog = true
                                },
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(30.dp),
                            ) {
                                Text(
                                    if (pinEnabled) i18n.l("更新", "Update") else i18n.l("设置", "Set"),
                                    fontSize = 11.5.sp,
                                )
                            }
                            if (pinEnabled) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            runCatching { NativeBridge.disablePin() }
                                                .onSuccess { snap ->
                                                    onSnapshotUpdate(snap)
                                                    onToast(i18n.l("已移除本地 PIN 码", "Local PIN removed"))
                                                }
                                                .onFailure { onToast(i18n.localizeError(it.message)) }
                                        }
                                    },
                                    shape = RoundedCornerShape(8.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                    modifier = Modifier.height(30.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AsterRose),
                                ) {
                                    Text(i18n.l("清除", "Clear"), fontSize = 11.5.sp)
                                }
                            }
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    ToggleRow(
                        label = i18n.l("自动填充后复制 OTP", "Auto-copy OTP on Autofill"),
                        checked = prefs.autoCopyOtpOnFill,
                    ) { onUpdatePrefs(prefs.copy(autoCopyOtpOnFill = it)) }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    ToggleRow(
                        label = i18n.l("复制 OTP 弹出通知横幅", "OTP notification banner"),
                        checked = prefs.otpNotificationOnFill,
                    ) { onUpdatePrefs(prefs.copy(otpNotificationOnFill = it)) }
                }
            }

            // System Autofill & 2FA Trust Card
            CompactCard {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                data = Uri.parse("package:${context.packageName}")
                            }
                            runCatching { context.startActivity(intent) }.onFailure {
                                context.startActivity(Intent(Settings.ACTION_SETTINGS))
                            }
                        },
                        colors = if (isSystemAutofillEnabled) {
                            ButtonDefaults.buttonColors(
                                containerColor = AsterEmerald.copy(alpha = 0.14f),
                                contentColor = AsterEmerald,
                            )
                        } else {
                            ButtonDefaults.buttonColors(containerColor = AsterBlue, contentColor = Color.White)
                        },
                        modifier = Modifier.fillMaxWidth().height(38.dp),
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp),
                    ) {
                        Icon(
                            if (isSystemAutofillEnabled) Icons.Default.CheckCircle else Icons.Default.AutoFixHigh,
                            null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (isSystemAutofillEnabled) i18n.l("已设为系统默认密码管理器", "Active System Password Manager")
                            else i18n.l("设为系统默认密码管理器", "Set as System Password Manager"),
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }

                    OutlinedButton(
                        onClick = { showClear2faConfirm = true },
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = AsterRose.copy(alpha = 0.08f),
                            contentColor = AsterRose,
                        ),
                        border = BorderStroke(1.dp, AsterRose.copy(alpha = 0.32f)),
                        modifier = Modifier.fillMaxWidth().height(38.dp),
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp),
                    ) {
                        Icon(Icons.Default.PhonelinkErase, null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(i18n.l("清除本机 2FA 记住令牌", "Clear Remembered 2FA"), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsNavRow(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    subtitle: String,
    badgeCount: Int = 0,
    trailingText: String? = null,
    trailingColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(30.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(iconTint.copy(alpha = 0.13f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = iconTint, modifier = Modifier.size(16.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(title, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                if (badgeCount > 0) {
                    Surface(shape = RoundedCornerShape(999.dp), color = AsterBlue) {
                        Text(
                            "$badgeCount",
                            color = Color.White,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                        )
                    }
                }
            }
            Text(subtitle, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (trailingText != null) {
            Text(trailingText, fontSize = 12.sp, fontWeight = FontWeight.Bold, color = trailingColor)
        }
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
            modifier = Modifier.size(18.dp),
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SelectionRow(
    label: String,
    selectedKey: String,
    options: List<Pair<String, String>>,
    onSelect: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val selectedLabel = options.firstOrNull { it.first == selectedKey }?.second ?: selectedKey

    Box(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = true }
                .padding(vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(label, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    selectedLabel,
                    fontSize = 12.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Icon(
                    Icons.Default.ArrowDropDown,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
                    modifier = Modifier.size(18.dp),
                )
            }
        }

        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
        ) {
            options.forEach { (key, title) ->
                val active = key == selectedKey
                DropdownMenuItem(
                    text = {
                        Text(
                            title,
                            fontSize = 13.5.sp,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            color = if (active) AsterBlue else MaterialTheme.colorScheme.onSurface,
                        )
                    },
                    trailingIcon = if (active) {
                        { Icon(Icons.Default.Check, null, tint = AsterBlue, modifier = Modifier.size(18.dp)) }
                    } else null,
                    onClick = {
                        onSelect(key)
                        expanded = false
                    },
                )
            }
        }
    }
}

@Composable
private fun ToggleRow(
    label: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 36.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, fontSize = 12.5.sp, modifier = Modifier.weight(1f).padding(end = 10.dp))
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = AsterBlue,
            ),
        )
    }
}

private data class WatchtowerIssueEntry(
    val item: VaultItem,
    val category: String, // weak | reused | http | no2fa | card
    val badge: String,
    val color: Color,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WatchtowerScreen(
    snapshot: VaultSnapshot,
    i18n: AppI18n,
    iconBaseUrl: String,
    showFavicons: Boolean,
    onBack: () -> Unit,
    onSelectItem: (VaultItem) -> Unit,
    onToast: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<WatchtowerReport?>(null) }
    var checkingHibp by remember { mutableStateOf(false) }
    var selectedTab by remember { mutableStateOf("all") }

    LaunchedEffect(snapshot.items.size) {
        report = runCatching { NativeBridge.watchtower() }.getOrNull()
    }

    val issues = remember(snapshot.items, i18n.locale) {
        val logins = snapshot.items.filter { it.cipherType == "Login" && it.login != null }
        val pwdCounts = logins
            .mapNotNull { it.login?.password?.takeIf { p -> p.isNotEmpty() } }
            .groupingBy { it }
            .eachCount()

        val list = mutableListOf<WatchtowerIssueEntry>()
        for (item in logins) {
            val login = item.login ?: continue
            val pwd = login.password
            if (pwd.isNotEmpty()) {
                val classes = listOf(
                    pwd.any { it.isLowerCase() },
                    pwd.any { it.isUpperCase() },
                    pwd.any { it.isDigit() },
                    pwd.any { !it.isLetterOrDigit() },
                ).count { it }
                if (pwd.length < 10 || (pwd.length < 12 && classes < 3)) {
                    list.add(WatchtowerIssueEntry(item, "weak", i18n.l("弱密码", "Weak"), AsterRose))
                }
                val count = pwdCounts[pwd] ?: 0
                if (count > 1) {
                    list.add(WatchtowerIssueEntry(item, "reused", i18n.l("复用 ×$count", "Reused ×$count"), AsterAmber))
                }
            }
            if (login.uris.any { it.trim().startsWith("http://", ignoreCase = true) }) {
                list.add(WatchtowerIssueEntry(item, "http", "HTTP", AsterRose))
            }
            if (login.totp.isBlank() && !login.hasPasskey) {
                list.add(WatchtowerIssueEntry(item, "no2fa", i18n.l("缺 2FA", "No 2FA"), Color(0xFF64748B)))
            }
        }
        list
    }

    val shown = remember(issues, selectedTab) {
        when (selectedTab) {
            "all" -> issues.filter { it.category != "no2fa" }.ifEmpty { issues }
            else -> issues.filter { it.category == selectedTab }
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
                title = { Text(i18n.l("安全体检 (Watchtower)", "Watchtower"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
            )
        },
    ) { pad ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(pad),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item(key = "score") {
                CompactCard {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        val score = report?.score ?: 100
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Column {
                                Text(i18n.l("密码库安全评分", "Vault Health Score"), fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    "$score / 100",
                                    fontSize = 22.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (score >= 80) AsterEmerald else if (score >= 60) AsterAmber else AsterRose,
                                )
                            }
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        checkingHibp = true
                                        runCatching { NativeBridge.checkHibp() }
                                            .onSuccess {
                                                report = it
                                                onToast(
                                                    if (it.breached_count > 0) i18n.l("发现 ${it.breached_count} 个已知泄露密码", "${it.breached_count} breached passwords found")
                                                    else i18n.l("未发现公开泄露密码", "No breached passwords found"),
                                                )
                                            }
                                            .onFailure { onToast(i18n.localizeError(it.message)) }
                                        checkingHibp = false
                                    }
                                },
                                enabled = !checkingHibp,
                                shape = RoundedCornerShape(10.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(34.dp),
                            ) {
                                if (checkingHibp) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                                else Icon(Icons.Default.Security, null, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(5.dp))
                                Text(i18n.l("泄露检测", "Check Breaches"), fontSize = 11.5.sp)
                            }
                        }
                        report?.let { r ->
                            if (r.breached_count > 0) {
                                Text(
                                    i18n.l("检测到 ${r.breached_count} 个密码曾出现在公开泄露库中", "${r.breached_count} passwords appeared in known data breaches"),
                                    fontSize = 11.sp,
                                    color = AsterRose,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                    }
                }
            }

            item(key = "tabs") {
                val weakCnt = issues.count { it.category == "weak" }
                val reusedCnt = issues.count { it.category == "reused" }
                val httpCnt = issues.count { it.category == "http" }
                val no2faCnt = issues.count { it.category == "no2fa" }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        "all" to i18n.l("高风险 (${weakCnt + reusedCnt + httpCnt})", "High Risk (${weakCnt + reusedCnt + httpCnt})"),
                        "weak" to i18n.l("弱密码 ($weakCnt)", "Weak ($weakCnt)"),
                        "reused" to i18n.l("复用 ($reusedCnt)", "Reused ($reusedCnt)"),
                        "http" to "HTTP ($httpCnt)",
                        "no2fa" to i18n.l("缺 2FA ($no2faCnt)", "No 2FA ($no2faCnt)"),
                    ).forEach { (k, lbl) ->
                        val active = selectedTab == k
                        Surface(
                            onClick = { selectedTab = k },
                            shape = RoundedCornerShape(9.dp),
                            color = if (active) AsterBlue else MaterialTheme.colorScheme.surface,
                            border = if (active) null else BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        ) {
                            Text(
                                lbl,
                                fontSize = 11.5.sp,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (active) Color.White else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            )
                        }
                    }
                }
            }

            if (shown.isEmpty()) {
                item(key = "ok") {
                    Box(Modifier.fillMaxWidth().padding(vertical = 36.dp), contentAlignment = Alignment.Center) {
                        Text(i18n.l("该分类下暂无安全风险项", "No issues in this category"), fontSize = 12.5.sp, color = AsterEmerald)
                    }
                }
            } else {
                items(shown, key = { "${it.category}_${it.item.id}" }) { entry ->
                    CompactCard(onClick = { onSelectItem(entry.item) }) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            VaultItemIcon(
                                item = entry.item,
                                iconBaseUrl = iconBaseUrl,
                                showFavicons = showFavicons,
                                size = 32.dp,
                            )
                            Column(Modifier.weight(1f)) {
                                Text(entry.item.name, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(entry.item.subtitle(i18n), fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = entry.color.copy(alpha = 0.13f),
                            ) {
                                Text(
                                    entry.badge,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = entry.color,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                            }
                            Icon(
                                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f),
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceRequestsScreen(
    i18n: AppI18n,
    onBack: () -> Unit,
    onToast: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var requests by remember { mutableStateOf<List<IncomingAuthRequest>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var respondingId by remember { mutableStateOf<String?>(null) }

    fun refresh(silent: Boolean = true) {
        scope.launch {
            loading = true
            runCatching { NativeBridge.listPendingAuthRequests() }
                .onSuccess {
                    requests = it
                    if (!silent) {
                        onToast(
                            if (it.isNotEmpty()) i18n.l("已刷新，${it.size} 条待批准请求", "Refreshed: ${it.size} pending")
                            else i18n.l("已刷新，暂无待批准请求", "Refreshed: no pending requests"),
                        )
                    }
                }
                .onFailure {
                    if (!silent) onToast(i18n.localizeError(it.message))
                }
            loading = false
        }
    }

    LaunchedEffect(Unit) { refresh(silent = true) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, null, modifier = Modifier.size(20.dp)) }
                },
                title = { Text(i18n.l("设备登录推送", "Device Login Requests"), fontSize = 16.sp, fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = { refresh(silent = false) }, enabled = !loading, modifier = Modifier.size(36.dp)) {
                        if (loading) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                        else Icon(Icons.Default.Refresh, null, modifier = Modifier.size(19.dp))
                    }
                },
            )
        },
    ) { pad ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(pad),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (!loading && requests.isEmpty()) {
                item(key = "empty") {
                    Box(Modifier.fillMaxWidth().padding(vertical = 48.dp), contentAlignment = Alignment.Center) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Default.NotificationsNone, null, tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f), modifier = Modifier.size(32.dp))
                            Text(i18n.l("暂无待批准的设备登录请求", "No pending device login requests"), fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            } else {
                items(requests, key = { it.id }) { req ->
                    CompactCard {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(req.requestDeviceType.ifBlank { i18n.l("新设备", "New Device") }, fontWeight = FontWeight.SemiBold, fontSize = 13.5.sp)
                                Text(req.requestIpAddress.ifBlank { "—" }, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    req.fingerprintPhrase,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = AsterBlue,
                                    fontSize = 12.sp,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            respondingId = req.id
                                            runCatching { NativeBridge.respondAuthRequest(req.id, req.publicKey, false) }
                                                .onSuccess {
                                                    requests = requests.filterNot { it.id == req.id }
                                                    onToast(i18n.l("已拒绝该请求", "Request denied"))
                                                }
                                                .onFailure {
                                                    val lower = (it.message ?: "").lowercase()
                                                    if ("already exists" in lower || "doesn't exist" in lower) {
                                                        requests = requests.filterNot { r -> r.id == req.id }
                                                    }
                                                    onToast(i18n.localizeError(it.message))
                                                }
                                            respondingId = null
                                        }
                                    },
                                    enabled = respondingId != req.id,
                                    modifier = Modifier.weight(1f).height(36.dp),
                                    shape = RoundedCornerShape(9.dp),
                                    contentPadding = PaddingValues(0.dp),
                                ) { Text(i18n.l("拒绝", "Deny"), color = AsterRose, fontSize = 12.5.sp) }
                                Button(
                                    onClick = {
                                        scope.launch {
                                            respondingId = req.id
                                            runCatching { NativeBridge.respondAuthRequest(req.id, req.publicKey, true) }
                                                .onSuccess {
                                                    requests = requests.filterNot { it.id == req.id }
                                                    onToast(i18n.l("已批准该设备登录", "Approved device login"))
                                                }
                                                .onFailure {
                                                    val lower = (it.message ?: "").lowercase()
                                                    if ("already exists" in lower || "doesn't exist" in lower) {
                                                        requests = requests.filterNot { r -> r.id == req.id }
                                                    }
                                                    onToast(i18n.localizeError(it.message))
                                                }
                                            respondingId = null
                                        }
                                    },
                                    enabled = respondingId != req.id,
                                    modifier = Modifier.weight(1f).height(36.dp),
                                    shape = RoundedCornerShape(9.dp),
                                    contentPadding = PaddingValues(0.dp),
                                ) { Text(i18n.l("批准登录", "Approve"), fontSize = 12.5.sp) }
                            }
                        }
                    }
                }
            }
        }
    }
}
