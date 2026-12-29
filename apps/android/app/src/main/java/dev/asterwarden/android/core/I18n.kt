package dev.asterwarden.android.core

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

object I18nCatalog {
    private val CATALOG_LOCALES = setOf("zh-TW", "ja", "ko", "es", "fr", "de")

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var entries: Map<String, Map<String, String>> = emptyMap()

    @Volatile
    private var initialized = false

    private val loadLock = Any()
    private val preloadInFlight = AtomicBoolean(false)
    private val preloadScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun ensureInitialized(context: Context) {
        val ctx = context.applicationContext ?: context
        appContext = ctx
        if (initialized) return
        if (preloadInFlight.compareAndSet(false, true)) {
            preloadScope.launch {
                try {
                    loadSyncIfNeeded(ctx)
                } finally {
                    preloadInFlight.set(false)
                }
            }
        }
    }

    private fun loadSyncIfNeeded(contextOverride: Context? = null) {
        if (initialized) return
        val ctx = contextOverride ?: appContext ?: return
        synchronized(loadLock) {
            if (initialized) return
            val parsed = runCatching {
                val raw = ctx.assets.open("i18n-catalog.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
                val root = Json.parseToJsonElement(raw).jsonObject
                val map = HashMap<String, Map<String, String>>(root.size)
                for ((enKey, elem) in root) {
                    val locObj = elem.jsonObject
                    val locMap = HashMap<String, String>(locObj.size)
                    for ((loc, v) in locObj) {
                        locMap[loc] = v.jsonPrimitive.content
                    }
                    map[enKey] = locMap
                }
                map
            }.getOrNull()
            if (parsed != null) {
                entries = parsed
                initialized = true
            }
        }
    }

    fun lookup(locale: String, en: String, zh: String): String? {
        if (locale == "en" || locale == "zh-CN") return null
        if (!initialized && locale in CATALOG_LOCALES) {
            loadSyncIfNeeded()
        }
        val current = entries
        return current[en]?.get(locale) ?: current[zh]?.get(locale)
    }
}

class AppI18n(val pref: String) {
    val locale: String = resolveLocale(pref)
    val isEn: Boolean = locale != "zh-CN" && locale != "zh-TW"

    companion object {
        val SUPPORTED_LANGUAGES: List<Pair<String, String>> = listOf(
            "en" to "English",
            "es" to "Español",
            "fr" to "Français",
            "de" to "Deutsch",
            "zh-CN" to "简体中文",
            "zh-TW" to "繁體中文",
            "ko" to "한국어",
            "ja" to "日本語",
        )

        fun languageDisplayName(code: String): String? =
            SUPPORTED_LANGUAGES.firstOrNull { it.first == code }?.second

        fun resolveLocale(pref: String): String {
            return when (pref) {
                "zh-CN", "zh" -> "zh-CN"
                "zh-TW", "zh-HK", "zh-MO", "zh-Hant" -> "zh-TW"
                "en", "en-US" -> "en"
                "ja" -> "ja"
                "ko" -> "ko"
                "es" -> "es"
                "fr" -> "fr"
                "de" -> "de"
                else -> detectSystemLocale()
            }
        }

        private fun detectSystemLocale(): String {
            val loc = Locale.getDefault()
            val lang = loc.language.lowercase()
            val country = loc.country.uppercase()
            val script = loc.script
            if (lang == "zh") {
                return if (script.equals("Hant", true) || country in setOf("TW", "HK", "MO")) "zh-TW" else "zh-CN"
            }
            return when (lang) {
                "ja" -> "ja"
                "ko" -> "ko"
                "es" -> "es"
                "fr" -> "fr"
                "de" -> "de"
                else -> "en"
            }
        }

        private val MIN_RE = Regex("^(\\d+)\\s*min$", RegexOption.IGNORE_CASE)
        private val SHORT_MIN_RE = Regex("^(\\d+)m$", RegexOption.IGNORE_CASE)
        private val HOUR_RE = Regex("^(\\d+)\\s*hours?$", RegexOption.IGNORE_CASE)
        private val SEC_RE = Regex("^(\\d+)s$", RegexOption.IGNORE_CASE)
        private val ITEMS_RE = Regex("^(\\d+)\\s+items?$", RegexOption.IGNORE_CASE)

        private fun translateDynamic(locale: String, en: String): String? {
            MIN_RE.matchEntire(en)?.let { m ->
                val n = m.groupValues[1]
                return when (locale) {
                    "zh-TW" -> "$n 分鐘"
                    "ja" -> "$n 分"
                    "ko" -> "${n}분"
                    "es" -> "$n min"
                    "fr" -> "$n min"
                    "de" -> "$n Min."
                    else -> en
                }
            }
            SHORT_MIN_RE.matchEntire(en)?.let { m ->
                val n = m.groupValues[1]
                return when (locale) {
                    "zh-TW" -> "$n 分鐘"
                    "ja" -> "${n}分"
                    "ko" -> "${n}분"
                    "es" -> "$n min"
                    "fr" -> "$n min"
                    "de" -> "$n Min."
                    else -> en
                }
            }
            HOUR_RE.matchEntire(en)?.let { m ->
                val n = m.groupValues[1]
                return when (locale) {
                    "zh-TW" -> "$n 小時"
                    "ja" -> "$n 時間"
                    "ko" -> "${n}시간"
                    "es" -> "$n h"
                    "fr" -> "$n h"
                    "de" -> "$n Std."
                    else -> en
                }
            }
            SEC_RE.matchEntire(en)?.let { m ->
                val n = m.groupValues[1]
                return when (locale) {
                    "zh-TW" -> "$n 秒"
                    "ja" -> "${n}秒"
                    "ko" -> "${n}초"
                    "es" -> "$n s"
                    "fr" -> "$n s"
                    "de" -> "$n Sek."
                    else -> en
                }
            }
            ITEMS_RE.matchEntire(en)?.let { m ->
                val n = m.groupValues[1]
                return when (locale) {
                    "zh-TW" -> "$n 個項目"
                    "ja" -> "$n 件"
                    "ko" -> "${n}개 항목"
                    "es" -> "$n elementos"
                    "fr" -> "$n éléments"
                    "de" -> "$n Einträge"
                    else -> en
                }
            }
            return null
        }

        private val S2T_CHAR_MAP = mapOf(
            '个' to '個', '为' to '為', '仅' to '僅', '从' to '從', '优' to '優', '会' to '會', '传' to '傳',
            '体' to '體', '两' to '兩', '关' to '關', '内' to '內', '写' to '寫', '准' to '準', '创' to '創',
            '删' to '刪', '别' to '別', '制' to '製', '动' to '動', '务' to '務', '区' to '區', '协' to '協',
            '单' to '單', '发' to '發', '变' to '變', '号' to '號', '启' to '啟', '图' to '圖', '备' to '備',
            '复' to '複', '夹' to '夾', '实' to '實', '审' to '審', '导' to '導', '对' to '對', '层' to '層',
            '币' to '幣', '帮' to '幫', '并' to '並', '库' to '庫', '应' to '應', '开' to '開', '强' to '強',
            '归' to '歸', '录' to '錄', '当' to '當', '彻' to '徹', '态' to '態', '总' to '總', '护' to '護',
            '换' to '換', '据' to '據', '数' to '數', '断' to '斷', '无' to '無', '时' to '時', '显' to '顯',
            '暂' to '暫', '权' to '權', '条' to '條', '来' to '來', '极' to '極', '标' to '標', '检' to '檢',
            '档' to '檔', '欢' to '歡', '没' to '沒', '测' to '測', '浏' to '瀏', '点' to '點', '独' to '獨',
            '现' to '現', '环' to '環', '码' to '碼', '确' to '確', '离' to '離', '种' to '種', '签' to '簽',
            '简' to '簡', '类' to '類', '级' to '級', '组' to '組', '经' to '經', '结' to '結', '给' to '給',
            '统' to '統', '继' to '繼', '续' to '續', '缓' to '緩', '编' to '編', '网' to '網', '联' to '聯',
            '获' to '獲', '装' to '裝', '览' to '覽', '观' to '觀', '规' to '規', '视' to '視', '计' to '計',
            '认' to '認', '记' to '記', '许' to '許', '设' to '設', '访' to '訪', '证' to '證', '识' to '識',
            '详' to '詳', '语' to '語', '误' to '誤', '说' to '說', '请' to '請', '读' to '讀', '调' to '調',
            '账' to '帳', '资' to '資', '跨' to '跨', '载' to '載', '轻' to '輕', '输' to '輸', '迁' to '遷',
            '过' to '過', '运' to '運', '进' to '進', '连' to '連', '选' to '選', '邮' to '郵', '鉴' to '鑑',
            '钥' to '鑰', '钟' to '鐘', '钮' to '鈕', '钱' to '錢', '链' to '鏈', '锁' to '鎖', '错' to '錯',
            '键' to '鍵', '长' to '長', '门' to '門', '闭' to '閉', '问' to '問', '闲' to '閒', '间' to '間',
            '随' to '隨', '隐' to '隱', '难' to '難', '电' to '電', '静' to '靜', '页' to '頁', '项' to '項',
            '顺' to '順', '须' to '須', '预' to '預', '频' to '頻', '题' to '題', '颜' to '顏', '验' to '驗',
            '贴' to '貼', '软' to '軟', '盘' to '盤', '储' to '儲'
        )

        private fun fallbackZhTW(zh: String): String {
            val phrased = zh
                .replace("剪贴板", "剪貼簿")
                .replace("软件", "軟體")
                .replace("硬件", "硬體")
                .replace("网络", "網路")
                .replace("服务器", "伺服器")
                .replace("默认", "預設")
                .replace("登录", "登入")
                .replace("账号", "帳號")
                .replace("文件夹", "資料夾")
                .replace("回收站", "資源回收桶")
                .replace("密钥", "金鑰")
                .replace("内存", "記憶體")
                .replace("弹窗", "彈出視窗")
                .replace("支持", "支援")
                .replace("信息", "資訊")
                .replace("数据", "資料")
                .replace("创建", "建立")
                .replace("保存", "儲存")
                .replace("设置", "設定")
            return buildString(phrased.length) {
                for (ch in phrased) append(S2T_CHAR_MAP[ch] ?: ch)
            }
        }
    }

    fun l(zh: String, en: String): String {
        if (locale == "zh-CN") return zh
        if (locale == "en") return en
        I18nCatalog.lookup(locale, en, zh)?.let { return it }
        translateDynamic(locale, en)?.let { return it }
        if (locale == "zh-TW") return fallbackZhTW(zh)
        return en
    }

    fun localizeError(raw: String?): String {
        val str = raw?.trim().orEmpty()
        if (str.isEmpty()) return l("操作失败，请稍后重试", "Operation failed. Please try again.")

        var extracted = str
        val jsonStart = str.indexOf('{')
        if (jsonStart >= 0) {
            runCatching {
                val obj = Json.parseToJsonElement(str.substring(jsonStart)).jsonObject
                val inner = obj["ErrorModel"]?.jsonObject?.get("Message")?.jsonPrimitive?.content
                    ?: obj["errorModel"]?.jsonObject?.get("message")?.jsonPrimitive?.content
                    ?: obj["error_description"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                    ?: obj["message"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                    ?: obj["Message"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                if (!inner.isNullOrBlank()) {
                    extracted = "${str.substring(0, jsonStart)} $inner".trim()
                }
            }
        }

        val lower = "$str $extracted".lowercase()
        return when {
            "reprompt_required" in lower || "master password verification required" in lower ->
                l("需要验证主密码才能访问此受保护项目", "Master password verification is required for this protected item.")
            "wrong master password" in lower || "主密码错误" in lower ->
                l("主密码错误，请重试", "Incorrect master password. Please try again.")
            "pin_wiped" in lower ->
                l(
                    "连续 5 次 PIN 验证失败，本地 PIN 已自动清除，请使用主密码解锁",
                    "Local PIN was wiped after 5 failed attempts. Please unlock with your master password.",
                )
            "stale decision" in lower ->
                l("该待确认操作状态已变化，已自动刷新最新状态", "This operation has already changed. Status refreshed.")
            "already exists in your local vault" in lower ->
                l("目标服务器项目已存在于本地密码库中，已拒绝覆盖现有项目", "Target server item already exists in your local vault; refused to overwrite existing item.")
            "modified locally by another edit" in lower ->
                l("该项目已被其他本地编辑修改，请重新打开后再保存", "This item was modified locally by another edit. Reopen it before saving.")
            "unconfirmed_create" in lower ->
                l("存在待核对的新建操作，请先检查服务器", "A pending create needs review. Please check the server first.")
            "v2_write_unconfirmed" in lower ->
                l("写入结果未确认，请先同步并检查项目，避免重复提交", "Write unconfirmed. Sync and check the vault before retrying.")
            "v2_conflict" in lower ->
                l("项目或文件夹已在其他设备变更，请同步后重新打开", "Item or folder changed elsewhere. Sync and reopen it.")
            "v2_web_edit" in lower ->
                l("此项目含有受保护或暂不支持的内容，请在网页保险库编辑", "Use the web vault to edit this item with protected or unsupported content.")
            "unsupported_org_transfer" in lower ->
                l("含二进制附件的 V2 项目请前往网页保险库共享到组织", "V2 items with binary attachments must be shared to an organization in the Web Vault.")
            "429" in lower || "too many requests" in lower || "slow down" in lower ->
                l("请求过于频繁，服务器已限流（429），请稍候 1 分钟后再试", "Too many requests (429). Please wait a minute and try again.")
            "invalid_client_version" in lower || "please update your app to continue using bitwarden" in lower ->
                l(
                    "服务器要求使用更新的客户端。请使用兼容版本登录，或打开该服务器的网页版。",
                    "This server requires a newer client. Use a compatible version or open the server’s web vault."
                )
            "authentication request with the same device already exists" in lower ->
                l("该设备登录请求已被处理（已在其他设备批准或已失效）", "This device login request has already been handled.")
            "device verification failed" in lower ->
                l("设备身份校验失败，请重新登录后再试", "Device verification failed. Please sign in again.")
            "authrequest doesn't exist" in lower || "auth request not found" in lower ->
                l("登录请求已过期、已取消，或本设备尚未在服务器注册（新设备请先用主密码或 API Key 登录一次）", "Login request expired, cancelled, or this device is not registered yet.")
            "two_factor_required_after_device_approval" in lower || "twofactorproviders" in lower || "2fa token not provided" in lower ->
                l("另一台设备已批准，但您的账号开启了两步验证（Passkey/2FA），服务器仍要求完成两步验证；若要免 2FA 登录请切换到「API Key」页签", "Device approved, but your account requires Two-Step Verification. Switch to the API Key tab to sign in without 2FA.")
            "username or password is incorrect" in lower || "invalid_username_or_password" in lower ->
                l("邮箱或主密码不正确，请检查后重试", "Incorrect email or master password.")
            "username or access code is incorrect" in lower ->
                l("设备授权已失效或网络 IP 变更，请重新发起请求", "Device approval expired or IP changed. Please try again.")
            "two-step token is invalid" in lower || "invalid two factor" in lower ->
                l("两步验证码无效或已过期，请重试", "Invalid or expired two-step verification code.")
            "premium status is required" in lower || "requires premium" in lower ->
                l("非 Bitwarden Premium 用户无法使用此功能", "Requires Bitwarden Premium (or self-hosted Vaultwarden) to upload attachments")
            "401" in lower || "unauthorized" in lower ->
                l("登录会话已过期，请重新登录", "Session expired. Please sign in again.")
            "403" in lower || "forbidden" in lower ->
                l("无权限执行此操作 (403)", "Access denied (403).")
            "resource not found" in lower || "404" in lower ->
                l("目标资源不存在或已被删除", "Requested resource was not found.")
            "500" in lower || "502" in lower || "503" in lower || "504" in lower ->
                l("服务器暂时不可用，请稍后重试", "Server temporarily unavailable. Please try again later.")
            "failed to open output stream" in lower ->
                l("无法写入目标文件，请重新选择保存位置", "Failed to write target file. Please choose another location.")
            "no activity found to handle intent" in lower ->
                l("未找到可用的系统浏览器来打开验证页面，请检查服务器地址是否有效", "No browser app found to open verification page. Please check server URL.")
            "error sending request" in lower || "dns error" in lower || "timed out" in lower || "timeout" in lower || "failed to connect" in lower ->
                l("网络连接失败或超时，请检查网络与服务器地址", "Network error or timeout. Check your connection and server URL.")
            else -> {
                if (jsonStart > 0) {
                    val clean = extracted.replace(Regex("HTTP\\s+\\d+\\s+[A-Za-z\\s]+:\\s*", RegexOption.IGNORE_CASE), "").trim()
                    if (clean.isNotEmpty() && !clean.startsWith("{")) return clean
                }
                str
            }
        }
    }
}
