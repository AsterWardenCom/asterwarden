package dev.asterwarden.android.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Locale

class AppI18n(val pref: String) {
    val isEn: Boolean = when (pref) {
        "zh-CN", "zh" -> false
        "en" -> true
        else -> !Locale.getDefault().language.lowercase().startsWith("zh")
    }

    fun l(zh: String, en: String): String = if (isEn) en else zh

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
            "v2_write_unconfirmed" in lower ->
                l("写入结果未确认，请先同步并检查项目，避免重复提交", "Write unconfirmed. Sync and check the vault before retrying.")
            "v2_conflict" in lower ->
                l("项目或文件夹已在其他设备变更，请同步后重新打开", "Item or folder changed elsewhere. Sync and reopen it.")
            "v2_web_edit" in lower ->
                l("此项目含有受保护或暂不支持的内容，请在网页保险库编辑", "Use the web vault to edit this item with protected or unsupported content.")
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
            "401" in lower || "unauthorized" in lower ->
                l("登录会话已过期，请重新登录", "Session expired. Please sign in again.")
            "403" in lower || "forbidden" in lower ->
                l("无权限执行此操作 (403)", "Access denied (403).")
            "resource not found" in lower || "404" in lower ->
                l("目标资源不存在或已被删除", "Requested resource was not found.")
            "500" in lower || "502" in lower || "503" in lower || "504" in lower ->
                l("服务器暂时不可用，请稍后重试", "Server temporarily unavailable. Please try again later.")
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
