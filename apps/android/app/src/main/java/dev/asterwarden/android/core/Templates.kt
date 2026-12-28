package dev.asterwarden.android.core

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

const val TEMPLATE_FIELD_KEY = "aw:template"
const val TEMPLATE_DEF_FIELD_KEY = "aw:template_def"
const val CUSTOM_TEMPLATE_PREFIX = "custom:"

data class TemplateFieldBlueprint(
    val name: String,
    val labelZh: String,
    val labelEn: String,
    val fieldType: Int = 0, // 0=Text, 1=Hidden, 2=Boolean
    val multiline: Boolean = false,
) {
    fun displayLabel(i18n: AppI18n): String = i18n.l(labelZh, labelEn)
    fun displayLabel(isEn: Boolean): String = if (isEn) labelEn else labelZh
}

data class VaultTemplateBlueprint(
    val id: String,
    val nameZh: String,
    val nameEn: String,
    val icon: String = "sparkles",
    val accentHex: Long = 0xFF6366F1,
    val defaultReprompt: Boolean = false,
    val fields: List<TemplateFieldBlueprint>,
) {
    fun displayName(i18n: AppI18n): String =
        if (id.startsWith(CUSTOM_TEMPLATE_PREFIX)) nameEn else i18n.l(nameZh, nameEn)
    fun displayName(isEn: Boolean): String = if (isEn) nameEn else nameZh
    fun accentColor(): Color = Color(accentHex)
    fun iconVector(): ImageVector = templateIconVector(icon)
}

fun templateIconVector(iconId: String): ImageVector = when (iconId) {
    "wallet" -> Icons.Default.AccountBalanceWallet
    "database" -> Icons.Default.Storage
    "key" -> Icons.Default.VpnKey
    "server" -> Icons.Default.Dns
    "file-code" -> Icons.Default.Code
    "file-key" -> Icons.Default.Key
    "shield-check" -> Icons.Default.VerifiedUser
    "wifi" -> Icons.Default.Wifi
    "badge-check" -> Icons.Default.WorkspacePremium
    "landmark" -> Icons.Default.AccountBalance
    "id-card" -> Icons.Default.Badge
    else -> Icons.Default.AutoAwesome
}

fun parseTemplateAccentHex(hex: String?, fallback: Long = 0xFF6366F1): Long {
    val clean = hex?.trim()?.removePrefix("#") ?: return fallback
    return when (clean.length) {
        6 -> clean.toLongOrNull(16)?.let { 0xFF000000L or it } ?: fallback
        8 -> clean.toLongOrNull(16) ?: fallback
        else -> fallback
    }
}

@Serializable
data class GeneratedCryptoWallet(
    val chain: String = "evm",
    val network: String = "",
    val address: String = "",
    val publicKey: String = "",
    val privateKey: String = "",
    val mnemonic: String = "",
    val derivationPath: String = "",
)

@Serializable
private data class CustomTemplateDefJson(
    val id: String = "",
    val name: String = "",
    val icon: String = "sparkles",
    val color: String = "#6366f1",
    val fields: List<CustomTemplateFieldJson> = emptyList(),
)

@Serializable
private data class CustomTemplateFieldJson(
    val name: String = "",
    val label: String? = null,
    val fieldType: Int = 0,
)

object VaultTemplates {
    private val parser = Json { ignoreUnknownKeys = true; isLenient = true }

    val builtins: List<VaultTemplateBlueprint> = listOf(
        VaultTemplateBlueprint(
            id = "crypto_wallet",
            nameZh = "加密钱包",
            nameEn = "Crypto Wallet",
            icon = "wallet",
            accentHex = 0xFFF59E0B,
            fields = listOf(
                TemplateFieldBlueprint("Network", "区块链网络", "Network", 0),
                TemplateFieldBlueprint("Address", "钱包地址 / 公钥", "Wallet Address", 0),
                TemplateFieldBlueprint("Public Key", "公钥", "Public Key", 0),
                TemplateFieldBlueprint("Derivation Path", "派生路径", "Derivation Path", 0),
                TemplateFieldBlueprint("Private Key", "私钥", "Private Key", 1),
                TemplateFieldBlueprint("Seed Phrase", "助记词 (12/24 词)", "Seed Phrase", 1, multiline = true),
                TemplateFieldBlueprint("Passphrase", "BIP-39 密码短语 (可选)", "Passphrase (Optional)", 1),
            ),
        ),
        VaultTemplateBlueprint(
            id = "api_key",
            nameZh = "API 密钥",
            nameEn = "API Credential",
            icon = "key",
            accentHex = 0xFF2563EB,
            fields = listOf(
                TemplateFieldBlueprint("Provider", "服务商", "Provider", 0),
                TemplateFieldBlueprint("Endpoint", "API 地址", "Endpoint URL", 0),
                TemplateFieldBlueprint("Env Var Name", "环境变量名", "Env Var Name", 0),
                TemplateFieldBlueprint("Access Key", "Access Key / ID", "Access Key / ID", 0),
                TemplateFieldBlueprint("Secret Key", "Secret / Token", "Secret / Token", 1),
                TemplateFieldBlueprint("Scope", "权限范围", "Scope", 0),
                TemplateFieldBlueprint("Expires At", "过期日期 (YYYY-MM-DD)", "Expires At (YYYY-MM-DD)", 0),
            ),
        ),
        VaultTemplateBlueprint(
            id = "database",
            nameZh = "数据库",
            nameEn = "Database",
            icon = "database",
            accentHex = 0xFF059669,
            fields = listOf(
                TemplateFieldBlueprint("Engine", "数据库类型", "Engine", 0),
                TemplateFieldBlueprint("Host", "主机地址", "Host", 0),
                TemplateFieldBlueprint("Port", "端口", "Port", 0),
                TemplateFieldBlueprint("Database", "数据库名", "Database", 0),
                TemplateFieldBlueprint("Username", "用户名", "Username", 0),
                TemplateFieldBlueprint("Password", "密码", "Password", 1),
                TemplateFieldBlueprint("SSL Mode", "SSL 模式", "SSL Mode", 0),
            ),
        ),
        VaultTemplateBlueprint(
            id = "server",
            nameZh = "服务器",
            nameEn = "Server",
            icon = "server",
            accentHex = 0xFF0284C7,
            fields = listOf(
                TemplateFieldBlueprint("Hostname / IP", "主机 / IP", "Hostname / IP", 0),
                TemplateFieldBlueprint("SSH Port", "SSH 端口", "SSH Port", 0),
                TemplateFieldBlueprint("Username", "用户名", "Username", 0),
                TemplateFieldBlueprint("Password", "密码", "Password", 1),
                TemplateFieldBlueprint("Panel URL", "管理面板地址", "Panel URL", 0),
                TemplateFieldBlueprint("Provider", "服务商 / 地区", "Provider / Region", 0),
                TemplateFieldBlueprint("Expires At", "续费到期日", "Renewal / Expiry", 0),
            ),
        ),
        VaultTemplateBlueprint(
            id = "code_signing",
            nameZh = "代码签名证书",
            nameEn = "Code Signing",
            icon = "file-key",
            accentHex = 0xFFF97316,
            fields = listOf(
                TemplateFieldBlueprint("Platform", "平台 / 类型", "Platform / Type", 0),
                TemplateFieldBlueprint("App / Team ID", "包名 / Bundle / Team ID", "Package / Bundle / Team ID", 0),
                TemplateFieldBlueprint("Key Alias / ID", "密钥别名 / Key ID / Issuer ID", "Key Alias / Key ID / Issuer ID", 0),
                TemplateFieldBlueprint("Store / Cert Password", "证书 / Keystore 密码", "Store / Certificate Password", 1),
                TemplateFieldBlueprint("Key Password", "密钥密码 / Passphrase", "Key Password / Passphrase", 1),
                TemplateFieldBlueprint("SHA-256 Fingerprint", "SHA-256 指纹", "SHA-256 Fingerprint", 0),
                TemplateFieldBlueprint("Private Key / PEM", "私钥 / .p8 / Base64（可选）", "Private Key / .p8 / Base64 (Optional)", 1, multiline = true),
                TemplateFieldBlueprint("Expires At", "证书到期日", "Expires At", 0),
            ),
        ),
        VaultTemplateBlueprint(
            id = "env_vars",
            nameZh = "环境变量 (.env)",
            nameEn = "Environment (.env)",
            icon = "file-code",
            accentHex = 0xFF7C3AED,
            fields = listOf(
                TemplateFieldBlueprint("Project", "项目名称", "Project", 0),
                TemplateFieldBlueprint("Environment", "运行环境", "Environment", 0),
                TemplateFieldBlueprint("Variables", "变量内容 (.env)", "Variables (.env)", 1, multiline = true),
            ),
        ),
        VaultTemplateBlueprint(
            id = "recovery_codes",
            nameZh = "2FA 恢复码",
            nameEn = "2FA Recovery Codes",
            icon = "shield-check",
            accentHex = 0xFF10B981,
            fields = listOf(
                TemplateFieldBlueprint("Service", "所属服务", "Service", 0),
                TemplateFieldBlueprint("Account", "关联账号", "Account", 0),
                TemplateFieldBlueprint("Recovery Codes", "恢复码列表（每行一个）", "Recovery Codes", 1, multiline = true),
            ),
        ),
        VaultTemplateBlueprint(
            id = "wifi",
            nameZh = "Wi-Fi 路由器",
            nameEn = "Wi-Fi / Router",
            icon = "wifi",
            accentHex = 0xFF0EA5E9,
            fields = listOf(
                TemplateFieldBlueprint("SSID", "Wi-Fi 名称 (SSID)", "SSID", 0),
                TemplateFieldBlueprint("Security", "加密方式", "Security", 0),
                TemplateFieldBlueprint("Wi-Fi Password", "Wi-Fi 密码", "Wi-Fi Password", 1),
                TemplateFieldBlueprint("Admin URL", "后台地址", "Admin URL", 0),
                TemplateFieldBlueprint("Admin Username", "管理员账号", "Admin Username", 0),
                TemplateFieldBlueprint("Admin Password", "管理员密码", "Admin Password", 1),
            ),
        ),
        VaultTemplateBlueprint(
            id = "software_license",
            nameZh = "软件许可证",
            nameEn = "Software License",
            icon = "badge-check",
            accentHex = 0xFF6366F1,
            fields = listOf(
                TemplateFieldBlueprint("Software", "软件名称", "Software", 0),
                TemplateFieldBlueprint("Version", "版本 / 套餐", "Version", 0),
                TemplateFieldBlueprint("License Key", "激活码 / 密钥", "License Key", 1),
                TemplateFieldBlueprint("Licensed Email", "授权邮箱", "Licensed Email", 0),
                TemplateFieldBlueprint("Expires At", "到期日期", "Expires At", 0),
            ),
        ),
        VaultTemplateBlueprint(
            id = "bank_account",
            nameZh = "银行账户",
            nameEn = "Bank Account",
            icon = "landmark",
            accentHex = 0xFF14B8A6,
            fields = listOf(
                TemplateFieldBlueprint("Bank Name", "银行名称", "Bank Name", 0),
                TemplateFieldBlueprint("Account Holder", "户名", "Account Holder", 0),
                TemplateFieldBlueprint("Account Number", "账号 / 卡号", "Account Number", 1),
                TemplateFieldBlueprint("Routing / SWIFT / IBAN", "SWIFT / IBAN", "SWIFT / IBAN", 0),
                TemplateFieldBlueprint("PIN", "取款 / 查询密码", "PIN", 1),
            ),
        ),
        VaultTemplateBlueprint(
            id = "document",
            nameZh = "重要证件",
            nameEn = "ID Document",
            icon = "id-card",
            accentHex = 0xFFEC4899,
            fields = listOf(
                TemplateFieldBlueprint("Document Type", "证件类型", "Document Type", 0),
                TemplateFieldBlueprint("Full Name", "姓名", "Full Name", 0),
                TemplateFieldBlueprint("Document Number", "证件号码", "Document Number", 1),
                TemplateFieldBlueprint("Issuing Country", "签发国家 / 地区", "Issuing Country", 0),
                TemplateFieldBlueprint("Issue Date", "签发日期", "Issue Date", 0),
                TemplateFieldBlueprint("Expiry Date", "有效期至", "Expiry Date", 0),
            ),
        ),
    )

    fun isTemplateDefinition(item: VaultItem): Boolean =
        item.fields.any { it.name == TEMPLATE_DEF_FIELD_KEY && it.value.isNotBlank() }

    fun resolveTemplateId(item: VaultItem): String? {
        if (isTemplateDefinition(item)) return null
        return item.fields.firstOrNull { it.name == TEMPLATE_FIELD_KEY }?.value?.trim()?.ifBlank { null }
    }

    fun extractCustomTemplates(items: List<VaultItem>): List<VaultTemplateBlueprint> {
        val out = mutableListOf<VaultTemplateBlueprint>()
        for (item in items) {
            if (!isTemplateDefinition(item)) continue
            runCatching {
                val parsed = parser.decodeFromString(CustomTemplateDefJson.serializer(), item.notes.trim())
                if (parsed.id.isNotBlank() && parsed.name.isNotBlank()) {
                    val fullId = if (parsed.id.startsWith(CUSTOM_TEMPLATE_PREFIX)) parsed.id else "$CUSTOM_TEMPLATE_PREFIX${parsed.id}"
                    out.add(
                        VaultTemplateBlueprint(
                            id = fullId,
                            nameZh = parsed.name,
                            nameEn = parsed.name,
                            icon = parsed.icon.ifBlank { "sparkles" },
                            accentHex = parseTemplateAccentHex(parsed.color),
                            fields = parsed.fields.filter { it.name.isNotBlank() }.map { f ->
                                TemplateFieldBlueprint(
                                    name = f.name.trim(),
                                    labelZh = (f.label ?: f.name).trim(),
                                    labelEn = (f.label ?: f.name).trim(),
                                    fieldType = f.fieldType,
                                )
                            },
                        ),
                    )
                }
            }
        }
        return out
    }

    fun allTemplates(items: List<VaultItem>): List<VaultTemplateBlueprint> =
        builtins + extractCustomTemplates(items)

    fun findTemplate(id: String?, items: List<VaultItem>): VaultTemplateBlueprint? {
        if (id.isNullOrBlank()) return null
        return allTemplates(items).firstOrNull { it.id == id }
    }

    fun buildInitialFields(spec: VaultTemplateBlueprint): List<DecryptedField> =
        listOf(DecryptedField(name = TEMPLATE_FIELD_KEY, value = spec.id, hidden = false, fieldType = 0)) +
            spec.fields.map { f ->
                DecryptedField(
                    name = f.name,
                    value = "",
                    hidden = f.fieldType == 1,
                    fieldType = f.fieldType,
                )
            }

    fun applyWalletFields(
        current: List<DecryptedField>,
        wallet: GeneratedCryptoWallet,
        passphrase: String,
    ): List<DecryptedField> {
        val map = LinkedHashMap<String, DecryptedField>()
        for (f in current) map[f.name.lowercase()] = f
        fun put(name: String, value: String, hidden: Boolean) {
            map[name.lowercase()] = DecryptedField(
                name = name,
                value = value,
                hidden = hidden,
                fieldType = if (hidden) 1 else 0,
            )
        }
        put(TEMPLATE_FIELD_KEY, "crypto_wallet", false)
        put("Network", wallet.network, false)
        put("Address", wallet.address, false)
        put("Public Key", wallet.publicKey, false)
        put("Derivation Path", wallet.derivationPath, false)
        put("Private Key", wallet.privateKey, true)
        put("Seed Phrase", wallet.mnemonic, true)
        if (passphrase.isNotBlank()) put("Passphrase", passphrase, true)
        val order = listOf(
            TEMPLATE_FIELD_KEY, "network", "address", "public key",
            "derivation path", "private key", "seed phrase", "passphrase",
        )
        val out = mutableListOf<DecryptedField>()
        for (k in order) map.remove(k)?.let { out.add(it) }
        out.addAll(map.values)
        return out
    }

    fun fieldValue(item: VaultItem, vararg names: String): String {
        for (n in names) {
            val v = item.fields.firstOrNull { it.name.equals(n, ignoreCase = true) }?.value?.trim()
            if (!v.isNullOrEmpty()) return v
        }
        return ""
    }

    fun formatDatabaseUri(item: VaultItem): String? {
        val host = fieldValue(item, "Host", "Hostname", "Server").ifBlank { return null }
        val eng = fieldValue(item, "Engine", "Type").lowercase()
        val (scheme, defPort) = when {
            eng.contains("mysql") || eng.contains("maria") -> "mysql" to "3306"
            eng.contains("redis") -> "redis" to "6379"
            eng.contains("mongo") -> "mongodb" to "27017"
            eng.contains("sqlite") -> return "sqlite:///$host"
            else -> "postgres" to "5432"
        }
        val port = fieldValue(item, "Port").ifBlank { defPort }
        val user = fieldValue(item, "Username", "User")
        val pass = fieldValue(item, "Password")
        val db = fieldValue(item, "Database", "DB")
        val auth = when {
            user.isNotBlank() && pass.isNotBlank() -> "$user:$pass@"
            user.isNotBlank() -> "$user@"
            pass.isNotBlank() -> ":$pass@"
            else -> ""
        }
        return "$scheme://$auth$host:$port${if (db.isNotBlank()) "/$db" else ""}"
    }

    fun formatServerSsh(item: VaultItem): String? {
        val host = fieldValue(item, "Hostname / IP", "Host", "IP").ifBlank { return null }
        val user = fieldValue(item, "Username", "User").ifBlank { "root" }
        val port = fieldValue(item, "SSH Port", "Port").ifBlank { "22" }
        return if (port == "22") "ssh $user@$host" else "ssh -p $port $user@$host"
    }
}
