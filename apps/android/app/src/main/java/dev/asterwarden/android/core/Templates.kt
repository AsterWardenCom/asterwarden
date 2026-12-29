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
const val SSH_AGENT_FIELD_KEY = "aw:ssh_agent"

data class TemplateFieldBlueprint(
    val name: String,
    val labelZh: String,
    val labelEn: String,
    val fieldType: Int = 0, // 0=Text, 1=Hidden, 2=Boolean
    val multiline: Boolean = false,
    val options: List<String> = emptyList(),
    val placeholderZh: String = "",
    val placeholderEn: String = "",
    val kind: String? = null, // "date" | "url" | "seed" | "env"
) {
    fun displayLabel(i18n: AppI18n): String = i18n.l(labelZh, labelEn)
    fun displayLabel(isEn: Boolean): String = if (isEn) labelEn else labelZh
    fun displayPlaceholder(i18n: AppI18n): String =
        if (placeholderZh.isBlank() && placeholderEn.isBlank()) ""
        else i18n.l(placeholderZh.ifBlank { placeholderEn }, placeholderEn.ifBlank { placeholderZh })
}

data class TemplateFieldPresentation(
    val labelZh: String,
    val labelEn: String,
    val placeholderZh: String = "",
    val placeholderEn: String = "",
) {
    fun displayLabel(i18n: AppI18n): String = i18n.l(labelZh, labelEn)
    fun displayPlaceholder(i18n: AppI18n): String =
        if (placeholderZh.isBlank() && placeholderEn.isBlank()) ""
        else i18n.l(placeholderZh.ifBlank { placeholderEn }, placeholderEn.ifBlank { placeholderZh })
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
                TemplateFieldBlueprint(
                    "Network", "区块链网络", "Network", 0,
                    options = listOf("EVM (Ethereum / L2)", "Solana", "Bitcoin (Native SegWit)", "Multi-Chain"),
                    placeholderZh = "EVM (Ethereum / L2)", placeholderEn = "EVM (Ethereum / L2)",
                ),
                TemplateFieldBlueprint("Address", "钱包地址 / 公钥", "Wallet Address", 0, placeholderZh = "0x... / bc1q... / Solana Base58", placeholderEn = "0x... / bc1q... / Solana Base58"),
                TemplateFieldBlueprint("Public Key", "公钥", "Public Key", 0, placeholderZh = "压缩公钥 / Base58 公钥", placeholderEn = "Compressed / Base58 Public Key"),
                TemplateFieldBlueprint("Derivation Path", "派生路径", "Derivation Path", 0, placeholderZh = "m/44'/60'/0'/0/0", placeholderEn = "m/44'/60'/0'/0/0"),
                TemplateFieldBlueprint("Private Key", "私钥", "Private Key", 1, placeholderZh = "0x... / WIF / Base58 私钥", placeholderEn = "0x... / WIF / Base58 Private Key"),
                TemplateFieldBlueprint("Seed Phrase", "助记词 (12/24 词)", "Seed Phrase (12/24 words)", 1, multiline = true, kind = "seed", placeholderZh = "按空格分隔的 BIP-39 英文助记词", placeholderEn = "Space-separated BIP-39 English mnemonic"),
                TemplateFieldBlueprint("Passphrase", "BIP-39 密码短语 (可选)", "BIP-39 Passphrase (Optional)", 1, placeholderZh = "可选第 13/25 词密码短语", placeholderEn = "Optional extra passphrase"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "api_key",
            nameZh = "API 密钥",
            nameEn = "API Credential",
            icon = "key",
            accentHex = 0xFF2563EB,
            fields = listOf(
                TemplateFieldBlueprint("Provider", "服务商", "Provider", 0, placeholderZh = "OpenAI / Cloudflare / AWS", placeholderEn = "OpenAI / Cloudflare / AWS"),
                TemplateFieldBlueprint("Endpoint", "API 地址", "Endpoint URL", 0, kind = "url", placeholderZh = "https://api.example.com/v1", placeholderEn = "https://api.example.com/v1"),
                TemplateFieldBlueprint("Env Var Name", "环境变量名", "Env Var Name", 0, placeholderZh = "OPENAI_API_KEY", placeholderEn = "OPENAI_API_KEY"),
                TemplateFieldBlueprint("Access Key", "Access Key / ID", "Access Key / ID", 0, placeholderZh = "AKIA... 或 Key ID", placeholderEn = "AKIA... or Key ID"),
                TemplateFieldBlueprint("Secret Key", "Secret / Token", "Secret / Token", 1, placeholderZh = "sk-... 密钥", placeholderEn = "sk-... secret token"),
                TemplateFieldBlueprint("Scope", "权限范围", "Scope", 0, placeholderZh = "read:all, write:deploy", placeholderEn = "read:all, write:deploy"),
                TemplateFieldBlueprint("Expires At", "过期日期", "Expires At", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "database",
            nameZh = "数据库",
            nameEn = "Database",
            icon = "database",
            accentHex = 0xFF059669,
            fields = listOf(
                TemplateFieldBlueprint(
                    "Engine", "数据库类型", "Engine", 0,
                    options = listOf("PostgreSQL", "MySQL", "Redis", "MongoDB", "SQLite"),
                    placeholderZh = "PostgreSQL", placeholderEn = "PostgreSQL",
                ),
                TemplateFieldBlueprint("Host", "主机地址", "Host", 0, placeholderZh = "db.internal.example.com", placeholderEn = "db.internal.example.com"),
                TemplateFieldBlueprint("Port", "端口", "Port", 0, placeholderZh = "5432", placeholderEn = "5432"),
                TemplateFieldBlueprint("Database", "数据库名", "Database", 0, placeholderZh = "production", placeholderEn = "production"),
                TemplateFieldBlueprint("Username", "用户名", "Username", 0, placeholderZh = "postgres", placeholderEn = "postgres"),
                TemplateFieldBlueprint("Password", "密码", "Password", 1, placeholderZh = "数据库密码", placeholderEn = "Database password"),
                TemplateFieldBlueprint(
                    "SSL Mode", "SSL 模式", "SSL Mode", 0,
                    options = listOf("require", "verify-full", "prefer", "disable"),
                    placeholderZh = "require", placeholderEn = "require",
                ),
            ),
        ),
        VaultTemplateBlueprint(
            id = "server",
            nameZh = "服务器",
            nameEn = "Server",
            icon = "server",
            accentHex = 0xFF0284C7,
            fields = listOf(
                TemplateFieldBlueprint("Hostname / IP", "主机 / IP", "Hostname / IP", 0, placeholderZh = "203.0.113.10", placeholderEn = "203.0.113.10"),
                TemplateFieldBlueprint("SSH Port", "SSH 端口", "SSH Port", 0, placeholderZh = "22", placeholderEn = "22"),
                TemplateFieldBlueprint("Username", "用户名", "Username", 0, placeholderZh = "root / ubuntu", placeholderEn = "root / ubuntu"),
                TemplateFieldBlueprint("Password", "密码", "Password", 1, placeholderZh = "服务器登录密码", placeholderEn = "Server password"),
                TemplateFieldBlueprint("Panel URL", "管理面板地址", "Panel URL", 0, kind = "url", placeholderZh = "https://panel.example.com", placeholderEn = "https://panel.example.com"),
                TemplateFieldBlueprint("Provider", "服务商 / 地区", "Provider / Region", 0, placeholderZh = "AWS Tokyo / Vultr", placeholderEn = "AWS Tokyo / Vultr"),
                TemplateFieldBlueprint("Expires At", "续费到期日", "Renewal / Expiry", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "code_signing",
            nameZh = "代码签名证书",
            nameEn = "Code Signing",
            icon = "file-key",
            accentHex = 0xFFF97316,
            fields = listOf(
                TemplateFieldBlueprint(
                    "Platform", "平台 / 类型", "Platform / Type", 0,
                    options = listOf(
                        "Android Keystore",
                        "Apple (iOS / macOS)",
                        "Windows Authenticode",
                        "GPG / PGP",
                        "TLS / mTLS",
                        "Other",
                    ),
                    placeholderZh = "Android Keystore", placeholderEn = "Android Keystore",
                ),
                TemplateFieldBlueprint("Expires At", "证书到期日", "Expires At", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
                TemplateFieldBlueprint("App / Team ID", "应用 / 团队标识", "App / Team ID", 0, placeholderZh = "com.example.app / Team ID", placeholderEn = "com.example.app / Team ID"),
                TemplateFieldBlueprint("Key Alias / ID", "密钥别名 / ID", "Key Alias / ID", 0, placeholderZh = "release-key / Key ID", placeholderEn = "release-key / Key ID"),
                TemplateFieldBlueprint("Store / Cert Password", "证书 / Keystore 密码", "Store / Certificate Password", 1, placeholderZh = ".jks / .p12 / .pfx 保护密码", placeholderEn = ".jks / .p12 / .pfx password"),
                TemplateFieldBlueprint("Key Password", "密钥密码（可选）", "Key Password (Optional)", 1, placeholderZh = "私钥口令（如与证书密码不同）", placeholderEn = "Private key password (if separate)"),
                TemplateFieldBlueprint("SHA-256 Fingerprint", "SHA-256 指纹", "SHA-256 Fingerprint", 0, placeholderZh = "AA:BB:CC:...（用于应用商店核验）", placeholderEn = "AA:BB:CC:... (for store verification)"),
                TemplateFieldBlueprint("Private Key / PEM", "私钥 / PEM / Base64（可选）", "Private Key / PEM / Base64 (Optional)", 1, multiline = true, placeholderZh = "-----BEGIN PRIVATE KEY----- 或 CI Base64（也可保存后上传加密附件）", placeholderEn = "-----BEGIN PRIVATE KEY----- or Base64 (or attach cert files after saving)"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "env_vars",
            nameZh = "环境变量 (.env)",
            nameEn = "Environment (.env)",
            icon = "file-code",
            accentHex = 0xFF7C3AED,
            fields = listOf(
                TemplateFieldBlueprint("Project", "项目名称", "Project", 0, placeholderZh = "aster-api", placeholderEn = "aster-api"),
                TemplateFieldBlueprint(
                    "Environment", "运行环境", "Environment", 0,
                    options = listOf("Production", "Staging", "Development"),
                    placeholderZh = "Production", placeholderEn = "Production",
                ),
                TemplateFieldBlueprint("Variables", "变量内容 (.env)", "Variables (.env)", 1, multiline = true, kind = "env", placeholderZh = "DATABASE_URL=...\nAPI_SECRET=...", placeholderEn = "DATABASE_URL=...\nAPI_SECRET=..."),
            ),
        ),
        VaultTemplateBlueprint(
            id = "wifi",
            nameZh = "Wi-Fi 路由器",
            nameEn = "Wi-Fi / Router",
            icon = "wifi",
            accentHex = 0xFF0EA5E9,
            fields = listOf(
                TemplateFieldBlueprint("SSID", "Wi-Fi 名称 (SSID)", "Network Name (SSID)", 0, placeholderZh = "Home-5G", placeholderEn = "Home-5G"),
                TemplateFieldBlueprint(
                    "Security", "加密方式", "Security", 0,
                    options = listOf("WPA", "WPA3", "WEP", "nopass"),
                    placeholderZh = "WPA", placeholderEn = "WPA",
                ),
                TemplateFieldBlueprint("Wi-Fi Password", "Wi-Fi 密码", "Wi-Fi Password", 1, placeholderZh = "无线连接密码", placeholderEn = "Wi-Fi password"),
                TemplateFieldBlueprint("Admin URL", "后台地址", "Router Admin URL", 0, kind = "url", placeholderZh = "http://192.168.1.1", placeholderEn = "http://192.168.1.1"),
                TemplateFieldBlueprint("Admin Username", "管理员账号", "Admin Username", 0, placeholderZh = "admin", placeholderEn = "admin"),
                TemplateFieldBlueprint("Admin Password", "管理员密码", "Admin Password", 1, placeholderZh = "后台登录密码", placeholderEn = "Admin password"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "software_license",
            nameZh = "软件许可证",
            nameEn = "Software License",
            icon = "badge-check",
            accentHex = 0xFF6366F1,
            fields = listOf(
                TemplateFieldBlueprint("Software", "软件名称", "Software", 0, placeholderZh = "JetBrains / Raycast", placeholderEn = "JetBrains / Raycast"),
                TemplateFieldBlueprint("Version", "版本 / 套餐", "Version / Plan", 0, placeholderZh = "Pro Annual", placeholderEn = "Pro Annual"),
                TemplateFieldBlueprint("License Key", "激活码 / 密钥", "License Key", 1, placeholderZh = "XXXX-XXXX-XXXX-XXXX", placeholderEn = "XXXX-XXXX-XXXX-XXXX"),
                TemplateFieldBlueprint("Licensed Email", "授权邮箱", "Licensed Email", 0, placeholderZh = "you@example.com", placeholderEn = "you@example.com"),
                TemplateFieldBlueprint("Vendor", "购买渠道", "Vendor", 0, placeholderZh = "Official Store", placeholderEn = "Official Store"),
                TemplateFieldBlueprint("Expires At", "到期日期", "Expires At", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "bank_account",
            nameZh = "银行账户",
            nameEn = "Bank Account",
            icon = "landmark",
            accentHex = 0xFF14B8A6,
            fields = listOf(
                TemplateFieldBlueprint("Bank Name", "银行名称", "Bank Name", 0, placeholderZh = "招商银行 / Chase", placeholderEn = "Chase / HSBC"),
                TemplateFieldBlueprint("Account Holder", "户名", "Account Holder", 0, placeholderZh = "姓名", placeholderEn = "Full name"),
                TemplateFieldBlueprint("Account Number", "账号 / 卡号", "Account Number", 1, placeholderZh = "账户号码", placeholderEn = "Account number"),
                TemplateFieldBlueprint("Routing / SWIFT / IBAN", "SWIFT / IBAN / 联行号", "Routing / SWIFT / IBAN", 0, placeholderZh = "SWIFT 或路由号", placeholderEn = "Routing / SWIFT / IBAN"),
                TemplateFieldBlueprint("Branch", "开户行 / 支行", "Branch", 0, placeholderZh = "开户网点", placeholderEn = "Branch name"),
                TemplateFieldBlueprint("PIN", "取款 / 查询密码", "PIN", 1, placeholderZh = "••••••", placeholderEn = "••••••"),
            ),
        ),
        VaultTemplateBlueprint(
            id = "document",
            nameZh = "重要证件",
            nameEn = "ID Document",
            icon = "id-card",
            accentHex = 0xFFEC4899,
            fields = listOf(
                TemplateFieldBlueprint(
                    "Document Type", "证件类型", "Document Type", 0,
                    options = listOf("Passport", "National ID", "Driver License", "Residence Permit", "Other"),
                    placeholderZh = "Passport / 身份证", placeholderEn = "Passport / Driver License",
                ),
                TemplateFieldBlueprint("Full Name", "姓名", "Full Name", 0, placeholderZh = "证件姓名", placeholderEn = "Full legal name"),
                TemplateFieldBlueprint("Document Number", "证件号码", "Document Number", 1, placeholderZh = "证件编号", placeholderEn = "Document number"),
                TemplateFieldBlueprint("Issuing Country", "签发国家 / 地区", "Issuing Country", 0, placeholderZh = "China / United States", placeholderEn = "United States / China"),
                TemplateFieldBlueprint("Issue Date", "签发日期", "Issue Date", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
                TemplateFieldBlueprint("Expiry Date", "有效期至", "Expiry Date", 0, kind = "date", placeholderZh = "YYYY-MM-DD", placeholderEn = "YYYY-MM-DD"),
            ),
        ),
    )

    private val codeSigningPlatformOverrides: Map<String, Map<String, TemplateFieldPresentation>> = mapOf(
        "Android Keystore" to mapOf(
            "App / Team ID" to TemplateFieldPresentation("应用包名 (Package Name)", "Package Name", "com.example.app", "com.example.app"),
            "Key Alias / ID" to TemplateFieldPresentation("密钥别名 (Key Alias)", "Key Alias", "release-key", "release-key"),
            "Store / Cert Password" to TemplateFieldPresentation("Keystore 密码", "Keystore Password", "storePassword（.jks / .keystore）", "storePassword (.jks / .keystore)"),
            "Key Password" to TemplateFieldPresentation("密钥密码（可选）", "Key Password (Optional)", "keyPassword（与 Keystore 密码相同时可留空）", "keyPassword (leave blank if same as keystore)"),
            "SHA-256 Fingerprint" to TemplateFieldPresentation("SHA-256 签名指纹", "SHA-256 Signing Fingerprint", "AA:BB:CC:...（Google Play / 应用商店核验）", "AA:BB:CC:... (Play Console / store verification)"),
            "Private Key / PEM" to TemplateFieldPresentation("Keystore Base64（可选）", "Keystore Base64 (Optional)", "CI 用 Base64（推荐保存后直接上传 .jks 加密附件）", "Base64 for CI (or upload .jks as an encrypted attachment after saving)"),
        ),
        "Apple (iOS / macOS)" to mapOf(
            "App / Team ID" to TemplateFieldPresentation("Bundle ID / Team ID", "Bundle ID / Team ID", "com.example.app / TEAM9X2K4P", "com.example.app / TEAM9X2K4P"),
            "Key Alias / ID" to TemplateFieldPresentation("Key ID / Issuer ID", "Key ID / Issuer ID", "App Store Connect Key ID / Issuer UUID", "App Store Connect Key ID / Issuer UUID"),
            "Store / Cert Password" to TemplateFieldPresentation(".p12 证书密码", ".p12 Certificate Password", "导出 .p12 证书时设置的保护密码", "Export password protecting the .p12 certificate"),
            "Key Password" to TemplateFieldPresentation("专用密码 / 公证口令（可选）", "App-Specific / Notary Password (Optional)", "Apple ID 专用密码或公证口令（可选）", "Apple ID app-specific or notarization password (optional)"),
            "SHA-256 Fingerprint" to TemplateFieldPresentation("证书 SHA-256 指纹", "Certificate SHA-256 Fingerprint", "AA:BB:CC:...", "AA:BB:CC:..."),
            "Private Key / PEM" to TemplateFieldPresentation(".p8 私钥 / Base64（可选）", ".p8 Private Key / Base64 (Optional)", "-----BEGIN PRIVATE KEY-----（.p12 / .mobileprovision 建议保存后上传附件）", "-----BEGIN PRIVATE KEY----- (attach .p12 / .mobileprovision after saving)"),
        ),
        "Windows Authenticode" to mapOf(
            "App / Team ID" to TemplateFieldPresentation("发布者主体 (Subject CN)", "Publisher / Subject (CN)", "CN=Company LLC, O=Company", "CN=Company LLC, O=Company"),
            "Key Alias / ID" to TemplateFieldPresentation("证书名称 / 序列号", "Cert Name / Serial", "证书容器名或序列号", "Certificate container name or serial number"),
            "Store / Cert Password" to TemplateFieldPresentation(".pfx / .p12 密码", ".pfx / .p12 Password", ".pfx 证书保护密码", ".pfx certificate password"),
            "Key Password" to TemplateFieldPresentation("硬件令牌 PIN（可选）", "Hardware Token PIN (Optional)", "EV 代码签名 UKey / HSM PIN（可选）", "EV code-signing token / HSM PIN (optional)"),
            "SHA-256 Fingerprint" to TemplateFieldPresentation("证书指纹 (Thumbprint / SHA-256)", "Thumbprint / SHA-256", "AA:BB:CC:...", "AA:BB:CC:..."),
            "Private Key / PEM" to TemplateFieldPresentation("证书 Base64 / PEM（可选）", "Certificate Base64 / PEM (Optional)", "Base64 / PEM（.pfx 建议保存后上传加密附件）", "Base64 / PEM (attach .pfx after saving)"),
        ),
        "GPG / PGP" to mapOf(
            "App / Team ID" to TemplateFieldPresentation("用户标识 (UID / 邮箱)", "User ID / Email", "Release Bot <dev@example.com>", "Release Bot <dev@example.com>"),
            "Key Alias / ID" to TemplateFieldPresentation("密钥 ID (Key ID)", "Key ID", "0xABCD1234EF567890", "0xABCD1234EF567890"),
            "Store / Cert Password" to TemplateFieldPresentation("主私钥口令 (Passphrase)", "Primary Key Passphrase", "GPG 主私钥保护口令", "GPG primary private key passphrase"),
            "Key Password" to TemplateFieldPresentation("子密钥口令（可选）", "Subkey Passphrase (Optional)", "如子密钥使用独立口令", "If subkey uses a separate passphrase"),
            "SHA-256 Fingerprint" to TemplateFieldPresentation("密钥指纹 (Fingerprint)", "Key Fingerprint", "40 位十六进制 GPG 指纹", "40-character GPG hex fingerprint"),
            "Private Key / PEM" to TemplateFieldPresentation("ASCII 私钥块（可选）", "ASCII-Armored Private Key (Optional)", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----"),
        ),
        "TLS / mTLS" to mapOf(
            "App / Team ID" to TemplateFieldPresentation("域名 / 通用名 (CN / SAN)", "Domain / Common Name (CN)", "*.example.com", "*.example.com"),
            "Key Alias / ID" to TemplateFieldPresentation("签发机构 / 序列号 (CA)", "CA / Serial Number", "Let's Encrypt / DigiCert", "Let's Encrypt / DigiCert"),
            "Store / Cert Password" to TemplateFieldPresentation("私钥 / PKCS#12 密码（可选）", "Private Key / PKCS#12 Password (Optional)", "未加密私钥可留空", "Leave blank if private key is unencrypted"),
            "Key Password" to TemplateFieldPresentation("备用口令（可选）", "Secondary Passphrase (Optional)", "可选", "Optional"),
            "SHA-256 Fingerprint" to TemplateFieldPresentation("证书 SHA-256 指纹", "Certificate SHA-256 Fingerprint", "AA:BB:CC:...", "AA:BB:CC:..."),
            "Private Key / PEM" to TemplateFieldPresentation("私钥 / 证书链 PEM（可选）", "Private Key / Chain PEM (Optional)", "-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----"),
        ),
    )

    fun resolveFieldPresentation(
        templateId: String?,
        field: TemplateFieldBlueprint,
        currentFields: List<DecryptedField>,
    ): TemplateFieldPresentation {
        if (templateId == "code_signing") {
            val platform = currentFields
                .firstOrNull { it.name.equals("Platform", ignoreCase = true) }
                ?.value
                ?.trim()
                .orEmpty()
            val override = codeSigningPlatformOverrides[platform]?.get(field.name)
            if (override != null) return override
        }
        return TemplateFieldPresentation(
            labelZh = field.labelZh,
            labelEn = field.labelEn,
            placeholderZh = field.placeholderZh,
            placeholderEn = field.placeholderEn,
        )
    }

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
                    value = f.options.firstOrNull() ?: "",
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

    fun isSshAgentEnabled(fields: List<DecryptedField>): Boolean {
        val v = fields.firstOrNull { it.name.equals(SSH_AGENT_FIELD_KEY, ignoreCase = true) }
            ?.value?.trim()?.lowercase() ?: return true
        return v !in setOf("false", "0", "off", "no")
    }

    fun formatSshKeySlug(itemName: String): String {
        val slug = itemName.trim().lowercase()
            .replace(Regex("[^a-z0-9._-]+"), "-")
            .trim('-')
        return slug.ifBlank { "asterwarden-key" }
    }

    fun formatSshConfigSnippet(itemName: String): String {
        val slug = formatSshKeySlug(itemName)
        val lower = itemName.lowercase()
        val isGitHub = lower.contains("github")
        val isGitLab = lower.contains("gitlab")
        val hostName = when {
            isGitHub -> "github.com"
            isGitLab -> "gitlab.com"
            else -> "example.com"
        }
        val user = if (isGitHub || isGitLab) "git" else "root"
        return buildString {
            appendLine("Host $slug")
            appendLine("    HostName $hostName")
            appendLine("    User $user")
            appendLine("    IdentityFile ~/.ssh/$slug.pub")
            append("    IdentitiesOnly yes")
        }
    }
}
