package dev.asterwarden.android.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.decodeFromJsonElement

@Serializable
data class ServerConfig(
    val preset: String = "us", // "us" | "eu" | "custom"
    val baseUrl: String? = null,
)

@Serializable
data class AccountMetadata(
    val userId: String = "",
    val email: String = "",
    val name: String = "",
    val server: ServerConfig = ServerConfig(),
    val isDemo: Boolean = false,
    val lastSync: Long? = null,
    val serverVersion: String? = null,
)

@Serializable
data class AccountSummary(
    val id: String = "",
    val email: String = "",
    val name: String = "",
    val serverLabel: String = "",
    val isActive: Boolean = false,
    val itemCount: Int = 0,
)

@Serializable
data class DecryptedUri(
    val uri: String = "",
    val matchType: Int? = null,
)

@Serializable
data class DecryptedFido2Credential(
    val credentialId: String = "",
    val keyType: String = "public-key",
    val keyAlgorithm: String = "ECDSA",
    val keyCurve: String = "P-256",
    val keyValue: String = "",
    val rpId: String = "",
    val userHandle: String = "",
    val userName: String = "",
    val counter: String = "0",
    val rpName: String = "",
    val userDisplayName: String = "",
    val discoverable: String = "true",
    val creationDate: String = "",
)

@Serializable
data class DecryptedLogin(
    val username: String = "",
    val password: String = "",
    val totp: String = "",
    val uris: List<String> = emptyList(),
    val uriItems: List<DecryptedUri> = emptyList(),
    val hasPasskey: Boolean = false,
    val fido2Credentials: List<DecryptedFido2Credential> = emptyList(),
    val fido2CredentialsModified: Boolean = false,
    val passwordRevisionDate: String? = null,
)

@Serializable
data class DecryptedCard(
    val cardholderName: String = "",
    val brand: String = "",
    val number: String = "",
    val expMonth: String = "",
    val expYear: String = "",
    val code: String = "",
)

@Serializable
data class DecryptedIdentity(
    val title: String = "",
    val firstName: String = "",
    val middleName: String = "",
    val lastName: String = "",
    val company: String = "",
    val email: String = "",
    val phone: String = "",
    val address1: String = "",
    val address2: String = "",
    val address3: String = "",
    val city: String = "",
    val state: String = "",
    val postalCode: String = "",
    val country: String = "",
    val ssn: String = "",
    val username: String = "",
    val passportNumber: String = "",
    val licenseNumber: String = "",
)

@Serializable
data class DecryptedSshKey(
    val privateKey: String = "",
    val publicKey: String = "",
    val keyFingerprint: String = "",
)

@Serializable
data class DecryptedField(
    val name: String = "",
    val value: String = "",
    val hidden: Boolean = false,
    val fieldType: Int = 0,
    val linkedId: Int? = null,
)

@Serializable
data class DecryptedPasswordHistory(
    val password: String = "",
    val lastUsedDate: String = "",
)

@Serializable
data class DecryptedAttachment(
    val id: String = "",
    val fileName: String = "",
    val sizeName: String = "",
    val sizeBytes: Long? = null,
    val hasKey: Boolean = false,
)

@Serializable
data class VaultItem(
    val id: String = "",
    val organizationId: String? = null,
    val folderId: String? = null,
    val collectionIds: List<String> = emptyList(),
    val cipherType: String = "Login", // Login | SecureNote | Card | Identity | SshKey
    val name: String = "",
    val notes: String = "",
    val favorite: Boolean = false,
    val reprompt: Boolean = false,
    val login: DecryptedLogin? = null,
    val card: DecryptedCard? = null,
    val identity: DecryptedIdentity? = null,
    val sshKey: DecryptedSshKey? = null,
    val fields: List<DecryptedField> = emptyList(),
    val passwordHistory: List<DecryptedPasswordHistory> = emptyList(),
    val attachments: List<DecryptedAttachment> = emptyList(),
    val creationDate: String? = null,
    val revisionDate: String? = null,
    val deletedDate: String? = null,
    val archivedDate: String? = null,
    val localVersion: Long? = null,
) {
    fun subtitle(i18n: AppI18n): String = when (cipherType) {
        "Login" -> login?.username?.ifBlank { login.uris.firstOrNull() } ?: i18n.l("登录账号", "Login")
        "Card" -> {
            val digits = card?.number?.filter { it.isDigit() }.orEmpty()
            val last4 = digits.takeLast(4)
            val fallback = i18n.l("银行卡", "Card")
            if (last4.isNotEmpty()) "${card?.brand?.ifBlank { fallback } ?: fallback} · •••• $last4"
            else card?.brand?.ifBlank { fallback } ?: fallback
        }
        "Identity" -> identity?.email?.ifBlank {
            listOfNotNull(identity.firstName.ifBlank { null }, identity.lastName.ifBlank { null }).joinToString(" ")
        }?.ifBlank { i18n.l("身份资料", "Identity") } ?: i18n.l("身份资料", "Identity")
        "SshKey" -> sshKey?.keyFingerprint?.ifBlank { sshKey.publicKey.take(32) } ?: i18n.l("SSH 密钥", "SSH Key")
        else -> {
            val tplId = VaultTemplates.resolveTemplateId(this)
            if (tplId != null) {
                val primaryVal = fields.firstOrNull {
                    !it.hidden && it.fieldType == 0 && !it.name.startsWith("aw:") && it.value.isNotBlank()
                }?.value
                primaryVal
                    ?: VaultTemplates.builtins.firstOrNull { it.id == tplId }?.displayName(i18n)
                    ?: tplId.removePrefix(CUSTOM_TEMPLATE_PREFIX)
            } else {
                notes.lineSequence().firstOrNull()?.ifBlank { i18n.l("安全笔记", "Secure Note") }
                    ?: i18n.l("安全笔记", "Secure Note")
            }
        }
    }

    fun subtitle(isEn: Boolean): String = subtitle(AppI18n(if (isEn) "en" else "zh-CN"))
}

@Serializable
data class VaultFolder(
    val id: String = "",
    val name: String = "",
)

@Serializable
data class VaultOrganization(
    val id: String = "",
    val name: String = "",
)

@Serializable
data class VaultCollection(
    val id: String = "",
    val organizationId: String = "",
    val name: String = "",
)

@Serializable
data class VaultSend(
    val id: String = "",
    val sendType: Int = 0, // 0 = Text, 1 = File
    val name: String = "",
    val notes: String = "",
    val text: String = "",
    val fileName: String = "",
    val fileSize: String = "",
    val fileSizeName: String = "",
    val isFile: Boolean = false,
    val hidden: Boolean = false,
    val hideEmail: Boolean = false,
    val shareUrl: String = "",
    val accessCount: Int = 0,
    val maxAccessCount: Int? = null,
    val deletionDate: String = "",
    val hasPassword: Boolean = false,
    val disabled: Boolean = false,
) {
    val isFileSend: Boolean get() = sendType == 1 || isFile || fileName.isNotBlank()
    val displayFileSize: String get() = fileSize.ifBlank { fileSizeName }
}

@Serializable
data class SyncStatus(
    val state: String = "synced",
    val pendingCount: Int = 0,
    val realtimeConnected: Boolean = false,
    val lastSync: Long? = null,
    val lastError: String? = null,
)

@Serializable
data class UnconfirmedWriteMarker(
    val id: String = "",
    val accountId: String = "",
    val opKind: String = "",
    val targetId: String? = null,
    val createdAt: Long = 0L,
)

private val modelJson = Json {
    ignoreUnknownKeys = true
    isLenient = true
    coerceInputValues = true
}

@Serializable
data class UnconfirmedPendingOp(
    val seq: Long = 0L,
    val opType: String = "",
    val targetId: String? = null,
    val itemName: String? = null,
    val dependentEditCount: Int = 0,
    val createdAt: Long = 0L,
    val attempts: Long = 0L,
    val stateVersion: Long = 1L,
    val decisionToken: String = "",
    val lastError: String = "",
) {
    companion object {
        fun fromJson(raw: String): UnconfirmedPendingOp =
            modelJson.decodeFromString(serializer(), raw)

        fun fromJson(element: JsonElement): UnconfirmedPendingOp =
            modelJson.decodeFromJsonElement(element)
    }
}

@Serializable
data class RemoteCreateCandidate(
    val id: String = "",
    val name: String = "",
    val subtitle: String = "",
    val website: String? = null,
    val folderName: String? = null,
    val matchReason: String = "",
    val revisionDate: String? = null,
    val creationDate: String? = null,
    val exactMatch: Boolean = false,
) {
    companion object {
        fun fromJson(raw: String): RemoteCreateCandidate =
            modelJson.decodeFromString(serializer(), raw)

        fun fromJson(element: JsonElement): RemoteCreateCandidate =
            modelJson.decodeFromJsonElement(element)
    }
}

@Serializable
data class UnconfirmedCreateCheckResult(
    val seq: Long = 0L,
    val attempts: Long = 0L,
    val stateVersion: Long = 1L,
    val decisionToken: String = "",
    val opType: String = "",
    val targetId: String = "",
    val localName: String = "",
    val dependentEditCount: Int = 0,
    val status: String = "not_found", // "not_found" | "matched" | "ambiguous"
    val candidates: List<RemoteCreateCandidate> = emptyList(),
) {
    companion object {
        fun fromJson(raw: String): UnconfirmedCreateCheckResult =
            modelJson.decodeFromString(serializer(), raw)

        fun fromJson(element: JsonElement): UnconfirmedCreateCheckResult =
            modelJson.decodeFromJsonElement(element)
    }
}

@Serializable
data class PersistedPasskeyCheck(
    val persisted: Boolean,
    val synced: Boolean = false,
    val pendingOpsCount: Int = 0,
    val itemId: String? = null,
) {
    companion object {
        fun fromJson(raw: String): PersistedPasskeyCheck =
            modelJson.decodeFromString(serializer(), raw)

        fun fromJson(element: JsonElement): PersistedPasskeyCheck =
            modelJson.decodeFromJsonElement(element)
    }
}

@Serializable
data class VaultSnapshot(
    val status: String = "logged_out", // logged_out | locked | unlocked
    val accountId: String? = null,
    val readOnly: Boolean = false,
    val hasPremium: Boolean = true,
    val encryptionVersion: Int = 1,
    val serverVersion: String? = null,
    val v2Create: Boolean = false,
    val v2Read: Boolean = false,
    val v2Write: Boolean = false,
    val partialDecryptCount: Int = 0,
    val decryptWarnings: List<String> = emptyList(),
    val unconfirmedWrites: List<UnconfirmedWriteMarker> = emptyList(),
    val unconfirmedPendingOps: List<UnconfirmedPendingOp> = emptyList(),
    val account: AccountMetadata? = null,
    val accounts: List<AccountSummary> = emptyList(),
    val items: List<VaultItem> = emptyList(),
    val trashedItems: List<VaultItem> = emptyList(),
    val folders: List<VaultFolder> = emptyList(),
    val organizations: List<VaultOrganization> = emptyList(),
    val collections: List<VaultCollection> = emptyList(),
    val sends: List<VaultSend> = emptyList(),
    val biometricEnabled: Boolean = false,
    val pinEnabled: Boolean = false,
    val syncStatus: SyncStatus = SyncStatus(),
    val dbPath: String = "",
)

@Serializable
data class TotpResult(
    val code: String = "",
    val formatted: String = "",
    val remainingSeconds: Int = 30,
    val period: Int = 30,
)

@Serializable
data class OriginMatchEntry(
    val item: VaultItem,
    val totpCode: String? = null,
    val totpFormatted: String? = null,
    val totpRemaining: Int? = null,
)

@Serializable
data class OriginMatchResponse(
    val status: String = "locked",
    val matches: List<OriginMatchEntry> = emptyList(),
)

@Serializable
data class WatchtowerReport(
    val score: Int = 100,
    val total_logins: Int = 0,
    val weak_count: Int = 0,
    val reused_count: Int = 0,
    val http_count: Int = 0,
    val missing_2fa_count: Int = 0,
    val expiring_card_count: Int = 0,
    val breached_count: Int = 0,
)

@Serializable
data class MobilePrefs(
    val language: String = "auto", // auto | zh-CN | en
    val theme: String = "system",  // system | dark | light
    val autoCopyOtpOnFill: Boolean = true,
    val otpNotificationOnFill: Boolean = true,
    val clipboardClearSeconds: Int = 30, // 0 = never, 15, 30, 60
    val autoLockMinutes: Int = 15,       // 0 = immediate, 1, 5, 15, 30, -1 = never
    val showFavicons: Boolean = false,
)

@Serializable
data class LoginResult(
    val outcome: String = "",
    val snapshot: VaultSnapshot? = null,
    val providers: List<Int> = emptyList(),
    val providers2: JsonElement? = null,
    val message: String? = null,
)

@Serializable
data class AuthRequestState(
    val id: String = "",
    val accessCode: String = "",
    val fingerprintPhrase: String = "",
    val privateKeyPem: String = "",
    val deviceId: String = "",
    val approved: Boolean? = null,
)

@Serializable
data class DevicePollResult(
    val status: String = "pending", // pending | denied | approved | two_factor_required
    val snapshot: VaultSnapshot? = null,
    val providers: List<Int> = emptyList(),
    val providers2: JsonElement? = null,
)

@Serializable
data class CxfExportLossReport(
    val passwordHistoryEntries: Int = 0,
    val archivedItems: Int = 0,
    val repromptItems: Int = 0,
    val attachmentCount: Int = 0,
    val identityItems: Int = 0,
) {
    fun hasLosses(): Boolean =
        passwordHistoryEntries > 0 ||
            archivedItems > 0 ||
            repromptItems > 0 ||
            attachmentCount > 0 ||
            identityItems > 0
}

@Serializable
data class IncomingAuthRequest(
    val id: String = "",
    val publicKey: String = "",
    val requestDeviceType: String = "",
    val requestIpAddress: String = "",
    val creationDate: String = "",
    val fingerprintPhrase: String = "",
)
