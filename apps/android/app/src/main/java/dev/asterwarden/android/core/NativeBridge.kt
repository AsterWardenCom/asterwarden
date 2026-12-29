package dev.asterwarden.android.core

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

internal object NativeBridgePayloads {
    fun unlockWithKeyParams(userKeyB64: String, accountId: String): JsonObject {
        val cleanAccountId = accountId.trim()
        require(cleanAccountId.isNotEmpty()) { "Missing accountId for biometric unlock" }
        require(userKeyB64.isNotBlank()) { "Missing userKeyB64 for biometric unlock" }
        return buildJsonObject {
            put("userKeyB64", userKeyB64)
            put("accountId", cleanAccountId)
        }
    }

    fun exportCxfParams(masterPassword: String): JsonObject {
        require(masterPassword.isNotEmpty()) { "Master password is required for export" }
        return buildJsonObject {
            put("masterPassword", masterPassword)
        }
    }

    fun exportVaultParams(format: String, password: String = "", masterPassword: String): JsonObject {
        require(masterPassword.isNotEmpty()) { "Master password is required for export" }
        return buildJsonObject {
            put("format", format)
            put("password", password)
            put("masterPassword", masterPassword)
        }
    }

    fun exportUserKeyForBiometricParams(masterPassword: String): JsonObject {
        require(masterPassword.isNotEmpty()) { "Master password is required to enable biometric unlock" }
        return buildJsonObject {
            put("masterPassword", masterPassword)
        }
    }
}

object NativeBridge {
    private val initialized = AtomicBoolean(false)

    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        isLenient = true
        coerceInputValues = true
    }

    init {
        System.loadLibrary("asterwarden_mobile")
    }

    private external fun nativeInit(dataDir: String): String
    private external fun nativeInvoke(method: String, paramsJson: String): String
    private external fun nativeNotifyBackgrounded(autoLockMinutes: Int): String
    private external fun nativeNotifyForegrounded(autoLockMinutes: Int): String
    private external fun nativeSetAutoLockMinutes(autoLockMinutes: Int)
    private external fun nativeEnforceAutoLock(): String

    fun ensureInitialized(context: Context) {
        if (initialized.compareAndSet(false, true)) {
            val dir = File(context.filesDir, "asterwarden")
            dir.mkdirs()
            nativeInit(dir.absolutePath)
            runCatching {
                val raw = invokeBlockingRaw("get_setting", buildJsonObject { put("key", "mobile_prefs") })
                val valueElem = raw["data"]?.jsonObject?.get("value")
                val prefs = if (valueElem == null || valueElem.toString() == "null") {
                    MobilePrefs()
                } else {
                    json.decodeFromJsonElement<MobilePrefs>(valueElem)
                }
                nativeSetAutoLockMinutes(prefs.autoLockMinutes)
            }
        }
    }

    private fun parseSnapshotResponse(raw: String): VaultSnapshot {
        val obj = json.parseToJsonElement(raw).jsonObject
        if (obj.containsKey("ok")) {
            val ok = obj["ok"]?.jsonPrimitive?.boolean ?: false
            if (!ok) {
                val err = obj["error"]?.jsonPrimitive?.content ?: "Unknown native error"
                throw RuntimeException(err)
            }
            val data = obj["data"] ?: throw RuntimeException("Missing data payload")
            val snapElem = data.jsonObject["snapshot"] ?: data
            return json.decodeFromJsonElement(snapElem)
        }
        val snapElem = obj["snapshot"] ?: obj
        return json.decodeFromJsonElement(snapElem)
    }

    suspend fun notifyBackgrounded(autoLockMinutes: Int): VaultSnapshot = withContext(Dispatchers.IO) {
        parseSnapshotResponse(nativeNotifyBackgrounded(autoLockMinutes))
    }

    suspend fun notifyForegrounded(autoLockMinutes: Int): VaultSnapshot = withContext(Dispatchers.IO) {
        parseSnapshotResponse(nativeNotifyForegrounded(autoLockMinutes))
    }

    suspend fun setAutoLockMinutes(autoLockMinutes: Int) = withContext(Dispatchers.IO) {
        nativeSetAutoLockMinutes(autoLockMinutes)
    }

    suspend fun enforceAutoLock(): VaultSnapshot = withContext(Dispatchers.IO) {
        parseSnapshotResponse(nativeEnforceAutoLock())
    }

    suspend fun <T> invoke(
        method: String,
        params: JsonObject = buildJsonObject {},
        decode: (kotlinx.serialization.json.JsonElement) -> T,
    ): T = withContext(Dispatchers.IO) {
        val raw = nativeInvoke(method, params.toString())
        val obj = json.parseToJsonElement(raw).jsonObject
        val ok = obj["ok"]?.jsonPrimitive?.boolean ?: false
        if (!ok) {
            val err = obj["error"]?.jsonPrimitive?.content ?: "Unknown native error"
            throw RuntimeException(err)
        }
        val data = obj["data"] ?: throw RuntimeException("Missing data payload for $method")
        decode(data)
    }

    fun invokeBlockingRaw(method: String, params: JsonObject = buildJsonObject {}): JsonObject {
        val raw = nativeInvoke(method, params.toString())
        return json.parseToJsonElement(raw).jsonObject
    }

    suspend fun getSnapshot(): VaultSnapshot =
        invoke("get_snapshot") { json.decodeFromJsonElement(it) }

    suspend fun authorizeItemReprompt(itemId: String, masterPassword: String): VaultItem =
        invoke(
            "authorize_item_reprompt",
            buildJsonObject {
                put("itemId", itemId)
                put("masterPassword", masterPassword)
            },
        ) { json.decodeFromJsonElement(it.jsonObject["item"]!!) }

    suspend fun getAuthorizedItem(itemId: String): VaultItem =
        invoke(
            "get_authorized_item",
            buildJsonObject { put("itemId", itemId) },
        ) { json.decodeFromJsonElement(it.jsonObject["item"]!!) }

    suspend fun login(
        server: ServerConfig,
        email: String,
        password: String,
        twoFactorProvider: Int? = null,
        twoFactorToken: String? = null,
        remember2fa: Boolean = true,
        newDeviceOtp: String? = null,
    ): LoginResult {
        val params = buildJsonObject {
            put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
            put("email", email)
            put("password", password)
            if (twoFactorProvider != null && twoFactorToken != null) {
                put("twoFactor", buildJsonObject {
                    put("provider", twoFactorProvider)
                    put("token", twoFactorToken)
                    put("remember", remember2fa)
                })
            }
            if (!newDeviceOtp.isNullOrBlank()) {
                put("newDeviceOtp", newDeviceOtp)
            }
        }
        return invoke("login", params) { json.decodeFromJsonElement(it) }
    }

    suspend fun sendEmail2fa(server: ServerConfig, email: String, password: String) {
        val params = buildJsonObject {
            put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
            put("email", email)
            put("password", password)
        }
        invoke("send_email_2fa", params) { true }
    }

    suspend fun startDeviceLogin(server: ServerConfig, email: String): AuthRequestState {
        val params = buildJsonObject {
            put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
            put("email", email)
        }
        return invoke("start_device_login", params) { json.decodeFromJsonElement(it) }
    }

    suspend fun pollDeviceLogin(
        server: ServerConfig,
        email: String,
        request: AuthRequestState,
        twoFactorProvider: Int? = null,
        twoFactorToken: String? = null,
        remember2fa: Boolean = true,
    ): DevicePollResult {
        val params = buildJsonObject {
            put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
            put("email", email)
            put("request", json.encodeToJsonElement(AuthRequestState.serializer(), request))
            if (twoFactorProvider != null && twoFactorToken != null) {
                put("twoFactor", buildJsonObject {
                    put("provider", twoFactorProvider)
                    put("token", twoFactorToken)
                    put("remember", remember2fa)
                })
            }
        }
        return invoke("poll_device_login", params) { json.decodeFromJsonElement(it) }
    }

    suspend fun hasRemembered2fa(server: ServerConfig, email: String): Boolean {
        if (email.isBlank()) return false
        return runCatching {
            invoke(
                "has_remembered_2fa",
                buildJsonObject {
                    put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
                    put("email", email)
                },
            ) { it.jsonObject["remembered"]?.jsonPrimitive?.boolean ?: false }
        }.getOrDefault(false)
    }

    suspend fun clearRemembered2fa(): Boolean =
        invoke("clear_remembered_2fa") {
            it.jsonObject["cleared"]?.jsonPrimitive?.boolean ?: true
        }

    suspend fun loginApiKey(
        server: ServerConfig,
        clientId: String,
        clientSecret: String,
        password: String,
    ): VaultSnapshot {
        val params = buildJsonObject {
            put("server", json.encodeToJsonElement(ServerConfig.serializer(), server))
            put("clientId", clientId)
            put("clientSecret", clientSecret)
            put("password", password)
        }
        return invoke("login_api_key", params) { json.decodeFromJsonElement(it) }
    }

    suspend fun listPendingAuthRequests(): List<IncomingAuthRequest> =
        invoke("list_pending_auth_requests") { json.decodeFromJsonElement(it) }

    suspend fun respondAuthRequest(
        requestId: String,
        publicKey: String,
        approved: Boolean,
    ): Boolean {
        val params = buildJsonObject {
            put("requestId", requestId)
            put("publicKey", publicKey)
            put("approved", approved)
        }
        return invoke("respond_auth_request", params) { true }
    }

    suspend fun unlock(password: String): VaultSnapshot =
        invoke("unlock", buildJsonObject { put("password", password) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun unlockWithKey(userKeyB64: String, accountId: String): VaultSnapshot =
        invoke("unlock_with_key", NativeBridgePayloads.unlockWithKeyParams(userKeyB64, accountId)) {
            json.decodeFromJsonElement(it)
        }

    suspend fun exportUserKeyForBiometric(masterPassword: String): String =
        invoke(
            "export_user_key_for_biometric",
            NativeBridgePayloads.exportUserKeyForBiometricParams(masterPassword),
        ) {
            it.jsonObject["userKeyB64"]!!.jsonPrimitive.content
        }

    suspend fun unlockPin(pin: String): VaultSnapshot =
        invoke("unlock_pin", buildJsonObject { put("pin", pin) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun enablePin(pin: String): VaultSnapshot =
        invoke("enable_pin", buildJsonObject { put("pin", pin) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun disablePin(): VaultSnapshot =
        invoke("disable_pin") { json.decodeFromJsonElement(it) }

    suspend fun lock(): VaultSnapshot =
        invoke("lock") { json.decodeFromJsonElement(it) }

    suspend fun logout(): VaultSnapshot =
        invoke("logout") { json.decodeFromJsonElement(it) }

    suspend fun sync(): VaultSnapshot =
        invoke("sync") { json.decodeFromJsonElement(it) }

    suspend fun flushPending(): VaultSnapshot =
        invoke("flush_pending") { json.decodeFromJsonElement(it) }

    suspend fun clearUnconfirmedWrites(): VaultSnapshot =
        invoke("clear_unconfirmed_writes") { elem ->
            val snapElem = elem.jsonObject["snapshot"] ?: elem
            json.decodeFromJsonElement(snapElem)
        }

    suspend fun verifyPersistedPasskey(
        itemId: String?,
        credentialId: String,
    ): Result<PersistedPasskeyCheck> =
        try {
            Result.success(
                invoke(
                    "verify_persisted_passkey",
                    buildJsonObject {
                        if (!itemId.isNullOrBlank()) put("itemId", itemId)
                        put("credentialId", credentialId)
                    },
                ) { json.decodeFromJsonElement(it) },
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            Result.failure(e)
        }

    suspend fun inspectUnconfirmedCreate(seq: Long): Result<UnconfirmedCreateCheckResult> =
        try {
            Result.success(
                invoke(
                    "inspect_unconfirmed_create",
                    buildJsonObject { put("seq", seq) },
                ) { json.decodeFromJsonElement(it) },
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            Result.failure(e)
        }

    suspend fun resolveUnconfirmedOp(
        seq: Long,
        discard: Boolean,
        matchedRemoteId: String? = null,
        matchedRemoteRevision: String? = null,
        expectedAttempts: Long? = null,
        expectedDecisionToken: String? = null,
    ): VaultSnapshot =
        invoke(
            "resolve_unconfirmed_op",
            buildJsonObject {
                put("seq", seq)
                put("discard", discard)
                if (!matchedRemoteId.isNullOrBlank()) put("matchedRemoteId", matchedRemoteId)
                if (!matchedRemoteRevision.isNullOrBlank()) put("matchedRemoteRevision", matchedRemoteRevision)
                if (expectedAttempts != null) put("expectedAttempts", expectedAttempts)
                if (!expectedDecisionToken.isNullOrBlank()) put("expectedDecisionToken", expectedDecisionToken)
            },
        ) { elem ->
            val snapElem = elem.jsonObject["snapshot"] ?: elem
            json.decodeFromJsonElement(snapElem)
        }

    suspend fun saveItem(item: VaultItem, deferSync: Boolean = false): VaultSnapshot =
        invoke(
            "save_item",
            buildJsonObject {
                put("deferSync", deferSync)
                put("item", json.encodeToJsonElement(VaultItem.serializer(), item))
            },
        ) { json.decodeFromJsonElement(it.jsonObject["snapshot"]!!) }

    suspend fun toggleFavorite(id: String): VaultSnapshot =
        invoke("toggle_favorite", buildJsonObject { put("id", id) }) {
            json.decodeFromJsonElement(it.jsonObject["snapshot"]!!)
        }

    suspend fun setArchived(id: String, archived: Boolean): VaultSnapshot =
        invoke("set_archived", buildJsonObject { put("id", id); put("archived", archived) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun deleteItem(id: String): VaultSnapshot =
        invoke("delete_item", buildJsonObject { put("id", id) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun restoreItem(id: String): VaultSnapshot =
        invoke("restore_item", buildJsonObject { put("id", id) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun permanentDeleteItem(id: String): VaultSnapshot =
        invoke("permanent_delete_item", buildJsonObject { put("id", id) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun shareItemToOrg(
        itemId: String,
        organizationId: String,
        collectionIds: List<String>,
    ): VaultSnapshot = invoke(
        "share_item_to_org",
        buildJsonObject {
            put("itemId", itemId)
            put("organizationId", organizationId)
            put("collectionIds", buildJsonArray { collectionIds.forEach { add(it) } })
        },
    ) { json.decodeFromJsonElement(it.jsonObject["snapshot"]!!) }

    suspend fun updateItemCollections(
        itemId: String,
        collectionIds: List<String>,
    ): VaultSnapshot = invoke(
        "update_item_collections",
        buildJsonObject {
            put("itemId", itemId)
            put("collectionIds", buildJsonArray { collectionIds.forEach { add(it) } })
        },
    ) { json.decodeFromJsonElement(it) }

    suspend fun uploadAttachment(
        cipherId: String,
        fileName: String,
        filePath: String,
    ): VaultSnapshot = invoke(
        "upload_attachment",
        buildJsonObject {
            put("cipherId", cipherId)
            put("fileName", fileName)
            put("filePath", filePath)
        },
    ) { json.decodeFromJsonElement(it.jsonObject["snapshot"]!!) }

    suspend fun downloadAttachmentToPath(
        cipherId: String,
        attachmentId: String,
        savePath: String,
    ): Pair<String, Int> = invoke(
        "download_attachment",
        buildJsonObject {
            put("cipherId", cipherId)
            put("attachmentId", attachmentId)
            put("savePath", savePath)
        },
    ) {
        val o = it.jsonObject
        (o["fileName"]?.jsonPrimitive?.content ?: "attachment.bin") to
            (o["bytes"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0)
    }

    suspend fun deleteAttachment(
        cipherId: String,
        attachmentId: String,
    ): VaultSnapshot = invoke(
        "delete_attachment",
        buildJsonObject {
            put("cipherId", cipherId)
            put("attachmentId", attachmentId)
        },
    ) { json.decodeFromJsonElement(it) }

    suspend fun generateTotp(secret: String): TotpResult =
        invoke("generate_totp", buildJsonObject { put("secret", secret) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun argon2idVerifier(
        value: String,
        memoryKib: Int = 65536,
        iterations: Int = 3,
        parallelism: Int = 1,
        hashLen: Int = 32,
        saltLen: Int = 16,
    ): String =
        invoke(
            "argon2id_verifier",
            buildJsonObject {
                put("value", value)
                put("memoryKib", memoryKib)
                put("iterations", iterations)
                put("parallelism", parallelism)
                put("hashLen", hashLen)
                put("saltLen", saltLen)
            },
        ) {
            json.decodeFromJsonElement<String>(it)
        }

    suspend fun generateSecret(
        mode: String = "password",
        length: Int = 14,
        uppercase: Boolean = true,
        lowercase: Boolean = true,
        numbers: Boolean = true,
        symbols: Boolean = false,
        minNumbers: Int = 1,
        minSymbols: Int = 1,
        avoidAmbiguous: Boolean = false,
        wordCount: Int = 4,
        separator: String = "-",
        capitalize: Boolean = false,
        includeNumber: Boolean = false,
    ): Pair<String, String> =
        invoke(
            "generate_secret",
            buildJsonObject {
                put("mode", mode)
                put("length", length)
                put("uppercase", uppercase)
                put("lowercase", lowercase)
                put("numbers", numbers)
                put("symbols", symbols)
                put("minNumbers", minNumbers)
                put("minSymbols", minSymbols)
                put("avoidAmbiguous", avoidAmbiguous)
                put("wordCount", wordCount)
                put("separator", separator.ifEmpty { "-" })
                put("capitalize", capitalize)
                put("includeNumber", includeNumber)
            },
        ) {
            val o = it.jsonObject
            (o["secret"]?.jsonPrimitive?.content ?: "") to (o["label"]?.jsonPrimitive?.content ?: "")
        }

    suspend fun generateUsername(
        mode: String,
        capitalize: Boolean = false,
        includeNumber: Boolean = false,
        baseEmail: String? = null,
        catchallDomain: String? = null,
        website: String? = null,
        apiKey: String? = null,
        aliasDomain: String? = null,
    ): String =
        invoke(
            "generate_username",
            buildJsonObject {
                put("mode", mode)
                put("capitalize", capitalize)
                put("includeNumber", includeNumber)
                if (!baseEmail.isNullOrBlank()) put("baseEmail", baseEmail)
                if (!catchallDomain.isNullOrBlank()) put("catchallDomain", catchallDomain)
                if (!website.isNullOrBlank()) put("website", website)
                if (!apiKey.isNullOrBlank()) put("apiKey", apiKey)
                if (!aliasDomain.isNullOrBlank()) put("aliasDomain", aliasDomain)
            },
        ) {
            it.jsonObject["username"]?.jsonPrimitive?.content ?: ""
        }

    suspend fun generateSshKeypair(algorithm: String = "ed25519"): DecryptedSshKey =
        invoke("generate_ssh_keypair", buildJsonObject { put("algorithm", algorithm) }) {
            val o = it.jsonObject
            DecryptedSshKey(
                privateKey = o["privateKey"]?.jsonPrimitive?.content ?: "",
                publicKey = o["publicKey"]?.jsonPrimitive?.content ?: "",
                keyFingerprint = o["fingerprint"]?.jsonPrimitive?.content ?: "",
            )
        }

    suspend fun generateCryptoWallet(
        chain: String = "evm",
        wordCount: Int = 12,
        passphrase: String = "",
        mnemonic: String? = null,
    ): GeneratedCryptoWallet =
        invoke(
            "generate_crypto_wallet",
            buildJsonObject {
                put("chain", chain)
                put("wordCount", wordCount)
                put("passphrase", passphrase)
                if (!mnemonic.isNullOrBlank()) put("mnemonic", mnemonic)
            },
        ) { json.decodeFromJsonElement(it) }

    suspend fun watchtower(): WatchtowerReport =
        invoke("watchtower") { json.decodeFromJsonElement(it.jsonObject["report"]!!) }

    suspend fun checkHibp(): WatchtowerReport =
        invoke("check_hibp") { json.decodeFromJsonElement(it.jsonObject["report"]!!) }

    suspend fun refreshSends(): VaultSnapshot =
        invoke("refresh_sends") { json.decodeFromJsonElement(it) }

    suspend fun createTextSend(
        name: String,
        text: String,
        notes: String? = null,
        hidden: Boolean = false,
        hours: Int = 168,
        maxViews: Int? = null,
        password: String? = null,
        hideEmail: Boolean = false,
    ): VaultSnapshot = invoke(
        "create_text_send",
        buildJsonObject {
            put("name", name)
            put("text", text)
            if (!notes.isNullOrBlank()) put("notes", notes)
            put("hidden", hidden)
            put("deletionHours", hours)
            if (maxViews != null) put("maxAccessCount", maxViews)
            if (!password.isNullOrBlank()) put("password", password)
            put("hideEmail", hideEmail)
        },
    ) { json.decodeFromJsonElement(it.jsonObject["snapshot"]!!) }

    suspend fun createFileSend(
        name: String,
        fileName: String,
        filePath: String,
        notes: String? = null,
        hours: Int = 168,
        maxViews: Int? = null,
        password: String? = null,
        hideEmail: Boolean = false,
    ): VaultSnapshot = invoke(
        "create_file_send",
        buildJsonObject {
            put("name", name)
            put("fileName", fileName)
            put("filePath", filePath)
            if (!notes.isNullOrBlank()) put("notes", notes)
            put("deletionHours", hours)
            if (maxViews != null) put("maxAccessCount", maxViews)
            if (!password.isNullOrBlank()) put("password", password)
            put("hideEmail", hideEmail)
        },
    ) { json.decodeFromJsonElement(it.jsonObject["snapshot"]!!) }

    suspend fun deleteSend(id: String): VaultSnapshot =
        invoke("delete_send", buildJsonObject { put("id", id) }) {
            json.decodeFromJsonElement(it)
        }

    suspend fun matchForOrigin(
        webDomain: String?,
        androidPackage: String?,
    ): OriginMatchResponse = invoke(
        "match_for_origin",
        buildJsonObject {
            if (!webDomain.isNullOrBlank()) put("webDomain", webDomain)
            if (!androidPackage.isNullOrBlank()) put("androidPackage", androidPackage)
        },
    ) { json.decodeFromJsonElement(it) }

    suspend fun exportCxf(masterPassword: String): Pair<String, Int> =
        invoke("export_cxf", NativeBridgePayloads.exportCxfParams(masterPassword)) {
            val o = it.jsonObject
            (o["content"]?.jsonPrimitive?.content ?: "{}") to
                (o["count"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0)
        }

    suspend fun importCxf(content: String): Pair<Int, VaultSnapshot> =
        invoke("import_cxf", buildJsonObject { put("content", content) }) {
            val o = it.jsonObject
            (o["imported"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0) to
                json.decodeFromJsonElement<VaultSnapshot>(o["snapshot"]!!)
        }

    data class ExportVaultResult(
        val content: String,
        val count: Int,
        val isBase64: Boolean,
        val exportedCount: Int? = null,
        val skippedCount: Int = 0,
        val lossReport: CxfExportLossReport? = null,
        val warnings: List<String> = emptyList(),
    )

    suspend fun exportVault(
        format: String,
        password: String = "",
        masterPassword: String,
    ): ExportVaultResult =
        invoke(
            "export_vault",
            NativeBridgePayloads.exportVaultParams(format, password, masterPassword),
        ) {
            val o = it.jsonObject
            val exported = o["exportedCount"]?.jsonPrimitive?.content?.toIntOrNull()
            val skipped = o["skippedCount"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0
            val count = exported ?: (o["count"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0)
            val lossReport = o["lossReport"]?.let { elem ->
                runCatching { json.decodeFromJsonElement<CxfExportLossReport>(elem) }.getOrNull()
            }
            val warnings = o["warnings"]?.let { elem ->
                runCatching { json.decodeFromJsonElement<List<String>>(elem) }.getOrNull()
            }.orEmpty()
            ExportVaultResult(
                content = o["content"]?.jsonPrimitive?.content ?: "",
                count = count,
                isBase64 = o["isBase64"]?.jsonPrimitive?.content?.toBooleanStrictOrNull() ?: false,
                exportedCount = exported,
                skippedCount = skipped,
                lossReport = lossReport,
                warnings = warnings,
            )
        }

    data class ImportResult(
        val imported: Int,
        val failed: Int = 0,
        val unconfirmed: Int = 0,
        val snapshot: VaultSnapshot,
    )

    suspend fun importVault(
        content: String,
        password: String? = null,
        format: String? = null,
    ): ImportResult =
        invoke(
            "import_vault",
            buildJsonObject {
                put("content", content)
                if (!format.isNullOrBlank()) put("format", format)
                if (!password.isNullOrBlank()) put("password", password)
            },
        ) {
            val o = it.jsonObject
            ImportResult(
                imported = o["imported"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0,
                failed = o["failed"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0,
                unconfirmed = o["unconfirmed"]?.jsonPrimitive?.content?.toIntOrNull() ?: 0,
                snapshot = json.decodeFromJsonElement<VaultSnapshot>(o["snapshot"]!!),
            )
        }

    suspend fun loadPrefs(): MobilePrefs {
        return try {
            invoke("get_setting", buildJsonObject { put("key", "mobile_prefs") }) {
                val v = it.jsonObject["value"]
                if (v == null || v.toString() == "null") MobilePrefs()
                else json.decodeFromJsonElement(v)
            }
        } catch (_: Exception) {
            MobilePrefs()
        }
    }

    suspend fun savePrefs(prefs: MobilePrefs) {
        invoke(
            "set_setting",
            buildJsonObject {
                put("key", "mobile_prefs")
                put("value", json.encodeToJsonElement(MobilePrefs.serializer(), prefs))
            },
        ) { true }
        withContext(Dispatchers.IO) {
            runCatching { nativeSetAutoLockMinutes(prefs.autoLockMinutes) }
        }
    }

    suspend fun startRealtime() {
        runCatching { invoke("start_realtime") { true } }
    }

    suspend fun stopRealtime() {
        runCatching { invoke("stop_realtime") { true } }
    }

    suspend fun realtimeSeq(): Long =
        runCatching {
            invoke("realtime_seq") {
                it.jsonObject["seq"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L
            }
        }.getOrDefault(0L)

    suspend fun checkRevisionAndSync(): VaultSnapshot? =
        runCatching {
            invoke("check_revision_sync") {
                val obj = it.jsonObject
                val changed = obj["changed"]?.jsonPrimitive?.content?.toBooleanStrictOrNull() ?: false
                if (changed && obj["snapshot"] != null) {
                    json.decodeFromJsonElement<VaultSnapshot>(obj["snapshot"]!!)
                } else {
                    null
                }
            }
        }.getOrNull()
}
