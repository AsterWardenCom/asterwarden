package dev.asterwarden.android.core

import android.content.pm.SigningInfo
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Locale
import java.util.UUID

/**
 * Zero-dependency Android JDK WebAuthn / FIDO2 Passkey cryptographic engine.
 *
 * Supports:
 * - ES256 (ECDSA over P-256 / secp256r1 with SHA-256) key generation & assertion signing.
 * - Bitwarden-compatible `DecryptedFido2Credential` PKCS#8 key encoding & UUID/Base64URL credential IDs.
 * - Deterministic CTAP2 canonical CBOR encoding for COSE_Key & AttestationObject (`fmt: "none"`).
 * - Android Credential Manager `clientDataHash` (privileged browsers) AND synthesized `clientDataJSON`
 *   with `android:apk-key-hash:...` origin (native Android apps).
 */
object PasskeyCrypto {

    private const val COSE_ALG_ES256 = -7
    private const val FLAG_UP = 0x01
    private const val FLAG_UV = 0x04
    private const val FLAG_BE = 0x08
    private const val FLAG_BS = 0x10
    private const val FLAG_AT = 0x40

    private val AAGUID_ZERO = ByteArray(16)

    data class CreatedPasskeyResult(
        val registrationResponseJson: String,
        val credential: DecryptedFido2Credential,
    )

    fun base64UrlNoPad(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Tolerant(input: String): ByteArray {
        val trimmed = input.trim().filterNot { it.isWhitespace() }
        if (trimmed.isEmpty()) return ByteArray(0)
        val normalized = trimmed
            .replace('-', '+')
            .replace('_', '/')
            .let { s ->
                val rem = s.length % 4
                if (rem == 0) s else s + "=".repeat(4 - rem)
            }
        return Base64.getDecoder().decode(normalized)
    }

    fun decodeCredentialIdBytes(credentialId: String): ByteArray {
        val trimmed = credentialId.trim()
        if (trimmed.length == 36 && trimmed.count { it == '-' } == 4) {
            runCatching {
                val uuid = UUID.fromString(trimmed)
                return ByteBuffer.allocate(16)
                    .putLong(uuid.mostSignificantBits)
                    .putLong(uuid.leastSignificantBits)
                    .array()
            }
        }
        return decodeBase64Tolerant(trimmed)
    }

    fun normalizedCredentialId(credentialId: String): String =
        base64UrlNoPad(decodeCredentialIdBytes(credentialId))

    fun extractRequestRpId(requestJson: String): String? = runCatching {
        val obj = JSONObject(requestJson)
        val direct = obj.optString("rpId", "").trim()
        if (direct.isNotEmpty()) return@runCatching direct
        val rpObj = obj.optJSONObject("rp")
        rpObj?.optString("id", "")?.trim()?.takeIf { it.isNotEmpty() }
    }.getOrNull()

    fun extractUserVerification(requestJson: String, isCreate: Boolean): String = runCatching {
        val obj = JSONObject(requestJson)
        val raw = if (isCreate) {
            obj.optJSONObject("authenticatorSelection")?.optString("userVerification", "")
        } else {
            obj.optString("userVerification", "")
        }?.trim()?.lowercase(Locale.ROOT)
        when (raw) {
            "required", "preferred", "discouraged" -> raw
            else -> "preferred"
        }
    }.getOrDefault("preferred")

    fun extractAllowCredentialIds(requestJson: String): Set<String> = runCatching {
        val obj = JSONObject(requestJson)
        val arr = obj.optJSONArray("allowCredentials") ?: return@runCatching emptySet()
        val ids = HashSet<String>(arr.length())
        for (i in 0 until arr.length()) {
            val id = arr.optJSONObject(i)?.optString("id", "")?.trim()
            if (!id.isNullOrEmpty()) {
                ids.add(normalizedCredentialId(id))
            }
        }
        ids
    }.getOrDefault(emptySet())

    fun extractExcludeCredentialIds(requestJson: String): Set<String> = runCatching {
        val obj = JSONObject(requestJson)
        val arr = obj.optJSONArray("excludeCredentials") ?: return@runCatching emptySet()
        val ids = HashSet<String>(arr.length())
        for (i in 0 until arr.length()) {
            val entry = arr.optJSONObject(i) ?: continue
            val type = entry.optString("type", "public-key").trim()
            if (type.isNotEmpty() && type != "public-key") continue
            val id = entry.optString("id", "").trim()
            if (id.isNotEmpty()) {
                ids.add(normalizedCredentialId(id))
            }
        }
        ids
    }.getOrDefault(emptySet())

    fun hasExcludedCredentialMatch(
        requestJson: String,
        rpId: String,
        items: List<VaultItem>,
    ): Boolean {
        val excludedIds = extractExcludeCredentialIds(requestJson)
        if (excludedIds.isEmpty() || rpId.isBlank()) return false
        return items.any { item ->
            item.deletedDate.isNullOrBlank() &&
                item.login?.fido2Credentials.orEmpty().any { cred ->
                    cred.rpId.equals(rpId, ignoreCase = true) &&
                        cred.credentialId.isNotBlank() &&
                        normalizedCredentialId(cred.credentialId) in excludedIds
                }
        }
    }

    fun isValidRpIdForHost(rpId: String, host: String): Boolean {
        val rp = PublicSuffixMatcher.normalizeHost(rpId)
        val h = PublicSuffixMatcher.normalizeHost(host)
        if (!PublicSuffixMatcher.isValidDnsHostname(rp) || !PublicSuffixMatcher.isValidDnsHostname(h)) {
            return false
        }
        if (PublicSuffixMatcher.isIpLiteral(rp) || PublicSuffixMatcher.isIpLiteral(h)) {
            return false
        }
        if (PublicSuffixMatcher.isPublicSuffix(rp) || PublicSuffixMatcher.isPublicSuffix(h)) {
            return false
        }
        return h == rp || h.endsWith(".$rp")
    }

    fun extractHttpsOriginHost(origin: String?): String? {
        val raw = origin?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val uri = runCatching { URI(raw) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (!uri.userInfo.isNullOrEmpty()) return null
        if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return null
        val path = uri.rawPath.orEmpty()
        if (path.isNotEmpty() && path != "/") return null
        val host = uri.host?.let(PublicSuffixMatcher::normalizeHost)?.takeIf { it.isNotEmpty() } ?: return null
        if (!PublicSuffixMatcher.isValidDnsHostname(host) || PublicSuffixMatcher.isIpLiteral(host)) return null
        return host
    }

    fun computeApkKeyHashOriginFromCertBytes(certBytes: ByteArray): String {
        val digest = sha256(certBytes)
        return "android:apk-key-hash:${base64UrlNoPad(digest)}"
    }

    fun computeApkKeyHashOrigin(signingInfo: SigningInfo?): String? {
        if (signingInfo == null) return null
        val certs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            val current = signingInfo.apkContentsSigners
            if (!current.isNullOrEmpty()) current else signingInfo.signingCertificateHistory
        }
        val certBytes = certs?.firstOrNull()?.toByteArray() ?: return null
        return computeApkKeyHashOriginFromCertBytes(certBytes)
    }

    fun resolveCallingOrigin(
        packageName: String?,
        signingInfo: SigningInfo?,
        requestJson: String,
        clientDataHash: ByteArray?,
        privilegedOrigin: String? = null,
    ): String? {
        val apkOrigin = computeApkKeyHashOrigin(signingInfo)
        return resolveCallingOriginWithApkOrigin(
            packageName = packageName,
            apkKeyHashOrigin = apkOrigin,
            requestJson = requestJson,
            clientDataHash = clientDataHash,
            privilegedOrigin = privilegedOrigin,
        )
    }

    internal fun resolveCallingOriginWithApkOrigin(
        packageName: String?,
        apkKeyHashOrigin: String?,
        requestJson: String,
        clientDataHash: ByteArray?,
        privilegedOrigin: String? = null,
    ): String? {
        val rpId = extractRequestRpId(requestJson)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (!isValidRpIdForHost(rpId, rpId)) return null
        if (clientDataHash != null) {
            val verifiedOrigin = privilegedOrigin?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            val originHost = extractHttpsOriginHost(verifiedOrigin) ?: return null
            if (!isValidRpIdForHost(rpId, originHost)) return null
            return verifiedOrigin
        }
        if (packageName.isNullOrBlank()) return null
        return apkKeyHashOrigin?.takeIf { it.startsWith("android:apk-key-hash:") }
    }

    /**
     * Creates a new ES256 (EC P-256) WebAuthn Passkey credential.
     */
    fun createPasskeyCredential(
        requestJson: String,
        callingOriginOrPkg: String,
        clientDataHash: ByteArray?,
        callingPackageName: String? = null,
        userVerified: Boolean = true,
    ): CreatedPasskeyResult {
        val req = JSONObject(requestJson)
        val rpObj = req.optJSONObject("rp") ?: JSONObject()
        val userObj = req.optJSONObject("user") ?: JSONObject()

        val rpId = rpObj.optString("id", "").trim()
            .ifEmpty { extractHttpsOriginHost(callingOriginOrPkg).orEmpty() }
        val rpName = rpObj.optString("name", "").trim().ifEmpty { rpId }
        val userIdRaw = userObj.optString("id", "").trim()
        val userName = userObj.optString("name", "").trim()
        val userDisplayName = userObj.optString("displayName", "").trim().ifEmpty { userName }
        val challenge = req.optString("challenge", "").trim()
        require(rpId.isNotBlank() && isValidRpIdForHost(rpId, rpId)) { "Invalid or missing relying party ID (rp.id)" }
        require(challenge.isNotBlank()) { "Missing WebAuthn challenge" }

        // Ensure ES256 (-7) is allowed when pubKeyCredParams is specified
        val credParams = req.optJSONArray("pubKeyCredParams")
        if (credParams != null && credParams.length() > 0) {
            var supportsEs256 = false
            for (i in 0 until credParams.length()) {
                val p = credParams.optJSONObject(i) ?: continue
                if (p.optInt("alg", 0) == COSE_ALG_ES256) {
                    supportsEs256 = true
                    break
                }
            }
            require(supportsEs256) { "Relying party does not accept ES256 (-7) passkeys" }
        }

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val keyPair = kpg.generateKeyPair()

        val ecPub = keyPair.public as ECPublicKey
        val xBytes = toFixedUnsignedBytes(ecPub.w.affineX, 32)
        val yBytes = toFixedUnsignedBytes(ecPub.w.affineY, 32)
        val cosePublicKey = encodeCoseEc2P256PublicKey(xBytes, yBytes)

        val credUuid = UUID.randomUUID()
        val rawIdBytes = ByteBuffer.allocate(16)
            .putLong(credUuid.mostSignificantBits)
            .putLong(credUuid.leastSignificantBits)
            .array()
        val credIdB64Url = base64UrlNoPad(rawIdBytes)

        val rpIdHash = sha256(rpId.toByteArray(Charsets.UTF_8))
        val flags = (FLAG_UP or (if (userVerified) FLAG_UV else 0) or FLAG_BE or FLAG_BS or FLAG_AT).toByte()
        val authData = ByteArrayOutputStream().apply {
            write(rpIdHash)
            write(flags.toInt())
            // signCount = 0 (4 bytes big-endian)
            write(byteArrayOf(0, 0, 0, 0))
            // Attested credential data
            write(AAGUID_ZERO)
            write((rawIdBytes.size ushr 8) and 0xFF)
            write(rawIdBytes.size and 0xFF)
            write(rawIdBytes)
            write(cosePublicKey)
        }.toByteArray()

        val attestationObject = encodeNoneAttestationObject(authData)

        val clientDataJsonStr = buildClientDataJson(
            type = "webauthn.create",
            challenge = challenge,
            origin = callingOriginOrPkg,
            androidPackageName = if (clientDataHash == null) callingPackageName else null,
        )
        val clientDataB64Url = base64UrlNoPad(clientDataJsonStr.toByteArray(Charsets.UTF_8))

        val spkiPublicKeyB64Url = base64UrlNoPad(keyPair.public.encoded)
        val pkcs8PrivateKeyB64Url = base64UrlNoPad(keyPair.private.encoded)

        val registrationResponse = JSONObject().apply {
            put("id", credIdB64Url)
            put("rawId", credIdB64Url)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put(
                "clientExtensionResults",
                JSONObject().apply {
                    put("credProps", JSONObject().apply { put("rk", true) })
                },
            )
            put(
                "response",
                JSONObject().apply {
                    put("clientDataJSON", clientDataB64Url)
                    put("attestationObject", base64UrlNoPad(attestationObject))
                    put("transports", JSONArray().apply {
                        put("internal")
                        put("hybrid")
                    })
                    put("authenticatorData", base64UrlNoPad(authData))
                    put("publicKey", spkiPublicKeyB64Url)
                    put("publicKeyAlgorithm", COSE_ALG_ES256)
                },
            )
        }

        val normalizedUserHandle = if (userIdRaw.isNotEmpty()) {
            runCatching { base64UrlNoPad(decodeBase64Tolerant(userIdRaw)) }.getOrDefault(userIdRaw)
        } else {
            ""
        }

        val bitwardenCredential = DecryptedFido2Credential(
            credentialId = credUuid.toString(),
            keyType = "public-key",
            keyAlgorithm = "ECDSA",
            keyCurve = "P-256",
            keyValue = pkcs8PrivateKeyB64Url,
            rpId = rpId,
            userHandle = normalizedUserHandle,
            userName = userName,
            counter = "0",
            rpName = rpName,
            userDisplayName = userDisplayName,
            discoverable = "true",
            creationDate = Instant.now().toString(),
        )

        return CreatedPasskeyResult(
            registrationResponseJson = registrationResponse.toString(),
            credential = bitwardenCredential,
        )
    }

    /**
     * Signs a WebAuthn `PublicKeyCredentialRequestOptions` assertion using a stored Bitwarden FIDO2 credential.
     */
    fun signPasskeyAssertion(
        requestJson: String,
        credential: DecryptedFido2Credential,
        callingOriginOrPkg: String,
        clientDataHash: ByteArray?,
        callingPackageName: String? = null,
        userVerified: Boolean = true,
    ): String {
        val req = JSONObject(requestJson)
        val rpId = req.optString("rpId", "").trim()
        val challenge = req.optString("challenge", "").trim()
        require(rpId.isNotBlank() && isValidRpIdForHost(rpId, rpId)) { "Invalid or missing relying party ID (rpId)" }
        require(credential.rpId.equals(rpId, ignoreCase = true)) { "Credential RP ID mismatch" }
        require(challenge.isNotBlank()) { "Missing WebAuthn challenge" }
        require(credential.keyValue.isNotBlank()) { "Passkey private key is missing" }

        val pkcs8Bytes = decodeBase64Tolerant(credential.keyValue)
        val keyFactory = KeyFactory.getInstance("EC")
        val privateKey = keyFactory.generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))

        val rpIdHash = sha256(rpId.toByteArray(Charsets.UTF_8))
        val flags = (FLAG_UP or (if (userVerified) FLAG_UV else 0) or FLAG_BE or FLAG_BS).toByte()
        val counterInt = credential.counter.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val authData = ByteArrayOutputStream().apply {
            write(rpIdHash)
            write(flags.toInt())
            write(
                ByteBuffer.allocate(4)
                    .putInt(counterInt)
                    .array(),
            )
        }.toByteArray()

        val clientDataJsonStr = buildClientDataJson(
            type = "webauthn.get",
            challenge = challenge,
            origin = callingOriginOrPkg,
            androidPackageName = if (clientDataHash == null) callingPackageName else null,
        )
        val clientDataBytes = clientDataJsonStr.toByteArray(Charsets.UTF_8)
        val effectiveHash = clientDataHash ?: sha256(clientDataBytes)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(authData)
        sig.update(effectiveHash)
        val derSignature = sig.sign()

        val rawIdBytes = decodeCredentialIdBytes(credential.credentialId)
        val credIdB64Url = base64UrlNoPad(rawIdBytes)

        val userHandleB64Url = if (credential.userHandle.isNotBlank()) {
            runCatching { base64UrlNoPad(decodeBase64Tolerant(credential.userHandle)) }
                .getOrDefault(credential.userHandle)
        } else {
            ""
        }

        val assertionResponse = JSONObject().apply {
            put("id", credIdB64Url)
            put("rawId", credIdB64Url)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put("clientExtensionResults", JSONObject())
            put(
                "response",
                JSONObject().apply {
                    put("clientDataJSON", base64UrlNoPad(clientDataBytes))
                    put("authenticatorData", base64UrlNoPad(authData))
                    put("signature", base64UrlNoPad(derSignature))
                    if (userHandleB64Url.isNotEmpty()) {
                        put("userHandle", userHandleB64Url)
                    }
                },
            )
        }

        return assertionResponse.toString()
    }

    private fun buildClientDataJson(
        type: String,
        challenge: String,
        origin: String,
        androidPackageName: String?,
    ): String {
        return JSONObject().apply {
            put("type", type)
            put("challenge", challenge)
            put("origin", origin)
            put("crossOrigin", false)
            if (!androidPackageName.isNullOrBlank()) {
                put("androidPackageName", androidPackageName)
            }
        }.toString()
    }

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun toFixedUnsignedBytes(value: BigInteger, length: Int): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(length)
        return when {
            raw.size == length -> raw
            raw.size > length -> {
                // Strip leading sign byte(s)
                System.arraycopy(raw, raw.size - length, out, 0, length)
                out
            }
            else -> {
                System.arraycopy(raw, 0, out, length - raw.size, raw.size)
                out
            }
        }
    }

    // --- Minimal Deterministic CBOR Encoder (CTAP2 Canonical Order) ---

    private fun encodeCoseEc2P256PublicKey(x: ByteArray, y: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        // Map of 5 entries: { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
        // CTAP2 canonical key order: 0x01, 0x03, 0x20, 0x21, 0x22
        writeCborHead(out, 5, 5)
        writeCborInt(out, 1); writeCborInt(out, 2)       // kty: EC2
        writeCborInt(out, 3); writeCborInt(out, -7)      // alg: ES256
        writeCborInt(out, -1); writeCborInt(out, 1)      // crv: P-256
        writeCborInt(out, -2); writeCborBytes(out, x)    // x coordinate
        writeCborInt(out, -3); writeCborBytes(out, y)    // y coordinate
        return out.toByteArray()
    }

    private fun encodeNoneAttestationObject(authData: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        // Map of 3 entries in canonical CBOR key length order: "fmt" (3), "attStmt" (7), "authData" (8)
        writeCborHead(out, 5, 3)
        writeCborText(out, "fmt")
        writeCborText(out, "none")
        writeCborText(out, "attStmt")
        writeCborHead(out, 5, 0) // empty map {}
        writeCborText(out, "authData")
        writeCborBytes(out, authData)
        return out.toByteArray()
    }

    private fun writeCborInt(out: ByteArrayOutputStream, value: Int) {
        if (value >= 0) {
            writeCborHead(out, 0, value.toLong())
        } else {
            writeCborHead(out, 1, (-1L - value.toLong()))
        }
    }

    private fun writeCborBytes(out: ByteArrayOutputStream, bytes: ByteArray) {
        writeCborHead(out, 2, bytes.size.toLong())
        out.write(bytes)
    }

    private fun writeCborText(out: ByteArrayOutputStream, text: String) {
        val utf8 = text.toByteArray(Charsets.UTF_8)
        writeCborHead(out, 3, utf8.size.toLong())
        out.write(utf8)
    }

    private fun writeCborHead(out: ByteArrayOutputStream, majorType: Int, value: Long) {
        val mt = (majorType and 0x07) shl 5
        when {
            value < 24 -> out.write(mt or value.toInt())
            value <= 0xFF -> {
                out.write(mt or 24)
                out.write(value.toInt() and 0xFF)
            }
            value <= 0xFFFF -> {
                out.write(mt or 25)
                out.write(((value ushr 8) and 0xFF).toInt())
                out.write((value and 0xFF).toInt())
            }
            value <= 0xFFFF_FFFFL -> {
                out.write(mt or 26)
                out.write(((value ushr 24) and 0xFF).toInt())
                out.write(((value ushr 16) and 0xFF).toInt())
                out.write(((value ushr 8) and 0xFF).toInt())
                out.write((value and 0xFF).toInt())
            }
            else -> {
                out.write(mt or 27)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((value ushr shift) and 0xFF).toInt())
                }
            }
        }
    }
}
