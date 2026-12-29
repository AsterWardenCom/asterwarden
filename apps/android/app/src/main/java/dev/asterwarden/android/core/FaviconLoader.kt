package dev.asterwarden.android.core

import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.asterwarden.android.ui.AsterAmber
import dev.asterwarden.android.ui.AsterBlue
import dev.asterwarden.android.ui.AsterEmerald
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Collections
import java.util.Locale

object FaviconCache {
    internal const val MAX_FAVICON_BYTES = 512 * 1024 // 512 KiB
    private val INTERNAL_SUFFIXES = setOf(
        ".local",
        ".internal",
        ".lan",
        ".corp",
        ".home",
        ".arpa",
        ".onion",
        ".intranet",
        ".localhost",
        ".localdomain",
    )

    private val cache = LruCache<String, ImageBitmap>(160)
    private val failed = Collections.synchronizedSet(HashSet<String>())

    fun clear() {
        cache.evictAll()
        failed.clear()
    }

    internal fun isLoopbackHost(host: String?): Boolean {
        val clean = host?.trim()?.trim('[', ']')?.trimEnd('.')?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotEmpty() } ?: return false
        if (clean == "localhost" || clean == "::1" || clean == "0:0:0:0:0:0:0:1") return true
        val parts = clean.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { part ->
            if (part.isEmpty() || !part.all { it in '0'..'9' }) return false
            val v = part.toIntOrNull() ?: return false
            if (v !in 0..255) return false
            v
        }
        return octets[0] == 127
    }

    internal fun isPublicFaviconDomain(host: String?): Boolean =
        !isBlockedPrivateOrInternalHost(host)

    internal fun isBlockedPrivateOrInternalHost(host: String?): Boolean {
        val h = host?.trim()?.trim('[', ']')?.trimEnd('.')?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotEmpty() } ?: return true
        if (h == "localhost" || h.any { it.isWhitespace() || it.code < 0x20 }) return true
        if (':' in h) return true // IPv6 literal
        if (INTERNAL_SUFFIXES.any { h == it.removePrefix(".") || h.endsWith(it) }) return true

        val ipv4Parts = h.split('.')
        if (ipv4Parts.size == 4 && ipv4Parts.all { part -> part.isNotEmpty() && part.all { it.isDigit() } }) {
            val octets = ipv4Parts.mapNotNull { it.toIntOrNull() }
            if (octets.size != 4 || octets.any { it !in 0..255 }) return true
            val (a, b, _, _) = octets
            if (a == 0 || a == 10 || a == 127) return true
            if (a == 169 && b == 254) return true
            if (a == 172 && b in 16..31) return true
            if (a == 192 && b == 168) return true
            if (a == 100 && b in 64..127) return true
            return true // Block all raw IPv4 addresses for favicon lookups
        }

        if ('.' !in h) return true
        if (!PublicSuffixMatcher.isValidDnsHostname(h)) return true
        if (PublicSuffixMatcher.isIpLiteral(h)) return true
        return false
    }

    internal fun isAllowedFaviconRequestUrl(url: String): Boolean {
        val uri = runCatching { URI(url.trim()) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return false
        if (!uri.userInfo.isNullOrEmpty()) return false
        val rawHost = uri.host?.trim()?.trim('[', ']')?.trimEnd('.')?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotEmpty() } ?: return false
        val baseAllowed = when (scheme) {
            "https" -> isLoopbackHost(rawHost) || isPublicFaviconDomain(rawHost)
            "http" -> isLoopbackHost(rawHost)
            else -> false
        }
        if (!baseAllowed) return false

        val rawPath = uri.rawPath.orEmpty()
        if ('%' in rawPath || ".." in rawPath) return false
        val segments = (uri.path ?: "").trim('/').split('/').filter { it.isNotEmpty() }
        if (segments.size >= 2 && segments.last().equals("icon.png", ignoreCase = true)) {
            val targetDomain = segments[segments.size - 2]
            if (!isPublicFaviconDomain(targetDomain)) return false
        }
        return true
    }

    internal fun readBoundedBytes(stream: InputStream, maxBytes: Int = MAX_FAVICON_BYTES): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                return null
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    fun resolveIconsBase(server: ServerConfig?): String = when (server?.preset) {
        "eu" -> "https://icons.bitwarden.eu"
        "custom" -> {
            val raw = (server.baseUrl ?: "").trim().trimEnd('/')
            if (raw.isBlank()) {
                "https://icons.bitwarden.net"
            } else {
                val norm = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) raw else "https://$raw"
                val uri = runCatching { URI(norm) }.getOrNull()
                val host = uri?.host
                val scheme = uri?.scheme?.lowercase(Locale.ROOT)
                val allowed = uri?.userInfo.isNullOrEmpty() && when (scheme) {
                    "https" -> host != null && (isLoopbackHost(host) || isPublicFaviconDomain(host))
                    "http" -> isLoopbackHost(host)
                    else -> false
                }
                if (allowed) "$norm/icons" else ""
            }
        }
        else -> "https://icons.bitwarden.net"
    }

    fun extractDomain(uris: List<String>?): String? {
        if (uris.isNullOrEmpty()) return null
        for (raw in uris) {
            val s = raw.trim()
            if (
                s.isEmpty() ||
                s.startsWith("androidapp://", ignoreCase = true) ||
                s.startsWith("iosapp://", ignoreCase = true)
            ) {
                continue
            }
            val normalized = if (s.contains("://")) s else "https://$s"
            val host = runCatching { URI(normalized).host }.getOrNull()
                ?.lowercase(Locale.ROOT)
                ?.trim('.')
                ?: continue
            if (isBlockedPrivateOrInternalHost(host)) continue
            return host
        }
        return null
    }

    fun getCached(url: String): ImageBitmap? = cache.get(url)

    suspend fun load(url: String): ImageBitmap? {
        if (!isAllowedFaviconRequestUrl(url)) return null
        cache.get(url)?.let { return it }
        if (failed.contains(url)) return null
        return withContext(Dispatchers.IO) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 4000
                    readTimeout = 4000
                    instanceFollowRedirects = false
                    useCaches = false
                    setRequestProperty("User-Agent", "AsterWarden/${dev.asterwarden.android.BuildConfig.VERSION_NAME} (Android)")
                }
                if (conn.responseCode in 200..299) {
                    val contentLength = conn.contentLengthLong
                    if (contentLength > MAX_FAVICON_BYTES.toLong()) {
                        failed.add(url)
                        return@withContext null
                    }
                    val bytes = conn.inputStream.use { readBoundedBytes(it, MAX_FAVICON_BYTES) }
                    if (bytes != null && bytes.size in 32..MAX_FAVICON_BYTES) {
                        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                        if (bmp != null && bmp.width >= 8 && bmp.height >= 8) {
                            val img = bmp.asImageBitmap()
                            cache.put(url, img)
                            return@withContext img
                        }
                    }
                }
                failed.add(url)
                null
            } catch (_: Exception) {
                failed.add(url)
                null
            } finally {
                conn?.disconnect()
            }
        }
    }
}

@Composable
fun VaultItemIcon(
    item: VaultItem,
    iconBaseUrl: String,
    showFavicons: Boolean,
    size: Dp = 34.dp,
    templates: List<VaultTemplateBlueprint> = VaultTemplates.builtins,
) {
    val templateSpec = remember(item.id, item.fields, templates) {
        val tid = VaultTemplates.resolveTemplateId(item)
        if (tid != null) templates.firstOrNull { it.id == tid } else null
    }
    val icon = templateSpec?.iconVector() ?: when (item.cipherType) {
        "Login" -> Icons.Default.Key
        "Card" -> Icons.Default.CreditCard
        "Identity" -> Icons.Default.Person
        "SshKey" -> Icons.Default.Terminal
        else -> Icons.Default.Description
    }
    val tint = templateSpec?.accentColor() ?: when (item.cipherType) {
        "Login" -> AsterBlue
        "Card" -> AsterEmerald
        "Identity" -> Color(0xFF0284C7)
        "SshKey" -> AsterAmber
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    val domain = remember(item.id, item.login?.uris, showFavicons) {
        if (showFavicons && item.cipherType == "Login") FaviconCache.extractDomain(item.login?.uris) else null
    }
    val faviconUrl = remember(domain, iconBaseUrl) {
        if (domain != null && iconBaseUrl.isNotBlank()) "${iconBaseUrl.trimEnd('/')}/$domain/icon.png" else null
    }
    var bitmap by remember(faviconUrl) {
        mutableStateOf(faviconUrl?.let { FaviconCache.getCached(it) })
    }

    LaunchedEffect(faviconUrl) {
        if (faviconUrl != null && bitmap == null) {
            bitmap = FaviconCache.load(faviconUrl)
        }
    }

    val corner = (size.value * 0.26f).dp
    if (bitmap != null) {
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(corner))
                .background(Color.White.copy(alpha = 0.92f))
                .padding(4.dp),
            contentAlignment = Alignment.Center,
        ) {
            Image(
                bitmap = bitmap!!,
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier.fillMaxSize(),
            )
        }
    } else {
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(corner))
                .background(tint.copy(alpha = 0.11f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(size * 0.5f))
        }
    }
}
