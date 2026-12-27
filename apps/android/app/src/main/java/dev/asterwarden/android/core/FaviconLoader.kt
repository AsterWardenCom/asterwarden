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
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.Collections

object FaviconCache {
    private val cache = LruCache<String, ImageBitmap>(160)
    private val failed = Collections.synchronizedSet(HashSet<String>())

    fun resolveIconsBase(server: ServerConfig?): String = when (server?.preset) {
        "eu" -> "https://icons.bitwarden.eu"
        "custom" -> {
            val raw = (server.baseUrl ?: "").trim().trimEnd('/')
            if (raw.isBlank()) "https://icons.bitwarden.net"
            else {
                val norm = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) raw else "https://$raw"
                "$norm/icons"
            }
        }
        else -> "https://icons.bitwarden.net"
    }

    fun extractDomain(uris: List<String>?): String? {
        if (uris.isNullOrEmpty()) return null
        for (raw in uris) {
            val s = raw.trim()
            if (s.isEmpty() || s.startsWith("androidapp://", ignoreCase = true) || s.startsWith("iosapp://", ignoreCase = true)) {
                continue
            }
            val normalized = if (s.contains("://")) s else "https://$s"
            val host = runCatching { URI(normalized).host }.getOrNull()?.lowercase()?.trim('.') ?: continue
            if (host.isEmpty() || !host.contains('.') || host == "localhost") continue
            // Skip raw IPv4 addresses
            if (host.all { it.isDigit() || it == '.' }) continue
            return host
        }
        return null
    }

    fun getCached(url: String): ImageBitmap? = cache.get(url)

    suspend fun load(url: String): ImageBitmap? {
        cache.get(url)?.let { return it }
        if (failed.contains(url)) return null
        return withContext(Dispatchers.IO) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 4000
                    readTimeout = 4000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "AsterWarden/${dev.asterwarden.android.BuildConfig.VERSION_NAME} (Android)")
                }
                if (conn.responseCode in 200..299) {
                    val bytes = conn.inputStream.use { it.readBytes() }
                    if (bytes.size in 32..512_000) {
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
        domain?.let { "${iconBaseUrl.trimEnd('/')}/$it/icon.png" }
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
