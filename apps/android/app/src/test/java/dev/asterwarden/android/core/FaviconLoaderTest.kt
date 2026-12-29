package dev.asterwarden.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class FaviconLoaderTest {

    @Test
    fun mobilePrefs_defaultsShowFaviconsToFalse() {
        assertFalse(MobilePrefs().showFavicons)
    }

    @Test
    fun extractDomain_filtersRfc1918LoopbackInternalAndOnionHosts() {
        val blocked = listOf(
            "https://localhost/login",
            "http://127.0.0.1:8080",
            "https://10.0.0.1/admin",
            "https://172.16.5.4/panel",
            "https://192.168.1.1/router",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/vpn",
            "https://[::1]/local",
            "https://nas.local",
            "https://portal.internal",
            "https://router.lan",
            "https://sso.corp",
            "https://gateway.home",
            "https://printer.arpa",
            "https://hiddenservice123.onion",
            "https://intranet",
            "androidapp://com.example.app",
        )
        for (uri in blocked) {
            assertNull("Expected null domain for $uri", FaviconCache.extractDomain(listOf(uri)))
        }

        assertEquals(
            "github.com",
            FaviconCache.extractDomain(listOf("https://10.0.0.1", "https://github.com/login")),
        )
    }

    @Test
    fun resolveIconsBaseAndUrlFilter_requireHttpsExceptLoopback() {
        assertEquals("https://icons.bitwarden.net", FaviconCache.resolveIconsBase(ServerConfig("us", null)))
        assertEquals("https://icons.bitwarden.eu", FaviconCache.resolveIconsBase(ServerConfig("eu", null)))
        assertEquals(
            "https://vault.example.com/icons",
            FaviconCache.resolveIconsBase(ServerConfig("custom", "https://vault.example.com")),
        )
        // Cleartext non-loopback custom server must be blocked
        assertEquals("", FaviconCache.resolveIconsBase(ServerConfig("custom", "http://vault.example.com")))
        // RFC1918 custom server must be blocked
        assertEquals("", FaviconCache.resolveIconsBase(ServerConfig("custom", "https://192.168.1.20")))
        // Explicit loopback custom server is allowed
        assertEquals(
            "http://127.0.0.1:8080/icons",
            FaviconCache.resolveIconsBase(ServerConfig("custom", "http://127.0.0.1:8080")),
        )
        // Non-IP domains starting with "127." MUST NOT bypass loopback check
        assertEquals("", FaviconCache.resolveIconsBase(ServerConfig("custom", "http://127.attacker.com")))

        assertTrue(FaviconCache.isAllowedFaviconRequestUrl("https://icons.bitwarden.net/github.com/icon.png"))
        assertTrue(FaviconCache.isAllowedFaviconRequestUrl("http://127.0.0.1:8080/icons/github.com/icon.png"))
        assertTrue(FaviconCache.isAllowedFaviconRequestUrl("http://localhost:8080/icons/github.com/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("http://127.attacker.com/github.com/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("http://icons.bitwarden.net/github.com/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://10.0.0.1/icons/github.com/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://vault.internal/icons/github.com/icon.png"))
        // Target /<domain>/icon.png path segment must also be public (reject RFC1918/internal/onion targets)
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://icons.bitwarden.net/10.0.0.1/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://icons.bitwarden.net/icons/192.168.1.1/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://icons.bitwarden.net/nas.local/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("https://icons.bitwarden.net/hidden.onion/icon.png"))
        assertFalse(FaviconCache.isAllowedFaviconRequestUrl("http://127.0.0.1:8080/icons/10.0.0.1/icon.png"))
    }

    @Test
    fun readBoundedBytes_abortsWhenStreamExceedsMaxBytes() {
        val exact = ByteArray(FaviconCache.MAX_FAVICON_BYTES) { 0x2A }
        val exactResult = FaviconCache.readBoundedBytes(ByteArrayInputStream(exact))
        assertArrayEquals(exact, exactResult)

        val oversized = ByteArray(FaviconCache.MAX_FAVICON_BYTES + 1) { 0x2A }
        assertNull(FaviconCache.readBoundedBytes(ByteArrayInputStream(oversized)))
    }
}
