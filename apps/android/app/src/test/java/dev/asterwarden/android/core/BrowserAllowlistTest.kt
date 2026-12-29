package dev.asterwarden.android.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BrowserAllowlistTest {

    @Test
    fun trustedBrowserSignatures_acceptsKnownBrowsersAndRejectsUntrusted() {
        val chromeDigest =
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
        val firefoxDigest =
            "50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11"
        val wrongDigest =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

        assertTrue(BrowserAllowlist.isTrustedBrowserSignatures("com.android.chrome", listOf(chromeDigest)))
        assertTrue(
            BrowserAllowlist.isTrustedBrowserSignatures(
                "com.android.chrome",
                listOf(chromeDigest.replace(":", "").lowercase()),
            ),
        )
        assertTrue(BrowserAllowlist.isTrustedBrowserSignatures("org.mozilla.firefox", listOf(firefoxDigest)))

        // Wrong signing cert for trusted package name must fail closed
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures("com.android.chrome", listOf(wrongDigest)))
        // Cross-package cert must fail closed
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures("com.android.chrome", listOf(firefoxDigest)))
        // Missing certs / null / unknown package must fail closed
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures("com.android.chrome", emptyList()))
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures("com.evil.browser", listOf(chromeDigest)))
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures(null, listOf(chromeDigest)))
        assertFalse(BrowserAllowlist.isTrustedBrowserSignatures("", listOf(chromeDigest)))
        // Multi-signer APK with one rogue cert must fail closed
        assertFalse(
            BrowserAllowlist.isTrustedBrowserSignatures(
                "com.android.chrome",
                listOf(chromeDigest, wrongDigest),
            ),
        )
    }

    @Test
    fun privilegedBrowserAllowlistJson_matchesAndroidXSchema() {
        val root = JSONObject(BrowserAllowlist.PRIVILEGED_BROWSER_ALLOWLIST_JSON)
        assertTrue(root.has("apps"))
        val apps = root.getJSONArray("apps")
        assertTrue(apps.length() >= BrowserAllowlist.TRUSTED_BROWSER_CERT_SHA256.size)

        val seenPackages = HashSet<String>()
        val sha256Pattern = Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")

        for (i in 0 until apps.length()) {
            val app = apps.getJSONObject(i)
            assertEquals("android", app.getString("type"))
            val info = app.getJSONObject("info")
            val pkg = info.getString("package_name")
            assertTrue(pkg.isNotBlank())
            seenPackages.add(pkg)

            val signatures = info.getJSONArray("signatures")
            assertTrue(signatures.length() > 0)
            for (j in 0 until signatures.length()) {
                val sig = signatures.getJSONObject(j)
                assertEquals("release", sig.getString("build"))
                val fp = sig.getString("cert_fingerprint_sha256")
                assertNotNull(fp)
                assertTrue("Invalid fingerprint format: $fp", sha256Pattern.matches(fp))
            }
        }

        assertTrue("com.android.chrome" in seenPackages)
        assertTrue("org.mozilla.firefox" in seenPackages)
        assertTrue("com.microsoft.emmx" in seenPackages)
        assertTrue("com.brave.browser" in seenPackages)
    }
}
