package dev.asterwarden.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PublicSuffixMatcherTest {

    @Test
    fun ipLiterals_areDetectedAndRejectedAsDomains() {
        assertTrue(PublicSuffixMatcher.isIpLiteral("127.0.0.1"))
        assertTrue(PublicSuffixMatcher.isIpLiteral("192.168.0.1"))
        assertTrue(PublicSuffixMatcher.isIpLiteral("999.999.999.999"))
        assertTrue(PublicSuffixMatcher.isIpLiteral("0.1"))
        assertTrue(PublicSuffixMatcher.isIpLiteral("::1"))
        assertTrue(PublicSuffixMatcher.isIpLiteral("[2001:db8::1]"))
        assertFalse(PublicSuffixMatcher.isIpLiteral("example.com"))
        assertFalse(PublicSuffixMatcher.isIpLiteral("foo.123"))
        assertFalse(PublicSuffixMatcher.isValidDnsHostname("foo.123"))
        assertFalse(PublicSuffixMatcher.isValidDnsHostname("999.999.999.999"))

        assertTrue(PublicSuffixMatcher.isPublicSuffix("127.0.0.1"))
        assertTrue(PublicSuffixMatcher.isPublicSuffix("999.999.999.999"))
        assertTrue(PublicSuffixMatcher.isPublicSuffix("::1"))
        assertTrue(PublicSuffixMatcher.isPublicSuffix("0.1"))
        assertTrue(PublicSuffixMatcher.isPublicSuffix("foo.123"))
        assertNull(PublicSuffixMatcher.registrableDomain("127.0.0.1"))
        assertNull(PublicSuffixMatcher.registrableDomain("999.999.999.999"))
        assertNull(PublicSuffixMatcher.registrableDomain("0.1"))
        assertNull(PublicSuffixMatcher.registrableDomain("foo.123"))
        assertEquals("999.999.999.999", PublicSuffixMatcher.extractBaseDomain("999.999.999.999"))
        assertEquals("0.1", PublicSuffixMatcher.extractBaseDomain("0.1"))
        assertEquals("example.com", PublicSuffixMatcher.registrableDomain("123.example.com"))
    }

    @Test
    fun icannAndPrivateMultiLabelSuffixes_areRecognized() {
        for (ps in listOf(
            "com",
            "co.uk",
            "sch.uk",
            "foo.sch.uk",
            "co.za",
            "com.au",
            "co.jp",
            "github.io",
            "herokuapp.com",
            "vercel.app",
            "pages.dev",
            "blogspot.co.uk",
            "blogspot.jp",
            "blogspot.de",
            "blogspot.fr",
            "blogspot.ca",
            "blogspot.com.au",
            "execute-api.amazonaws.com",
            "execute-api.us-east-1.amazonaws.com",
            "compute.amazonaws.com",
            "us-east-1.compute.amazonaws.com",
            "elb.amazonaws.com",
            "us-west-2.elb.amazonaws.com",
            "s3-website.amazonaws.com",
            "us-east-1.s3-website.amazonaws.com",
        )) {
            assertTrue("Expected public suffix: $ps", PublicSuffixMatcher.isPublicSuffix(ps))
            assertNull("Expected null registrable domain for: $ps", PublicSuffixMatcher.registrableDomain(ps))
        }

        assertFalse(PublicSuffixMatcher.isPublicSuffix("example.co.uk"))
        assertEquals("example.co.uk", PublicSuffixMatcher.registrableDomain("login.example.co.uk"))
        assertEquals("bar.foo.sch.uk", PublicSuffixMatcher.registrableDomain("portal.bar.foo.sch.uk"))
        assertEquals("myblog.blogspot.co.uk", PublicSuffixMatcher.registrableDomain("sub.myblog.blogspot.co.uk"))
        assertEquals(
            "tenant.execute-api.us-east-1.amazonaws.com",
            PublicSuffixMatcher.registrableDomain("v1.tenant.execute-api.us-east-1.amazonaws.com"),
        )
        assertEquals("alice.github.io", PublicSuffixMatcher.registrableDomain("docs.alice.github.io"))
        assertEquals("myapp.herokuapp.com", PublicSuffixMatcher.registrableDomain("api.myapp.herokuapp.com"))
    }

    @Test
    fun wildcardAndExceptionRules_workPerPslSpec() {
        // *.bd makes foo.bd a public suffix, and bar.foo.bd the registrable domain
        assertTrue(PublicSuffixMatcher.isPublicSuffix("foo.bd"))
        assertFalse(PublicSuffixMatcher.isPublicSuffix("bar.foo.bd"))
        assertEquals("bar.foo.bd", PublicSuffixMatcher.registrableDomain("sub.bar.foo.bd"))

        // *.yokohama.jp + !city.yokohama.jp
        assertTrue(PublicSuffixMatcher.isPublicSuffix("foo.yokohama.jp"))
        assertFalse(PublicSuffixMatcher.isPublicSuffix("city.yokohama.jp"))
        assertEquals("city.yokohama.jp", PublicSuffixMatcher.registrableDomain("portal.city.yokohama.jp"))
    }
}
