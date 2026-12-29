package dev.asterwarden.android.core

import java.util.Locale

/**
 * Offline deterministic Public Suffix List (PSL) & IP literal matcher for WebAuthn RP ID
 * and origin domain validation (AW-138-H13 / AW-138-C03).
 *
 * Covers:
 * - Strict IPv4/IPv6 literal detection (distinguishing `127.0.0.1` from non-IP `0.1`).
 * - Exact ICANN multi-label ccTLDs & gTLDs (`co.uk`, `com.au`, `co.za`, `co.jp`, `com.cn`, etc.).
 * - Wildcard rules (`*.bd`, `*.np`, `*.yokohama.jp`, etc.) and exception rules (`!city.yokohama.jp`, `!www.ck`, etc.).
 * - Multi-tenant private hosting suffixes (`github.io`, `herokuapp.com`, `vercel.app`, `pages.dev`, etc.).
 */
object PublicSuffixMatcher {

    private val EXACT_PUBLIC_SUFFIXES: Set<String> = hashSetOf(
        // UK
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "plc.uk", "ltd.uk", "sch.uk",
        // AU
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
        // NZ
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz", "gen.nz", "iwi.nz", "kiwi.nz", "maori.nz", "mil.nz", "school.nz",
        // JP
        "co.jp", "or.jp", "ne.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp",
        "yokohama.jp", "kawasaki.jp", "kitakyushu.jp", "kobe.jp", "nagoya.jp", "sapporo.jp", "sendai.jp",
        // CN / HK / TW
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk", "idv.hk",
        "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw", "club.tw", "ebiz.tw", "game.tw",
        // KR / IN / ZA
        "co.kr", "or.kr", "ne.kr", "re.kr", "pe.kr", "go.kr", "ac.kr", "hs.kr", "ms.kr", "es.kr", "sc.kr", "kg.kr",
        "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in", "res.in",
        "co.za", "org.za", "net.za", "gov.za", "ac.za", "edu.za", "web.za",
        // Americas
        "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "dev.br",
        "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
        "com.ar", "org.ar", "gov.ar", "net.ar", "edu.ar",
        "co.cr", "or.cr", "ac.cr", "fi.cr", "go.cr", "ed.cr",
        "com.co", "org.co", "net.co", "edu.co", "gov.co",
        "com.pe", "org.pe", "net.pe", "edu.pe", "gob.pe",
        "com.ve", "org.ve", "net.ve", "edu.ve", "gob.ve",
        "com.uy", "org.uy", "net.uy", "edu.uy", "gub.uy",
        // Europe / Middle East / Asia / Africa
        "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il", "idf.il",
        "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id", "sch.id", "biz.id",
        "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg", "per.sg",
        "com.my", "net.my", "org.my", "edu.my", "gov.my",
        "co.th", "in.th", "ac.th", "go.th", "or.th", "mi.th", "net.th",
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
        "com.ph", "org.ph", "net.ph", "edu.ph", "gov.ph",
        "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr", "info.tr", "web.tr",
        "com.ua", "org.ua", "net.ua", "edu.ua", "gov.ua", "kiev.ua", "in.ua",
        "co.ke", "or.ke", "ac.ke", "go.ke", "ne.ke", "sc.ke",
        "com.ng", "org.ng", "gov.ng", "edu.ng", "net.ng",
        "com.eg", "edu.eg", "gov.eg", "org.eg", "sci.eg",
        "com.sa", "net.sa", "org.sa", "edu.sa", "gov.sa",
        "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae", "sch.ae",
        "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
        "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl", "waw.pl",
        "co.hu", "org.hu", "priv.hu",
        "or.at", "co.at", "ac.at", "gv.at",
        "asso.fr", "nom.fr", "prd.fr", "tm.fr", "gouv.fr",
        "com.es", "org.es", "nom.es", "gob.es", "edu.es",
        "com.pt", "org.pt", "edu.pt", "gov.pt", "net.pt",
        "co.ao", "ed.ao", "gv.ao", "it.ao", "og.ao", "pb.ao",
        // Registry / CentralNic multi-label ICANN suffixes
        "eu.org", "uk.com", "us.com", "eu.com", "de.com", "br.com", "cn.com", "gb.com",
        "no.com", "qc.com", "ru.com", "sa.com", "se.com", "uy.com", "za.com",
        "uk.net", "gb.net", "se.net", "jp.net", "hu.net", "in.net",
        // Multi-tenant private hosting suffixes (PSL PRIVATE section)
        "github.io",
        "githubusercontent.com",
        "gitlab.io",
        "bitbucket.io",
        "vercel.app",
        "vercel-dns.com",
        "now.sh",
        "netlify.app",
        "netlify.com",
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "trycloudflare.com",
        "herokuapp.com",
        "herokudns.com",
        "azurewebsites.net",
        "cloudapp.azure.com",
        "blob.core.windows.net",
        "azurestaticapps.net",
        "firebaseapp.com",
        "web.app",
        "appspot.com",
        "cloudfunctions.net",
        "run.app",
        "cloudfront.net",
        "s3.amazonaws.com",
        "s3-website.amazonaws.com",
        "compute.amazonaws.com",
        "compute-1.amazonaws.com",
        "elb.amazonaws.com",
        "execute-api.amazonaws.com",
        "execute-api.us-east-1.amazonaws.com",
        "execute-api.us-east-2.amazonaws.com",
        "execute-api.us-west-1.amazonaws.com",
        "execute-api.us-west-2.amazonaws.com",
        "execute-api.eu-west-1.amazonaws.com",
        "execute-api.eu-central-1.amazonaws.com",
        "execute-api.ap-southeast-1.amazonaws.com",
        "execute-api.ap-northeast-1.amazonaws.com",
        "amplifyapp.com",
        "elasticbeanstalk.com",
        "myshopify.com",
        "blogspot.com",
        "blogspot.co.uk",
        "blogspot.jp",
        "blogspot.de",
        "blogspot.fr",
        "blogspot.ca",
        "blogspot.com.au",
        "wordpress.com",
        "fly.dev",
        "onrender.com",
        "railway.app",
        "replit.app",
        "replit.dev",
        "glitch.me",
        "surge.sh",
        "deno.dev",
        "ngrok.io",
        "ngrok-free.app",
        "duckdns.org",
        "ddns.net",
        "no-ip.org",
        "dyndns.org",
        "wixsite.com",
        "squarespace.com",
        "webflow.io",
        "notion.site",
        "pythonanywhere.com",
        "streamlit.app",
        "hf.space",
        "supabase.co",
    )

    // Wildcard suffix bases: "*.<base>" (matched when host has at least 1 label before <base>)
    private val WILDCARD_BASES: Set<String> = hashSetOf(
        "bd",
        "ck",
        "er",
        "fj",
        "fk",
        "jm",
        "kh",
        "kw",
        "mm",
        "np",
        "pg",
        "ye",
        "sch.uk",
        "kawasaki.jp",
        "kitakyushu.jp",
        "kobe.jp",
        "nagoya.jp",
        "sapporo.jp",
        "sendai.jp",
        "yokohama.jp",
        "compute.amazonaws.com",
        "compute-1.amazonaws.com",
        "s3.amazonaws.com",
        "s3-website.amazonaws.com",
        "elb.amazonaws.com",
    )

    // Exception rules: "!<domain>" overriding wildcard rules
    private val EXCEPTIONS: Set<String> = hashSetOf(
        "www.ck",
        "city.kawasaki.jp",
        "city.kitakyushu.jp",
        "city.kobe.jp",
        "city.nagoya.jp",
        "city.sapporo.jp",
        "city.sendai.jp",
        "city.yokohama.jp",
    )

    fun normalizeHost(raw: String): String {
        val trimmed = raw.trim().lowercase(Locale.ROOT)
        val withoutBrackets = if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length > 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        return if (withoutBrackets.endsWith(".")) {
            withoutBrackets.dropLast(1)
        } else {
            withoutBrackets
        }
    }

    fun isValidDnsHostname(raw: String): Boolean {
        val host = normalizeHost(raw)
        if (host.isEmpty() || host.length > 253) return false
        if (host.any { it.isWhitespace() || it == '@' || it == '/' || it == ':' || it == '?' || it == '#' || it == '\\' }) {
            return false
        }
        val labels = host.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return false
        if (labels.last().all { it in '0'..'9' }) return false
        return labels.all { label ->
            !label.startsWith('-') && !label.endsWith('-') &&
                label.all { ch -> ch in 'a'..'z' || ch in '0'..'9' || ch == '-' }
        }
    }

    private fun isNumericIpv4Label(label: String): Boolean {
        if (label.isEmpty()) return false
        if (label.startsWith("0x", ignoreCase = true)) {
            val hex = label.substring(2)
            return hex.isNotEmpty() && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        }
        return label.all { it in '0'..'9' }
    }

    fun isIpLiteral(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return false
        if (trimmed.contains(':')) {
            // IPv6 literal (with or without brackets, optional zone id)
            val core = if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                trimmed.substring(1, trimmed.length - 1)
            } else {
                trimmed
            }
            val addrPart = core.substringBefore('%')
            return addrPart.isNotEmpty() && addrPart.all {
                it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.'
            }
        }
        val host = normalizeHost(trimmed)
        val parts = host.split('.')
        if (parts.any { it.isEmpty() }) return false
        // Standard IPv4, out-of-range numeric quads (e.g. `999.999.999.999`), and
        // shortened/decimal/hex IPv4 forms (`0.1`, `127.1`, `2130706433`, `0x7f.0.0.1`)
        if (parts.size in 1..4 && parts.all(::isNumericIpv4Label)) {
            return true
        }
        return false
    }

    /**
     * Returns the number of labels belonging to the prevailing public suffix for [labels],
     * or `0` if invalid.
     */
    private fun publicSuffixLabelCount(labels: List<String>): Int {
        if (labels.isEmpty()) return 0
        val n = labels.size
        var maxMatchLabels = 1 // Implicit prevailing "*" rule

        for (i in 0 until n) {
            val candidate = labels.subList(i, n).joinToString(".")
            val labelCount = n - i

            // Exception rules take highest priority per PSL algorithm
            if (candidate in EXCEPTIONS) {
                return (labelCount - 1).coerceAtLeast(1)
            }
            if (candidate in EXACT_PUBLIC_SUFFIXES && labelCount > maxMatchLabels) {
                maxMatchLabels = labelCount
            }
            // Wildcard rule: *.<suffix> matches <label>.<suffix>
            if (i + 1 < n) {
                val base = labels.subList(i + 1, n).joinToString(".")
                if (base in WILDCARD_BASES && labelCount > maxMatchLabels) {
                    maxMatchLabels = labelCount
                }
            }
        }
        return maxMatchLabels
    }

    /**
     * Returns the eTLD+1 registrable domain (e.g. `login.example.co.uk` -> `example.co.uk`,
     * `foo.github.io` -> `foo.github.io`), or `null` if [rawHost] is an IP literal, invalid,
     * single-label, or itself a public suffix (`co.uk`, `github.io`, etc.).
     */
    fun registrableDomain(rawHost: String): String? {
        if (isIpLiteral(rawHost)) return null
        val host = normalizeHost(rawHost)
        if (!isValidDnsHostname(host)) return null
        val labels = host.split('.')
        if (labels.size < 2) return null
        val psCount = publicSuffixLabelCount(labels)
        if (psCount <= 0 || labels.size <= psCount) return null
        return labels.subList(labels.size - psCount - 1, labels.size).joinToString(".")
    }

    /**
     * Base domain helper for Bitwarden BaseDomain matching:
     * - `localhost` and IP literals return themselves (never stripped to a shorter suffix).
     * - Public suffixes themselves return themselves so they cannot match tenants.
     * - Registrable domains return their eTLD+1.
     */
    fun extractBaseDomain(rawHost: String): String {
        val norm = normalizeHost(rawHost)
        if (norm.isEmpty() || norm == "localhost" || isIpLiteral(norm)) {
            return norm
        }
        return registrableDomain(norm) ?: norm
    }

    /**
     * Returns `true` if [rawDomain] is a public suffix (ICANN or multi-tenant private),
     * single-label TLD, IP literal, or invalid hostname.
     */
    fun isPublicSuffix(rawDomain: String): Boolean {
        if (isIpLiteral(rawDomain)) return true
        val host = normalizeHost(rawDomain)
        if (!isValidDnsHostname(host)) return true
        val labels = host.split('.')
        if (labels.size < 2) return true
        val psCount = publicSuffixLabelCount(labels)
        return labels.size <= psCount
    }
}
