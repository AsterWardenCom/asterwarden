//! Embedded Zero-Dependency Public Suffix List (PSL) & IP Literal Engine
//!
//! Supports:
//! - Standard ICANN single-label TLDs and multi-label ccTLDs / SLDs (e.g. `co.uk`, `com.cn`, `co.za`)
//! - PSL wildcard rules (`*.bd`, `*.yokohama.jp`, etc.) and exception rules (`!city.yokohama.jp`, etc.)
//! - Major multi-tenant private hosting suffixes (`github.io`, `herokuapp.com`, `vercel.app`, etc.)
//! - Strict IPv4 / IPv6 / shorthand numeric IP literal detection (`127.0.0.1`, `[::1]`, `0.1`, etc.)

use std::net::{Ipv4Addr, Ipv6Addr};

/// Exact multi-label ICANN public suffixes (2+ labels, lowercase).
const EXACT_PUBLIC_SUFFIXES: &[&str] = &[
    // United Kingdom (.uk)
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "mod.uk", "net.uk", "nhs.uk", "org.uk",
    "plc.uk", "police.uk", "sch.uk",
    // China (.cn / .hk / .mo / .tw)
    "ac.cn", "ah.cn", "bj.cn", "com.cn", "cq.cn", "edu.cn", "fj.cn", "gd.cn", "gov.cn", "gs.cn",
    "gx.cn", "gz.cn", "ha.cn", "hb.cn", "he.cn", "hi.cn", "hk.cn", "hl.cn", "hn.cn", "jl.cn",
    "js.cn", "jx.cn", "ln.cn", "mo.cn", "net.cn", "nm.cn", "nx.cn", "org.cn", "qh.cn", "sc.cn",
    "sd.cn", "sh.cn", "sn.cn", "sx.cn", "tj.cn", "tw.cn", "xj.cn", "xz.cn", "yn.cn", "zj.cn",
    "com.hk", "edu.hk", "gov.hk", "idv.hk", "net.hk", "org.hk",
    "com.mo", "edu.mo", "gov.mo", "net.mo", "org.mo",
    "club.tw", "com.tw", "ebiz.tw", "edu.tw", "game.tw", "gov.tw", "idv.tw", "mil.tw", "net.tw",
    "org.tw",
    // Australia (.au)
    "asn.au", "com.au", "conf.au", "csiro.au", "edu.au", "gov.au", "id.au", "info.au", "net.au",
    "org.au", "oz.au", "telememo.au",
    // Japan (.jp)
    "ac.jp", "ad.jp", "co.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp", "ne.jp", "or.jp",
    "aichi.jp", "akita.jp", "aomori.jp", "chiba.jp", "ehime.jp", "fukui.jp", "fukuoka.jp",
    "fukushima.jp", "gifu.jp", "gunma.jp", "hiroshima.jp", "hokkaido.jp", "hyogo.jp",
    "ibaraki.jp", "ishikawa.jp", "iwate.jp", "kagawa.jp", "kagoshima.jp", "kanagawa.jp",
    "kochi.jp", "kumamoto.jp", "kyoto.jp", "mie.jp", "miyagi.jp", "miyazaki.jp", "nagano.jp",
    "nagasaki.jp", "nara.jp", "niigata.jp", "oita.jp", "okayama.jp", "okinawa.jp", "osaka.jp",
    "saga.jp", "saitama.jp", "shiga.jp", "shimane.jp", "shizuoka.jp", "tochigi.jp",
    "tokushima.jp", "tokyo.jp", "tottori.jp", "toyama.jp", "wakayama.jp", "yamagata.jp",
    "yamaguchi.jp", "yamanashi.jp",
    // South Korea (.kr)
    "ac.kr", "busan.kr", "chungbuk.kr", "chungnam.kr", "co.kr", "daegu.kr", "daejeon.kr",
    "es.kr", "gangwon.kr", "go.kr", "gwangju.kr", "gyeongbuk.kr", "gyeonggi.kr", "gyeongnam.kr",
    "hs.kr", "incheon.kr", "jeju.kr", "jeonbuk.kr", "jeonnam.kr", "kg.kr", "mil.kr", "ms.kr",
    "ne.kr", "or.kr", "pe.kr", "re.kr", "sc.kr", "seoul.kr", "ulsan.kr",
    // India (.in)
    "ac.in", "co.in", "edu.in", "ernet.in", "firm.in", "gen.in", "gov.in", "ind.in", "mil.in",
    "net.in", "nic.in", "org.in", "res.in",
    // New Zealand (.nz)
    "ac.nz", "co.nz", "cri.nz", "geek.nz", "gen.nz", "govt.nz", "health.nz", "iwi.nz", "kiwi.nz",
    "maori.nz", "mil.nz", "net.nz", "org.nz", "parliament.nz", "school.nz",
    // South Africa (.za) & Africa
    "ac.za", "agric.za", "alt.za", "co.za", "edu.za", "gov.za", "grondar.za", "law.za", "mil.za",
    "net.za", "ngo.za", "nis.za", "nom.za", "org.za", "school.za", "tm.za", "web.za",
    "ac.ke", "co.ke", "go.ke", "info.ke", "me.ke", "mobi.ke", "ne.ke", "or.ke", "sc.ke",
    "com.ng", "edu.ng", "gov.ng", "i.ng", "mobi.ng", "name.ng", "net.ng", "org.ng", "sch.ng",
    "com.eg", "edu.eg", "eun.eg", "gov.eg", "mil.eg", "name.eg", "net.eg", "org.eg", "sci.eg",
    "ac.tz", "co.tz", "go.tz", "hotel.tz", "info.tz", "me.tz", "mil.tz", "mobi.tz", "ne.tz",
    "or.tz", "sc.tz", "tv.tz",
    "ac.ug", "co.ug", "go.ug", "ne.ug", "or.ug", "org.ug", "sc.ug",
    "co.bw", "org.bw",
    "ac.zw", "co.zw", "gov.zw", "org.zw",
    "co.ao", "ed.ao", "gv.ao", "it.ao", "og.ao", "pb.ao",
    "com.gh", "edu.gh", "gov.gh", "mil.gh", "org.gh",
    "adv.mz", "co.mz", "edu.mz", "gov.mz", "org.mz",
    // Southeast & South Asia
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg", "per.sg",
    "com.my", "edu.my", "gov.my", "mil.my", "name.my", "net.my", "org.my",
    "com.ph", "edu.ph", "gov.ph", "i.ph", "mil.ph", "net.ph", "ngo.ph", "org.ph",
    "ac.id", "biz.id", "co.id", "desa.id", "go.id", "mil.id", "my.id", "net.id", "or.id",
    "ponpes.id", "sch.id", "web.id",
    "ac.th", "co.th", "go.th", "in.th", "mi.th", "net.th", "or.th",
    "ac.vn", "biz.vn", "com.vn", "edu.vn", "gov.vn", "health.vn", "info.vn", "int.vn", "name.vn",
    "net.vn", "org.vn", "pro.vn",
    "biz.pk", "com.pk", "edu.pk", "fam.pk", "gob.pk", "gok.pk", "gon.pk", "gop.pk", "gos.pk",
    "gov.pk", "net.pk", "org.pk", "web.pk",
    "com.lk", "edu.lk", "gov.lk", "grp.lk", "hotel.lk", "int.lk", "ltd.lk", "net.lk", "ngo.lk",
    "org.lk", "sch.lk", "soc.lk", "web.lk",
    "com.np", "edu.np", "gov.np", "mil.np", "net.np", "org.np",
    "com.bd", "edu.bd", "gov.bd", "net.bd", "org.bd",
    "com.mm", "edu.mm", "gov.mm", "net.mm", "org.mm",
    // Europe & Middle East
    "com.de", "com.es", "edu.es", "gob.es", "nom.es", "org.es",
    "asso.fr", "com.fr", "gouv.fr", "nom.fr", "prd.fr", "tm.fr",
    "co.il", "ac.il", "gov.il", "idf.il", "k12.il", "muni.il", "net.il", "org.il",
    "com.pl", "edu.pl", "gov.pl", "info.pl", "net.pl", "org.pl", "waw.pl",
    "com.pt", "edu.pt", "gov.pt", "int.pt", "net.pt", "nome.pt", "org.pt", "publ.pt",
    "com.ru", "msk.ru", "net.ru", "org.ru", "pp.ru", "spb.ru",
    "av.tr", "bbs.tr", "bel.tr", "biz.tr", "com.tr", "dr.tr", "edu.tr", "gen.tr", "gov.tr",
    "info.tr", "k12.tr", "name.tr", "net.tr", "org.tr", "pol.tr", "tel.tr", "tsk.tr", "tv.tr",
    "web.tr",
    "com.ua", "edu.ua", "gov.ua", "in.ua", "kiev.ua", "net.ua", "org.ua",
    "ac.at", "co.at", "gv.at", "or.at",
    "co.hu", "org.hu", "priv.hu",
    "co.it", "edu.it", "gov.it",
    "com.sa", "edu.sa", "gov.sa", "med.sa", "net.sa", "org.sa", "pub.sa", "sch.sa",
    "ac.ae", "co.ae", "gov.ae", "mil.ae", "net.ae", "org.ae", "sch.ae",
    // Americas
    "com.ar", "edu.ar", "gob.ar", "gov.ar", "int.ar", "mil.ar", "net.ar", "org.ar", "tur.ar",
    "adm.br", "adv.br", "agr.br", "am.br", "arq.br", "art.br", "ato.br", "b.br", "bio.br",
    "blog.br", "bmd.br", "cim.br", "cng.br", "cnt.br", "com.br", "coop.br", "ecn.br", "eco.br",
    "edu.br", "emp.br", "eng.br", "esp.br", "etc.br", "eti.br", "far.br", "flog.br", "fm.br",
    "fnd.br", "fot.br", "fst.br", "g12.br", "ggf.br", "gov.br", "imb.br", "ind.br", "inf.br",
    "jor.br", "jus.br", "leg.br", "lel.br", "mat.br", "med.br", "mil.br", "mp.br", "mus.br",
    "net.br", "nom.br", "not.br", "ntr.br", "odo.br", "org.br", "ppg.br", "pro.br", "psc.br",
    "psi.br", "qsl.br", "radio.br", "rec.br", "slg.br", "srv.br", "taxi.br", "teo.br", "tmp.br",
    "trd.br", "tur.br", "tv.br", "vet.br", "vlog.br", "wiki.br", "zlg.br",
    "co.cl", "gob.cl", "gov.cl",
    "com.co", "edu.co", "gov.co", "mil.co", "net.co", "nom.co", "org.co",
    "com.ec", "edu.ec", "fin.ec", "gob.ec", "gov.ec", "info.ec", "k12.ec", "med.ec", "mil.ec",
    "net.ec", "org.ec", "pro.ec",
    "com.mx", "edu.mx", "gob.mx", "net.mx", "org.mx",
    "com.pe", "edu.pe", "gob.pe", "mil.pe", "net.pe", "nom.pe", "org.pe", "sld.pe",
    "com.py", "coop.py", "edu.py", "gov.py", "mil.py", "net.py", "org.py",
    "com.uy", "edu.uy", "gub.uy", "mil.uy", "net.uy", "org.uy",
    "co.ve", "com.ve", "edu.ve", "gob.ve", "gov.ve", "info.ve", "mil.ve", "net.ve", "org.ve",
    "tec.ve", "web.ve",
    "com.bo", "edu.bo", "gob.bo", "gov.bo", "int.bo", "mil.bo", "net.bo", "org.bo", "tv.bo",
    "gc.ca",
    // Multi-tenant private hosting & community domains (PSL PRIVATE section)
    "github.io", "github.dev", "gitlab.io", "bitbucket.io",
    "vercel.app", "now.sh", "netlify.app", "netlify.com",
    "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "herokuapp.com", "herokudns.com", "herokussl.com",
    "azurewebsites.net", "azurestaticapps.net", "cloudapp.azure.com", "azureedge.net",
    "firebaseapp.com", "web.app", "appspot.com", "cloudfunctions.net", "run.app",
    "cloudfront.net", "s3.amazonaws.com",
    "compute.amazonaws.com", "compute-1.amazonaws.com", "elb.amazonaws.com",
    "s3-website.amazonaws.com",
    "execute-api.amazonaws.com",
    "execute-api.us-east-1.amazonaws.com", "execute-api.us-east-2.amazonaws.com",
    "execute-api.us-west-1.amazonaws.com", "execute-api.us-west-2.amazonaws.com",
    "execute-api.eu-west-1.amazonaws.com", "execute-api.eu-central-1.amazonaws.com",
    "execute-api.ap-southeast-1.amazonaws.com", "execute-api.ap-northeast-1.amazonaws.com",
    "myshopify.com", "blogspot.com", "blogspot.co.uk", "blogspot.jp", "blogspot.de",
    "blogspot.fr", "blogspot.ca", "blogspot.com.au", "wordpress.com", "tumblr.com", "wixsite.com",
    "webflow.io", "squarespace.com", "notion.site", "ghost.io",
    "fly.dev", "onrender.com", "railway.app", "repl.co", "replit.dev",
    "glitch.me", "surge.sh", "deno.dev", "pythonanywhere.com", "streamlit.app", "hf.space",
    "ngrok.io", "ngrok-free.app", "ddns.net", "duckdns.org", "no-ip.org",
    "stackblitz.io", "webcontainer.io", "pantheonsite.io",
    "b-cdn.net", "fastly.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "eu.org", "js.org", "us.com", "eu.com", "uk.com", "uk.net", "gb.com", "gb.net",
    "de.com", "cn.com", "jpn.com", "kr.com", "ru.com", "za.com", "br.com", "se.net",
    "no.com", "sa.com", "qc.com", "ar.com", "hu.com", "uy.com", "ae.org", "gr.com",
    "in.net", "jp.net", "mex.com", "co.com",
];

/// Wildcard PSL rules (`*.<suffix>`), stored without the leading `*.`.
const WILDCARD_PUBLIC_SUFFIX_BASES: &[&str] = &[
    "bd", "bn", "ck", "er", "et", "fk", "fj", "gu", "jm", "kh", "kw", "mm", "mo", "mt", "mz",
    "np", "pg", "ye", "zm", "zw",
    "sch.uk",
    "compute.amazonaws.com", "compute-1.amazonaws.com", "elb.amazonaws.com",
    "s3-website.amazonaws.com",
    "kawasaki.jp", "kitakyushu.jp", "kobe.jp", "nagoya.jp", "sapporo.jp", "sendai.jp",
    "yokohama.jp",
    "nom.ad",
];

/// Exception PSL rules (`!<domain>`), stored without the leading `!`.
const EXCEPTION_PUBLIC_SUFFIX_RULES: &[&str] = &[
    "city.kawasaki.jp",
    "city.kitakyushu.jp",
    "city.kobe.jp",
    "city.nagoya.jp",
    "city.sapporo.jp",
    "city.sendai.jp",
    "city.yokohama.jp",
    "www.ck",
];

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex_body) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return !hex_body.is_empty() && hex_body.chars().all(|c| c.is_ascii_hexdigit());
    }
    label.chars().all(|c| c.is_ascii_digit())
}

/// Returns `true` for standard IPv4/IPv6 literals as well as non-standard shorthand/numeric
/// IPv4 forms such as `0.1`, `127.1`, `0x7f.0.0.1`, `2130706433`, or numeric TLDs (`.1`).
pub fn is_ip_literal(host: &str) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return false;
    }
    if norm.parse::<Ipv4Addr>().is_ok() || norm.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    // Reject all-numeric / hex shorthand IPv4 forms (e.g. `0.1`, `127.1`, `2130706433`, `0x7f.0.0.1`)
    if labels.len() <= 4 && labels.iter().all(|l| is_numeric_ipv4_label(l)) {
        return true;
    }
    // Per DNS/ICANN rules, the rightmost label (TLD) cannot be all-numeric.
    if labels
        .last()
        .is_some_and(|tld| !tld.is_empty() && tld.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    false
}

/// Compute the number of labels belonging to the public suffix for `labels`.
fn public_suffix_label_count(labels: &[&str]) -> usize {
    let n = labels.len();
    if n == 0 {
        return 0;
    }

    let mut best_exception: Option<usize> = None;
    let mut best_rule: Option<usize> = None;

    for start in 0..n {
        let candidate = labels[start..].join(".");
        let candidate_len = n - start;

        if EXCEPTION_PUBLIC_SUFFIX_RULES.contains(&candidate.as_str()) {
            best_exception = Some(
                best_exception.map_or(candidate_len, |cur| cur.max(candidate_len)),
            );
        }

        if candidate_len >= 2 && EXACT_PUBLIC_SUFFIXES.contains(&candidate.as_str()) {
            best_rule = Some(best_rule.map_or(candidate_len, |cur| cur.max(candidate_len)));
        }

        if WILDCARD_PUBLIC_SUFFIX_BASES.contains(&candidate.as_str()) && start >= 1 {
            let wildcard_len = candidate_len + 1;
            best_rule = Some(best_rule.map_or(wildcard_len, |cur| cur.max(wildcard_len)));
        }
    }

    if let Some(exc_len) = best_exception {
        return exc_len.saturating_sub(1).max(1);
    }

    best_rule.unwrap_or(1)
}

/// Returns the public suffix portion of `host`, or `None` for IP literals / invalid / single-label hosts.
pub fn public_suffix(host: &str) -> Option<String> {
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || is_ip_literal(&norm) {
        return None;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let ps_len = public_suffix_label_count(&labels);
    if ps_len == 0 || ps_len > labels.len() {
        return None;
    }
    Some(labels[labels.len() - ps_len..].join("."))
}

/// Returns `true` if `host` itself is a known public suffix (e.g. `co.uk`, `github.io`, `com`).
pub fn is_public_suffix(host: &str) -> bool {
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || is_ip_literal(&norm) {
        return false;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    if labels.len() == 1 {
        return true;
    }
    let ps_len = public_suffix_label_count(&labels);
    labels.len() <= ps_len
}

/// Returns the eTLD+1 registrable domain (e.g. `sub.a.co.uk` -> `Some("a.co.uk")`,
/// `app.alice.github.io` -> `Some("alice.github.io")`, `github.io` -> `None`, `127.0.0.1` -> `None`).
pub fn registrable_domain(host: &str) -> Option<String> {
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || is_ip_literal(&norm) {
        return None;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let ps_len = public_suffix_label_count(&labels);
    if labels.len() <= ps_len {
        return None;
    }
    Some(labels[labels.len() - (ps_len + 1)..].join("."))
}

/// Base domain helper for Bitwarden BaseDomain (mode 0) URI matching:
/// - `localhost` and IP literals return themselves (never stripped to a shorter suffix)
/// - Public suffixes themselves (e.g. `github.io`, `co.uk`) return themselves so they cannot match tenants
/// - Registrable domains return their eTLD+1 (e.g. `a.co.uk`, `alice.github.io`, `example.com`)
pub fn extract_base_domain(host: &str) -> String {
    let norm = normalize_host(host);
    if norm.is_empty() || norm == "localhost" || is_ip_literal(&norm) {
        return norm;
    }
    registrable_domain(&norm).unwrap_or(norm)
}

/// WebAuthn RP ID validation: `rp_id` must be a non-empty valid domain (never an IP literal or public suffix)
/// that either equals `host` or is a valid parent domain of `host` (with label boundary).
pub fn is_valid_rp_id_for_host(rp_id: &str, host: &str) -> bool {
    let rp = normalize_host(rp_id);
    let h = normalize_host(host);
    if rp.is_empty() || h.is_empty() {
        return false;
    }
    if is_ip_literal(&rp) || is_ip_literal(&h) {
        return false;
    }
    if is_public_suffix(&rp) {
        return false;
    }
    let Some(reg_host) = registrable_domain(&h) else {
        return rp == h && h == "localhost";
    };
    let Some(reg_rp) = registrable_domain(&rp) else {
        return false;
    };
    if reg_rp != reg_host {
        return false;
    }
    h == rp || h.ends_with(&format!(".{rp}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_suffix_and_registrable_domain_cover_icann_private_wildcard_and_exception() {
        // ICANN multi-label ccTLDs
        assert_eq!(registrable_domain("co.uk"), None);
        assert!(is_public_suffix("co.uk"));
        assert_eq!(registrable_domain("a.co.uk").as_deref(), Some("a.co.uk"));
        assert_eq!(registrable_domain("mail.a.co.uk").as_deref(), Some("a.co.uk"));
        assert_eq!(registrable_domain("co.za"), None);
        assert_eq!(registrable_domain("shop.co.za").as_deref(), Some("shop.co.za"));
        assert_eq!(registrable_domain("sub.shop.co.za").as_deref(), Some("shop.co.za"));

        // Multi-tenant private suffixes
        assert_eq!(registrable_domain("github.io"), None);
        assert!(is_public_suffix("github.io"));
        assert_eq!(registrable_domain("alice.github.io").as_deref(), Some("alice.github.io"));
        assert_eq!(registrable_domain("app.alice.github.io").as_deref(), Some("alice.github.io"));
        assert_eq!(registrable_domain("herokuapp.com"), None);
        assert_eq!(registrable_domain("my-app.herokuapp.com").as_deref(), Some("my-app.herokuapp.com"));
        assert_eq!(registrable_domain("api.my-app.herokuapp.com").as_deref(), Some("my-app.herokuapp.com"));
        assert_eq!(registrable_domain("vercel.app"), None);
        assert_eq!(registrable_domain("pages.dev"), None);

        // UK school wildcard (`sch.uk` + `*.sch.uk`) and regional Blogspot
        assert!(is_public_suffix("sch.uk"));
        assert_eq!(registrable_domain("sch.uk"), None);
        assert!(is_public_suffix("foo.sch.uk"));
        assert_eq!(registrable_domain("foo.sch.uk"), None);
        assert_eq!(
            registrable_domain("portal.foo.sch.uk").as_deref(),
            Some("portal.foo.sch.uk")
        );
        assert!(is_public_suffix("blogspot.co.uk"));
        assert_eq!(registrable_domain("blogspot.co.uk"), None);
        assert_eq!(
            registrable_domain("myblog.blogspot.co.uk").as_deref(),
            Some("myblog.blogspot.co.uk")
        );

        // AWS multi-tenant suffixes (`*.compute.amazonaws.com` wildcard & regional `execute-api`)
        assert!(is_public_suffix("compute.amazonaws.com"));
        assert!(is_public_suffix("us-west-2.compute.amazonaws.com"));
        assert_eq!(
            registrable_domain("ec2-1-2-3-4.us-west-2.compute.amazonaws.com").as_deref(),
            Some("ec2-1-2-3-4.us-west-2.compute.amazonaws.com")
        );
        assert!(is_public_suffix("execute-api.us-east-1.amazonaws.com"));
        assert_eq!(registrable_domain("execute-api.us-east-1.amazonaws.com"), None);
        assert_eq!(
            registrable_domain("abc123.execute-api.us-east-1.amazonaws.com").as_deref(),
            Some("abc123.execute-api.us-east-1.amazonaws.com")
        );

        // Wildcard rules (`*.bd`, `*.yokohama.jp`)
        assert_eq!(registrable_domain("example.bd"), None);
        assert!(is_public_suffix("example.bd"));
        assert_eq!(registrable_domain("portal.example.bd").as_deref(), Some("portal.example.bd"));
        assert_eq!(registrable_domain("other.yokohama.jp"), None);
        assert_eq!(registrable_domain("foo.other.yokohama.jp").as_deref(), Some("foo.other.yokohama.jp"));

        // Exception rules (`!city.yokohama.jp`, `!www.ck`)
        assert!(!is_public_suffix("city.yokohama.jp"));
        assert_eq!(registrable_domain("city.yokohama.jp").as_deref(), Some("city.yokohama.jp"));
        assert_eq!(registrable_domain("sub.city.yokohama.jp").as_deref(), Some("city.yokohama.jp"));
        assert!(!is_public_suffix("www.ck"));
        assert_eq!(registrable_domain("www.ck").as_deref(), Some("www.ck"));
        assert_eq!(registrable_domain("other.ck"), None);
    }

    #[test]
    fn ip_literals_and_rp_id_checks_reject_shorthand_and_suffixes() {
        assert!(is_ip_literal("127.0.0.1"));
        assert!(is_ip_literal("0.1"));
        assert!(is_ip_literal("[::1]"));
        assert!(is_ip_literal("::1"));
        assert!(is_ip_literal("2130706433"));
        assert!(is_ip_literal("0x7f.0.0.1"));
        assert!(!is_ip_literal("example.com"));

        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("0.1"), None);

        assert!(!is_valid_rp_id_for_host("0.1", "0.1"));
        assert!(!is_valid_rp_id_for_host("127.0.0.1", "127.0.0.1"));
        assert!(!is_valid_rp_id_for_host("co.uk", "a.co.uk"));
        assert!(!is_valid_rp_id_for_host("github.io", "alice.github.io"));
        assert!(!is_valid_rp_id_for_host("herokuapp.com", "my-app.herokuapp.com"));
        assert!(!is_valid_rp_id_for_host("bob.github.io", "alice.github.io"));
        assert!(is_valid_rp_id_for_host("example.com", "login.example.com"));
        assert!(is_valid_rp_id_for_host("alice.github.io", "app.alice.github.io"));
        assert!(!is_valid_rp_id_for_host("evil-example.com", "example.com"));
    }
}
