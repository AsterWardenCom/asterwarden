//! Cryptographically Secure Password, Passphrase, PIN & Username Generator
//! Supports Bitwarden-parity Username Generation: Random Word, Plus Addressing, Catch-All Domain,
//! and Forwarding Alias Services (SimpleLogin, AnonAddy/addy.io, DuckDuckGo, Fastmail).

use rand::Rng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeneratorMode {
    Password,
    Passphrase,
    Pin,
}

fn default_min_one() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorOptions {
    pub mode: GeneratorMode,
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub symbols: bool,
    #[serde(default = "default_min_one")]
    pub min_numbers: usize,
    #[serde(default = "default_min_one")]
    pub min_symbols: usize,
    #[serde(default)]
    pub avoid_ambiguous: bool,
    pub word_count: usize,
    pub separator: char,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            mode: GeneratorMode::Password,
            length: 14,
            uppercase: true,
            lowercase: true,
            numbers: true,
            symbols: false,
            min_numbers: 1,
            min_symbols: 1,
            avoid_ambiguous: false,
            word_count: 5,
            separator: '-',
            capitalize: false,
            include_number: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsernameGeneratorOptions {
    /// "word" | "plus" | "catchall" | "simplelogin" | "anonaddy" | "duckduckgo" | "fastmail"
    pub mode: String,
    pub capitalize: bool,
    pub include_number: bool,
    /// Base email for plus-addressing (e.g. alice@gmail.com)
    pub base_email: Option<String>,
    /// Catch-all domain (e.g. mydomain.com)
    pub catchall_domain: Option<String>,
    /// Website hint for alias note / prefix
    pub website: Option<String>,
    /// API key / token for forwarding services
    pub api_key: Option<String>,
    /// Optional self-hosted URL for SimpleLogin / AnonAddy
    pub service_url: Option<String>,
    /// Optional domain for AnonAddy / Fastmail
    pub alias_domain: Option<String>,
}

fn eff_words() -> &'static [&'static str] {
    static EFF_WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    EFF_WORDS.get_or_init(|| {
        include_str!("eff_wordlist.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    })
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rngs::OsRng;
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn pick_word(capitalize: bool) -> String {
    let words = eff_words();
    let mut rng = rand::rngs::OsRng;
    let w = words[rng.gen_range(0..words.len())];
    if capitalize {
        let mut c = w.chars();
        match c.next() {
            Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
            None => String::new(),
        }
    } else {
        w.to_string()
    }
}

pub fn generate_secret(opts: &GeneratorOptions) -> String {
    let mut rng = rand::rngs::OsRng;

    match opts.mode {
        GeneratorMode::Pin => {
            let len = opts.length.clamp(4, 16);
            (0..len)
                .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
                .collect()
        }
        GeneratorMode::Passphrase => {
            let count = opts.word_count.clamp(4, 20);
            let mut words: Vec<String> = (0..count).map(|_| pick_word(opts.capitalize)).collect();
            if opts.include_number && !words.is_empty() {
                let idx = rng.gen_range(0..words.len());
                words[idx].push_str(&rng.gen_range(0..10u32).to_string());
            }
            words.join(&opts.separator.to_string())
        }
        GeneratorMode::Password => {
            let filter_ambig = |src: &[u8]| -> Vec<u8> {
                if !opts.avoid_ambiguous {
                    return src.to_vec();
                }
                src.iter()
                    .copied()
                    .filter(|b| !matches!(*b, b'I' | b'l' | b'1' | b'O' | b'0'))
                    .collect()
            };

            let upper_pool = if opts.uppercase {
                filter_ambig(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            } else {
                Vec::new()
            };
            let lower_pool = if opts.lowercase {
                filter_ambig(b"abcdefghijklmnopqrstuvwxyz")
            } else {
                Vec::new()
            };
            let num_pool = if opts.numbers {
                filter_ambig(b"0123456789")
            } else {
                Vec::new()
            };
            let sym_pool: Vec<u8> = if opts.symbols {
                b"!@#$%^&*".to_vec()
            } else {
                Vec::new()
            };

            let mut pools: Vec<Vec<u8>> = Vec::new();
            if !upper_pool.is_empty() {
                pools.push(upper_pool.clone());
            }
            if !lower_pool.is_empty() {
                pools.push(lower_pool.clone());
            }
            if !num_pool.is_empty() {
                pools.push(num_pool.clone());
            }
            if !sym_pool.is_empty() {
                pools.push(sym_pool.clone());
            }
            if pools.is_empty() {
                pools.push(filter_ambig(b"abcdefghijklmnopqrstuvwxyz"));
                pools.push(filter_ambig(b"0123456789"));
            }

            let all: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
            let len = opts.length.clamp(5, 128);
            let mut chars: Vec<char> = Vec::with_capacity(len);

            // Guarantee minimum counts for numbers & symbols first, plus at least 1 of each enabled class
            if !upper_pool.is_empty() && chars.len() < len {
                chars.push(upper_pool[rng.gen_range(0..upper_pool.len())] as char);
            }
            if !lower_pool.is_empty() && chars.len() < len {
                chars.push(lower_pool[rng.gen_range(0..lower_pool.len())] as char);
            }
            if !num_pool.is_empty() {
                let want = opts.min_numbers.clamp(1, 9);
                for _ in 0..want {
                    if chars.len() < len {
                        chars.push(num_pool[rng.gen_range(0..num_pool.len())] as char);
                    }
                }
            }
            if !sym_pool.is_empty() {
                let want = opts.min_symbols.clamp(1, 9);
                for _ in 0..want {
                    if chars.len() < len {
                        chars.push(sym_pool[rng.gen_range(0..sym_pool.len())] as char);
                    }
                }
            }

            while chars.len() < len {
                chars.push(all[rng.gen_range(0..all.len())] as char);
            }
            for i in (1..chars.len()).rev() {
                let j = rng.gen_range(0..=i);
                chars.swap(i, j);
            }
            chars.into_iter().collect()
        }
    }
}

fn build_alias_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(concat!("AsterWarden/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("别名 HTTP 客户端初始化失败: {e}"))
}

fn validate_alias_base_url(raw: Option<&str>, default_url: &str) -> Result<String, String> {
    let trimmed = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_url)
        .trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("别名服务 URL 无效: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("别名服务 URL 不得包含内嵌凭据".into());
    }
    if parsed.scheme() != "https" {
        return Err("出于安全考虑，别名服务 URL 必须使用 HTTPS".into());
    }
    Ok(format!(
        "{}{}",
        parsed.origin().ascii_serialization(),
        parsed.path().trim_end_matches('/')
    ))
}

pub async fn generate_username(opts: &UsernameGeneratorOptions) -> Result<String, String> {
    let mut rng = rand::rngs::OsRng;
    let site_slug: String = opts
        .website
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();

    match opts.mode.to_lowercase().as_str() {
        "plus" => {
            let email = opts
                .base_email
                .as_deref()
                .map(str::trim)
                .filter(|e| e.contains('@'))
                .ok_or_else(|| "请输入基础邮箱（例如 you@gmail.com）".to_string())?;
            let (local, domain) = email.split_once('@').unwrap();
            let tag = if !site_slug.is_empty() {
                format!("{site_slug}.{}", random_alnum(5))
            } else {
                random_alnum(8)
            };
            Ok(format!("{local}+{tag}@{domain}"))
        }
        "catchall" => {
            let domain = opts
                .catchall_domain
                .as_deref()
                .map(|d| d.trim().trim_start_matches('@'))
                .filter(|d| d.contains('.'))
                .ok_or_else(|| "请输入自定义 Catch-All 域名（例如 example.com）".to_string())?;
            let prefix = if !site_slug.is_empty() {
                format!("{site_slug}.{}", random_alnum(5))
            } else {
                format!("{}.{}", pick_word(false), random_alnum(4))
            };
            Ok(format!("{prefix}@{domain}"))
        }
        "simplelogin" => {
            let token = opts
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| "请填写 SimpleLogin API Key".to_string())?;
            let base = validate_alias_base_url(
                opts.service_url.as_deref(),
                "https://app.simplelogin.io",
            )?;
            let client = build_alias_http_client()?;
            let resp = client
                .post(format!("{base}/api/alias/random/new"))
                .header("Authentication", token)
                .json(&serde_json::json!({
                    "note": format!("AsterWarden {}", opts.website.as_deref().unwrap_or(""))
                }))
                .send()
                .await
                .map_err(|e| format!("SimpleLogin 请求失败: {e}"))?;
            let val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("SimpleLogin 响应解析失败: {e}"))?;
            val.get("alias")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("SimpleLogin 返回错误: {val}"))
        }
        "anonaddy" => {
            let token = opts
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| "请填写 addy.io (AnonAddy) API Token".to_string())?;
            let base = validate_alias_base_url(
                opts.service_url.as_deref(),
                "https://app.addy.io",
            )?;
            let domain = opts
                .alias_domain
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .ok_or_else(|| "请填写 addy.io 别名域名".to_string())?;
            let client = build_alias_http_client()?;
            let resp = client
                .post(format!("{base}/api/v1/aliases"))
                .bearer_auth(token)
                .header("X-Requested-With", "XMLHttpRequest")
                .json(&serde_json::json!({
                    "domain": domain,
                    "description": format!("AsterWarden {}", opts.website.as_deref().unwrap_or(""))
                }))
                .send()
                .await
                .map_err(|e| format!("addy.io 请求失败: {e}"))?;
            let val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("addy.io 响应解析失败: {e}"))?;
            val.pointer("/data/email")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("addy.io 返回错误: {val}"))
        }
        "duckduckgo" => {
            let token = opts
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| "请填写 DuckDuckGo Email Protection API Token".to_string())?;
            let client = build_alias_http_client()?;
            let resp = client
                .post("https://quack.duckduckgo.com/api/email/addresses")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("DuckDuckGo 请求失败: {e}"))?;
            let val: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("DuckDuckGo 响应解析失败: {e}"))?;
            val.get("address")
                .and_then(|v| v.as_str())
                .map(|a| format!("{a}@duck.com"))
                .ok_or_else(|| format!("DuckDuckGo 返回错误: {val}"))
        }
        "fastmail" => {
            let token = opts
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| "请填写 Fastmail API Token".to_string())?;
            let client = build_alias_http_client()?;
            let sess: serde_json::Value = client
                .get("https://api.fastmail.com/jmap/session")
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| format!("Fastmail 会话失败: {e}"))?
                .json()
                .await
                .map_err(|e| format!("Fastmail 会话解析失败: {e}"))?;
            let account_id = sess
                .pointer("/primaryAccounts/https:~1~1www.fastmail.com~1dev~1maskedemail")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "无法获取 Fastmail Masked Email AccountId".to_string())?;
            let resp: serde_json::Value = client
                .post("https://api.fastmail.com/jmap/api/")
                .bearer_auth(token)
                .json(&serde_json::json!({
                    "using": ["https://www.fastmail.com/dev/maskedemail", "urn:ietf:params:jmap:core"],
                    "methodCalls": [[
                        "MaskedEmail/set",
                        {
                            "accountId": account_id,
                            "create": {
                                "aw": {
                                    "state": "enabled",
                                    "forDomain": opts.website.as_deref().unwrap_or(""),
                                    "description": "Created by AsterWarden"
                                }
                            }
                        },
                        "0"
                    ]]
                }))
                .send()
                .await
                .map_err(|e| format!("Fastmail 创建失败: {e}"))?
                .json()
                .await
                .map_err(|e| format!("Fastmail 解析失败: {e}"))?;
            resp.pointer("/methodResponses/0/1/created/aw/email")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| format!("Fastmail 返回错误: {resp}"))
        }
        _ => {
            // Default: Random capitalized word + optional 4-digit number
            let mut out = format!("{}{}", pick_word(opts.capitalize), pick_word(opts.capitalize));
            if opts.include_number {
                out.push_str(&rng.gen_range(1000..10000u32).to_string());
            }
            Ok(out)
        }
    }
}

fn strength_label(bits: u32) -> &'static str {
    match bits {
        0..=35 => "极弱",
        36..=51 => "较弱",
        52..=69 => "中等",
        70..=94 => "强",
        _ => "极强",
    }
}

pub fn evaluate_secret_strength_bits(
    secret: &str,
    opts: Option<&GeneratorOptions>,
) -> (u32, &'static str) {
    if secret.is_empty() {
        return (0, "空密码");
    }
    if let Some(o) = opts {
        if o.mode == GeneratorMode::Passphrase {
            let split_count = if !o.separator.is_ascii_alphanumeric() {
                secret.split(o.separator).filter(|s| !s.is_empty()).count()
            } else {
                0
            };
            let word_count = if split_count >= 2 {
                split_count
            } else {
                o.word_count.clamp(4, 20)
            };
            let base_bits = (word_count as f64 * (eff_words().len() as f64).log2()).round() as u32;
            let bits = base_bits + if o.include_number { 3 } else { 0 };
            return (bits, strength_label(bits));
        }
    }
    evaluate_strength_bits(secret)
}

pub fn evaluate_strength_bits(password: &str) -> (u32, &'static str) {
    if password.is_empty() {
        return (0, "空密码");
    }
    let mut pool = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += 32;
    }
    let bits = (password.len() as f64 * (pool.max(2) as f64).log2()).round() as u32;
    (bits, strength_label(bits))
}

/// Salted PHC verifier for service configuration, independent from the vault KDF.
pub fn argon2id_verifier(password: &str) -> Result<String, String> {
    argon2id_verifier_with_params(password, 65536, 3, 1, 32, 16)
}

/// Parameterized salted Argon2id PHC verifier with safe bounds for user-configurable server hashes.
pub fn argon2id_verifier_with_params(
    password: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    hash_len: usize,
    salt_len: usize,
) -> Result<String, String> {
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::SaltString};
    use rand::RngCore;
    if password.is_empty() || password.len() > 4096 {
        return Err("Invalid password length".into());
    }
    let m = memory_kib.clamp(8192, 524_288);
    let t = iterations.clamp(1, 20);
    let p = parallelism.clamp(1, 16);
    let dk = hash_len.clamp(16, 64);
    let sl = salt_len.clamp(16, 32);
    let mut salt_bytes = vec![0u8; sl];
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    let params = Params::new(m, t, p, Some(dk)).map_err(|e| e.to_string())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

#[test]
fn generated_phc_verifies_and_is_salted() {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    let hash = argon2id_verifier("example").unwrap();
    assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    let decoded = PasswordHash::new(&hash).unwrap();
    assert!(
        Argon2::default()
            .verify_password(b"example", &decoded)
            .is_ok()
    );
    assert_ne!(hash, argon2id_verifier("example").unwrap());

    let custom = argon2id_verifier_with_params("example", 16384, 2, 2, 32, 24).unwrap();
    assert!(custom.starts_with("$argon2id$v=19$m=16384,t=2,p=2$"));
    let decoded_custom = PasswordHash::new(&custom).unwrap();
    assert!(
        Argon2::default()
            .verify_password(b"example", &decoded_custom)
            .is_ok()
    );
}

#[test]
fn alias_url_validation_requires_https_without_userinfo() {
    assert_eq!(
        validate_alias_base_url(None, "https://app.simplelogin.io").unwrap(),
        "https://app.simplelogin.io"
    );
    assert_eq!(
        validate_alias_base_url(Some("https://sl.example.com/"), "https://app.simplelogin.io")
            .unwrap(),
        "https://sl.example.com"
    );
    assert!(
        validate_alias_base_url(Some("http://app.simplelogin.io"), "https://app.simplelogin.io")
            .is_err()
    );
    assert!(
        validate_alias_base_url(
            Some("https://user@app.simplelogin.io"),
            "https://app.simplelogin.io"
        )
        .is_err()
    );
}

#[tokio::test]
async fn alias_http_client_disables_redirects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });

    let client = build_alias_http_client().unwrap();
    let resp = client.get(format!("http://{addr}/test")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 302);
    let _ = srv.await;
}

#[test]
fn eff_wordlist_passphrase_defaults_clamping_and_entropy() {
    let words = eff_words();
    assert_eq!(words.len(), 7776);

    let defaults = GeneratorOptions::default();
    assert_eq!(defaults.word_count, 5);

    // Clamping below 4 enforces minimum 4 words
    let opts_low = GeneratorOptions {
        mode: GeneratorMode::Passphrase,
        word_count: 2,
        separator: '-',
        capitalize: false,
        include_number: false,
        ..GeneratorOptions::default()
    };
    let secret_low = generate_secret(&opts_low);
    let parts_low: Vec<&str> = secret_low.split('-').collect();
    assert_eq!(parts_low.len(), 4);
    for w in &parts_low {
        assert!(words.contains(w), "word {w} not in EFF 7,776 wordlist");
    }
    let (bits_4, _) = evaluate_secret_strength_bits(&secret_low, Some(&opts_low));
    assert_eq!(bits_4, 52);

    // Default 5-word passphrase entropy = ~65 bits
    let opts_5 = GeneratorOptions {
        mode: GeneratorMode::Passphrase,
        word_count: 5,
        separator: '-',
        capitalize: false,
        include_number: false,
        ..GeneratorOptions::default()
    };
    let secret_5 = generate_secret(&opts_5);
    assert_eq!(secret_5.split('-').count(), 5);
    let (bits_5, label_5) = evaluate_secret_strength_bits(&secret_5, Some(&opts_5));
    assert_eq!(bits_5, 65);
    assert_eq!(label_5, "中等");

    // include_number adds 3 bits
    let opts_5_num = GeneratorOptions {
        include_number: true,
        ..opts_5
    };
    let secret_5_num = generate_secret(&opts_5_num);
    let (bits_5_num, _) = evaluate_secret_strength_bits(&secret_5_num, Some(&opts_5_num));
    assert_eq!(bits_5_num, 68);
}
