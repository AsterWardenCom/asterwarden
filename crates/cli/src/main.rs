//! AsterWarden Native Rust CLI (`aw`)
//!
//! 1Password-CLI (`op`) inspired developer workflow:
//! - Automatically reuses the unlocked GPUI Desktop App via authenticated local IPC (<2ms, zero password re-entry!)
//! - Falls back cleanly to standalone headless mode for Linux servers / CI environments
//! - Includes `aw run --env-file .env -- <cmd>` for zero-disk-secret injection via `aw://<item>/<field>`

use anyhow::{bail, Result};
use asterwarden_core::{
    generator::{evaluate_secret_strength_bits, generate_secret, GeneratorMode, GeneratorOptions},
    portability::{export_bitwarden_csv, export_bitwarden_encrypted_json, export_bitwarden_json},
    send::NewTextSendParams,
    templates::{
        format_database_uri, format_env_vars, format_server_ssh_command, is_template_definition,
        resolve_template_id,
    },
    totp::generate_totp,
    wallet::{derive_wallet_from_mnemonic, generate_wallet, WalletChain},
    CipherType, DecryptedLogin, DecryptedUri, ServerConfig, ServerPreset, VaultItem,
    VaultLoginOutcome, VaultSend, VaultService, VaultStatus,
};
use asterwarden_core::store::resolve_safe_attachment_path;
use asterwarden_ipc::{
    constant_time_eq, generate_session_token, try_send_ipc, IpcCommand, IpcResponse,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "aw",
    version,
    about = "Aster Warden — Zero-Knowledge Bitwarden / Vaultwarden Native CLI (Desktop IPC & Standalone)"
)]
struct Cli {
    /// Interface language: auto | zh | en (or set AW_LANG env var)
    #[arg(long, global = true, default_value = "auto")]
    lang: String,
    #[command(subcommand)]
    command: Commands,
}

fn is_english_locale(cli_lang: &str) -> bool {
    let pick = if !cli_lang.eq_ignore_ascii_case("auto") && !cli_lang.trim().is_empty() {
        cli_lang.to_string()
    } else if let Ok(v) = std::env::var("AW_LANG") {
        v
    } else if let Ok(v) = std::env::var("LC_ALL").or_else(|_| std::env::var("LANG")) {
        v
    } else {
        #[cfg(windows)]
        {
            // Check Windows UI culture via system locale environment or fallback to zh-CN/en
            std::env::var("POWERSHELL_DISTRIBUTION_CHANNEL")
                .ok()
                .and(None)
                .unwrap_or_else(|| "zh-CN".to_string())
        }
        #[cfg(not(windows))]
        {
            "en".to_string()
        }
    };
    !pick.to_lowercase().starts_with("zh")
}

fn tr<'a>(en: bool, zh_s: &'a str, en_s: &'a str) -> &'a str {
    if en { en_s } else { zh_s }
}

#[derive(Subcommand)]
enum Commands {
    /// 查看当前账号与桌面端联动状态
    Status,
    /// 登录 Bitwarden Cloud (US/EU) 或自托管 Vaultwarden
    Login {
        /// 服务器地址（留空使用 Bitwarden US；输入 eu 使用 EU；或输入自托管 HTTPS URL）
        #[arg(short, long)]
        server: Option<String>,
        /// 登录邮箱
        #[arg(short, long)]
        email: String,
    },
    /// 同步最新密码库
    Sync,
    /// 搜索并列出条目（支持 --template <id> 按模板过滤）
    List {
        /// 搜索关键词
        query: Option<String>,
        /// 按扩展模板过滤（如 database / api_key / crypto_wallet / server / wifi）
        #[arg(short = 't', long)]
        template: Option<String>,
    },
    /// 获取单个条目（默认返回密码，支持 --field username|password|totp|uri|ssh|env|json|<自定义字段名>）
    Get {
        query: String,
        #[arg(short, long, default_value = "password")]
        field: String,
    },
    /// 生成标准加密货币钱包（支持 EVM / Solana / Bitcoin，BIP-39 12/24 词助记词）
    Wallet {
        /// 链类型：evm | sol | btc
        #[arg(short, long, default_value = "evm")]
        chain: String,
        /// 助记词词数：12 或 24
        #[arg(short, long, default_value_t = 12)]
        words: usize,
        /// 从标准输入读取可选 BIP-39 密码短语（Passphrase）
        #[arg(long)]
        passphrase_stdin: bool,
        /// 交互式隐藏输入可选 BIP-39 密码短语（Passphrase）
        #[arg(long)]
        prompt_passphrase: bool,
        /// 从标准输入读取已有 BIP-39 助记词并派生
        #[arg(long)]
        mnemonic_stdin: bool,
        /// 交互式隐藏输入已有 BIP-39 助记词并派生（留空则新生成）
        #[arg(long)]
        derive_mnemonic: bool,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 生成指定账号的实时 TOTP 一次性验证码
    Totp { query: String },
    /// 生成高强度随机密码 / 易记短语 / PIN
    Gen {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        passphrase: bool,
        #[arg(long)]
        pin: bool,
    },
    /// Bitwarden Send 加密分享管理
    Send {
        #[command(subcommand)]
        action: SendAction,
    },
    /// 读取 .env 中的 `aw://<item>/<field>` 占位符并直接注入子进程环境变量（密钥不落盘）
    Run {
        #[arg(long, default_value = ".env")]
        env_file: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// 锁定桌面端密码库
    Lock,
    /// 解锁桌面端密码库（支持主密码 / --pin / --biometric；支持 --password-stdin / --pin-stdin）
    Unlock {
        /// 使用本地 PIN 码解锁（交互式隐藏输入）
        #[arg(long)]
        pin: bool,
        /// 从标准输入读取本地 PIN 码
        #[arg(long)]
        pin_stdin: bool,
        /// 从标准输入读取主密码
        #[arg(long)]
        password_stdin: bool,
        /// 使用系统生物识别解锁（Windows Hello / Touch ID）
        #[arg(long)]
        biometric: bool,
    },
    /// 创建新登录条目（支持桌面端 IPC 实时联动）
    Create {
        #[arg(short, long)]
        name: String,
        #[arg(short, long, default_value = "")]
        username: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        prompt_password: bool,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        totp_stdin: bool,
        #[arg(long)]
        prompt_totp: bool,
        #[arg(long, default_value = "")]
        notes: String,
        /// 输出完整明文密钥（默认脱敏隐藏）
        #[arg(long, default_value_t = false)]
        show_secret: bool,
    },
    /// 编辑已有条目（自动记录 Bitwarden 密码历史）
    Edit {
        query: String,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        username: Option<String>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        prompt_password: bool,
        #[arg(long)]
        notes: Option<String>,
        /// 输出完整明文密钥（默认脱敏隐藏）
        #[arg(long, default_value_t = false)]
        show_secret: bool,
    },
    /// 删除条目（默认移入回收站，加 --permanent 彻底删除）
    Delete {
        id: String,
        #[arg(long)]
        permanent: bool,
    },
    /// 从回收站恢复条目
    Restore { id: String },
    /// 文件夹管理 (list / create / rename / delete)
    Folder {
        #[command(subcommand)]
        action: FolderAction,
    },
    /// 下载并解密条目附件
    Attachment {
        cipher_id: String,
        attachment_id: String,
        #[arg(short, long)]
        out: Option<String>,
    },
    /// 导出密码库（支持 json / csv / encrypted_json）
    Export {
        #[arg(short, long, default_value = "json")]
        format: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(short, long)]
        out: Option<String>,
    },
    /// 启动兼容 Bitwarden 的本地 REST HTTP API 服务 (127.0.0.1)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        hostname: String,
        #[arg(short, long, default_value_t = 8087)]
        port: u16,
        /// 允许绑定非回环地址（危险：仅在明确信任的网络环境下使用）
        #[arg(long, default_value_t = false)]
        allow_remote: bool,
    },
}

#[derive(Subcommand)]
enum FolderAction {
    List,
    Create { name: String },
    Rename { id: String, name: String },
    Delete { id: String },
}

#[derive(Subcommand)]
enum SendAction {
    /// 列出活跃 Send
    List,
    /// 创建加密文本 Send 并输出分享链接
    Create {
        #[arg(short, long)]
        name: String,
        #[arg(short, long)]
        text: String,
        #[arg(long, default_value_t = 168)]
        hours: i64,
        #[arg(long)]
        max_views: Option<u32>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        prompt_password: bool,
    },
    /// 删除 Send
    Delete { id: String },
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to write through symlink",
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.{}.{nanos}.tmp", std::process::id()));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Refusing to write through symlink",
            ));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn resolve_unique_item<'a>(items: &'a [VaultItem], query: &str) -> Result<&'a VaultItem> {
    let q = query.trim();
    if q.is_empty() {
        bail!("条目查询不能为空");
    }
    let by_id: Vec<&VaultItem> = items.iter().filter(|i| i.id == q).collect();
    if by_id.len() == 1 {
        return Ok(by_id[0]);
    }
    let exact_case: Vec<&VaultItem> = items.iter().filter(|i| i.name == q).collect();
    if exact_case.len() == 1 {
        return Ok(exact_case[0]);
    }
    if exact_case.len() > 1 {
        bail!(
            "存在 {} 个名为 `{q}` 的条目（匹配存在歧义），请改用唯一条目 ID 指定",
            exact_case.len()
        );
    }
    let exact_ci: Vec<&VaultItem> = items
        .iter()
        .filter(|i| i.name.eq_ignore_ascii_case(q))
        .collect();
    match exact_ci.len() {
        0 => bail!("未找到与 `{q}` 精确匹配的条目（请使用完整条目名称或条目 ID）"),
        1 => Ok(exact_ci[0]),
        n => bail!("存在 {n} 个名称匹配 `{q}` 的条目（匹配存在歧义），请改用唯一条目 ID 指定"),
    }
}

fn redact_item_for_cli_output(item: &VaultItem) -> VaultItem {
    let mut out = item.clone();
    if let Some(login) = out.login.as_mut() {
        if !login.password.is_empty() {
            login.password = "***REDACTED***".into();
        }
        if !login.totp.is_empty() {
            login.totp = "***REDACTED***".into();
        }
        for cred in &mut login.fido2_credentials {
            if !cred.key_value.is_empty() {
                cred.key_value = "***REDACTED***".into();
            }
        }
    }
    if let Some(card) = out.card.as_mut() {
        if !card.number.is_empty() {
            card.number = "***REDACTED***".into();
        }
        if !card.code.is_empty() {
            card.code = "***REDACTED***".into();
        }
    }
    if let Some(ssh) = out.ssh_key.as_mut() {
        if !ssh.private_key.is_empty() {
            ssh.private_key = "***REDACTED***".into();
        }
    }
    for hist in &mut out.password_history {
        if !hist.password.is_empty() {
            hist.password = "***REDACTED***".into();
        }
    }
    for field in &mut out.fields {
        if (field.hidden || field.field_type == 1) && !field.value.is_empty() {
            field.value = "***REDACTED***".into();
        }
    }
    out
}

fn format_cli_item_json(item: &VaultItem, show_secret: bool) -> Result<String> {
    if show_secret {
        Ok(serde_json::to_string_pretty(item)?)
    } else {
        Ok(serde_json::to_string_pretty(&redact_item_for_cli_output(item))?)
    }
}

fn prompt_unlock_standalone() -> Result<VaultService> {
    let mut svc = VaultService::load();
    if svc.status() == VaultStatus::LoggedOut {
        bail!("尚未登录，请先运行 `aw login --email <you>` 或打开 Aster Warden 桌面端");
    }
    let email = svc
        .account()
        .map(|a| a.email.clone())
        .unwrap_or_default();
    let pwd = Zeroizing::new(rpassword::prompt_password(format!("主密码 ({email}): "))?);
    svc.unlock(&pwd)?;
    Ok(svc)
}

fn verify_reprompt_cli(svc: &VaultService, item: &VaultItem) -> Result<()> {
    if !item.reprompt {
        return Ok(());
    }
    let email = svc
        .account()
        .map(|a| a.email.clone())
        .unwrap_or_default();
    let pwd = Zeroizing::new(rpassword::prompt_password(format!(
        "条目「{}」受主密码二次验证保护 ({email}): ",
        item.name
    ))?);
    svc.verify_master_password(&pwd)?;
    Ok(())
}

fn verify_reprompt_by_id_cli(svc: &VaultService, item_id: &str) -> Result<()> {
    if let Some(item) = svc
        .items
        .iter()
        .chain(&svc.trashed_items)
        .find(|i| i.id == item_id)
    {
        verify_reprompt_cli(svc, item)?;
    }
    Ok(())
}

fn is_reprompt_ipc_err(msg: &str) -> bool {
    msg.contains("REPROMPT_REQUIRED")
}

fn read_secret_from_stdin() -> Result<String> {
    use std::io::Read;
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    if buf.ends_with('\n') {
        buf.pop();
        if buf.ends_with('\r') {
            buf.pop();
        }
    }
    Ok(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlockMethod {
    PasswordPrompt,
    PasswordStdin,
    PinPrompt,
    PinStdin,
    Biometric,
}

fn resolve_unlock_method(
    pin: bool,
    pin_stdin: bool,
    password_stdin: bool,
    biometric: bool,
) -> Result<UnlockMethod> {
    let uses_pin = pin || pin_stdin;
    if biometric && (uses_pin || password_stdin) {
        bail!("`--biometric` 不能与 `--pin` / `--pin-stdin` / `--password-stdin` 同时使用");
    }
    if uses_pin && password_stdin {
        bail!("不能同时使用 PIN 解锁参数与 `--password-stdin`");
    }
    if pin && pin_stdin {
        bail!("不能同时使用 `--pin` 和 `--pin-stdin`");
    }
    if biometric {
        Ok(UnlockMethod::Biometric)
    } else if pin_stdin {
        Ok(UnlockMethod::PinStdin)
    } else if pin {
        Ok(UnlockMethod::PinPrompt)
    } else if password_stdin {
        Ok(UnlockMethod::PasswordStdin)
    } else {
        Ok(UnlockMethod::PasswordPrompt)
    }
}

fn validate_stdin_conflict(
    flag_a: bool,
    name_a: &str,
    flag_b: bool,
    name_b: &str,
) -> Result<()> {
    if flag_a && flag_b {
        bail!("不能同时使用 `{name_a}` 和 `{name_b}`（标准输入只能提供单个机密）");
    }
    Ok(())
}

fn read_optional_secret_with<R, P>(
    from_stdin: bool,
    prompt: bool,
    stdin_flag: &str,
    prompt_flag: &str,
    prompt_label: &str,
    read_stdin: &mut R,
    prompt_fn: &mut P,
) -> Result<Option<Zeroizing<String>>>
where
    R: FnMut() -> Result<String>,
    P: FnMut(&str) -> Result<String>,
{
    if from_stdin && prompt {
        bail!("不能同时使用 `{stdin_flag}` 和 `{prompt_flag}`");
    }
    if from_stdin {
        Ok(Some(Zeroizing::new(read_stdin()?)))
    } else if prompt {
        Ok(Some(Zeroizing::new(prompt_fn(prompt_label)?)))
    } else {
        Ok(None)
    }
}

fn resolve_wallet_secrets<R, P>(
    passphrase_stdin: bool,
    prompt_passphrase: bool,
    mnemonic_stdin: bool,
    derive_mnemonic: bool,
    mut read_stdin: R,
    mut prompt_fn: P,
) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>)>
where
    R: FnMut() -> Result<String>,
    P: FnMut(&str) -> Result<String>,
{
    validate_stdin_conflict(
        passphrase_stdin,
        "--passphrase-stdin",
        mnemonic_stdin,
        "--mnemonic-stdin",
    )?;
    let passphrase = read_optional_secret_with(
        passphrase_stdin,
        prompt_passphrase,
        "--passphrase-stdin",
        "--prompt-passphrase",
        "BIP-39 Passphrase: ",
        &mut read_stdin,
        &mut prompt_fn,
    )?
    .unwrap_or_else(|| Zeroizing::new(String::new()));
    let mnemonic = read_optional_secret_with(
        mnemonic_stdin,
        derive_mnemonic,
        "--mnemonic-stdin",
        "--derive-mnemonic",
        "BIP-39 Mnemonic: ",
        &mut read_stdin,
        &mut prompt_fn,
    )?;
    if let Some(ref phrase) = mnemonic {
        if phrase.trim().is_empty() {
            bail!("助记词不能为空");
        }
    }
    Ok((passphrase, mnemonic))
}

fn resolve_create_secrets<R, P>(
    password_stdin: bool,
    prompt_password: bool,
    totp_stdin: bool,
    prompt_totp: bool,
    mut read_stdin: R,
    mut prompt_fn: P,
) -> Result<(Option<Zeroizing<String>>, Zeroizing<String>)>
where
    R: FnMut() -> Result<String>,
    P: FnMut(&str) -> Result<String>,
{
    validate_stdin_conflict(
        password_stdin,
        "--password-stdin",
        totp_stdin,
        "--totp-stdin",
    )?;
    let password = read_optional_secret_with(
        password_stdin,
        prompt_password,
        "--password-stdin",
        "--prompt-password",
        "Password: ",
        &mut read_stdin,
        &mut prompt_fn,
    )?;
    let totp = read_optional_secret_with(
        totp_stdin,
        prompt_totp,
        "--totp-stdin",
        "--prompt-totp",
        "TOTP Secret: ",
        &mut read_stdin,
        &mut prompt_fn,
    )?
    .unwrap_or_else(|| Zeroizing::new(String::new()));
    Ok((password, totp))
}

fn extract_field(item: &VaultItem, field: &str) -> Result<String> {
    match field.to_lowercase().as_str() {
        "json" => Ok(serde_json::to_string_pretty(item)?),
        "username" | "user" => Ok(item
            .login
            .as_ref()
            .map(|l| l.username.clone())
            .unwrap_or_default()),
        "password" | "pass" => Ok(item
            .login
            .as_ref()
            .map(|l| l.password.clone())
            .unwrap_or_default()),
        "totp" | "otp" => {
            let secret = item
                .login
                .as_ref()
                .map(|l| l.totp.as_str())
                .unwrap_or("");
            let code = generate_totp(secret)
                .ok_or_else(|| anyhow::anyhow!("条目「{}」未配置 TOTP", item.name))?;
            Ok(code.code)
        }
        "notes" => Ok(item.notes.clone()),
        "uri" | "dsn" | "connection_uri" => format_database_uri(item)
            .ok_or_else(|| anyhow::anyhow!("条目「{}」缺少数据库连接信息", item.name)),
        "ssh" | "ssh_command" => format_server_ssh_command(item)
            .ok_or_else(|| anyhow::anyhow!("条目「{}」缺少服务器主机信息", item.name)),
        "env" | "dotenv" => format_env_vars(item)
            .ok_or_else(|| anyhow::anyhow!("条目「{}」缺少环境变量内容", item.name)),
        other => {
            for f in &item.fields {
                if f.name.eq_ignore_ascii_case(other) {
                    return Ok(f.value.clone());
                }
            }
            bail!("未找到字段 `{other}`")
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let en = is_english_locale(&cli.lang);

    match cli.command {
        Commands::Status => {
            match try_send_ipc(IpcCommand::Status).await? {
                Some(IpcResponse::Ok { data }) => {
                    println!("{}", tr(en, "模式: 桌面端 IPC 联动", "Mode: Desktop IPC Connected"));
                    println!("{}", serde_json::to_string_pretty(&data)?);
                    return Ok(());
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {}
            }
            let svc = VaultService::load();
            match svc.account() {
                Some(acc) => {
                    println!("{}", tr(en, "模式: 独立 CLI（桌面端未运行）", "Mode: Standalone CLI (Desktop not running)"));
                    println!("{}: {} ({:?})", tr(en, "账号", "Account"), acc.email, acc.server.preset);
                    println!("{}: {:?}", tr(en, "状态", "Status"), svc.status());
                }
                None => println!(
                    "{}",
                    tr(
                        en,
                        "尚未登录。运行 `aw login --email <邮箱>` 开始。",
                        "Not signed in. Run `aw login --email <email>` to get started."
                    )
                ),
            }
        }

        Commands::Login { server, email } => {
            let server_cfg = match server.as_deref() {
                None | Some("us") => ServerConfig {
                    preset: ServerPreset::Us,
                    base_url: None,
                },
                Some("eu") => ServerConfig {
                    preset: ServerPreset::Eu,
                    base_url: None,
                },
                Some(url) => ServerConfig {
                    preset: ServerPreset::Custom,
                    base_url: Some(url.to_string()),
                },
            };

            let password = Zeroizing::new(rpassword::prompt_password("Master Password: ")?);
            let mut svc = VaultService::load();

            match svc.login(server_cfg.clone(), &email, &password, None, None).await? {
                VaultLoginOutcome::Unlocked => {
                    println!("✅ 登录并同步成功！共 {} 个条目。", svc.items.len());
                }
                VaultLoginOutcome::Challenge(ch) => {
                    println!("需要二次验证 ({}): {}", ch.kind, ch.message);
                    if ch.kind == "new_device" {
                        let otp = Zeroizing::new(rpassword::prompt_password("邮箱新设备验证码: ")?);
                        match svc
                            .login(server_cfg, &email, &password, None, Some(&otp))
                            .await?
                        {
                            VaultLoginOutcome::Unlocked => {
                                println!("✅ 登录成功！共 {} 个条目。", svc.items.len());
                            }
                            _ => bail!("验证未通过"),
                        }
                    } else if ch.providers.contains(&7) && ch.providers.len() == 1 {
                        bail!("该账号仅启用了 Passkey (WebAuthn) 两步验证，请在 AsterWarden 桌面端完成 Passkey 登录后，CLI 会自动通过 IPC 复用桌面端登录态！");
                    } else {
                        let provider = if ch.providers.contains(&0) {
                            0
                        } else {
                            *ch.providers.first().unwrap_or(&0)
                        };
                        let code = Zeroizing::new(rpassword::prompt_password(format!(
                            "两步验证码 (Provider {provider}): "
                        ))?);
                        match svc
                            .login(server_cfg, &email, &password, Some((provider, &code, true)), None)
                            .await?
                        {
                            VaultLoginOutcome::Unlocked => {
                                println!("✅ 登录成功！共 {} 个条目。", svc.items.len());
                            }
                            _ => bail!("两步验证未通过"),
                        }
                    }
                }
            }
        }

        Commands::Sync => {
            if let Some(resp) = try_send_ipc(IpcCommand::Sync).await? {
                match resp {
                    IpcResponse::Ok { data } => {
                        println!("✅ 已通过桌面端同步: {data}");
                        return Ok(());
                    }
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
            svc.sync().await?;
            println!("✅ 同步完成，共 {} 个条目。", svc.items.len());
        }

        Commands::List { query, template } => {
            let items: Vec<VaultItem> = match try_send_ipc(IpcCommand::List {
                query: query.clone(),
            })
            .await?
            {
                Some(IpcResponse::Ok { data }) => serde_json::from_value(data)?,
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let svc = prompt_unlock_standalone()?;
                    svc.search_items(query.as_deref().unwrap_or(""))
                }
            };
            let filter_tpl = template.as_deref().map(|s| s.trim().to_lowercase());
            for item in items {
                if is_template_definition(&item) {
                    continue;
                }
                let tpl_id = resolve_template_id(&item);
                if let Some(ref wanted) = filter_tpl {
                    if tpl_id.map(|t| t.to_lowercase()) != Some(wanted.clone()) {
                        continue;
                    }
                }
                let kind_label = tpl_id
                    .map(|t| format!("[{t}]"))
                    .unwrap_or_else(|| item.cipher_type.label().to_string());
                println!("{:<24}  {:<16}  {}", item.name, kind_label, item.subtitle());
            }
        }

        Commands::Wallet {
            chain,
            words,
            passphrase_stdin,
            prompt_passphrase,
            mnemonic_stdin,
            derive_mnemonic,
            json,
        } => {
            let (passphrase, mnemonic) = resolve_wallet_secrets(
                passphrase_stdin,
                prompt_passphrase,
                mnemonic_stdin,
                derive_mnemonic,
                read_secret_from_stdin,
                |lbl| Ok(rpassword::prompt_password(lbl)?),
            )?;
            let parsed_chain = WalletChain::from_str_loose(&chain).map_err(|e| anyhow::anyhow!(e))?;
            let wallet = if let Some(phrase) = mnemonic {
                derive_wallet_from_mnemonic(parsed_chain, &phrase, &passphrase)
            } else {
                generate_wallet(parsed_chain, words, &passphrase)
            }
            .map_err(|e| anyhow::anyhow!(e))?;

            if json {
                println!("{}", serde_json::to_string_pretty(&wallet)?);
            } else {
                println!("Network:         {}", wallet.network);
                println!("Address:         {}", wallet.address);
                println!("Public Key:      {}", wallet.public_key);
                println!("Derivation Path: {}", wallet.derivation_path);
                println!("Private Key:     {}", wallet.private_key);
                println!("Seed Phrase:     {}", wallet.mnemonic);
            }
        }

        Commands::Get { query, field } => {
            let item: VaultItem = match try_send_ipc(IpcCommand::Get {
                query: query.clone(),
            })
            .await?
            {
                Some(IpcResponse::Ok { data }) => serde_json::from_value(data)?,
                Some(IpcResponse::Err { message }) if is_reprompt_ipc_err(&message) => {
                    let svc = prompt_unlock_standalone()?;
                    let found = svc
                        .search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?;
                    verify_reprompt_cli(&svc, &found)?;
                    found
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let svc = prompt_unlock_standalone()?;
                    let found = svc
                        .search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?;
                    verify_reprompt_cli(&svc, &found)?;
                    found
                }
            };
            println!("{}", extract_field(&item, &field)?);
        }

        Commands::Totp { query } => {
            if let Some(resp) = try_send_ipc(IpcCommand::Totp {
                query: query.clone(),
            })
            .await?
            {
                match resp {
                    IpcResponse::Ok { data } => {
                        println!(
                            "{}  (剩余 {}s)",
                            data["formatted"].as_str().unwrap_or(""),
                            data["remainingSecs"].as_u64().unwrap_or(0)
                        );
                        return Ok(());
                    }
                    IpcResponse::Err { message } if is_reprompt_ipc_err(&message) => {}
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let svc = prompt_unlock_standalone()?;
            for item in svc.search_items(&query) {
                if let Some(login) = &item.login {
                    if !login.totp.is_empty() {
                        verify_reprompt_cli(&svc, &item)?;
                        if let Some(code) = generate_totp(&login.totp) {
                            println!("{}  (剩余 {}s)", code.formatted, code.remaining_secs);
                            return Ok(());
                        }
                    }
                }
            }
            bail!("未找到匹配「{query}」且配置了 TOTP 的账号");
        }

        Commands::Gen {
            length,
            passphrase,
            pin,
        } => {
            let mode = if passphrase {
                GeneratorMode::Passphrase
            } else if pin {
                GeneratorMode::Pin
            } else {
                GeneratorMode::Password
            };
            let opts = GeneratorOptions {
                mode,
                length,
                ..Default::default()
            };
            let secret = generate_secret(&opts);
            let (bits, label) = evaluate_secret_strength_bits(&secret, Some(&opts));
            println!("{secret}");
            eprintln!("强度: {label} ({bits} bits)");
        }

        Commands::Send { action } => match action {
            SendAction::List => {
                let sends: Vec<VaultSend> = match try_send_ipc(IpcCommand::SendList).await? {
                    Some(IpcResponse::Ok { data }) => serde_json::from_value(data)?,
                    Some(IpcResponse::Err { message }) => bail!(message),
                    None => {
                        let mut svc = prompt_unlock_standalone()?;
                        let _ = svc.refresh_sends().await;
                        svc.sends
                    }
                };
                for s in sends {
                    println!("{} | {} | 访问 {} 次 | {}", s.id, s.name, s.access_count, s.share_url);
                }
            }
            SendAction::Create {
                name,
                text,
                hours,
                max_views,
                password_stdin,
                prompt_password,
            } => {
                let password = read_optional_secret_with(
                    password_stdin,
                    prompt_password,
                    "--password-stdin",
                    "--prompt-password",
                    "Send Password: ",
                    &mut read_secret_from_stdin,
                    &mut |lbl| Ok(rpassword::prompt_password(lbl)?),
                )?;
                let mut svc = prompt_unlock_standalone()?;
                let created = svc
                    .create_text_send(&NewTextSendParams {
                        name,
                        text,
                        notes: None,
                        hidden: true,
                        deletion_hours: hours,
                        max_access_count: max_views,
                        password: password.as_deref().map(|p| p.as_str().to_string()),
                        hide_email: true,
                    })
                    .await?;
                println!("✅ Send 已创建:\n{}", created.share_url);
            }
            SendAction::Delete { id } => {
                let mut svc = prompt_unlock_standalone()?;
                svc.delete_send(&id).await?;
                println!("✅ Send `{id}` 已删除");
            }
        },

        Commands::Run { env_file, cmd } => {
            let content = std::fs::read_to_string(&env_file)?;
            let mut env_overrides: HashMap<String, String> = HashMap::new();
            let mut standalone_svc: Option<VaultService> = None;
            let mut ipc_items_cache: Option<Option<Vec<VaultItem>>> = None;

            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if let Some(ref_path) = val.strip_prefix("aw://") {
                        let (item_q, field) = ref_path
                            .split_once('/')
                            .unwrap_or((ref_path, "password"));
                        if ipc_items_cache.is_none() && standalone_svc.is_none() {
                            match try_send_ipc(IpcCommand::List { query: None }).await? {
                                Some(IpcResponse::Ok { data }) => {
                                    let items: Vec<VaultItem> = serde_json::from_value(data)?;
                                    ipc_items_cache = Some(Some(items));
                                }
                                Some(IpcResponse::Err { message }) => bail!(message),
                                None => {
                                    ipc_items_cache = Some(None);
                                }
                            }
                        }
                        let resolved = match ipc_items_cache.as_ref().and_then(|c| c.as_ref()) {
                            Some(items) => {
                                let matched = resolve_unique_item(items, item_q)?;
                                if matched.reprompt {
                                    if standalone_svc.is_none() {
                                        standalone_svc = Some(prompt_unlock_standalone()?);
                                    }
                                    let svc = standalone_svc.as_ref().unwrap();
                                    let item = resolve_unique_item(&svc.items, &matched.id)?;
                                    verify_reprompt_cli(svc, item)?;
                                    extract_field(item, field)?
                                } else {
                                    extract_field(matched, field)?
                                }
                            }
                            None => {
                                if standalone_svc.is_none() {
                                    standalone_svc = Some(prompt_unlock_standalone()?);
                                }
                                let svc = standalone_svc.as_ref().unwrap();
                                let item = resolve_unique_item(&svc.items, item_q)?;
                                verify_reprompt_cli(svc, item)?;
                                extract_field(item, field)?
                            }
                        };
                        env_overrides.insert(key, resolved);
                    } else {
                        env_overrides.insert(key, val.to_string());
                    }
                }
            }

            let status = Command::new(&cmd[0])
                .args(&cmd[1..])
                .envs(&env_overrides)
                .status()?;
            std::process::exit(status.code().unwrap_or(1));
        }

        Commands::Lock => {
            match try_send_ipc(IpcCommand::Lock).await? {
                Some(IpcResponse::Ok { .. }) => {
                    println!(
                        "{}",
                        tr(
                            en,
                            "🔒 已锁定 Aster Warden 桌面端密码库",
                            "🔒 Aster Warden desktop vault locked"
                        )
                    );
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    println!(
                        "{}",
                        tr(
                            en,
                            "桌面端未运行（独立 CLI 退出后内存密钥已自动清零）。",
                            "Desktop is not running (standalone CLI zeroizes keys automatically on exit)."
                        )
                    );
                }
            }
        }

        Commands::Unlock {
            pin,
            pin_stdin,
            password_stdin,
            biometric,
        } => {
            let method = resolve_unlock_method(pin, pin_stdin, password_stdin, biometric)?;
            match try_send_ipc(IpcCommand::Status).await? {
                Some(IpcResponse::Ok { data }) => {
                    let status = data["status"].as_str().unwrap_or("");
                    let email = data["email"].as_str().unwrap_or("");
                    if status == "logged_out" {
                        bail!(
                            "{}",
                            tr(
                                en,
                                "桌面端尚未登录，请先运行 `aw login --email <you>` 或在桌面端登录",
                                "Desktop is not signed in. Run `aw login --email <you>` or sign in via Desktop first."
                            )
                        );
                    }
                    if status == "unlocked" {
                        println!(
                            "{}",
                            if en {
                                format!("🔓 Aster Warden desktop vault is already unlocked ({email}).")
                            } else {
                                format!("🔓 Aster Warden 桌面端密码库已处于解锁状态（{email}）。")
                            }
                        );
                        return Ok(());
                    }

                    let ipc_cmd = match method {
                        UnlockMethod::Biometric => IpcCommand::UnlockBiometric {
                            email: None,
                            server: None,
                            require_biometric: Some(true),
                        },
                        UnlockMethod::PinStdin => {
                            let val = Zeroizing::new(read_secret_from_stdin()?);
                            if val.trim().is_empty() {
                                bail!("{}", tr(en, "PIN 码不能为空", "PIN cannot be empty"));
                            }
                            IpcCommand::UnlockPin {
                                pin: val.to_string(),
                            }
                        }
                        UnlockMethod::PinPrompt => {
                            let prompt = if en {
                                format!("Local PIN ({email}): ")
                            } else {
                                format!("本地 PIN 码 ({email}): ")
                            };
                            let val = Zeroizing::new(rpassword::prompt_password(prompt)?);
                            if val.trim().is_empty() {
                                bail!("{}", tr(en, "PIN 码不能为空", "PIN cannot be empty"));
                            }
                            IpcCommand::UnlockPin {
                                pin: val.to_string(),
                            }
                        }
                        UnlockMethod::PasswordStdin => {
                            let val = Zeroizing::new(read_secret_from_stdin()?);
                            if val.is_empty() {
                                bail!(
                                    "{}",
                                    tr(en, "主密码不能为空", "Master password cannot be empty")
                                );
                            }
                            IpcCommand::UnlockPassword {
                                password: val.to_string(),
                            }
                        }
                        UnlockMethod::PasswordPrompt => {
                            let prompt = if en {
                                format!("Master Password ({email}): ")
                            } else {
                                format!("主密码 ({email}): ")
                            };
                            let val = Zeroizing::new(rpassword::prompt_password(prompt)?);
                            if val.is_empty() {
                                bail!(
                                    "{}",
                                    tr(en, "主密码不能为空", "Master password cannot be empty")
                                );
                            }
                            IpcCommand::UnlockPassword {
                                password: val.to_string(),
                            }
                        }
                    };

                    match try_send_ipc(ipc_cmd).await? {
                        Some(IpcResponse::Ok { data }) => {
                            let unlocked_email = data["email"].as_str().unwrap_or(email);
                            let count = data["itemCount"].as_u64().unwrap_or(0);
                            println!(
                                "{}",
                                if en {
                                    format!("🔓 Aster Warden desktop vault unlocked ({unlocked_email}, {count} items).")
                                } else {
                                    format!("🔓 已解锁 Aster Warden 桌面端密码库（{unlocked_email}，共 {count} 个条目）。")
                                }
                            );
                        }
                        Some(IpcResponse::Err { message }) => bail!(message),
                        None => bail!(
                            "{}",
                            tr(
                                en,
                                "桌面端连接已断开，请重试。",
                                "Lost connection to Aster Warden Desktop. Please retry."
                            )
                        ),
                    }
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    // Standalone fallback: verify credentials locally and inform the user that
                    // standalone CLI does not keep keys resident in memory after exit.
                    let mut svc = VaultService::load();
                    if svc.status() == VaultStatus::LoggedOut {
                        bail!(
                            "{}",
                            tr(
                                en,
                                "尚未登录，请先运行 `aw login --email <you>` 或启动 Aster Warden 桌面端",
                                "Not signed in. Run `aw login --email <you>` or launch Aster Warden Desktop first."
                            )
                        );
                    }
                    let email = svc
                        .account()
                        .map(|a| a.email.clone())
                        .unwrap_or_default();
                    match method {
                        UnlockMethod::Biometric => {
                            svc.unlock_with_biometric().await?;
                        }
                        UnlockMethod::PinStdin => {
                            let val = Zeroizing::new(read_secret_from_stdin()?);
                            svc.unlock_with_pin(&val)?;
                        }
                        UnlockMethod::PinPrompt => {
                            let prompt = if en {
                                format!("Local PIN ({email}): ")
                            } else {
                                format!("本地 PIN 码 ({email}): ")
                            };
                            let val = Zeroizing::new(rpassword::prompt_password(prompt)?);
                            svc.unlock_with_pin(&val)?;
                        }
                        UnlockMethod::PasswordStdin => {
                            let val = Zeroizing::new(read_secret_from_stdin()?);
                            svc.unlock(&val)?;
                        }
                        UnlockMethod::PasswordPrompt => {
                            let prompt = if en {
                                format!("Master Password ({email}): ")
                            } else {
                                format!("主密码 ({email}): ")
                            };
                            let val = Zeroizing::new(rpassword::prompt_password(prompt)?);
                            svc.unlock(&val)?;
                        }
                    }
                    println!(
                        "{}",
                        if en {
                            format!(
                                "✅ Credentials verified ({email}, {} items). Desktop is not running, so standalone CLI zeroizes keys on exit; launch Aster Warden Desktop to keep the vault unlocked across commands.",
                                svc.items.len()
                            )
                        } else {
                            format!(
                                "✅ 凭据验证通过（{email}，共 {} 个条目）。当前桌面端未运行，独立 CLI 退出后会自动清零内存密钥；启动 Aster Warden 桌面端后再执行 `aw unlock` 即可跨命令保持解锁状态。",
                                svc.items.len()
                            )
                        }
                    );
                }
            }
        }

        Commands::Create {
            name,
            username,
            password_stdin,
            prompt_password,
            uri,
            totp_stdin,
            prompt_totp,
            notes,
            show_secret,
        } => {
            let (password, totp) = resolve_create_secrets(
                password_stdin,
                prompt_password,
                totp_stdin,
                prompt_totp,
                read_secret_from_stdin,
                |lbl| Ok(rpassword::prompt_password(lbl)?),
            )?;
            let pwd = Zeroizing::new(
                password
                    .as_deref()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_else(|| generate_secret(&GeneratorOptions::default())),
            );
            let uris: Vec<String> = uri.into_iter().filter(|u| !u.trim().is_empty()).collect();
            let uri_items: Vec<DecryptedUri> = uris
                .iter()
                .map(|u| DecryptedUri {
                    uri: u.clone(),
                    match_type: None,
                })
                .collect();
            let item = VaultItem {
                id: String::new(),
                organization_id: None,
                folder_id: None,
                collection_ids: vec![],
                cipher_type: CipherType::Login,
                name,
                notes,
                favorite: false,
                reprompt: false,
                login: Some(DecryptedLogin {
                    username,
                    password: pwd.as_str().to_string(),
                    totp: totp.as_str().to_string(),
                    uris,
                    uri_items,
                    has_passkey: false,
                    password_revision_date: None,
                    fido2_credentials: vec![],
                    fido2_credentials_modified: false,
                }),
                card: None,
                identity: None,
                ssh_key: None,
                fields: vec![],
                password_history: vec![],
                attachments: vec![],
                creation_date: None,
                revision_date: None,
                deleted_date: None,
                archived_date: None,
                local_version: None,
            };
            if let Some(resp) = try_send_ipc(IpcCommand::SaveItem { item: item.clone() }).await? {
                match resp {
                    IpcResponse::Ok { data } => {
                        let saved: VaultItem = serde_json::from_value(data)?;
                        println!("{}", format_cli_item_json(&saved, show_secret)?);
                        return Ok(());
                    }
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
            if svc.is_v2_session() {
                #[cfg(feature = "v2-create")]
                {
                    let account = svc
                        .active_account_id()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                    let shared = tokio::sync::Mutex::new(svc);
                    let id = VaultService::change_project(
                        &shared,
                        &account,
                        asterwarden_core::ProjectChange::Save {
                            item: Box::new(item),
                        },
                    )
                    .await?;
                    let saved = shared
                        .lock()
                        .await
                        .items
                        .iter()
                        .find(|i| i.id == id)
                        .cloned();
                    if let Some(saved) = saved {
                        println!("{}", format_cli_item_json(&saved, show_secret)?);
                    }
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            let saved = svc.save_item(item).await?;
            let _ = svc.flush_pending_ops().await;
            println!("{}", format_cli_item_json(&saved, show_secret)?);
        }

        Commands::Edit {
            query,
            name,
            username,
            password_stdin,
            prompt_password,
            notes,
            show_secret,
        } => {
            let password = read_optional_secret_with(
                password_stdin,
                prompt_password,
                "--password-stdin",
                "--prompt-password",
                "New Password: ",
                &mut read_secret_from_stdin,
                &mut |lbl| Ok(rpassword::prompt_password(lbl)?),
            )?;
            let (mut item, ipc_available): (VaultItem, bool) = match try_send_ipc(IpcCommand::Get {
                query: query.clone(),
            })
            .await?
            {
                Some(IpcResponse::Ok { data }) => (serde_json::from_value(data)?, true),
                Some(IpcResponse::Err { message }) if is_reprompt_ipc_err(&message) => {
                    let svc = prompt_unlock_standalone()?;
                    let found = svc
                        .search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?;
                    verify_reprompt_cli(&svc, &found)?;
                    (found, false)
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let svc = prompt_unlock_standalone()?;
                    let found = svc
                        .search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?;
                    verify_reprompt_cli(&svc, &found)?;
                    (found, false)
                }
            };
            if let Some(n) = name {
                item.name = n;
            }
            if let Some(nt) = notes {
                item.notes = nt;
            }
            if let Some(login) = item.login.as_mut() {
                if let Some(u) = username {
                    login.username = u;
                }
                if let Some(p) = password {
                    login.password = p.to_string();
                }
            }
            if ipc_available {
                if let Some(resp) =
                    try_send_ipc(IpcCommand::SaveItem { item: item.clone() }).await?
                {
                    match resp {
                        IpcResponse::Ok { data } => {
                            let saved: VaultItem = serde_json::from_value(data)?;
                            println!("{}", format_cli_item_json(&saved, show_secret)?);
                            return Ok(());
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                }
            }
            let mut svc = prompt_unlock_standalone()?;
            if svc.is_v2_session() {
                #[cfg(feature = "v2-create")]
                {
                    if item.organization_id.is_some() {
                        let saved = svc.save_org_item_v2(item).await?;
                        println!("{}", format_cli_item_json(&saved, show_secret)?);
                        return Ok(());
                    }
                    let account = svc
                        .active_account_id()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                    let shared = tokio::sync::Mutex::new(svc);
                    let id = VaultService::change_project(
                        &shared,
                        &account,
                        asterwarden_core::ProjectChange::Save {
                            item: Box::new(item),
                        },
                    )
                    .await?;
                    let saved = shared
                        .lock()
                        .await
                        .items
                        .iter()
                        .find(|i| i.id == id)
                        .cloned();
                    if let Some(saved) = saved {
                        println!("{}", format_cli_item_json(&saved, show_secret)?);
                    }
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            let saved = svc.save_item(item).await?;
            let _ = svc.flush_pending_ops().await;
            println!("{}", format_cli_item_json(&saved, show_secret)?);
        }

        Commands::Delete { id, permanent } => {
            let cmd = if permanent {
                IpcCommand::PermanentDeleteItem { id: id.clone() }
            } else {
                IpcCommand::DeleteItem { id: id.clone() }
            };
            if let Some(resp) = try_send_ipc(cmd).await? {
                match resp {
                    IpcResponse::Ok { .. } => {
                        println!("✅ 已删除条目 `{id}`");
                        return Ok(());
                    }
                    IpcResponse::Err { message } if is_reprompt_ipc_err(&message) => {}
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
            verify_reprompt_by_id_cli(&svc, &id)?;
            if permanent
                && !svc
                    .trashed_items
                    .iter()
                    .any(|i| i.id == id && i.deleted_date.is_some())
            {
                bail!("只能彻底删除回收站中的项目，请先移入回收站");
            }
            if svc.is_v2_session() {
                #[cfg(feature = "v2-create")]
                {
                    if svc.is_org_item(&id) {
                        if permanent {
                            svc.org_item_action_v2(&id, "permanent_delete", true).await?;
                        } else {
                            svc.org_item_action_v2(&id, "trash", true).await?;
                        }
                    } else {
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                        let shared = tokio::sync::Mutex::new(svc);
                        let change = if permanent {
                            asterwarden_core::ProjectChange::PermanentDelete { id: id.clone() }
                        } else {
                            asterwarden_core::ProjectChange::Trash {
                                id: id.clone(),
                                deleted: true,
                            }
                        };
                        VaultService::change_project(&shared, &account, change).await?;
                    }
                    println!("✅ 已删除条目 `{id}`");
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            if permanent {
                svc.permanent_delete_item(&id).await?;
            } else {
                svc.delete_item(&id).await?;
            }
            let _ = svc.flush_pending_ops().await;
            println!("✅ 已删除条目 `{id}`");
        }

        Commands::Restore { id } => {
            if let Some(resp) = try_send_ipc(IpcCommand::RestoreItem { id: id.clone() }).await? {
                match resp {
                    IpcResponse::Ok { .. } => {
                        println!("✅ 已恢复条目 `{id}`");
                        return Ok(());
                    }
                    IpcResponse::Err { message } if is_reprompt_ipc_err(&message) => {}
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
            verify_reprompt_by_id_cli(&svc, &id)?;
            if svc.is_v2_session() {
                #[cfg(feature = "v2-create")]
                {
                    if svc.is_org_item(&id) {
                        svc.org_item_action_v2(&id, "trash", false).await?;
                    } else {
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                        let shared = tokio::sync::Mutex::new(svc);
                        VaultService::change_project(
                            &shared,
                            &account,
                            asterwarden_core::ProjectChange::Trash {
                                id: id.clone(),
                                deleted: false,
                            },
                        )
                        .await?;
                    }
                    println!("✅ 已恢复条目 `{id}`");
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            svc.restore_item(&id).await?;
            let _ = svc.flush_pending_ops().await;
            println!("✅ 已恢复条目 `{id}`");
        }

        Commands::Folder { action } => match action {
            FolderAction::List => {
                if let Some(resp) = try_send_ipc(IpcCommand::FolderList).await? {
                    match resp {
                        IpcResponse::Ok { data } => {
                            println!("{}", serde_json::to_string_pretty(&data)?);
                            return Ok(());
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                }
                let svc = prompt_unlock_standalone()?;
                println!("{}", serde_json::to_string_pretty(&svc.folders)?);
            }
            FolderAction::Create { name } => {
                if let Some(resp) = try_send_ipc(IpcCommand::CreateFolder { name: name.clone() }).await? {
                    match resp {
                        IpcResponse::Ok { data } => {
                            println!("{}", serde_json::to_string_pretty(&data)?);
                            return Ok(());
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                }
                let mut svc = prompt_unlock_standalone()?;
                if svc.is_v2_session() {
                    #[cfg(feature = "v2-create")]
                    {
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                        let shared = tokio::sync::Mutex::new(svc);
                        let id = VaultService::change_project(
                            &shared,
                            &account,
                            asterwarden_core::ProjectChange::CreateFolder { name },
                        )
                        .await?;
                        let folder = shared
                            .lock()
                            .await
                            .folders
                            .iter()
                            .find(|f| f.id == id)
                            .cloned();
                        println!("{}", serde_json::to_string_pretty(&folder)?);
                        return Ok(());
                    }
                    #[cfg(not(feature = "v2-create"))]
                    bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
                }
                let f = svc.create_folder(&name).await?;
                let _ = svc.flush_pending_ops().await;
                println!("{}", serde_json::to_string_pretty(&f)?);
            }
            FolderAction::Rename { id, name } => {
                if let Some(resp) = try_send_ipc(IpcCommand::RenameFolder {
                    id: id.clone(),
                    name: name.clone(),
                })
                .await?
                {
                    match resp {
                        IpcResponse::Ok { data } => {
                            println!("{}", serde_json::to_string_pretty(&data)?);
                            return Ok(());
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                }
                let mut svc = prompt_unlock_standalone()?;
                if svc.is_v2_session() {
                    #[cfg(feature = "v2-create")]
                    {
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                        let shared = tokio::sync::Mutex::new(svc);
                        VaultService::change_project(
                            &shared,
                            &account,
                            asterwarden_core::ProjectChange::RenameFolder {
                                id: id.clone(),
                                name,
                            },
                        )
                        .await?;
                        let folder = shared
                            .lock()
                            .await
                            .folders
                            .iter()
                            .find(|f| f.id == id)
                            .cloned();
                        println!("{}", serde_json::to_string_pretty(&folder)?);
                        return Ok(());
                    }
                    #[cfg(not(feature = "v2-create"))]
                    bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
                }
                let f = svc.rename_folder(&id, &name).await?;
                let _ = svc.flush_pending_ops().await;
                println!("{}", serde_json::to_string_pretty(&f)?);
            }
            FolderAction::Delete { id } => {
                if let Some(resp) = try_send_ipc(IpcCommand::DeleteFolder { id: id.clone() }).await? {
                    match resp {
                        IpcResponse::Ok { .. } => {
                            println!("✅ 已删除文件夹 `{id}`");
                            return Ok(());
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                }
                let mut svc = prompt_unlock_standalone()?;
                if svc.is_v2_session() {
                    #[cfg(feature = "v2-create")]
                    {
                        let account = svc
                            .active_account_id()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow::anyhow!("尚未登录任何账号"))?;
                        let shared = tokio::sync::Mutex::new(svc);
                        VaultService::change_project(
                            &shared,
                            &account,
                            asterwarden_core::ProjectChange::DeleteFolder { id: id.clone() },
                        )
                        .await?;
                        println!("✅ 已删除文件夹 `{id}`");
                        return Ok(());
                    }
                    #[cfg(not(feature = "v2-create"))]
                    bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
                }
                svc.delete_folder(&id).await?;
                let _ = svc.flush_pending_ops().await;
                println!("✅ 已删除文件夹 `{id}`");
            }
        },

        Commands::Attachment {
            cipher_id,
            attachment_id,
            out,
        } => {
            let (file_name, bytes) = match try_send_ipc(
                IpcCommand::DownloadAttachment {
                    cipher_id: cipher_id.clone(),
                    attachment_id: attachment_id.clone(),
                },
            )
            .await?
            {
                Some(IpcResponse::Ok { data }) => {
                    let fname = data["fileName"].as_str().unwrap_or("attachment.bin").to_string();
                    let b64 = data["dataBase64"].as_str().unwrap_or("");
                    (fname, B64.decode(b64)?)
                }
                Some(IpcResponse::Err { message }) if is_reprompt_ipc_err(&message) => {
                    let mut svc = prompt_unlock_standalone()?;
                    verify_reprompt_by_id_cli(&svc, &cipher_id)?;
                    svc.download_attachment(&cipher_id, &attachment_id).await?
                }
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let mut svc = prompt_unlock_standalone()?;
                    verify_reprompt_by_id_cli(&svc, &cipher_id)?;
                    svc.download_attachment(&cipher_id, &attachment_id).await?
                }
            };
            let bytes = Zeroizing::new(bytes);
            let target = match out {
                Some(p) => std::path::PathBuf::from(p),
                None => {
                    let cwd = std::env::current_dir()?;
                    resolve_safe_attachment_path(&cwd, &file_name)?
                }
            };
            write_private_file(&target, &bytes)?;
            println!(
                "✅ 附件已解密保存到 `{}` ({} bytes)",
                target.display(),
                bytes.len()
            );
        }

        Commands::Export {
            format,
            password_stdin,
            out,
        } => {
            let password = if password_stdin {
                Some(Zeroizing::new(read_secret_from_stdin()?))
            } else if format.eq_ignore_ascii_case("encrypted_json") {
                Some(Zeroizing::new(rpassword::prompt_password(
                    "Export Encryption Password: ",
                )?))
            } else {
                None
            };
            let master_password = Zeroizing::new(rpassword::prompt_password(
                "Master Password (导出二次验证): ",
            )?);
            let content = Zeroizing::new(
                if let Some(resp) = try_send_ipc(IpcCommand::ExportVault {
                    format: format.clone(),
                    password: password.as_deref().map(|s| s.as_str().to_string()),
                    master_password: Some(master_password.to_string()),
                })
                .await?
                {
                    match resp {
                        IpcResponse::Ok { data } => {
                            data["content"].as_str().unwrap_or("").to_string()
                        }
                        IpcResponse::Err { message } => bail!(message),
                    }
                } else {
                    let mut svc = VaultService::load();
                    if svc.status() == VaultStatus::LoggedOut {
                        bail!("尚未登录，请先运行 `aw login --email <you>` 或打开 Aster Warden 桌面端");
                    }
                    svc.unlock(&master_password)?;
                    svc.verify_master_password(&master_password)?;
                    match format.to_lowercase().as_str() {
                        "csv" => export_bitwarden_csv(&svc.items, &svc.folders),
                        "encrypted_json" => export_bitwarden_encrypted_json(
                            &svc.items,
                            &svc.folders,
                            password.as_deref().map(|s| s.as_str()).unwrap_or(""),
                        )
                        .map_err(|e| anyhow::anyhow!(e))?,
                        _ => export_bitwarden_json(&svc.items, &svc.folders),
                    }
                },
            );
            if let Some(path) = out {
                write_private_file(std::path::Path::new(&path), content.as_bytes())?;
                println!("✅ 已导出至 `{path}`");
            } else {
                println!("{}", content.as_str());
            }
        }

        Commands::Serve {
            hostname,
            port,
            allow_remote,
        } => {
            run_serve_command(&hostname, port, allow_remote).await?;
        }
    }

    Ok(())
}

const MAX_HTTP_HEADER_BYTES: usize = 8192;
const SERVE_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_CONCURRENT_SERVE_CONNS: usize = 32;

fn is_allowed_serve_bind(hostname: &str, allow_remote: bool) -> bool {
    if allow_remote {
        return true;
    }
    let trimmed = hostname.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn format_bind_addr(hostname: &str, port: u16) -> String {
    let trimmed = hostname.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        format!("{trimmed}:{port}")
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        std::net::SocketAddr::new(ip, port).to_string()
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn percent_decode_utf8(input: &str) -> std::result::Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let h1 = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
            let h2 = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
            out.push(((h1 << 4) | h2) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn host_header_allowed(
    host_header: &str,
    bound_hostname: &str,
    bound_ip: IpAddr,
    bound_port: u16,
    allow_remote: bool,
) -> bool {
    let h = host_header.trim();
    if h.is_empty() {
        return false;
    }
    let mut candidates = vec![
        format!("127.0.0.1:{bound_port}"),
        format!("localhost:{bound_port}"),
        format!("[::1]:{bound_port}"),
    ];
    if bound_port == 80 {
        candidates.push("127.0.0.1".into());
        candidates.push("localhost".into());
        candidates.push("[::1]".into());
    }
    if allow_remote {
        let norm_bound = bound_hostname
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if norm_bound.contains(':') {
            candidates.push(format!("[{norm_bound}]:{bound_port}"));
        } else if !norm_bound.is_empty() {
            candidates.push(format!("{norm_bound}:{bound_port}"));
        }
        match bound_ip {
            IpAddr::V4(v4) if !v4.is_unspecified() => {
                candidates.push(format!("{v4}:{bound_port}"));
            }
            IpAddr::V6(v6) if !v6.is_unspecified() => {
                candidates.push(format!("[{v6}]:{bound_port}"));
            }
            _ => {}
        }
    }
    candidates.iter().any(|c| h.eq_ignore_ascii_case(c))
}

#[derive(Debug)]
enum HttpHeadReadError {
    Eof,
    Timeout,
    TooLarge,
    Malformed,
}

async fn read_bounded_http_head(
    stream: &mut TcpStream,
    timeout_dur: std::time::Duration,
    max_bytes: usize,
) -> std::result::Result<String, HttpHeadReadError> {
    let res = tokio::time::timeout(timeout_dur, async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| HttpHeadReadError::Malformed)?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(HttpHeadReadError::Eof);
                }
                return Err(HttpHeadReadError::Malformed);
            }
            if buf.len().saturating_add(n) > max_bytes {
                return Err(HttpHeadReadError::TooLarge);
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
            {
                let head = std::str::from_utf8(&buf[..pos])
                    .map_err(|_| HttpHeadReadError::Malformed)?;
                return Ok(head.to_string());
            }
        }
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_) => Err(HttpHeadReadError::Timeout),
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn handle_serve_connection<F, Fut>(
    mut stream: TcpStream,
    expected_token: Arc<String>,
    bound_hostname: Arc<String>,
    bound_ip: IpAddr,
    bound_port: u16,
    allow_remote: bool,
    header_timeout: std::time::Duration,
    executor: F,
) where
    F: FnOnce(IpcCommand) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Option<IpcResponse>, asterwarden_ipc::IpcError>>,
{
    let head = match read_bounded_http_head(&mut stream, header_timeout, MAX_HTTP_HEADER_BYTES).await
    {
        Ok(h) => h,
        Err(HttpHeadReadError::Eof) => return,
        Err(HttpHeadReadError::Timeout) => {
            let body = serde_json::json!({ "success": false, "message": "Request header timeout" }).to_string();
            write_http_response(&mut stream, "408 Request Timeout", "", &body).await;
            return;
        }
        Err(HttpHeadReadError::TooLarge) => {
            let body = serde_json::json!({ "success": false, "message": "Request headers exceed 8192 bytes" }).to_string();
            write_http_response(&mut stream, "431 Request Header Fields Too Large", "", &body).await;
            return;
        }
        Err(HttpHeadReadError::Malformed) => {
            let body = serde_json::json!({ "success": false, "message": "Malformed HTTP request" }).to_string();
            write_http_response(&mut stream, "400 Bad Request", "", &body).await;
            return;
        }
    };

    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        let body = serde_json::json!({ "success": false, "message": "Empty request" }).to_string();
        write_http_response(&mut stream, "400 Bad Request", "", &body).await;
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        let body = serde_json::json!({ "success": false, "message": "Invalid HTTP request line" }).to_string();
        write_http_response(&mut stream, "400 Bad Request", "", &body).await;
        return;
    }
    let method = parts[0];
    let raw_path = parts[1];
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut host_hdr: Option<&str> = None;
    let mut has_origin = false;
    let mut bad_sec_fetch_site = false;
    let mut auth_hdr: Option<&str> = None;

    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            let body = serde_json::json!({ "success": false, "message": "Malformed HTTP header" }).to_string();
            write_http_response(&mut stream, "400 Bad Request", "", &body).await;
            return;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("host") {
            if host_hdr.is_some() {
                let body = serde_json::json!({ "success": false, "message": "Duplicate Host header" }).to_string();
                write_http_response(&mut stream, "403 Forbidden", "", &body).await;
                return;
            }
            host_hdr = Some(val);
        } else if name.eq_ignore_ascii_case("origin") {
            has_origin = true;
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if !val.eq_ignore_ascii_case("none") {
                bad_sec_fetch_site = true;
            }
        } else if name.eq_ignore_ascii_case("authorization") {
            if auth_hdr.is_some() {
                let body = serde_json::json!({ "success": false, "message": "Duplicate Authorization header" }).to_string();
                write_http_response(&mut stream, "401 Unauthorized", "WWW-Authenticate: Bearer\r\n", &body).await;
                return;
            }
            auth_hdr = Some(val);
        }
    }

    if has_origin || bad_sec_fetch_site {
        let body = serde_json::json!({ "success": false, "message": "Cross-origin browser requests are forbidden" }).to_string();
        write_http_response(&mut stream, "403 Forbidden", "", &body).await;
        return;
    }

    let Some(host_val) = host_hdr else {
        let body = serde_json::json!({ "success": false, "message": "Missing Host header" }).to_string();
        write_http_response(&mut stream, "403 Forbidden", "", &body).await;
        return;
    };
    if !host_header_allowed(host_val, &bound_hostname, bound_ip, bound_port, allow_remote) {
        let body = serde_json::json!({ "success": false, "message": "Host header rejected" }).to_string();
        write_http_response(&mut stream, "403 Forbidden", "", &body).await;
        return;
    }

    let token_valid = auth_hdr.is_some_and(|val| {
        let bytes = val.as_bytes();
        bytes
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
            && std::str::from_utf8(&bytes[7..])
                .is_ok_and(|rest| constant_time_eq(rest.trim().as_bytes(), expected_token.as_bytes()))
    });
    if !token_valid {
        let body = serde_json::json!({ "success": false, "message": "Unauthorized: missing or invalid Bearer token" }).to_string();
        write_http_response(&mut stream, "401 Unauthorized", "WWW-Authenticate: Bearer\r\n", &body).await;
        return;
    }

    let cmd_res: std::result::Result<Option<IpcCommand>, ()> = match (method, path) {
        ("GET", "/status") => Ok(Some(IpcCommand::Status)),
        ("GET", "/list/object/items") => Ok(Some(IpcCommand::List { query: None })),
        ("GET", p) if p.starts_with("/object/item/") => {
            percent_decode_utf8(p.trim_start_matches("/object/item/"))
                .map(|q| Some(IpcCommand::Get { query: q }))
        }
        ("GET", p) if p.starts_with("/object/totp/") => {
            percent_decode_utf8(p.trim_start_matches("/object/totp/"))
                .map(|q| Some(IpcCommand::Totp { query: q }))
        }
        ("POST", "/sync") => Ok(Some(IpcCommand::Sync)),
        ("POST", "/lock") => Ok(Some(IpcCommand::Lock)),
        _ => Ok(None),
    };

    let (code, body) = match cmd_res {
        Err(()) => (
            "400 Bad Request",
            serde_json::json!({ "success": false, "message": "Invalid percent-encoding in path" }).to_string(),
        ),
        Ok(None) => (
            "404 Not Found",
            serde_json::json!({ "success": false, "message": "Route not found" }).to_string(),
        ),
        Ok(Some(c)) => match executor(c).await {
            Ok(Some(IpcResponse::Ok { data })) => (
                "200 OK",
                serde_json::json!({ "success": true, "data": data }).to_string(),
            ),
            Ok(Some(IpcResponse::Err { message })) => (
                "400 Bad Request",
                serde_json::json!({ "success": false, "message": message }).to_string(),
            ),
            Ok(None) => (
                "503 Service Unavailable",
                serde_json::json!({ "success": false, "message": "AsterWarden 桌面端未运行" }).to_string(),
            ),
            Err(e) => (
                "500 Internal Server Error",
                serde_json::json!({ "success": false, "message": e.to_string() }).to_string(),
            ),
        },
    };

    write_http_response(&mut stream, code, "", &body).await;
}

async fn run_serve_command(hostname: &str, port: u16, allow_remote: bool) -> Result<()> {
    if !is_allowed_serve_bind(hostname, allow_remote) {
        bail!(
            "安全拒绝: `aw serve` 默认仅允许绑定回环地址 (127.0.0.1 / ::1 / localhost)。如确需远程暴露，请显式传入 `--allow-remote`。"
        );
    }
    let addr = format_bind_addr(hostname, port);
    let listener = TcpListener::bind(&addr).await?;
    let local_addr = listener.local_addr()?;
    let bound_port = local_addr.port();
    let bound_ip = local_addr.ip();
    let bound_hostname = Arc::new(hostname.to_string());
    let session_token = Arc::new(generate_session_token());
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_SERVE_CONNS));

    eprintln!(
        "🚀 AsterWarden 本地 REST API 已启动: http://{local_addr} (兼容 bw serve 常用路由)"
    );
    eprintln!("🔑 会话 Bearer Token (请通过 Authorization: Bearer <token> 传递):");
    eprintln!("   {}", *session_token);
    eprintln!("   GET /status | GET /list/object/items | GET /object/item/<q> | GET /object/totp/<q> | POST /sync | POST /lock");

    loop {
        let (mut stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            let body = serde_json::json!({ "success": false, "message": "Too many concurrent connections" }).to_string();
            write_http_response(&mut stream, "503 Service Unavailable", "", &body).await;
            continue;
        };
        let token = Arc::clone(&session_token);
        let host = Arc::clone(&bound_hostname);
        tokio::spawn(async move {
            let _permit = permit;
            handle_serve_connection(
                stream,
                token,
                host,
                bound_ip,
                bound_port,
                allow_remote,
                SERVE_HEADER_TIMEOUT,
                |cmd| try_send_ipc(cmd),
            )
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_bind_validation_blocks_remote_without_flag() {
        assert!(is_allowed_serve_bind("127.0.0.1", false));
        assert!(is_allowed_serve_bind("localhost", false));
        assert!(is_allowed_serve_bind("::1", false));
        assert!(is_allowed_serve_bind("[::1]", false));
        assert!(!is_allowed_serve_bind("0.0.0.0", false));
        assert!(!is_allowed_serve_bind("192.168.1.50", false));
        assert!(!is_allowed_serve_bind("::", false));
        assert!(is_allowed_serve_bind("0.0.0.0", true));

        assert_eq!(format_bind_addr("::1", 8087), "[::1]:8087");
        assert_eq!(format_bind_addr("[::1]", 8087), "[::1]:8087");
        assert_eq!(format_bind_addr("127.0.0.1", 8087), "127.0.0.1:8087");
        assert_eq!(format_bind_addr("localhost", 8087), "localhost:8087");
        assert_eq!(format_bind_addr("::", 8087), "[::]:8087");
        let ipv6_loopback: IpAddr = "::1".parse().unwrap();
        assert!(host_header_allowed("[::1]:8087", "::1", ipv6_loopback, 8087, false));
    }

    async fn send_raw_http_request(
        port: u16,
        token: &str,
        bound_ip: IpAddr,
        raw_req: &[u8],
    ) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let actual_port = listener.local_addr().unwrap().port();
        let tok = Arc::new(token.to_string());
        let host = Arc::new("127.0.0.1".to_string());
        let _ = port;

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_serve_connection(
                stream,
                tok,
                host,
                bound_ip,
                actual_port,
                false,
                std::time::Duration::from_millis(300),
                |cmd| async move {
                    match cmd {
                        IpcCommand::Get { query } => Ok(Some(IpcResponse::Ok {
                            data: serde_json::json!({ "query": query }),
                        })),
                        IpcCommand::Status => Ok(Some(IpcResponse::Ok {
                            data: serde_json::json!({ "status": "unlocked" }),
                        })),
                        _ => Ok(Some(IpcResponse::Ok {
                            data: serde_json::json!({}),
                        })),
                    }
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(("127.0.0.1", actual_port)).await.unwrap();
        let req_str = String::from_utf8_lossy(raw_req).replace("{PORT}", &actual_port.to_string());
        client.write_all(req_str.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        let _ = srv.await;
        String::from_utf8_lossy(&resp).to_string()
    }

    #[tokio::test]
    async fn serve_enforces_bearer_auth_host_origin_header_bounds_and_percent_decoding() {
        let token = generate_session_token();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Missing token -> 401
        let r1 = send_raw_http_request(
            0,
            &token,
            ip,
            b"GET /status HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r1}");

        // 2. Wrong token -> 401
        let r2 = send_raw_http_request(
            0,
            &token,
            ip,
            b"GET /status HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nAuthorization: Bearer wrong-token\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r2}");

        // 3. Evil Host (DNS Rebinding) -> 403
        let r3 = send_raw_http_request(
            0,
            &token,
            ip,
            format!(
                "GET /status HTTP/1.1\r\nHost: evil.attacker.com:{{PORT}}\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 403 Forbidden"), "got: {r3}");

        // 4. Origin header -> 403
        let r4 = send_raw_http_request(
            0,
            &token,
            ip,
            format!(
                "GET /status HTTP/1.1\r\nHost: localhost:{{PORT}}\r\nOrigin: https://evil.com\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 403 Forbidden"), "got: {r4}");

        // 5. Cross-site Sec-Fetch-Site -> 403
        let r5 = send_raw_http_request(
            0,
            &token,
            ip,
            format!(
                "GET /status HTTP/1.1\r\nHost: localhost:{{PORT}}\r\nSec-Fetch-Site: cross-site\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 403 Forbidden"), "got: {r5}");

        // 6. Oversized headers (> 8192 bytes) -> 431
        let big_hdr = "A".repeat(9000);
        let r6 = send_raw_http_request(
            0,
            &token,
            ip,
            format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1:{{PORT}}\r\nX-Pad: {big_hdr}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(
            r6.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "got: {r6}"
        );

        // 7. Multi-byte UTF-8 Authorization headers spanning byte index 7 must return 401 without panicking
        for bad_auth in ["Bearer\u{00a0}test", "ééééé"] {
            let r_utf8 = send_raw_http_request(
                0,
                &token,
                ip,
                format!(
                    "GET /status HTTP/1.1\r\nHost: 127.0.0.1:{{PORT}}\r\nAuthorization: {bad_auth}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert!(r_utf8.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r_utf8}");
        }

        // 8. Valid Host + valid Bearer token + percent-decoded path query -> 200
        let r7 = send_raw_http_request(
            0,
            &token,
            ip,
            format!(
                "GET /object/item/My%20Bank%2FLogin HTTP/1.1\r\nHost: localhost:{{PORT}}\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(r7.starts_with("HTTP/1.1 200 OK"), "got: {r7}");
        assert!(r7.contains("\"query\":\"My Bank/Login\""), "got: {r7}");
    }

    #[tokio::test]
    async fn serve_supports_ipv6_loopback_bind_and_host_validation() {
        let Ok(listener) = TcpListener::bind(format_bind_addr("::1", 0)).await else {
            // IPv6 loopback may be disabled in some test sandboxes
            return;
        };
        let actual_port = listener.local_addr().unwrap().port();
        let bound_ip = listener.local_addr().unwrap().ip();
        let tok = Arc::new(generate_session_token());
        let tok_srv = Arc::clone(&tok);
        let host = Arc::new("::1".to_string());

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_serve_connection(
                stream,
                tok_srv,
                host,
                bound_ip,
                actual_port,
                false,
                std::time::Duration::from_millis(300),
                |_| async {
                    Ok(Some(IpcResponse::Ok {
                        data: serde_json::json!({ "status": "unlocked" }),
                    }))
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(("::1", actual_port)).await.unwrap();
        let req = format!(
            "GET /status HTTP/1.1\r\nHost: [::1]:{actual_port}\r\nAuthorization: Bearer {}\r\n\r\n",
            *tok
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        let _ = srv.await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "got: {resp_str}");
    }

    #[test]
    fn cli_rejects_cleartext_secret_flags_and_accepts_stdin_flags() {
        // Rejected cleartext flags
        for bad_args in [
            vec!["aw", "wallet", "--passphrase", "secret"],
            vec!["aw", "wallet", "-p", "secret"],
            vec!["aw", "wallet", "--mnemonic", "abandon abandon"],
            vec!["aw", "wallet", "-m", "abandon abandon"],
            vec!["aw", "create", "--name", "n", "--password", "secret"],
            vec!["aw", "create", "--name", "n", "-p", "secret"],
            vec!["aw", "create", "--name", "n", "--totp", "JBSWY3DPEHPK3PXP"],
            vec!["aw", "edit", "q", "--password", "secret"],
            vec!["aw", "edit", "q", "-p", "secret"],
            vec!["aw", "export", "--format", "encrypted_json", "--password", "secret"],
            vec!["aw", "export", "--format", "encrypted_json", "-p", "secret"],
            vec!["aw", "send", "create", "--name", "n", "--text", "t", "--password", "secret"],
        ] {
            assert!(
                Cli::try_parse_from(&bad_args).is_err(),
                "cleartext secret args should be rejected: {bad_args:?}"
            );
        }

        // Accepted stdin / prompt flags
        for good_args in [
            vec!["aw", "wallet", "--passphrase-stdin"],
            vec!["aw", "wallet", "--mnemonic-stdin", "--prompt-passphrase"],
            vec!["aw", "wallet", "--derive-mnemonic", "--passphrase-stdin"],
            vec!["aw", "create", "--name", "n", "--password-stdin", "--prompt-totp"],
            vec!["aw", "create", "--name", "n", "--prompt-password", "--totp-stdin"],
            vec!["aw", "edit", "q", "--password-stdin"],
            vec!["aw", "export", "--format", "encrypted_json", "--password-stdin"],
            vec!["aw", "send", "create", "--name", "n", "--text", "t", "--password-stdin"],
        ] {
            assert!(
                Cli::try_parse_from(&good_args).is_ok(),
                "stdin/prompt args should parse cleanly: {good_args:?}"
            );
        }
    }

    #[test]
    fn cli_rejects_conflicting_stdin_flags() {
        assert!(resolve_create_secrets(
            true,
            false,
            true,
            false,
            || Ok("s".into()),
            |_| Ok("p".into()),
        )
        .is_err());

        assert!(resolve_create_secrets(
            true,
            true,
            false,
            false,
            || Ok("s".into()),
            |_| Ok("p".into()),
        )
        .is_err());

        assert!(resolve_wallet_secrets(
            true,
            false,
            true,
            false,
            || Ok("s".into()),
            |_| Ok("p".into()),
        )
        .is_err());

        let (pwd, totp) = resolve_create_secrets(
            true,
            false,
            false,
            true,
            || Ok("pw-from-stdin".into()),
            |_| Ok("TOTP-PROMPT".into()),
        )
        .unwrap();
        assert_eq!(pwd.as_deref().map(|s| s.as_str()), Some("pw-from-stdin"));
        assert_eq!(totp.as_str(), "TOTP-PROMPT");
    }

    #[test]
    fn cli_gen_passphrase_strength_uses_eff_wordlist() {
        let opts = GeneratorOptions {
            mode: GeneratorMode::Passphrase,
            ..Default::default()
        };
        assert_eq!(opts.word_count, 5);
        let secret = generate_secret(&opts);
        let (bits, _) = evaluate_secret_strength_bits(&secret, Some(&opts));
        assert!((60..=70).contains(&bits), "expected ~65 bits, got {bits}");
    }

    #[test]
    fn cli_run_requires_exact_unique_match_and_create_edit_redact_secrets_by_default() {
        let make_item = |id: &str, name: &str, pwd: &str| VaultItem {
            id: id.into(),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            cipher_type: CipherType::Login,
            name: name.into(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            login: Some(DecryptedLogin {
                username: "alice".into(),
                password: pwd.into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                uris: vec![],
                uri_items: vec![],
                has_passkey: false,
                password_revision_date: None,
                fido2_credentials: vec![],
                fido2_credentials_modified: false,
            }),
            card: None,
            identity: None,
            ssh_key: None,
            fields: vec![asterwarden_core::DecryptedField {
                name: "API_SECRET".into(),
                value: "super-secret-field".into(),
                hidden: true,
                field_type: 1,
                linked_id: None,
            }],
            password_history: vec![],
            attachments: vec![],
            creation_date: None,
            revision_date: None,
            deleted_date: None,
            archived_date: None,
            local_version: None,
        };

        let items = vec![
            make_item("id-1", "GitHub Production", "pw-1"),
            make_item("id-2", "Duplicate", "pw-2"),
            make_item("id-3", "Duplicate", "pw-3"),
        ];

        // Substring query must NOT match
        assert!(resolve_unique_item(&items, "GitHub").is_err());
        // Ambiguous duplicate name must fail unless exact ID is provided
        assert!(resolve_unique_item(&items, "Duplicate").is_err());
        assert_eq!(resolve_unique_item(&items, "id-2").unwrap().id, "id-2");
        assert_eq!(
            resolve_unique_item(&items, "github production").unwrap().id,
            "id-1"
        );

        // Redacted output hides password, totp, hidden field unless --show-secret
        let redacted = format_cli_item_json(&items[0], false).unwrap();
        assert!(!redacted.contains("pw-1"));
        assert!(!redacted.contains("JBSWY3DPEHPK3PXP"));
        assert!(!redacted.contains("super-secret-field"));
        assert!(redacted.contains("***REDACTED***"));

        let shown = format_cli_item_json(&items[0], true).unwrap();
        assert!(shown.contains("pw-1"));
        assert!(shown.contains("JBSWY3DPEHPK3PXP"));
        assert!(shown.contains("super-secret-field"));

        // CLI accepts --show-secret on create and edit
        assert!(
            Cli::try_parse_from(["aw", "create", "--name", "n", "--show-secret"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["aw", "edit", "id-1", "--show-secret"]).is_ok()
        );

        // write_private_file refuses symlinks
        let dir = std::env::temp_dir().join(format!("aw-cli-m08-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("out.json");
        write_private_file(&p, b"{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&p)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let sym = dir.join("sym.json");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&p, &sym).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&p, &sym).is_ok();
        if sym_ok {
            let err = write_private_file(&sym, b"x").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_unlock_supports_password_pin_biometric_and_rejects_cleartext_secret_args() {
        // Valid invocations (no cleartext secret args!)
        assert!(Cli::try_parse_from(["aw", "unlock"]).is_ok());
        assert!(Cli::try_parse_from(["aw", "unlock", "--password-stdin"]).is_ok());
        assert!(Cli::try_parse_from(["aw", "unlock", "--pin"]).is_ok());
        assert!(Cli::try_parse_from(["aw", "unlock", "--pin-stdin"]).is_ok());
        assert!(Cli::try_parse_from(["aw", "unlock", "--biometric"]).is_ok());

        // AW-138-H19: Cleartext --password <val> or positional secret MUST be rejected
        assert!(Cli::try_parse_from(["aw", "unlock", "--password", "secret"]).is_err());
        assert!(Cli::try_parse_from(["aw", "unlock", "my-secret-password"]).is_err());
        assert!(Cli::try_parse_from(["aw", "unlock", "--pin", "123456"]).is_err());

        // Method resolution & conflict guards
        assert_eq!(
            resolve_unlock_method(false, false, false, false).unwrap(),
            UnlockMethod::PasswordPrompt
        );
        assert_eq!(
            resolve_unlock_method(false, false, true, false).unwrap(),
            UnlockMethod::PasswordStdin
        );
        assert_eq!(
            resolve_unlock_method(true, false, false, false).unwrap(),
            UnlockMethod::PinPrompt
        );
        assert_eq!(
            resolve_unlock_method(false, true, false, false).unwrap(),
            UnlockMethod::PinStdin
        );
        assert_eq!(
            resolve_unlock_method(false, false, false, true).unwrap(),
            UnlockMethod::Biometric
        );
        assert!(resolve_unlock_method(true, true, false, false).is_err());
        assert!(resolve_unlock_method(true, false, true, false).is_err());
        assert!(resolve_unlock_method(false, true, true, false).is_err());
        assert!(resolve_unlock_method(true, false, false, true).is_err());
        assert!(resolve_unlock_method(false, false, true, true).is_err());
    }
}
