//! AsterWarden Native Rust CLI (`aw`)
//!
//! 1Password-CLI (`op`) inspired developer workflow:
//! - Automatically reuses the unlocked GPUI Desktop App via authenticated local IPC (<2ms, zero password re-entry!)
//! - Falls back cleanly to standalone headless mode for Linux servers / CI environments
//! - Includes `aw run --env-file .env -- <cmd>` for zero-disk-secret injection via `aw://<item>/<field>`

use anyhow::{bail, Result};
use asterwarden_core::{
    generator::{evaluate_strength_bits, generate_secret, GeneratorMode, GeneratorOptions},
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
use asterwarden_ipc::{try_send_ipc, IpcCommand, IpcResponse};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::process::Command;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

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
        /// 可选 BIP-39 密码短语（Passphrase）
        #[arg(short, long, default_value = "")]
        passphrase: String,
        /// 从已有 BIP-39 助记词派生（留空则新生成）
        #[arg(short, long)]
        mnemonic: Option<String>,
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
    /// 创建新登录条目（支持桌面端 IPC 实时联动）
    Create {
        #[arg(short, long)]
        name: String,
        #[arg(short, long, default_value = "")]
        username: String,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        totp: Option<String>,
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// 编辑已有条目（自动记录 Bitwarden 密码历史）
    Edit {
        query: String,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        username: Option<String>,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        notes: Option<String>,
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
        #[arg(short, long)]
        password: Option<String>,
        #[arg(short, long)]
        out: Option<String>,
    },
    /// 启动兼容 Bitwarden 的本地 REST HTTP API 服务 (127.0.0.1)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        hostname: String,
        #[arg(short, long, default_value_t = 8087)]
        port: u16,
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
        password: Option<String>,
    },
    /// 删除 Send
    Delete { id: String },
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
    let pwd = rpassword::prompt_password(format!("主密码 ({email}): "))?;
    svc.unlock(&pwd)?;
    Ok(svc)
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
            if let Ok(Some(IpcResponse::Ok { data })) = try_send_ipc(IpcCommand::Status).await {
                println!("{}", tr(en, "模式: 桌面端 IPC 联动", "Mode: Desktop IPC Connected"));
                println!("{}", serde_json::to_string_pretty(&data)?);
                return Ok(());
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

            let password = rpassword::prompt_password("Master Password: ")?;
            let mut svc = VaultService::load();

            match svc.login(server_cfg.clone(), &email, &password, None, None).await? {
                VaultLoginOutcome::Unlocked => {
                    println!("✅ 登录并同步成功！共 {} 个条目。", svc.items.len());
                }
                VaultLoginOutcome::Challenge(ch) => {
                    println!("需要二次验证 ({}): {}", ch.kind, ch.message);
                    if ch.kind == "new_device" {
                        let otp = rpassword::prompt_password("邮箱新设备验证码: ")?;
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
                        let code = rpassword::prompt_password(format!("两步验证码 (Provider {provider}): "))?;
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
            if let Ok(Some(resp)) = try_send_ipc(IpcCommand::Sync).await {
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
            passphrase,
            mnemonic,
            json,
        } => {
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
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let svc = prompt_unlock_standalone()?;
                    svc.search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?
                }
            };
            println!("{}", extract_field(&item, &field)?);
        }

        Commands::Totp { query } => {
            if let Ok(Some(resp)) = try_send_ipc(IpcCommand::Totp {
                query: query.clone(),
            })
            .await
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
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let svc = prompt_unlock_standalone()?;
            for item in svc.search_items(&query) {
                if let Some(login) = &item.login {
                    if let Some(code) = generate_totp(&login.totp) {
                        println!("{}  (剩余 {}s)", code.formatted, code.remaining_secs);
                        return Ok(());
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
            let (bits, label) = evaluate_strength_bits(&secret);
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
                password,
            } => {
                let mut svc = prompt_unlock_standalone()?;
                let created = svc
                    .create_text_send(&NewTextSendParams {
                        name,
                        text,
                        notes: None,
                        hidden: true,
                        deletion_hours: hours,
                        max_access_count: max_views,
                        password,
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
                        let resolved = match try_send_ipc(IpcCommand::Get {
                            query: item_q.to_string(),
                        })
                        .await?
                        {
                            Some(IpcResponse::Ok { data }) => {
                                let item: VaultItem = serde_json::from_value(data)?;
                                extract_field(&item, field)?
                            }
                            Some(IpcResponse::Err { message }) => bail!(message),
                            None => {
                                if standalone_svc.is_none() {
                                    standalone_svc = Some(prompt_unlock_standalone()?);
                                }
                                let item = standalone_svc
                                    .as_ref()
                                    .unwrap()
                                    .search_items(item_q)
                                    .into_iter()
                                    .next()
                                    .ok_or_else(|| anyhow::anyhow!("未找到 `aw://{ref_path}`"))?;
                                extract_field(&item, field)?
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
            if let Ok(Some(IpcResponse::Ok { .. })) = try_send_ipc(IpcCommand::Lock).await {
                println!("{}", tr(en, "🔒 已锁定 Aster Warden 桌面端密码库", "🔒 Aster Warden desktop vault locked"));
            } else {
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

        Commands::Create {
            name,
            username,
            password,
            uri,
            totp,
            notes,
        } => {
            let pwd = password.unwrap_or_else(|| generate_secret(&GeneratorOptions::default()));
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
                    password: pwd,
                    totp: totp.unwrap_or_default(),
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
                    println!("{}", serde_json::to_string_pretty(&saved)?);
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            let saved = svc.save_item(item).await?;
            let _ = svc.flush_pending_ops().await;
            println!("{}", serde_json::to_string_pretty(&saved)?);
        }

        Commands::Edit {
            query,
            name,
            username,
            password,
            notes,
        } => {
            let mut item: VaultItem = match try_send_ipc(IpcCommand::Get {
                query: query.clone(),
            })
            .await?
            {
                Some(IpcResponse::Ok { data }) => serde_json::from_value(data)?,
                Some(IpcResponse::Err { message }) => bail!(message),
                None => {
                    let svc = prompt_unlock_standalone()?;
                    svc.search_items(&query)
                        .into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("未找到匹配「{query}」的条目"))?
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
                    login.password = p;
                }
            }
            if let Some(resp) = try_send_ipc(IpcCommand::SaveItem { item: item.clone() }).await? {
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
                    if item.organization_id.is_some() {
                        let saved = svc.save_org_item_v2(item).await?;
                        println!("{}", serde_json::to_string_pretty(&saved)?);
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
                    println!("{}", serde_json::to_string_pretty(&saved)?);
                    return Ok(());
                }
                #[cfg(not(feature = "v2-create"))]
                bail!("当前构建未启用 V2 写入能力（仅支持只读预览）");
            }
            let saved = svc.save_item(item).await?;
            let _ = svc.flush_pending_ops().await;
            println!("{}", serde_json::to_string_pretty(&saved)?);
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
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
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
                    IpcResponse::Err { message } => bail!(message),
                }
            }
            let mut svc = prompt_unlock_standalone()?;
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
            let (file_name, bytes) = if let Some(resp) = try_send_ipc(
                IpcCommand::DownloadAttachment {
                    cipher_id: cipher_id.clone(),
                    attachment_id: attachment_id.clone(),
                },
            )
            .await?
            {
                match resp {
                    IpcResponse::Ok { data } => {
                        let fname = data["fileName"].as_str().unwrap_or("attachment.bin").to_string();
                        let b64 = data["dataBase64"].as_str().unwrap_or("");
                        (fname, B64.decode(b64)?)
                    }
                    IpcResponse::Err { message } => bail!(message),
                }
            } else {
                let mut svc = prompt_unlock_standalone()?;
                svc.download_attachment(&cipher_id, &attachment_id).await?
            };
            let target = out.unwrap_or(file_name);
            std::fs::write(&target, &bytes)?;
            println!("✅ 附件已解密保存到 `{target}` ({} bytes)", bytes.len());
        }

        Commands::Export {
            format,
            password,
            out,
        } => {
            let content = if let Some(resp) = try_send_ipc(IpcCommand::ExportVault {
                format: format.clone(),
                password: password.clone(),
            })
            .await?
            {
                match resp {
                    IpcResponse::Ok { data } => data["content"].as_str().unwrap_or("").to_string(),
                    IpcResponse::Err { message } => bail!(message),
                }
            } else {
                let svc = prompt_unlock_standalone()?;
                match format.to_lowercase().as_str() {
                    "csv" => export_bitwarden_csv(&svc.items, &svc.folders),
                    "encrypted_json" => export_bitwarden_encrypted_json(
                        &svc.items,
                        &svc.folders,
                        password.as_deref().unwrap_or(""),
                    )
                    .map_err(|e| anyhow::anyhow!(e))?,
                    _ => export_bitwarden_json(&svc.items, &svc.folders),
                }
            };
            if let Some(path) = out {
                std::fs::write(&path, content)?;
                println!("✅ 已导出至 `{path}`");
            } else {
                println!("{content}");
            }
        }

        Commands::Serve { hostname, port } => {
            let addr = format!("{hostname}:{port}");
            let listener = TcpListener::bind(&addr).await?;
            eprintln!("🚀 AsterWarden 本地 REST API 已启动: http://{addr} (兼容 bw serve 常用路由)");
            eprintln!("   GET /status | GET /list/object/items | GET /object/item/<q> | GET /object/totp/<q> | POST /sync | POST /lock");
            loop {
                let (stream, _) = listener.accept().await?;
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut br = BufReader::new(r);
                    let mut req_line = String::new();
                    if br.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    let method = parts.first().copied().unwrap_or("GET");
                    let raw_path = parts.get(1).copied().unwrap_or("/");
                    let path = raw_path.split('?').next().unwrap_or("/");

                    let cmd = match (method, path) {
                        ("GET", "/status") => Some(IpcCommand::Status),
                        ("GET", "/list/object/items") => Some(IpcCommand::List { query: None }),
                        ("GET", p) if p.starts_with("/object/item/") => Some(IpcCommand::Get {
                            query: p.trim_start_matches("/object/item/").to_string(),
                        }),
                        ("GET", p) if p.starts_with("/object/totp/") => Some(IpcCommand::Totp {
                            query: p.trim_start_matches("/object/totp/").to_string(),
                        }),
                        ("POST", "/sync") => Some(IpcCommand::Sync),
                        ("POST", "/lock") => Some(IpcCommand::Lock),
                        _ => None,
                    };

                    let (code, body) = match cmd {
                        None => (
                            "404 Not Found",
                            serde_json::json!({ "success": false, "message": "Route not found" }).to_string(),
                        ),
                        Some(c) => match try_send_ipc(c).await {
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

                    let resp = format!(
                        "HTTP/1.1 {code}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = w.write_all(resp.as_bytes()).await;
                });
            }
        }
    }

    Ok(())
}
