import React from 'react';
import { Chip } from '@heroui/react';
import { Cpu, Lock, Shield } from 'lucide-react';
import { useI18n } from '../i18n';
import { SecurityFlowCanvas } from '../components/SecurityFlowCanvas';
import {
  GitHubSupportLink,
  GITHUB_PULLS_URL,
  GITHUB_SECURITY_ADVISORIES_URL,
} from '../components/SiteLayout';

export const SecurityPage: React.FC = () => {
  const { L } = useI18n();

  const rows = [
    {
      layerZh: '密钥派生 (KDF)',
      layerEn: 'Key Derivation (KDF)',
      descZh: 'PBKDF2-HMAC-SHA256 (≥ 600,000 次迭代) 与 Argon2id，完全遵循服务器预登录参数；生成器内置可视化 Argon2id PHC 参数配置。',
      descEn: 'PBKDF2-HMAC-SHA256 (>= 600,000 iterations) and Argon2id matching server prelogin parameters, plus a visual Argon2id PHC generator.',
    },
    {
      layerZh: 'Account Encryption V1',
      layerEn: 'Account Encryption V1',
      descZh: 'AES-256-CBC + Encrypt-then-MAC (HMAC-SHA256)，每条独立随机 IV；HKDF-SHA256 扩展主密钥保护 512 位用户密钥；RSA-2048-OAEP 用于组织共享与设备推送登录。',
      descEn: 'AES-256-CBC with Encrypt-then-MAC (HMAC-SHA256) and per-item random IVs; HKDF-SHA256 wrapping a 512-bit User Key; RSA-2048-OAEP for organizations and Login-with-Device.',
    },
    {
      layerZh: 'Account Encryption V2',
      layerEn: 'Account Encryption V2',
      descZh: 'XAES-256-GCM (C2SP) 与 AES-256-GCM (COSE_Encrypt0 / RFC 9052)、填充式 CBOR DataEnvelope，以及抗量子 ML-DSA-44 (FIPS 204) 与 Ed25519 (COSE_Sign1) 账号密钥验签。',
      descEn: 'XAES-256-GCM (C2SP) and AES-256-GCM inside COSE_Encrypt0 (RFC 9052), padded CBOR DataEnvelopes, and post-quantum ML-DSA-44 (FIPS 204) + Ed25519 COSE_Sign1 verification.',
    },
    {
      layerZh: '通行密钥 (Passkeys)',
      layerEn: 'Passkeys (WebAuthn / FIDO2)',
      descZh: '本地生成 ES256 (ECDSA P-256) 密钥对完成网页注册，支持 ES256 / RS256 / Ed25519 登录签名，加密随库同步并维护单调递增计数器。',
      descEn: 'Local ES256 (ECDSA P-256) key generation for registration plus ES256, RS256, and Ed25519 signing, stored encrypted with monotonic signature counters.',
    },
    {
      layerZh: 'FIDO CXF（Android 14+）与离线派生',
      layerEn: 'FIDO CXF (Android 14+) & Local Derivation',
      descZh: '在支持系统级凭据交换的 Android 14+ (API 34+) 上支持 FIDO CXF (Credential Exchange Format) JSON 导入导出（注：FIDO CXP 并非所有操作系统均支持）；同时全程本地离线计算 RFC 6238 TOTP 与 BIP-39 / BIP-32 / SLIP-0010 钱包派生。',
      descEn: 'Supports FIDO CXF (Credential Exchange Format) JSON import/export on Android 14+ (API 34+)—OS-level FIDO CXP is not supported by all operating systems—alongside strictly offline RFC 6238 TOTP and BIP-39 / BIP-32 / SLIP-0010 wallet derivation.',
    },
    {
      layerZh: '加密 Send',
      layerEn: 'Encrypted Send',
      descZh: '每条 Send 生成独立随机种子并经 HKDF-SHA256 派生加密密钥，解密密钥仅位于链接片段 (# 之后)，绝不发送至服务器。',
      descEn: 'Per-Send random seed expanded via HKDF-SHA256; decryption key material stays in the URL fragment (#) and never reaches the server.',
    },
  ];

  return (
    <>
      {/* Architectural Header Band */}
      <section className="relative overflow-hidden border-b border-white/[0.08] bg-[#030509] py-16">
        <div
          aria-hidden="true"
          className="arch-grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_75%_80%_at_50%_0%,#000_35%,transparent_100%)]"
        />
        <div className="relative z-10 mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <Chip size="sm" variant="soft" color="success" className="font-mono text-[11px] font-bold">
              <Shield className="mr-1 h-3 w-3" />
              Bitwarden V1 &amp; V2 Spec
            </Chip>
            <Chip size="sm" variant="soft" color="accent" className="font-mono text-[11px] font-bold">
              Process-Isolated Rust Core
            </Chip>
          </div>
          <h1 className="max-w-3xl text-3xl font-extrabold tracking-tight text-white sm:text-5xl">
            {L('安全架构与进程隔离规范', 'Security Architecture & Isolation Spec')}
          </h1>
          <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-400">
            {L(
              '完全兼容 Bitwarden 与 Vaultwarden 加密协议（V1 & V2），并在此基础上通过独立 Rust 守护进程、内存 zeroize 清零与封闭式 Shadow DOM 将攻击面压缩到最小。',
              '100% compatible with Bitwarden and Vaultwarden V1 & V2 protocols, hardened with an isolated native Rust daemon, zeroize RAM hygiene, and closed Shadow DOM browser boundaries.'
            )}
          </p>
        </div>
      </section>

      {/* Live Interactive Isolation Pipeline */}
      <SecurityFlowCanvas />

      {/* Detailed Cryptographic Primitives Table (Clean full-width hairline layout) */}
      <section className="border-b border-white/[0.08] bg-[#030509] py-16">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="mb-8">
            <p className="font-mono text-xs font-bold tracking-widest text-cyan-400 uppercase">
              01 / CRYPTOGRAPHIC PRIMITIVES
            </p>
            <h2 className="mt-2 text-2xl font-extrabold text-white sm:text-3xl">
              {L('双版本密码学算法明细（V1 & V2）', 'Dual-Version Cryptographic Stack (V1 & V2)')}
            </h2>
          </div>

          <div className="overflow-x-auto border border-white/10 bg-[#050912]">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-white/10 bg-white/[0.03] text-slate-200">
                  <th scope="col" className="px-5 py-3.5 font-mono text-xs font-bold uppercase whitespace-nowrap">
                    {L('安全层', 'Layer')}
                  </th>
                  <th scope="col" className="px-5 py-3.5 font-mono text-xs font-bold uppercase">
                    {L('算法与协议实现', 'Algorithm & Protocol Implementation')}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.08] text-slate-300">
                {rows.map((r) => (
                  <tr key={r.layerEn} className="transition hover:bg-white/[0.02]">
                    <td className="px-5 py-4 font-semibold text-white whitespace-nowrap">
                      {L(r.layerZh, r.layerEn)}
                    </td>
                    <td className="px-5 py-4 leading-relaxed text-slate-300">
                      {L(r.descZh, r.descEn)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Process Isolation & Runtime Defenses (Hairline 2-column architectural layout) */}
      <section className="bg-[#04070f] py-16">
        <div className="mx-auto max-w-6xl px-5 sm:px-6">
          <div className="grid grid-cols-1 divide-y divide-white/[0.08] border border-white/10 bg-[#060a14] md:grid-cols-2 md:divide-x md:divide-y-0">
            <div className="p-8">
              <div className="flex items-center gap-2 text-emerald-400">
                <Cpu className="h-4 w-4" />
                <span className="font-mono text-xs font-bold uppercase">02 / PROCESS &amp; MEMORY ISOLATION</span>
              </div>
              <h2 className="mt-3 text-xl font-bold text-white">
                {L('跨平台进程隔离与内存清零', 'Process Isolation & Memory Hygiene')}
              </h2>
              <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-300">
                <li>
                  <strong className="text-white">{L('桌面端与 CLI：', 'Desktop & CLI: ')}</strong>
                  {L(
                    '密钥派生、V1/V2 加解密、SQLite WAL 离线队列与 OpenSSH Agent 全部隔离于原生 Rust 守护进程 asterwarden-engine，通过鉴权本地回环 IPC 通信，UI 进程绝不触碰主密钥。',
                    'KDF, V1/V2 decryption, SQLite WAL caching, and OpenSSH Agent run inside asterwarden-engine over authenticated loopback IPC—the UI layer never touches raw keys.'
                  )}
                </li>
                <li>
                  <strong className="text-white">Android (Rust FFI): </strong>
                  {L(
                    '通过 JNI 复用同一套 Rust 核心，结合硬件级 Android Keystore 提供生物解锁保护。',
                    'Calls the exact same Rust core via JNI, paired with hardware-backed Android Keystore biometrics.'
                  )}
                </li>
                <li>
                  <strong className="text-white">{L('浏览器插件 (MV3)：', 'Browser Extension (MV3): ')}</strong>
                  {L(
                    '严格执行 script-src \'self\' CSP、封闭式 Shadow DOM（mode: \'closed\'）隔离网页脚本，会话密钥仅存于 chrome.storage.session 易失内存。',
                    'Strict CSP (script-src \'self\'), closed Shadow DOM overlays unreachable by page scripts, and RAM-only session keys in chrome.storage.session.'
                  )}
                </li>
              </ul>
            </div>

            <div className="p-8">
              <div className="flex items-center gap-2 text-cyan-400">
                <Lock className="h-4 w-4" />
                <span className="font-mono text-xs font-bold uppercase">03 / RUNTIME &amp; DISCLOSURE</span>
              </div>
              <h2 className="mt-3 text-xl font-bold text-white">
                {L('运行时防护与安全漏洞反馈', 'Runtime Defenses & Disclosure')}
              </h2>
              <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-300">
                <li>
                  <strong className="text-white">{L('系统级空闲自动锁定：', 'OS-Level Idle Lock: ')}</strong>
                  {L(
                    '基于操作系统真实空闲时长触发锁定，并在释放时由 Rust zeroize 主动覆写敏感内存。',
                    'Monitors true OS inactivity and wipes sensitive key buffers immediately via Rust zeroize.'
                  )}
                </li>
                <li>
                  <strong className="text-white">{L('自动剪贴板清理与无损并发：', 'Clipboard Wipe & Conflict Safety: ')}</strong>
                  {L(
                    '复制敏感字段后按配置秒数自动清理剪贴板；编辑时无损保留 Passkey、未知字段与密码历史并拦截并发旧覆盖。',
                    'Automatically clears copied secrets after your timeout; preserves passkeys & unknown metadata while rejecting stale concurrent writes.'
                  )}
                </li>
                <li>
                  <strong className="text-white">{L('安全反馈通道：', 'Vulnerability Disclosure: ')}</strong>
                  {L(
                    '如发现安全隐患，请通过 GitHub Security Advisories 私下提交安全报告，或提交修复 PR：',
                    'Report security findings privately via GitHub Security Advisories or submit a fix PR: '
                  )}
                  <GitHubSupportLink
                    href={GITHUB_SECURITY_ADVISORIES_URL}
                    labelZh="GitHub Security Advisories"
                    labelEn="GitHub Security Advisories"
                  />
                  {' · '}
                  <GitHubSupportLink href={GITHUB_PULLS_URL} labelZh="提交 PR" labelEn="Pull Requests" />
                </li>
              </ul>
            </div>
          </div>
        </div>
      </section>
    </>
  );
};
