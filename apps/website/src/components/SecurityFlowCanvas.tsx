import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Button, Chip } from '@heroui/react';
import { Cloud, Cpu, Database, Lock, Monitor, ShieldCheck, Unlock } from 'lucide-react';
import { useI18n } from '../i18n';

/**
 * ReactVibe-inspired Interactive Pipeline / HubFlux Security Visualizer
 * Demonstrates Process Isolation (UI vs Isolated Rust Engine), RAM Zeroization on Lock,
 * Ciphertext-Only Local SQLite WAL, and Dual-Version Bitwarden V1 / V2 Encryption live.
 */
export const SecurityFlowCanvas: React.FC = () => {
  const { L } = useI18n();
  const [locked, setLocked] = useState(false);
  const [encVer, setEncVer] = useState<'v2' | 'v1'>('v2');

  const activeKeyHex = locked
    ? '00 00 00 00 00 00 00 00 00 00 00 00 (zeroized)'
    : encVer === 'v2'
      ? 'XAES-256-GCM · COSE_Key [RAM only · 32B]'
      : 'AES-256-CBC + HMAC · UserKey [RAM only · 64B]';

  const wirePayload =
    encVer === 'v2'
      ? '7.hEShAQOm... (COSE_Encrypt0 + ML-DSA-44)'
      : '2.a9F3kL8w... | HMAC-SHA256 (EncType 2)';

  return (
    <div className="border-y border-white/[0.08] bg-[#04070e]">
      {/* Control Toolbar (HeroUI Controls, sharp architectural bar) */}
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 border-b border-white/[0.08] px-5 py-4 sm:px-6">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-xs font-semibold tracking-wider text-slate-400 uppercase">
            {L('进程隔离与数据边界', 'Process Isolation & Data Boundary')}
          </span>
          <Chip
            size="sm"
            variant="soft"
            color={locked ? 'warning' : 'success'}
            className="font-mono text-[11px]"
          >
            {locked
              ? L('LOCKED · 密钥已 zeroize 清零', 'LOCKED · RAM Zeroized')
              : L('UNLOCKED · Rust 隔离引擎运行中', 'UNLOCKED · Isolated Rust Engine')}
          </Chip>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex border border-white/10 bg-white/[0.03] p-0.5">
            <button
              type="button"
              onClick={() => setEncVer('v2')}
              className={`cursor-pointer px-3 py-1 font-mono text-xs font-semibold transition ${
                encVer === 'v2' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Encryption V2
            </button>
            <button
              type="button"
              onClick={() => setEncVer('v1')}
              className={`cursor-pointer px-3 py-1 font-mono text-xs font-semibold transition ${
                encVer === 'v1' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Encryption V1
            </button>
          </div>

          <Button
            size="sm"
            variant={locked ? 'primary' : 'secondary'}
            onPress={() => setLocked((v) => !v)}
            className="rounded-md font-mono text-xs"
          >
            {locked ? (
              <>
                <Unlock className="h-3.5 w-3.5" />
                {L('解锁状态', 'Unlocked State')}
              </>
            ) : (
              <>
                <Lock className="h-3.5 w-3.5" />
                {L('锁定并清零 (Zeroize)', 'Lock & Zeroize')}
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Animated SVG Pipeline + 4 Isolated Architectural Nodes */}
      <div className="relative mx-auto max-w-6xl px-5 py-10 sm:px-6 lg:py-14">
        {/* Desktop Animated Connecting Signal Beams (rendered clearly in the gaps above grid) */}
        <svg
          aria-hidden="true"
          viewBox="0 0 1200 40"
          className="pointer-events-none relative z-20 mb-4 hidden h-8 w-full lg:block"
          preserveAspectRatio="none"
        >
          <defs>
            <linearGradient id="beam-ipc" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor={locked ? '#64748b' : '#38bdf8'} />
              <stop offset="100%" stopColor={locked ? '#f59e0b' : '#10b981'} />
            </linearGradient>
            <linearGradient id="beam-cipher" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#10b981" />
              <stop offset="50%" stopColor="#06b6d4" />
              <stop offset="100%" stopColor="#6366f1" />
            </linearGradient>
          </defs>
          {/* Base rail */}
          <line x1="120" y1="20" x2="1080" y2="20" stroke="rgba(255,255,255,0.08)" strokeWidth="2" />
          {/* Segment 1: UI -> Rust Core */}
          <line
            x1="120"
            y1="20"
            x2="500"
            y2="20"
            stroke="url(#beam-ipc)"
            strokeWidth="2.5"
            className={locked ? '' : 'rv-beam-active'}
            strokeDasharray={locked ? '4 8' : undefined}
          />
          {/* Segment 2: Rust Core -> Disk -> Server */}
          <line
            x1="500"
            y1="20"
            x2="1080"
            y2="20"
            stroke="url(#beam-cipher)"
            strokeWidth="2.5"
            className={locked ? '' : 'rv-beam-active'}
            strokeDasharray={locked ? '4 8' : undefined}
          />
          {/* Node dots */}
          <circle cx="120" cy="20" r="4.5" fill={locked ? '#64748b' : '#38bdf8'} />
          <circle cx="500" cy="20" r="5.5" fill={locked ? '#f59e0b' : '#10b981'} />
          <circle cx="810" cy="20" r="4.5" fill="#3b82f6" />
          <circle cx="1080" cy="20" r="4.5" fill="#818cf8" />
        </svg>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:gap-5">
          {/* NODE 1: UI Layer (Untrusted View Process) */}
          <div className="flex flex-col border border-white/10 bg-[#070b14] p-5 lg:col-span-3">
            <div className="flex items-center justify-between">
              <span className="inline-flex h-8 w-8 items-center justify-center bg-slate-800/90 text-slate-300">
                <Monitor className="h-4 w-4" />
              </span>
              <span className="font-mono text-[10px] tracking-widest text-slate-500 uppercase">
                {L('渲染层 · 无密钥', 'UI · Zero Keys')}
              </span>
            </div>
            <h3 className="mt-4 text-sm font-bold text-white">
              {L('各端界面与命令行', 'UI Clients & CLI')}
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              {L(
                'Electron 界面、Chrome 封闭 Shadow DOM、Android Compose 与 aw CLI 均不持有主密钥。',
                'Desktop renderer, closed Shadow DOM, Android UI & aw CLI never hold raw master keys.'
              )}
            </p>
            <div className="mt-auto pt-4 font-mono text-[11px] text-cyan-300/90">
              {locked
                ? L('⛔ 会话已锁 · 仅返回锁定状态', '⛔ Locked · Access denied')
                : L('⇄ 鉴权回环 IPC / JNI 按需取数', '⇄ Auth Loopback IPC / JNI')}
            </div>
          </div>

          {/* NODE 2: ISOLATED RUST ENGINE (THE TRUST BOUNDARY!) */}
          <motion.div
            animate={{
              borderColor: locked ? 'rgba(245, 158, 11, 0.45)' : 'rgba(16, 185, 129, 0.55)',
              boxShadow: locked
                ? '0 0 0 1px rgba(245, 158, 11, 0.15)'
                : '0 0 40px rgba(16, 185, 129, 0.12)',
            }}
            transition={{ duration: 0.3 }}
            className="relative flex flex-col border border-dashed bg-[#061117] p-5 lg:col-span-4"
          >
            <div className="flex items-center justify-between">
              <span
                className={`inline-flex h-8 w-8 items-center justify-center ${
                  locked ? 'bg-amber-500/15 text-amber-400' : 'bg-emerald-500/15 text-emerald-400'
                }`}
              >
                <Cpu className="h-4 w-4" />
              </span>
              <span
                className={`font-mono text-[10px] font-bold tracking-widest uppercase ${
                  locked ? 'text-amber-400' : 'text-emerald-400'
                }`}
              >
                {L('独立 Rust 进程隔离边界', 'Isolated Rust Core Boundary')}
              </span>
            </div>

            <h3 className="mt-4 text-sm font-bold text-white">
              <code>asterwarden-engine</code> + Rust FFI
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
              {L(
                '全部 Argon2id / PBKDF2 密钥派生、V1/V2 加解密、SSH Agent 签名与内存密钥均隔离在此原生 Rust 进程中，锁定时由 zeroize 逐字节清零。',
                'All Argon2id/PBKDF2 KDF, V1/V2 crypto, SSH signing & keys stay strictly inside this isolated native Rust process and wipe via zeroize on lock.'
              )}
            </p>

            {/* Live RAM Inspection Strip */}
            <div className="mt-4 border border-white/10 bg-black/60 p-3 font-mono text-[11px]">
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span>VOLATILE RAM BUFFER</span>
                <span>{locked ? 'WIPED' : 'LIVE'}</span>
              </div>
              <div
                className={`mt-1 truncate font-semibold ${
                  locked ? 'text-amber-300' : 'text-emerald-300'
                }`}
              >
                {activeKeyHex}
              </div>
            </div>
          </motion.div>

          {/* NODE 3: Ciphertext-Only Local Cache */}
          <div className="flex flex-col border border-white/10 bg-[#070b14] p-5 lg:col-span-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex h-8 w-8 items-center justify-center bg-blue-500/15 text-blue-400">
                <Database className="h-4 w-4" />
              </span>
              <span className="font-mono text-[10px] tracking-widest text-slate-500 uppercase">
                DISK
              </span>
            </div>
            <h3 className="mt-4 text-sm font-bold text-white">
              {L('纯密文缓存', 'Ciphertext Cache')}
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              {L(
                'SQLite WAL 与插件存储仅写认证密文，零明文落盘。',
                'SQLite WAL & extension cache store ciphertext only.'
              )}
            </p>
            <div className="mt-auto truncate pt-4 font-mono text-[10.5px] text-blue-300/90">
              {wirePayload}
            </div>
          </div>

          {/* NODE 4: Sync Server */}
          <div className="flex flex-col border border-white/10 bg-[#070b14] p-5 lg:col-span-3">
            <div className="flex items-center justify-between">
              <span className="inline-flex h-8 w-8 items-center justify-center bg-indigo-500/15 text-indigo-400">
                <Cloud className="h-4 w-4" />
              </span>
              <span className="font-mono text-[10px] tracking-widest text-slate-500 uppercase">
                TLS 1.3 · DIRECT
              </span>
            </div>
            <h3 className="mt-4 text-sm font-bold text-white">
              Bitwarden / Vaultwarden
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              {L(
                '直连你的 Bitwarden Cloud (US/EU) 或私有 Vaultwarden 服务器，无中间代理。',
                'Direct TLS sync to Bitwarden Cloud (US/EU) or your self-hosted Vaultwarden without any relay server.'
              )}
            </p>
            <div className="mt-auto flex items-center gap-1.5 pt-4 font-mono text-[11px] text-indigo-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{encVer === 'v2' ? 'Account Encryption V2' : 'Account Encryption V1'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Hairline 3-column architectural security guarantees (No rounded boxes!) */}
      <div className="mx-auto grid max-w-6xl grid-cols-1 divide-y divide-white/[0.08] border-t border-white/[0.08] px-5 sm:px-6 md:grid-cols-3 md:divide-x md:divide-y-0">
        <div className="py-6 md:pr-6">
          <div className="font-mono text-xs font-bold text-emerald-400">
            01 / PROCESS ISOLATION
          </div>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">
            {L(
              '桌面端渲染进程（WebView/Electron）绝不接触主密码与原始密钥，所有敏感操作跨越进程边界在 Rust 守护进程内受控执行。',
              'Desktop UI never holds raw keys; cryptographic operations execute across a process boundary inside the native Rust daemon.'
            )}
          </p>
        </div>
        <div className="py-6 md:px-6">
          <div className="font-mono text-xs font-bold text-cyan-400">
            02 / MEMORY HYGIENE &amp; ZEROIZE
          </div>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">
            {L(
              'Rust 编译期内存安全 + zeroize 释放清零 + 操作系统级空闲自动锁定 + 剪贴板后台定时覆盖，杜绝内存残留与离线拖库风险。',
              'Rust memory safety + zeroize on drop + OS-level idle auto-lock + automatic clipboard wiping eliminate plaintext residue.'
            )}
          </p>
        </div>
        <div className="py-6 md:pl-6">
          <div className="font-mono text-xs font-bold text-blue-400">
            03 / DUAL V1 &amp; V2 CRYPTOGRAPHY
          </div>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">
            {L(
              '同时完整维护 Bitwarden V1 (AES-256-CBC + HMAC-SHA256) 与 V2 (XAES-256-GCM + COSE + ML-DSA-44 抗量子签名)，登录自动适配。',
              'Maintains both V1 (AES-256-CBC + HMAC-SHA256) and V2 (XAES-256-GCM, COSE & post-quantum ML-DSA-44) natively.'
            )}
          </p>
        </div>
      </div>
    </div>
  );
};
