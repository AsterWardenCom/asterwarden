/**
 * Local 1Password-Style Watchtower Security Auditor
 * 100% client-side analysis — zero data ever leaves the browser.
 */

import { evaluatePasswordStrength } from './generator';
import { CipherType, VaultItem } from './types';

export interface WatchtowerReport {
  score: number; // 0..100
  totalLogins: number;
  weakItems: Array<{ item: VaultItem; label: string; entropyBits: number }>;
  reusedGroups: Array<{ count: number; items: VaultItem[] }>;
  unsecuredHttpItems: VaultItem[];
  missing2faItems: VaultItem[];
}

const MAJOR_2FA_DOMAINS = [
  'github.com', 'google.com', 'apple.com', 'microsoft.com', 'amazon.com',
  'cloudflare.com', 'stripe.com', 'aws.amazon.com', 'paypal.com', 'x.com',
  'twitter.com', 'discord.com', 'slack.com', 'notion.so', 'figma.com',
  'vercel.com', 'gitlab.com', 'linear.app', 'openai.com', 'anthropic.com',
];

export function analyzeVaultSecurity(items: VaultItem[]): WatchtowerReport {
  const logins = items.filter((i) => i.type === CipherType.Login && i.login && !i.repromptRedacted);
  const weakItems: WatchtowerReport['weakItems'] = [];
  const passwordMap = new Map<string, VaultItem[]>();
  const unsecuredHttpItems: VaultItem[] = [];
  const missing2faItems: VaultItem[] = [];

  for (const item of logins) {
    const login = item.login!;
    const pwd = login.password || '';

    if (pwd) {
      const strength = evaluatePasswordStrength(pwd);
      if (strength.score <= 1) {
        weakItems.push({
          item,
          label: strength.label,
          entropyBits: strength.entropyBits,
        });
      }
      const list = passwordMap.get(pwd) || [];
      list.push(item);
      passwordMap.set(pwd, list);
    }

    const uris = login.uris || [];
    if (
      uris.some(
        (u) =>
          u.uri.toLowerCase().startsWith('http://') &&
          !u.uri.includes('localhost') &&
          !u.uri.includes('127.0.0.1')
      )
    ) {
      unsecuredHttpItems.push(item);
    }

    if (!login.totp) {
      const hasMajorDomain = uris.some((u) =>
        MAJOR_2FA_DOMAINS.some((d) => u.uri.toLowerCase().includes(d))
      );
      if (hasMajorDomain) {
        missing2faItems.push(item);
      }
    }
  }

  const reusedGroups: WatchtowerReport['reusedGroups'] = [];
  let reusedCount = 0;
  for (const [, group] of passwordMap.entries()) {
    if (group.length > 1) {
      reusedGroups.push({ count: group.length, items: group });
      reusedCount += group.length;
    }
  }
  reusedGroups.sort((a, b) => b.count - a.count);

  // Compute 0..100 health score
  let score = 100;
  if (logins.length > 0) {
    const weakPenalty = Math.min(45, (weakItems.length / logins.length) * 65);
    const reusePenalty = Math.min(35, (reusedCount / logins.length) * 45);
    const httpPenalty = Math.min(10, unsecuredHttpItems.length * 4);
    const totpPenalty = Math.min(10, missing2faItems.length * 2.5);
    score = Math.max(0, Math.round(100 - weakPenalty - reusePenalty - httpPenalty - totpPenalty));
  }

  return {
    score,
    totalLogins: logins.length,
    weakItems,
    reusedGroups,
    unsecuredHttpItems,
    missing2faItems,
  };
}
