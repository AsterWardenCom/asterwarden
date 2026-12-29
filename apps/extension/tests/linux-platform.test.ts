import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  detectOsFromNavigator,
  formatNativeMessagingError,
  getDesktopBiometricLabel,
  normalizeRuntimePlatformOs,
  supportsDesktopBiometric,
} from '../src/shared/platform';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extRoot = path.resolve(__dirname, '..');

describe('Linux platform detection & Windows Hello hiding', () => {
  it('detects Linux, macOS, Windows, and Android accurately', () => {
    expect(
      detectOsFromNavigator({
        platform: 'Linux x86_64',
        userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36',
      }),
    ).toBe('linux');
    expect(
      detectOsFromNavigator({
        userAgentData: { platform: 'Linux' },
        platform: 'Linux x86_64',
      }),
    ).toBe('linux');
    expect(
      detectOsFromNavigator({
        platform: 'Win32',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      }),
    ).toBe('win');
    expect(
      detectOsFromNavigator({
        platform: 'MacIntel',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
      }),
    ).toBe('mac');
    expect(
      detectOsFromNavigator({
        platform: 'Linux armv8l',
        userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9)',
      }),
    ).toBe('other');

    expect(normalizeRuntimePlatformOs('linux')).toBe('linux');
    expect(normalizeRuntimePlatformOs('win')).toBe('win');
    expect(normalizeRuntimePlatformOs('mac')).toBe('mac');
    expect(normalizeRuntimePlatformOs('cros')).toBe('other');
  });

  it('hides desktop biometric label on Linux and preserves Windows Hello / Touch ID on Windows/macOS', () => {
    expect(getDesktopBiometricLabel('linux')).toBeNull();
    expect(supportsDesktopBiometric('linux')).toBe(false);
    expect(getDesktopBiometricLabel('other')).toBeNull();
    expect(supportsDesktopBiometric('other')).toBe(false);

    expect(getDesktopBiometricLabel('win')).toBe('Windows Hello');
    expect(supportsDesktopBiometric('win')).toBe(true);

    expect(getDesktopBiometricLabel('mac')).toBe('Touch ID');
    expect(supportsDesktopBiometric('mac')).toBe(true);
  });

  it('appends Snap/Flatpak guidance on Linux Native Messaging errors only', () => {
    const linuxMsg = formatNativeMessagingError('Specified native messaging host not found.', 'linux');
    expect(linuxMsg).toContain('Snap / Flatpak');
    expect(linuxMsg).toContain('.deb / APT');

    const winMsg = formatNativeMessagingError('Specified native messaging host not found.', 'win');
    expect(winMsg).toBe('Specified native messaging host not found.');
  });

  it('gates biometric UI buttons in AuthView and autofill passkey overlays on bioLabel', () => {
    const authSrc = fs.readFileSync(path.join(extRoot, 'src/popup/components/AuthView.tsx'), 'utf8');
    expect(authSrc).toContain('getDesktopBiometricLabel(detectedOs)');
    expect(authSrc).toContain('{bioLabel && (');
    expect(authSrc).not.toContain("? 'Touch ID' : 'Windows Hello'");

    const autofillSrc = fs.readFileSync(path.join(extRoot, 'src/content/autofill.ts'), 'utf8');
    expect(autofillSrc).toContain('getDesktopBiometricLabel(detectOsFromNavigator())');
    expect(autofillSrc).not.toContain('使用 Windows Hello / 桌面端解锁');
    expect(autofillSrc).not.toContain('正在等待 Windows Hello 验证');

    const appSrc = fs.readFileSync(path.join(extRoot, 'src/popup/App.tsx'), 'utf8');
    expect(appSrc).not.toContain('已通过桌面端 Windows Hello 解锁');
  });
});
