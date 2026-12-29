import path from 'node:path';
import { flipFuses, FuseV1Options, FuseVersion } from '@electron/fuses';

export function resolveFuseExecutablePath(context) {
  const platform = context?.electronPlatformName || process.platform;
  const appOutDir = context?.appOutDir;
  if (!appOutDir) {
    throw new Error('afterPack context is missing appOutDir');
  }
  if (platform === 'win32') {
    return path.join(appOutDir, 'AsterWarden.exe');
  }
  if (platform === 'linux') {
    return path.join(appOutDir, 'aster-warden');
  }
  if (platform === 'darwin' || platform === 'mas') {
    const productFilename = context?.packager?.appInfo?.productFilename || 'Aster Warden';
    return path.join(appOutDir, `${productFilename}.app`);
  }
  throw new Error(`Unsupported Electron platform for fuses: ${platform}`);
}

export function buildFuseConfig(context) {
  const platform = context?.electronPlatformName || process.platform;
  const isDarwinOrWin32 = platform === 'darwin' || platform === 'mas' || platform === 'win32';
  return {
    version: FuseVersion.V1,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: isDarwinOrWin32,
  };
}

export default async function applyFuses(context) {
  const appPath = resolveFuseExecutablePath(context);
  const config = buildFuseConfig(context);
  await flipFuses(appPath, config);
}
