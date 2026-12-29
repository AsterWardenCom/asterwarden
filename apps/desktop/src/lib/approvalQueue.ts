import type { SshSignApprovalRequest } from '../types';

export const APPROVAL_COOLDOWN_MS = 700;

export function enqueueUnique<T>(
  queue: readonly T[],
  item: T,
  getId: (entry: T) => string,
): T[] {
  const id = getId(item);
  if (!id || queue.some((existing) => getId(existing) === id)) {
    return [...queue];
  }
  return [...queue, item];
}

export function dequeueById<T>(
  queue: readonly T[],
  id: string,
  getId: (entry: T) => string,
): T[] {
  return queue.filter((entry) => getId(entry) !== id);
}

export function isApprovalCooldownActive(
  mountedAtMs: number,
  nowMs: number,
  cooldownMs: number = APPROVAL_COOLDOWN_MS,
): boolean {
  if (!Number.isFinite(mountedAtMs) || mountedAtMs <= 0) return true;
  return nowMs - mountedAtMs < cooldownMs;
}

export function formatPeerContext(req: SshSignApprovalRequest): string | null {
  const proc = (req.peerProcess ?? req.peer_process ?? '').trim();
  const pid = req.peerPid ?? req.peer_pid ?? null;
  if (proc && pid !== null && pid !== undefined) {
    return `${proc} (PID ${pid})`;
  }
  if (proc) return proc;
  if (pid !== null && pid !== undefined) return `PID ${pid}`;
  return null;
}
