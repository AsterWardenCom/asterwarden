import React, { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, BellRing, Check, RefreshCw, X } from 'lucide-react';
import { IncomingAuthRequest } from '../../core/types';
import { vaultClient } from '../../shared/chrome-client';
import { useExtI18n } from '../i18n';

export function DeviceRequestsView({
  onBack,
  onToast,
}: {
  onBack: () => void;
  onToast?: (msg: string, kind?: 'ok' | 'err') => void;
}) {
  const { L } = useExtI18n();
  const [requests, setRequests] = useState<IncomingAuthRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [respondingId, setRespondingId] = useState<string | null>(null);

  const refresh = useCallback(
    async (silent = true) => {
      setLoading(true);
      const res = await vaultClient.listPendingAuthRequests();
      setLoading(false);
      if (res.ok) {
        setRequests(res.data);
        if (!silent) {
          onToast?.(
            res.data.length > 0
              ? L(`已刷新，当前有 ${res.data.length} 条待批准请求`, `Refreshed: ${res.data.length} pending`)
              : L('已刷新，暂无待批准的设备登录请求', 'Refreshed: no pending requests')
          );
        }
      } else if (!silent) {
        const hint = res.error.includes('未知请求类型')
          ? L(
              '扩展后台服务尚未重载：请前往 chrome://extensions 点击 Aster Warden 的刷新图标后重试',
              'Background worker is outdated: click Reload on Aster Warden in chrome://extensions'
            )
          : res.error;
        onToast?.(hint, 'err');
      }
    },
    [L, onToast]
  );

  useEffect(() => {
    void refresh(true);
  }, [refresh]);

  const handleRespond = async (req: IncomingAuthRequest, approved: boolean) => {
    setRespondingId(req.id);
    const res = await vaultClient.respondAuthRequest(req.id, req.publicKey, approved);
    setRespondingId(null);
    if (res.ok) {
      setRequests((prev) => prev.filter((r) => r.id !== req.id));
      onToast?.(
        approved
          ? L('已批准该设备登录请求', 'Device login request approved')
          : L('已拒绝该设备登录请求', 'Device login request denied')
      );
    } else {
      const lower = (res.error || '').toLowerCase();
      if (lower.includes('already exists') || lower.includes("doesn't exist")) {
        setRequests((prev) => prev.filter((r) => r.id !== req.id));
      }
      onToast?.(res.error, 'err');
    }
  };

  return (
    <div className="flex flex-col h-full animate-slide-in">
      <div className="flex items-center justify-between px-3 py-2.5 bg-white/95 dark:bg-[#171B24]/95 border-b border-slate-200/80 dark:border-slate-800/80">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          {L('返回设置', 'Settings')}
        </button>
        <span className="text-xs font-semibold text-slate-900 dark:text-white">
          {L('设备登录推送', 'Device Requests')}
        </span>
        <button
          type="button"
          onClick={() => void refresh(false)}
          disabled={loading}
          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 transition cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-blue-500' : ''}`} />
          {L('刷新', 'Refresh')}
        </button>
      </div>

      <div className="flex-1 overflow-y-auto aw-scroll px-3.5 py-3.5 space-y-2.5">
        {!loading && requests.length === 0 ? (
          <div className="py-12 px-4 text-center rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 space-y-2">
            <div className="w-10 h-10 mx-auto rounded-xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
              <BellRing className="w-5 h-5 text-slate-400" />
            </div>
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-200">
              {L('暂无待批准的设备登录请求', 'No pending device login requests')}
            </div>
            <p className="text-[11px] text-slate-400">
              {L('当其他设备发起无密码推送登录时，请求会出现在这里', 'Requests from other devices will appear here for approval')}
            </p>
          </div>
        ) : (
          requests.map((req) => (
            <div
              key={req.id}
              className="p-3 rounded-2xl bg-white dark:bg-[#1A1F2B] border border-slate-200/80 dark:border-slate-800/90 shadow-2xs space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-100 truncate">
                  {req.requestDeviceType || L('新设备', 'New Device')}
                </span>
                <span className="font-mono-code text-[10px] text-slate-400 shrink-0">
                  {req.requestIpAddress || '—'}
                </span>
              </div>
              <div className="px-2.5 py-1.5 rounded-xl bg-slate-50 dark:bg-[#131722] border border-slate-200/80 dark:border-slate-700/70 font-mono-code text-[11px] font-semibold text-blue-600 dark:text-blue-400 text-center">
                {req.fingerprintPhrase}
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={respondingId === req.id}
                  onClick={() => void handleRespond(req, false)}
                  className="inline-flex items-center justify-center gap-1 py-1.5 rounded-xl bg-rose-50 hover:bg-rose-100 dark:bg-rose-500/10 dark:hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                >
                  <X className="w-3.5 h-3.5" />
                  {L('拒绝', 'Deny')}
                </button>
                <button
                  type="button"
                  disabled={respondingId === req.id}
                  onClick={() => void handleRespond(req, true)}
                  className="inline-flex items-center justify-center gap-1 py-1.5 rounded-xl bg-[#0A66FF] hover:bg-blue-700 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                >
                  <Check className="w-3.5 h-3.5" />
                  {L('批准登录', 'Approve')}
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
