import React, { useEffect, useRef } from 'react';
import { Download, ExternalLink, Github, X } from 'lucide-react';
import { useI18n } from '../i18n';

const GITHUB_REPO_URL = 'https://github.com/AsterWardenCom/asterwarden';
const GITHUB_RELEASES_URL = 'https://github.com/AsterWardenCom/asterwarden/releases';

interface DownloadDialogProps {
  targetLabel: string | null;
  onClose: () => void;
}

export const DownloadDialog: React.FC<DownloadDialogProps> = ({ targetLabel, onClose }) => {
  const { L } = useI18n();
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (targetLabel) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [targetLabel]);

  return (
    <dialog
      ref={dialogRef}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
      aria-labelledby="aw-dl-modal-title"
      className="aw-modal m-auto w-[min(460px,calc(100vw-32px))] rounded-2xl border border-slate-700/80 bg-[#0b1120] p-0 text-slate-100 shadow-2xl"
    >
      <div className="p-6">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-blue-500/15 text-blue-400">
              <Download className="h-4 w-4" />
            </span>
            <h2 id="aw-dl-modal-title" className="text-lg font-bold text-white">
              {L('下载 Aster Warden', 'Download Aster Warden')}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg text-slate-400 transition hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {targetLabel && (
          <div className="mb-3 inline-flex items-center rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-1 text-xs font-semibold text-blue-300">
            {targetLabel}
          </div>
        )}

        <p className="mb-5 text-sm leading-relaxed text-slate-400">
          {L(
            '各平台安装包、SHA-256 校验值与完整源代码均托管在 GitHub 公开仓库（AGPL-3.0 开源）。商店审核版本上架后也将同步更新直链。',
            'Platform installers, SHA-256 checksums, and full source code are published on GitHub under AGPL-3.0. Store links will also appear here once approved.'
          )}
        </p>

        <div className="flex flex-wrap items-center justify-end gap-2.5">
          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            onClick={onClose}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-4 py-2 text-sm font-semibold text-slate-200 transition hover:border-slate-600 hover:text-white"
          >
            <Github className="h-4 w-4" />
            <span>{L('源码仓库', 'Source Code')}</span>
          </a>
          <a
            href={GITHUB_RELEASES_URL}
            target="_blank"
            rel="noopener noreferrer"
            onClick={onClose}
            className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-500"
          >
            <span>{L('前往 GitHub Releases', 'GitHub Releases')}</span>
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>
    </dialog>
  );
};
