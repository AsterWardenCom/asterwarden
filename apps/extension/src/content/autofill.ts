/**
 * AsterWarden 1Password-Style Inline Autofill Content Script
 *
 * Security Guarantees:
 * - All injected UI renders inside a CLOSED Shadow DOM (`mode: 'closed'`)
 * - Never receives full vault or decryption keys
 * - Never auto-fills silently on page load (requires explicit user click or shortcut)
 * - Dispatches native value setters + input/change events for React/Vue/Angular compatibility
 */

import { DEFAULT_GENERATOR_OPTIONS, generateSecret, type PasswordOptions } from '../core/generator';
import { CreatedPasskeyAttestation, SignedPasskeyAssertion } from '../core/passkey-crypto';
import {
  ContentMatchesResult,
  FillPayload,
  InlineMatchSummary,
  PasskeyCreateCandidate,
  PasskeyCreateQueryResult,
  PasskeyMatchSummary,
  PasskeyQueryResult,
  RuntimeRequest,
  RuntimeResponse,
} from '../shared/messages';
import { isElementVisible } from './visibility';
import {
  collectInputsDeep,
  findFormPair as detectFormPair,
  findSegmentedOtpGroup as detectSegmentedOtpGroup,
  getComposedEventTarget,
  getDeepActiveElement,
  isLoginRelevantInput as detectLoginRelevantInput,
  isNewPasswordInput as detectNewPasswordInput,
  isPasswordInput as detectPasswordInput,
  isTotpInput as detectTotpInput,
  rememberPasswordInput,
  scoreUsernameInput,
} from './field-detector';
import { detectOsFromNavigator, getDesktopBiometricLabel } from '../shared/platform';

const INLINE_PASSWORD_OPTIONS: PasswordOptions = {
  ...DEFAULT_GENERATOR_OPTIONS,
  mode: 'password',
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
};

let asterWardenContentInitialized = false;

(function initAsterWardenContent() {
  if (asterWardenContentInitialized) return;
  asterWardenContentInitialized = true;

  let activeInput: HTMLInputElement | null = null;
  let activeUrl = window.location.href;
  let triggerHost: HTMLDivElement | null = null;
  let popoverHost: HTMLDivElement | null = null;
  let popoverCard: HTMLDivElement | null = null;
  let bannerHost: HTMLDivElement | null = null;
  let lastFilledPassword = '';
  let lastPromptedPairKey = '';
  let lastTypedUsername: { value: string; origin: string; ts: number } | null = null;
  let cachedState: ContentMatchesResult | null = null;
  let overlayObserver: MutationObserver | null = null;
  let overlayCheckTimer: number | null = null;
  let overlayRafPending = false;
  const isTopFrame = !window.top || window === window.top;

  // Relay top-level HTTPS Desktop Passkey Bridge messages on exact `/webauthn-connector.html` to Background Service Worker
  if (isTopFrame && window.location.pathname === '/webauthn-connector.html') {
    window.addEventListener('message', (ev) => {
      if (ev.source !== window || ev.origin !== window.location.origin) return;
      const msg = ev.data;
      if (!msg || typeof msg !== 'object' || msg.type !== 'AW_DESKTOP_RELAY_REQ') return;
      const port = msg.port;
      const nonce = msg.nonce;
      if (
        typeof port !== 'number' ||
        !Number.isInteger(port) ||
        port < 1024 ||
        port > 65535 ||
        typeof nonce !== 'string' ||
        !/^[a-f0-9]{32,128}$/i.test(nonce)
      ) {
        window.postMessage(
          {
            type: 'AW_DESKTOP_RELAY_RES',
            reqId: msg.reqId,
            ok: false,
            error: '无效的本地回调参数',
          },
          window.location.origin
        );
        return;
      }
      sendMsg({
        type: 'DESKTOP_WEBAUTHN_RELAY',
        payload: {
          port,
          nonce,
          action: msg.action === 'cancel' ? 'cancel' : 'complete',
          assertionJson: typeof msg.assertionJson === 'string' ? msg.assertionJson : undefined,
          reason: typeof msg.reason === 'string' ? msg.reason : undefined,
        },
      }).then((res) => {
        window.postMessage(
          {
            type: 'AW_DESKTOP_RELAY_RES',
            reqId: msg.reqId,
            ok: res.ok,
            error: res.ok ? undefined : res.error,
          },
          window.location.origin
        );
      });
    });
  }

  function sendMsg<T>(msg: RuntimeRequest): Promise<RuntimeResponse<T>> {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (res: RuntimeResponse<T>) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message || 'error' });
            return;
          }
          resolve(res || { ok: false, error: 'empty' });
        });
      } catch {
        resolve({ ok: false, error: 'disconnected' });
      }
    });
  }

  function isVisible(el: HTMLElement): boolean {
    const excludedHosts = new Set<HTMLElement>();
    if (triggerHost) excludedHosts.add(triggerHost);
    if (popoverHost) excludedHosts.add(popoverHost);
    if (bannerHost) excludedHosts.add(bannerHost);
    if (passkeyModalHost) excludedHosts.add(passkeyModalHost);
    return isElementVisible(el, { excludedHosts });
  }

  function isPasswordInput(el: HTMLInputElement): boolean {
    return detectPasswordInput(el, isVisible);
  }

  function isNewPasswordInput(el: HTMLInputElement): boolean {
    return detectNewPasswordInput(el, isVisible);
  }

  function findSegmentedOtpGroup(el: HTMLInputElement): HTMLInputElement[] | null {
    return detectSegmentedOtpGroup(el, isVisible);
  }

  function isTotpInput(el: HTMLInputElement): boolean {
    return detectTotpInput(el, isVisible);
  }

  function isLoginRelevantInput(el: EventTarget | null): el is HTMLInputElement {
    return detectLoginRelevantInput(el, isVisible);
  }

  function setNativeValue(input: HTMLInputElement, value: string): void {
    const proto = Object.getPrototypeOf(input);
    const descriptor =
      Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');

    input.focus();
    if (descriptor?.set) {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    input.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }

  function findFormPair(anchor?: HTMLInputElement | null): {
    userInput: HTMLInputElement | null;
    passInput: HTMLInputElement | null;
  } {
    return detectFormPair(anchor, isVisible);
  }

  function fillTotpInput(input: HTMLInputElement, code: string): boolean {
    if (!code) return false;
    const group = findSegmentedOtpGroup(input);
    if (group) {
      const digits = Array.from(code.replace(/\s+/g, ''));
      group.forEach((box, idx) => {
        if (idx < digits.length) {
          setNativeValue(box, digits[idx]);
        }
      });
      return true;
    }
    setNativeValue(input, code);
    return true;
  }

  function performFill(payload: FillPayload, anchor?: HTMLInputElement | null): boolean {
    const targetInput = anchor || activeInput;

    // Dedicated TOTP fill when triggered on a 2FA/OTP input
    if (targetInput && isTotpInput(targetInput)) {
      if (!payload.totp) {
        showInlineToast(`「${payload.name}」未配置一次性密码 (TOTP)`);
        closePopover();
        return false;
      }
      fillTotpInput(targetInput, payload.totp);
      showInlineToast(`已填入「${payload.name}」一次性验证码`);
      clearOverlayUI();
      return true;
    }

    const { userInput, passInput } = findFormPair(targetInput);
    if (!userInput && !passInput) {
      // Fallback: if page only has a visible TOTP input (e.g., 2FA step triggered from popup)
      const totpField = collectInputsDeep(document, isVisible).find((i) => isTotpInput(i));
      if (totpField && payload.totp) {
        fillTotpInput(totpField, payload.totp);
        showInlineToast(`已填入「${payload.name}」一次性验证码`);
        clearOverlayUI();
        return true;
      }
      return false;
    }

    if (userInput && payload.username) {
      setNativeValue(userInput, payload.username);
    }
    if (passInput && payload.password) {
      setNativeValue(passInput, payload.password);
      lastFilledPassword = payload.password;
    }

    if (payload.totp) {
      navigator.clipboard?.writeText(payload.totp).catch(() => {});
      void sendMsg({ type: 'CONTENT_COPY_SECRET' });
      showInlineToast(`已填充「${payload.name}」，2FA 验证码已复制`);
    } else {
      showInlineToast(`已通过 Aster Warden 填充「${payload.name}」`);
    }
    clearOverlayUI();
    return true;
  }

  // --- Closed Shadow DOM UI Helpers ---

  function removeEl(el: HTMLElement | null): void {
    el?.remove();
  }

  function stopOverlayWatcher(): void {
    if (overlayObserver) {
      overlayObserver.disconnect();
      overlayObserver = null;
    }
    if (overlayCheckTimer !== null) {
      window.clearInterval(overlayCheckTimer);
      overlayCheckTimer = null;
    }
    overlayRafPending = false;
  }

  function closePopover(): void {
    removeEl(popoverHost);
    popoverHost = null;
    popoverCard = null;
    if (!triggerHost) stopOverlayWatcher();
  }

  function removeTrigger(): void {
    removeEl(triggerHost);
    triggerHost = null;
    if (!popoverHost) stopOverlayWatcher();
  }

  function clearOverlayUI(): void {
    removeEl(popoverHost);
    popoverHost = null;
    popoverCard = null;
    removeEl(triggerHost);
    triggerHost = null;
    activeInput = null;
    stopOverlayWatcher();
  }

  function positionPopover(input: HTMLInputElement): void {
    if (!popoverHost) return;
    const rect = input.getBoundingClientRect();
    const vw =
      typeof window.innerWidth === 'number' && window.innerWidth > 0
        ? window.innerWidth
        : document.documentElement?.clientWidth || 1280;
    const vh =
      typeof window.innerHeight === 'number' && window.innerHeight > 0
        ? window.innerHeight
        : document.documentElement?.clientHeight || 800;

    const margin = 6;
    const desiredWidth = Math.max(240, Math.min(340, rect.width));
    const width = Math.min(desiredWidth, Math.max(180, vw - margin * 2));
    const left = Math.max(margin, Math.min(rect.left, vw - width - margin));

    const spaceBelow = vh - rect.bottom - margin - 4;
    const spaceAbove = rect.top - margin - 4;
    const MIN_COMFORT_HEIGHT = 145;

    popoverHost.style.position = 'fixed';
    popoverHost.style.left = `${left}px`;
    popoverHost.style.width = `${width}px`;

    let maxHeight: number;
    if (spaceBelow >= MIN_COMFORT_HEIGHT) {
      popoverHost.style.top = `${Math.max(margin, rect.bottom + 6)}px`;
      popoverHost.style.bottom = '';
      maxHeight = Math.min(280, Math.floor(spaceBelow));
    } else if (spaceAbove >= MIN_COMFORT_HEIGHT) {
      popoverHost.style.top = '';
      popoverHost.style.bottom = `${Math.max(margin, vh - rect.top + 6)}px`;
      maxHeight = Math.min(280, Math.floor(spaceAbove));
    } else if (vh >= MIN_COMFORT_HEIGHT + margin * 2) {
      // Short embedded iframe (e.g. Aliyun/SSO ~180-240px tall): anchor inside the iframe viewport
      // instead of crushing the list into a tiny strip above/below the input.
      const topPos = Math.max(margin, Math.min(rect.bottom + 4, vh - MIN_COMFORT_HEIGHT - margin));
      popoverHost.style.top = `${topPos}px`;
      popoverHost.style.bottom = '';
      maxHeight = Math.min(280, Math.floor(vh - topPos - margin));
    } else {
      popoverHost.style.top = `${margin}px`;
      popoverHost.style.bottom = '';
      maxHeight = Math.max(76, Math.floor(vh - margin * 2));
    }
    if (popoverCard) {
      popoverCard.style.maxHeight = `${maxHeight}px`;
    }
  }

  function reconcileActiveOverlay(): void {
    if (!triggerHost && !popoverHost) {
      stopOverlayWatcher();
      return;
    }
    // SPA navigation (pushState / replaceState / route change) immediately dismisses stale icon
    if (window.location.href !== activeUrl) {
      clearOverlayUI();
      return;
    }
    if (
      !activeInput ||
      activeInput.isConnected === false ||
      activeInput.disabled ||
      activeInput.readOnly ||
      !isVisible(activeInput)
    ) {
      clearOverlayUI();
      return;
    }
    positionTrigger(activeInput);
    if (popoverHost) {
      positionPopover(activeInput);
    }
  }

  function startOverlayWatcher(): void {
    if (
      !overlayObserver &&
      typeof MutationObserver !== 'undefined' &&
      document.documentElement &&
      typeof Node !== 'undefined' &&
      document.documentElement instanceof Node
    ) {
      overlayObserver = new MutationObserver(() => {
        if (overlayRafPending) return;
        overlayRafPending = true;
        if (typeof window.requestAnimationFrame === 'function') {
          window.requestAnimationFrame(() => {
            overlayRafPending = false;
            reconcileActiveOverlay();
          });
        } else {
          overlayRafPending = false;
          reconcileActiveOverlay();
        }
      });
      overlayObserver.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['style', 'class', 'hidden', 'disabled', 'readonly'],
      });
    }
    if (overlayCheckTimer === null && typeof window.setInterval === 'function') {
      overlayCheckTimer = window.setInterval(() => {
        reconcileActiveOverlay();
      }, 350);
    }
  }

  function positionTrigger(input: HTMLInputElement): void {
    if (!triggerHost) return;
    const group = findSegmentedOtpGroup(input);
    const anchorEl = group ? group[group.length - 1] : input;
    const rect = anchorEl.getBoundingClientRect();
    if (rect.width < 22 || rect.height < 18) {
      triggerHost.style.display = 'none';
      return;
    }
    const size = 22;
    triggerHost.style.display = 'block';
    triggerHost.style.top = `${window.scrollY + rect.top + (rect.height - size) / 2}px`;
    // For narrow single-digit OTP boxes, place button cleanly outside the right edge of the last box
    triggerHost.style.left = group
      ? `${window.scrollX + rect.right + 8}px`
      : `${window.scrollX + rect.right - size - 8}px`;
  }

  function showTriggerForInput(input: HTMLInputElement): void {
    removeTrigger();
    const host = document.createElement('div');
    host.style.position = 'absolute';
    host.style.zIndex = '2147483646';
    host.style.width = '22px';
    host.style.height = '22px';
    host.style.pointerEvents = 'auto';

    const shadow = host.attachShadow({ mode: 'closed' });
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.title = 'Aster Warden 自动填充';
    btn.style.cssText = `
      width: 22px; height: 22px; padding: 0; border: none; border-radius: 6px;
      background: linear-gradient(135deg, #288BFF, #0A58E5);
      display: flex; align-items: center; justify-content: center;
      cursor: pointer; box-shadow: none;
      transition: transform 140ms ease;
    `;
    btn.innerHTML = `
      <svg width="14" height="14" viewBox="0 0 64 64" fill="none">
        <circle cx="32" cy="32" r="17" stroke="white" stroke-width="5.5"/>
        <path d="M32 20L35 29L44 32L35 35L32 44L29 35L20 32L29 29L32 20Z" fill="white"/>
      </svg>
    `;
    btn.addEventListener('mouseenter', () => {
      btn.style.transform = 'scale(1.08)';
    });
    btn.addEventListener('mouseleave', () => {
      btn.style.transform = 'scale(1)';
    });
    btn.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (popoverHost) {
        closePopover();
      } else {
        openPopoverForInput(input);
      }
    });

    shadow.appendChild(btn);
    document.documentElement.appendChild(host);
    triggerHost = host;
    activeUrl = window.location.href;
    positionTrigger(input);
    startOverlayWatcher();
  }

  function escapeHtml(str: string): string {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function openPopoverForInput(input: HTMLInputElement): Promise<void> {
    const res = await sendMsg<ContentMatchesResult>({ type: 'CONTENT_GET_MATCHES' });
    if (!res.ok || !res.data.inlineAutofill) return;
    cachedState = res.data;

    closePopover();
    const host = document.createElement('div');
    host.style.position = 'fixed';
    host.style.zIndex = '2147483647';

    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", sans-serif; }
      .card {
        display: flex;
        flex-direction: column;
        max-height: 260px;
        background: ${isDark ? '#191D26' : '#FFFFFF'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
        border: 1px solid ${isDark ? '#2B3242' : '#E2E8F0'};
        border-radius: 14px;
        box-shadow: 0 14px 36px rgba(15, 23, 42, ${isDark ? '0.55' : '0.16'}), 0 2px 6px rgba(15, 23, 42, 0.06);
        overflow: hidden;
        animation: awPop 140ms cubic-bezier(0.16, 1, 0.3, 1);
      }
      @keyframes awPop { from { opacity: 0; transform: translateY(-4px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
      .header {
        flex-shrink: 0;
        display: flex; align-items: center; justify-content: space-between;
        padding: 7px 12px;
        font-size: 11px; font-weight: 600;
        color: ${isDark ? '#94A3B8' : '#64748B'};
        background: ${isDark ? '#141820' : '#F8FAFC'};
        border-bottom: 1px solid ${isDark ? '#252B39' : '#EEF2F6'};
      }
      .brand { display: flex; align-items: center; gap: 6px; }
      .list {
        flex: 1 1 auto;
        min-height: 0;
        overflow-y: auto;
        overscroll-behavior: contain;
        scrollbar-width: thin;
        scrollbar-color: ${isDark ? '#3B4559 transparent' : '#CBD5E1 transparent'};
        padding: 4px;
      }
      .list::-webkit-scrollbar { width: 5px; }
      .list::-webkit-scrollbar-thumb { background: ${isDark ? '#3B4559' : '#CBD5E1'}; border-radius: 99px; }
      .list::-webkit-scrollbar-track { background: transparent; }
      .row {
        width: 100%; border: none; background: transparent; color: inherit;
        display: flex; align-items: center; gap: 10px;
        padding: 7px 9px; border-radius: 10px;
        text-align: left; cursor: pointer; transition: background 120ms ease;
      }
      .row:hover { background: ${isDark ? '#242B3A' : '#F1F5F9'}; }
      .avatar {
        width: 30px; height: 30px; border-radius: 8px; flex-shrink: 0;
        background: linear-gradient(135deg, #288BFF, #0A58E5);
        color: #fff; font-weight: 700; font-size: 13px;
        display: flex; align-items: center; justify-content: center;
      }
      .meta { min-width: 0; flex: 1; }
      .title { font-size: 13px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .sub { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }
      .badge {
        font-size: 9px; font-weight: 700; padding: 2px 5px; border-radius: 4px;
        background: rgba(16, 185, 129, 0.14); color: #10B981;
      }
      .empty { padding: 14px 12px; font-size: 12px; color: ${isDark ? '#94A3B8' : '#64748B'}; text-align: center; }
      .action-btn {
        width: 100%; border: none; border-radius: 9px; padding: 8px 10px;
        background: #0A66FF; color: #fff; font-size: 12px; font-weight: 600;
        cursor: pointer; margin-top: 8px;
      }
      .action-btn:hover { background: #0052D6; }
      .gen-row {
        flex-shrink: 0;
        width: 100%; border: none; background: transparent; color: #0A66FF;
        display: flex; align-items: center; justify-content: space-between;
        padding: 9px 12px; font-size: 12px; font-weight: 600;
        border-top: 1px solid ${isDark ? '#252B39' : '#EEF2F6'};
        cursor: pointer;
      }
      .gen-row:hover { background: ${isDark ? 'rgba(10,102,255,0.12)' : '#EFF6FF'}; }
    `;

    const card = document.createElement('div');
    card.className = 'card';

    const isTotpMode = isTotpInput(input);
    const displayMatches = isTotpMode
      ? res.data.matches.filter((m) => m.hasTotp)
      : res.data.matches;

    card.innerHTML = `
      <div class="header">
        <div class="brand">
          <svg width="14" height="14" viewBox="0 0 64 64" fill="none">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#0A66FF"/>
            <circle cx="32" cy="32" r="16" stroke="white" stroke-width="5"/>
            <g stroke="white" stroke-width="6.5" stroke-linecap="round"><line x1="32" y1="15" x2="32" y2="49"/><line x1="17.3" y1="23.5" x2="46.7" y2="40.5"/><line x1="46.7" y1="23.5" x2="17.3" y2="40.5"/></g>
          </svg>
          <span>${isTotpMode ? 'Aster Warden · 填入一次性密码' : 'Aster Warden'}</span>
        </div>
        ${res.data.status === 'unlocked' && displayMatches.length > 0 ? `<span>${displayMatches.length} 项匹配</span>` : ''}
      </div>
    `;

    const body = document.createElement('div');
    body.className = 'list';

    if (res.data.status !== 'unlocked') {
      const box = document.createElement('div');
      box.className = 'empty';
      box.innerHTML = `
        <div>${res.data.status === 'locked' ? '密码库已锁定，请先解锁以自动填充' : '尚未登录 Aster Warden'}</div>
        <button class="action-btn" type="button">打开 Aster Warden 解锁</button>
      `;
      box.querySelector('button')?.addEventListener('mousedown', (e) => {
        e.preventDefault();
        sendMsg({ type: 'CONTENT_OPEN_POPUP' });
        closePopover();
      });
      body.appendChild(box);
    } else if (displayMatches.length === 0) {
      const box = document.createElement('div');
      box.className = 'empty';
      box.textContent = isTotpMode
        ? '当前网站暂无配置一次性密码 (TOTP) 的账号'
        : '当前网站暂无已保存账号';
      body.appendChild(box);
    } else {
      displayMatches.forEach((m: InlineMatchSummary) => {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'row';
        const initial = (m.name || '?').slice(0, 1).toUpperCase();
        row.innerHTML = `
          <div class="avatar">${escapeHtml(initial)}</div>
          <div class="meta">
            <div class="title">${escapeHtml(m.name)}</div>
            <div class="sub">${escapeHtml(m.username || (isTotpMode ? '点击填入 2FA 验证码' : '点击自动填充'))}</div>
          </div>
          ${m.hasTotp ? `<span class="badge">${isTotpMode ? '填入 2FA' : '2FA'}</span>` : ''}
        `;
        row.addEventListener('mousedown', async (e) => {
          e.preventDefault();
          e.stopPropagation();
          const fillRes = await sendMsg<FillPayload>({
            type: 'CONTENT_REQUEST_FILL',
            payload: { itemId: m.id },
          });
          if (fillRes.ok) {
            performFill(fillRes.data, input);
          }
        });
        body.appendChild(row);
      });
    }

    // 1Password-style Suggest Strong Password on password/signup fields (never on TOTP fields).
    // Placed inside the scrollable body when matches exist so tight iframes never crush the account list.
    let genBtn: HTMLButtonElement | null = null;
    if (!isTotpMode && (isPasswordInput(input) || isNewPasswordInput(input))) {
      genBtn = document.createElement('button');
      genBtn.type = 'button';
      genBtn.className = 'gen-row';
      genBtn.innerHTML = `<span>✨ 生成并填入强密码</span><span style="opacity:.7;font-size:11px">20 位</span>`;
      genBtn.addEventListener('mousedown', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const pwd = generateSecret(INLINE_PASSWORD_OPTIONS);
        setNativeValue(input, pwd);
        navigator.clipboard?.writeText(pwd).catch(() => {});
        void sendMsg({ type: 'CONTENT_COPY_SECRET' });
        showInlineToast('已生成并填入强密码（已同步复制到剪贴板）');
        closePopover();
      });
    }

    if (genBtn && displayMatches.length > 0 && !isNewPasswordInput(input)) {
      body.appendChild(genBtn);
      card.appendChild(body);
    } else {
      card.appendChild(body);
      if (genBtn) card.appendChild(genBtn);
    }

    card.addEventListener('wheel', (e) => {
      e.stopPropagation();
    }, { passive: true });

    shadow.appendChild(style);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    popoverHost = host;
    popoverCard = card;
    positionPopover(input);
    startOverlayWatcher();
  }

  function showInlineToast(message: string): void {
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:18px;right:18px;z-index:2147483647;pointer-events:none;';
    const shadow = host.attachShadow({ mode: 'closed' });
    shadow.innerHTML = `
      <div style="
        font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;
        background:#0F172A;color:#FFFFFF;padding:10px 14px;border-radius:12px;
        font-size:12px;font-weight:600;box-shadow:0 10px 28px rgba(0,0,0,0.28);
        display:flex;align-items:center;gap:8px;border:1px solid rgba(255,255,255,0.12);
      ">
        <span style="width:8px;height:8px;border-radius:99px;background:#10B981;display:inline-block"></span>
        <span>${escapeHtml(message)}</span>
      </div>
    `;
    document.documentElement.appendChild(host);
    setTimeout(() => host.remove(), 2600);
  }

  function showSaveLoginBanner(username: string, password: string): void {
    removeEl(bannerHost);
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:310px;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const siteName = document.title?.split(/[|\-·]/)[0]?.trim() || window.location.hostname;

    shadow.innerHTML = `
      <div style="
        font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;
        background:${isDark ? '#191D26' : '#FFFFFF'};
        color:${isDark ? '#F1F5F9' : '#0F172A'};
        border:1px solid ${isDark ? '#2B3242' : '#E2E8F0'};
        border-radius:16px;padding:14px;
        box-shadow:0 16px 40px rgba(15,23,42,0.22);
      ">
        <div style="display:flex;align-items:center;gap:10px;">
          <div style="width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#288BFF,#0A58E5);display:flex;align-items:center;justify-content:center;flex-shrink:0;">
            <svg width="20" height="20" viewBox="0 0 64 64" fill="none">
              <circle cx="32" cy="32" r="16" stroke="white" stroke-width="5"/>
              <path d="M32 20L35 29L44 32L35 35L32 44L29 35L20 32L29 29L32 20Z" fill="white"/>
            </svg>
          </div>
          <div style="min-width:0;flex:1;">
            <div style="font-size:13px;font-weight:700;">保存到 Aster Warden？</div>
            <div style="font-size:11px;color:#64748B;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
              ${escapeHtml(siteName)} · ${escapeHtml(username)}
            </div>
          </div>
        </div>
        <div style="display:flex;gap:8px;margin-top:12px;">
          <button id="aw-dismiss" type="button" style="flex:1;padding:7px;border-radius:10px;border:1px solid ${isDark ? '#334155' : '#E2E8F0'};background:transparent;color:inherit;font-size:12px;font-weight:600;cursor:pointer;">暂不</button>
          <button id="aw-save" type="button" style="flex:1.4;padding:7px;border-radius:10px;border:none;background:#0A66FF;color:#fff;font-size:12px;font-weight:600;cursor:pointer;">加密保存</button>
        </div>
      </div>
    `;

    shadow.getElementById('aw-dismiss')?.addEventListener('click', () => {
      host.remove();
      bannerHost = null;
    });
    shadow.getElementById('aw-save')?.addEventListener('click', async () => {
      const res = await sendMsg({
        type: 'SAVE_CAPTURED_LOGIN',
        payload: {
          url: window.location.href,
          title: siteName,
          username,
          password,
        },
      });
      host.remove();
      bannerHost = null;
      if (res.ok) {
        showInlineToast('已加密保存到 Aster Warden');
      }
    });

    document.documentElement.appendChild(host);
    bannerHost = host;
    setTimeout(() => {
      if (bannerHost === host) {
        host.remove();
        bannerHost = null;
      }
    }, 15000);
  }

  // --- Event Listeners ---

  const SUBMIT_BUTTON_TEXT_RE =
    /(?:登录|登陆|立即登录|确认登录|注册|继续|提交|sign\s*in|log\s*in|sign\s*up|register|submit|continue|ログイン|로그인)/i;

  function maybeOfferSaveLogin(anchor?: HTMLInputElement | null, container?: ParentNode | null): void {
    clearOverlayUI();
    if (!cachedState || cachedState.status !== 'unlocked' || !cachedState.saveLoginPrompt) return;

    const searchRoot: ParentNode = container || anchor?.form || document;
    const inputs = collectInputsDeep(searchRoot, isVisible);
    const passInput =
      (anchor && isPasswordInput(anchor) ? anchor : null) ||
      inputs.find((i) => isPasswordInput(i) && Boolean(i.value)) ||
      null;
    if (!passInput || !passInput.value || passInput.value === lastFilledPassword) return;

    const { userInput } = findFormPair(passInput);
    let username = userInput?.value?.trim() || '';
    if (
      !username &&
      lastTypedUsername &&
      lastTypedUsername.origin === window.location.origin &&
      Date.now() - lastTypedUsername.ts <= 5 * 60 * 1000
    ) {
      username = lastTypedUsername.value;
    }
    if (!username) return;

    const pairKey = `${window.location.origin}::${username}::${passInput.value.length}`;
    if (pairKey === lastPromptedPairKey) return;
    lastPromptedPairKey = pairKey;
    lastTypedUsername = null;
    showSaveLoginBanner(username, passInput.value);
  }

  document.addEventListener(
    'input',
    (e) => {
      const target = getComposedEventTarget(e);
      if (!(target instanceof HTMLInputElement)) return;
      rememberPasswordInput(target);
      if (scoreUsernameInput(target, isVisible) >= 45) {
        const val = target.value.trim();
        if (val) {
          lastTypedUsername = { value: val, origin: window.location.origin, ts: Date.now() };
        }
      }
    },
    true
  );

  document.addEventListener(
    'focusin',
    async (e) => {
      const target = getComposedEventTarget(e);
      if (target instanceof HTMLInputElement) {
        rememberPasswordInput(target);
      }
      if (!isLoginRelevantInput(target)) {
        // User moved focus to a non-login element (e.g. dashboard/search): immediately remove stale icon
        if (triggerHost || popoverHost) {
          clearOverlayUI();
        }
        return;
      }
      activeInput = target;
      activeUrl = window.location.href;

      const res = await sendMsg<ContentMatchesResult>({ type: 'CONTENT_GET_MATCHES' });
      if (!res.ok || !res.data.inlineAutofill) {
        clearOverlayUI();
        return;
      }
      cachedState = res.data;

      // Guard against async race: page navigated, element unmounted, or focus moved elsewhere while awaiting
      if (
        activeInput !== target ||
        window.location.href !== activeUrl ||
        target.isConnected === false ||
        !isVisible(target)
      ) {
        clearOverlayUI();
        return;
      }

      // Only show the inline AsterWarden trigger button on focus; open dropdown strictly when clicked
      showTriggerForInput(target);
    },
    true
  );

  document.addEventListener(
    'focusout',
    () => {
      if (!triggerHost && !popoverHost) return;
      if (typeof window.setTimeout !== 'function') return;
      window.setTimeout(() => {
        if (popoverHost) return;
        const deepActive = getDeepActiveElement();
        if (!activeInput || activeInput.isConnected === false || deepActive !== activeInput) {
          removeTrigger();
          if (!popoverHost) activeInput = null;
        }
      }, 0);
    },
    true
  );

  document.addEventListener(
    'mousedown',
    (e) => {
      const target = getComposedEventTarget(e);
      if (
        target === activeInput ||
        target === popoverHost ||
        target === triggerHost ||
        e.target === popoverHost ||
        e.target === triggerHost
      ) {
        return;
      }
      closePopover();
    },
    true
  );

  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Escape' && (triggerHost || popoverHost)) {
        clearOverlayUI();
        return;
      }
      if (e.key === 'Enter') {
        const target = getComposedEventTarget(e);
        if (target instanceof HTMLInputElement && isPasswordInput(target) && target.value) {
          maybeOfferSaveLogin(target, target.form || document);
        }
      }
    },
    true
  );

  // Detect formless SPA login button clicks (React/Vue apps that submit via fetch without <form>)
  document.addEventListener(
    'click',
    (e) => {
      const raw = getComposedEventTarget(e);
      if (!(raw instanceof Element)) return;
      const btn = raw.closest('button, input[type="submit"], [role="button"]');
      if (!btn) return;
      const label =
        btn instanceof HTMLInputElement
          ? btn.value
          : (btn.textContent || btn.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
      if (!label || label.length > 48 || !SUBMIT_BUTTON_TEXT_RE.test(label)) return;
      const form = btn.closest('form');
      maybeOfferSaveLogin(null, form || document);
    },
    true
  );

  window.addEventListener(
    'scroll',
    () => {
      if (activeInput && triggerHost) {
        reconcileActiveOverlay();
      }
      closePopover();
    },
    { passive: true }
  );

  window.addEventListener('resize', () => {
    if (activeInput && triggerHost) {
      reconcileActiveOverlay();
    }
    closePopover();
  });

  window.addEventListener('popstate', () => clearOverlayUI());
  window.addEventListener('hashchange', () => clearOverlayUI());
  window.addEventListener('pagehide', () => clearOverlayUI());
  window.addEventListener('blur', () => clearOverlayUI());
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearOverlayUI();
  });

  // Detect new login form submission for Save-Login prompt
  document.addEventListener(
    'submit',
    (e) => {
      const form = e.target instanceof HTMLFormElement ? e.target : null;
      maybeOfferSaveLogin(null, form || document);
    },
    true
  );

  // --- 1Password-Style Closed Shadow DOM Passkey Authorization Modal ---

  let passkeyModalHost: HTMLDivElement | null = null;

  function showPasskeyAuthorizationModal(params: {
    matches: PasskeyMatchSummary[];
    rpId: string;
    challengeB64Url: string;
    origin: string;
    crossOrigin?: boolean;
    onResolved: (
      result:
        | { action: 'signed'; assertion: SignedPasskeyAssertion }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => void;
  }): void {
    removeEl(passkeyModalHost);
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:336px;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    const closeAndResolve = (
      res:
        | { action: 'signed'; assertion: SignedPasskeyAssertion }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => {
      host.remove();
      if (passkeyModalHost === host) passkeyModalHost = null;
      params.onResolved(res);
    };

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
      .card {
        background: ${isDark ? '#181C26' : '#FFFFFF'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
        border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        border-radius: 18px;
        box-shadow: 0 20px 50px rgba(15, 23, 42, ${isDark ? '0.55' : '0.22'});
        overflow: hidden;
        animation: awSlide 160ms cubic-bezier(0.16, 1, 0.3, 1);
      }
      @keyframes awSlide { from { opacity: 0; transform: translateY(-8px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
      .head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 12px 14px;
        background: ${isDark ? '#131720' : '#F8FAFC'};
        border-bottom: 1px solid ${isDark ? '#252B3B' : '#EEF2F6'};
      }
      .brand { display: flex; align-items: center; gap: 9px; }
      .title { font-size: 13px; font-weight: 700; }
      .sub { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; }
      .close {
        border: none; background: transparent; color: #94A3B8; font-size: 16px;
        cursor: pointer; padding: 2px 6px; border-radius: 6px;
      }
      .close:hover { background: ${isDark ? '#252C3C' : '#E2E8F0'}; color: inherit; }
      .body { padding: 10px 12px 12px; }
      .pk-row {
        width: 100%; border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        background: ${isDark ? '#202636' : '#F8FAFC'};
        color: inherit; border-radius: 12px; padding: 10px 12px;
        display: flex; align-items: center; gap: 10px;
        cursor: pointer; text-align: left; margin-bottom: 8px;
        transition: border-color 120ms ease, background 120ms ease;
      }
      .pk-row:hover { border-color: #0A66FF; background: ${isDark ? '#253049' : '#EFF6FF'}; }
      .pk-icon {
        width: 34px; height: 34px; border-radius: 10px; flex-shrink: 0;
        background: linear-gradient(135deg, #288BFF, #0A58E5);
        color: #fff; display: flex; align-items: center; justify-content: center;
      }
      .pk-meta { min-width: 0; flex: 1; }
      .pk-name { font-size: 13px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pk-user { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }
      .pk-cta {
        font-size: 11px; font-weight: 600; padding: 5px 10px; border-radius: 8px;
        background: #0A66FF; color: #fff; flex-shrink: 0;
      }
      .err {
        margin-bottom: 8px; padding: 8px 10px; border-radius: 9px; font-size: 11px;
        background: rgba(244, 63, 94, 0.12); color: #F43F5E; display: none;
      }
      .foot {
        display: flex; gap: 8px; padding-top: 2px;
      }
      .fallback-btn {
        flex: 1; padding: 8px 10px; border-radius: 10px;
        border: 1px solid ${isDark ? '#334155' : '#CBD5E1'};
        background: transparent; color: ${isDark ? '#CBD5E1' : '#475569'};
        font-size: 11px; font-weight: 600; cursor: pointer;
      }
      .fallback-btn:hover { border-color: #0A66FF; color: #0A66FF; }
    `;

    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `
      <div class="head">
        <div class="brand">
          <svg width="22" height="22" viewBox="0 0 64 64" fill="none">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#1D63F2"/>
            <g stroke="white" stroke-width="7.2" stroke-linecap="round">
              <line x1="32" y1="15" x2="32" y2="49"/>
              <line x1="17.3" y1="23.5" x2="46.7" y2="40.5"/>
              <line x1="46.7" y1="23.5" x2="17.3" y2="40.5"/>
            </g>
          </svg>
          <div>
            <div class="title">使用 Aster Warden 通行密钥</div>
            <div class="sub">${escapeHtml(params.rpId)}</div>
          </div>
        </div>
        <button id="aw-pk-close" class="close" type="button" title="取消">×</button>
      </div>
      <div class="body">
        <div id="aw-pk-err" class="err"></div>
        <div id="aw-pk-list"></div>
        <div class="foot">
          <button id="aw-pk-fallback" class="fallback-btn" type="button">改用浏览器 / 系统通行密钥</button>
        </div>
      </div>
    `;

    const listEl = card.querySelector('#aw-pk-list') as HTMLDivElement;
    const errEl = card.querySelector('#aw-pk-err') as HTMLDivElement;

    params.matches.forEach((m) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pk-row';
      btn.innerHTML = `
        <div class="pk-icon">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z"/>
            <circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>
          </svg>
        </div>
        <div class="pk-meta">
          <div class="pk-name">${escapeHtml(m.itemName || m.rpName || m.rpId)}</div>
          <div class="pk-user">${escapeHtml(m.userName || m.userDisplayName || 'Passkey')}</div>
        </div>
        <span class="pk-cta">授权登录</span>
      `;
      btn.addEventListener('click', async () => {
        const cta = btn.querySelector('.pk-cta');
        if (cta) cta.textContent = '签名中...';
        btn.disabled = true;

        const signRes = await sendMsg<SignedPasskeyAssertion>({
          type: 'CONTENT_PASSKEY_SIGN',
          payload: {
            itemId: m.itemId,
            credentialId: m.credentialId,
            rpId: params.rpId,
            challengeB64Url: params.challengeB64Url,
            origin: params.origin,
            crossOrigin: params.crossOrigin,
          },
        });

        if (signRes.ok) {
          showInlineToast(`已通过通行密钥登录「${m.itemName || m.rpId}」`);
          closeAndResolve({ action: 'signed', assertion: signRes.data });
        } else {
          btn.disabled = false;
          if (cta) cta.textContent = '授权登录';
          errEl.style.display = 'block';
          errEl.textContent = signRes.error || '通行密钥签名失败';
        }
      });
      listEl.appendChild(btn);
    });

    card.querySelector('#aw-pk-close')?.addEventListener('click', () => {
      closeAndResolve({ action: 'cancel' });
    });
    card.querySelector('#aw-pk-fallback')?.addEventListener('click', () => {
      closeAndResolve({ action: 'fallback' });
    });

    shadow.appendChild(style);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    passkeyModalHost = host;
  }

  function showPasskeyUnlockModal(params: {
    rpId: string;
    allowCredentialIds: string[];
    challengeB64Url: string;
    origin: string;
    crossOrigin?: boolean;
    onResolved: (
      result:
        | { action: 'signed'; assertion: SignedPasskeyAssertion }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => void;
  }): void {
    removeEl(passkeyModalHost);
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:336px;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    let finished = false;
    let pollTimer: number | null = null;

    const cleanup = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      host.remove();
      if (passkeyModalHost === host) passkeyModalHost = null;
    };

    const closeAndResolve = (
      res:
        | { action: 'signed'; assertion: SignedPasskeyAssertion }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => {
      if (finished) return;
      finished = true;
      cleanup();
      params.onResolved(res);
    };

    const checkIfUnlocked = async () => {
      if (finished) return;
      const qRes = await sendMsg<PasskeyQueryResult>({
        type: 'CONTENT_PASSKEY_QUERY',
        payload: {
          rpId: params.rpId,
          allowCredentialIds: params.allowCredentialIds,
        },
      });
      if (finished || !qRes.ok) return;
      if (qRes.data.status === 'unlocked') {
        cleanup();
        if (!qRes.data.enabled || qRes.data.matches.length === 0) {
          finished = true;
          params.onResolved({ action: 'fallback' });
          return;
        }
        finished = true;
        showPasskeyAuthorizationModal({
          matches: qRes.data.matches,
          rpId: params.rpId,
          challengeB64Url: params.challengeB64Url,
          origin: params.origin,
          crossOrigin: params.crossOrigin,
          onResolved: params.onResolved,
        });
      }
    };

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
      .card {
        background: ${isDark ? '#181C26' : '#FFFFFF'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
        border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        border-radius: 18px;
        box-shadow: 0 20px 50px rgba(15, 23, 42, ${isDark ? '0.55' : '0.22'});
        overflow: hidden;
        animation: awSlide 160ms cubic-bezier(0.16, 1, 0.3, 1);
      }
      @keyframes awSlide { from { opacity: 0; transform: translateY(-8px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
      .head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 12px 14px;
        background: ${isDark ? '#131720' : '#F8FAFC'};
        border-bottom: 1px solid ${isDark ? '#252B3B' : '#EEF2F6'};
      }
      .brand { display: flex; align-items: center; gap: 9px; }
      .title { font-size: 13px; font-weight: 700; }
      .sub { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; }
      .close {
        border: none; background: transparent; color: #94A3B8; font-size: 16px;
        cursor: pointer; padding: 2px 6px; border-radius: 6px;
      }
      .close:hover { background: ${isDark ? '#252C3C' : '#E2E8F0'}; color: inherit; }
      .body { padding: 12px; display: flex; flex-direction: column; gap: 8px; }
      .desc { font-size: 12px; line-height: 1.5; color: ${isDark ? '#CBD5E1' : '#475569'}; }
      .primary-btn {
        width: 100%; padding: 9px 12px; border-radius: 11px; border: none;
        background: #0A66FF; color: #fff; font-size: 12.5px; font-weight: 600;
        cursor: pointer; transition: background 120ms ease;
      }
      .primary-btn:hover { background: #0052D6; }
      .primary-btn:disabled { opacity: 0.6; cursor: wait; }
      .bio-btn {
        width: 100%; padding: 8px 12px; border-radius: 11px;
        border: 1px solid ${isDark ? 'rgba(96, 165, 250, 0.4)' : '#BFDBFE'};
        background: ${isDark ? 'rgba(59, 130, 246, 0.18)' : '#EFF6FF'};
        color: ${isDark ? '#BFDBFE' : '#1D4ED8'};
        font-size: 12px; font-weight: 600; cursor: pointer;
      }
      .bio-btn:hover { background: ${isDark ? 'rgba(59, 130, 246, 0.28)' : '#DBEAFE'}; }
      .bio-btn:disabled { opacity: 0.6; cursor: wait; }
      .err {
        padding: 7px 10px; border-radius: 9px; font-size: 11px;
        background: rgba(244, 63, 94, 0.12); color: #F43F5E; display: none;
      }
      .fallback-btn {
        width: 100%; padding: 7px 10px; border-radius: 10px;
        border: 1px solid ${isDark ? '#334155' : '#CBD5E1'};
        background: transparent; color: ${isDark ? '#CBD5E1' : '#475569'};
        font-size: 11px; font-weight: 600; cursor: pointer;
      }
      .fallback-btn:hover { border-color: #0A66FF; color: #0A66FF; }
    `;

    const card = document.createElement('div');
    card.className = 'card';
    const bioLabel = getDesktopBiometricLabel(detectOsFromNavigator());
    card.innerHTML = `
      <div class="head">
        <div class="brand">
          <svg width="22" height="22" viewBox="0 0 64 64" fill="none">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#1D63F2"/>
            <g stroke="white" stroke-width="7.2" stroke-linecap="round">
              <line x1="32" y1="15" x2="32" y2="49"/>
              <line x1="17.3" y1="23.5" x2="46.7" y2="40.5"/>
              <line x1="46.7" y1="23.5" x2="17.3" y2="40.5"/>
            </g>
          </svg>
          <div>
            <div class="title">解锁 Aster Warden 使用通行密钥</div>
            <div class="sub">${escapeHtml(params.rpId)}</div>
          </div>
        </div>
        <button id="aw-pk-close" class="close" type="button" title="取消">×</button>
      </div>
      <div class="body">
        <div class="desc">插件当前已锁定，解锁后将自动显示此网站可用的通行密钥授权。</div>
        <div id="aw-pk-err" class="err"></div>
        <button id="aw-pk-open" class="primary-btn" type="button">打开 Aster Warden 解锁</button>
        ${bioLabel ? `<button id="aw-pk-bio" class="bio-btn" type="button">使用 ${escapeHtml(bioLabel)} / 桌面端解锁</button>` : ''}
        <button id="aw-pk-fallback" class="fallback-btn" type="button">改用浏览器 / 系统通行密钥</button>
      </div>
    `;

    const errEl = card.querySelector('#aw-pk-err') as HTMLDivElement;
    const openBtn = card.querySelector('#aw-pk-open') as HTMLButtonElement;
    const bioBtn = card.querySelector('#aw-pk-bio') as HTMLButtonElement | null;

    openBtn.addEventListener('click', () => {
      void sendMsg({ type: 'CONTENT_OPEN_POPUP' });
    });

    if (bioBtn && bioLabel) {
      bioBtn.addEventListener('click', async () => {
        bioBtn.disabled = true;
        bioBtn.textContent = `正在等待 ${bioLabel} 验证...`;
        errEl.style.display = 'none';
        const res = await sendMsg<{ unlocked: boolean }>({ type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' });
        if (res.ok && res.data?.unlocked) {
          await checkIfUnlocked();
        } else {
          bioBtn.disabled = false;
          bioBtn.textContent = `使用 ${bioLabel} / 桌面端解锁`;
          errEl.style.display = 'block';
          errEl.textContent =
            (!res.ok && res.error) || '生物识别解锁失败，请点击上方按钮打开插件解锁';
        }
      });
    }

    card.querySelector('#aw-pk-close')?.addEventListener('click', () => {
      closeAndResolve({ action: 'cancel' });
    });
    card.querySelector('#aw-pk-fallback')?.addEventListener('click', () => {
      closeAndResolve({ action: 'fallback' });
    });

    shadow.appendChild(style);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    passkeyModalHost = host;

    // Poll every 600ms so unlocking via toolbar popup seamlessly advances to Passkey authorization!
    pollTimer = window.setInterval(() => {
      void checkIfUnlocked();
    }, 600);
  }

  function showPasskeyCreateModal(params: {
    candidates: PasskeyCreateCandidate[];
    alreadyExists: boolean;
    rpId: string;
    rpName: string;
    userIdB64Url: string;
    userName: string;
    userDisplayName: string;
    challengeB64Url: string;
    origin: string;
    crossOrigin?: boolean;
    discoverable?: boolean;
    onResolved: (
      result:
        | { action: 'created'; attestation: CreatedPasskeyAttestation }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => void;
  }): void {
    removeEl(passkeyModalHost);
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:356px;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    const closeAndResolve = (
      res:
        | { action: 'created'; attestation: CreatedPasskeyAttestation }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => {
      host.remove();
      if (passkeyModalHost === host) passkeyModalHost = null;
      params.onResolved(res);
    };

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
      .card {
        background: ${isDark ? '#181C26' : '#FFFFFF'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
        border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        border-radius: 18px;
        box-shadow: 0 20px 50px rgba(15, 23, 42, ${isDark ? '0.55' : '0.22'});
        overflow: hidden;
        animation: awSlide 160ms cubic-bezier(0.16, 1, 0.3, 1);
      }
      @keyframes awSlide { from { opacity: 0; transform: translateY(-8px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
      .head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 12px 14px;
        background: ${isDark ? '#131720' : '#F8FAFC'};
        border-bottom: 1px solid ${isDark ? '#252B3B' : '#EEF2F6'};
      }
      .brand { display: flex; align-items: center; gap: 9px; min-width: 0; }
      .title { font-size: 13px; font-weight: 700; }
      .sub { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .close {
        border: none; background: transparent; color: #94A3B8; font-size: 16px;
        cursor: pointer; padding: 2px 6px; border-radius: 6px; flex-shrink: 0;
      }
      .close:hover { background: ${isDark ? '#252C3C' : '#E2E8F0'}; color: inherit; }
      .body { padding: 11px 12px 12px; display: flex; flex-direction: column; gap: 8px; }
      .acct-pill {
        display: flex; align-items: center; gap: 8px;
        padding: 8px 10px; border-radius: 11px;
        background: ${isDark ? '#1E2433' : '#F1F5F9'};
        font-size: 11.5px; color: ${isDark ? '#CBD5E1' : '#334155'};
      }
      .acct-pill strong { color: ${isDark ? '#F8FAFC' : '#0F172A'}; font-weight: 600; }
      .warn {
        padding: 7px 10px; border-radius: 9px; font-size: 11px; line-height: 1.45;
        background: ${isDark ? 'rgba(245, 158, 11, 0.14)' : '#FFFBEB'};
        color: ${isDark ? '#FCD34D' : '#B45309'};
        border: 1px solid ${isDark ? 'rgba(245, 158, 11, 0.28)' : '#FDE68A'};
      }
      .sec-label {
        font-size: 10.5px; font-weight: 600; letter-spacing: 0.02em;
        color: ${isDark ? '#94A3B8' : '#64748B'}; padding: 2px 2px 0;
      }
      .list {
        max-height: 168px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px;
      }
      .pk-row {
        width: 100%; border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        background: ${isDark ? '#202636' : '#F8FAFC'};
        color: inherit; border-radius: 11px; padding: 8px 10px;
        display: flex; align-items: center; gap: 9px;
        cursor: pointer; text-align: left;
        transition: border-color 120ms ease, background 120ms ease;
      }
      .pk-row:hover { border-color: #0A66FF; background: ${isDark ? '#253049' : '#EFF6FF'}; }
      .pk-row:disabled { opacity: 0.6; cursor: wait; }
      .pk-icon {
        width: 30px; height: 30px; border-radius: 9px; flex-shrink: 0;
        background: linear-gradient(135deg, #288BFF, #0A58E5);
        color: #fff; display: flex; align-items: center; justify-content: center;
      }
      .pk-meta { min-width: 0; flex: 1; }
      .pk-name { font-size: 12.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pk-user { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 1px; }
      .pk-cta {
        font-size: 11px; font-weight: 600; padding: 4px 9px; border-radius: 8px;
        background: #0A66FF; color: #fff; flex-shrink: 0;
      }
      .new-box {
        padding: 9px 10px; border-radius: 12px;
        border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        background: ${isDark ? '#1B2130' : '#F8FAFC'};
        display: flex; flex-direction: column; gap: 7px;
      }
      .name-input {
        width: 100%; padding: 7px 10px; border-radius: 9px;
        border: 1px solid ${isDark ? '#334155' : '#CBD5E1'};
        background: ${isDark ? '#131720' : '#FFFFFF'};
        color: inherit; font-size: 12px; outline: none;
      }
      .name-input:focus { border-color: #0A66FF; }
      .primary-btn {
        width: 100%; padding: 8.5px 12px; border-radius: 10px; border: none;
        background: #0A66FF; color: #fff; font-size: 12.5px; font-weight: 600;
        cursor: pointer; transition: background 120ms ease;
      }
      .primary-btn:hover { background: #0052D6; }
      .primary-btn:disabled { opacity: 0.6; cursor: wait; }
      .err {
        padding: 7px 10px; border-radius: 9px; font-size: 11px;
        background: rgba(244, 63, 94, 0.12); color: #F43F5E; display: none;
      }
      .fallback-btn {
        width: 100%; padding: 7.5px 10px; border-radius: 10px;
        border: 1px solid ${isDark ? '#334155' : '#CBD5E1'};
        background: transparent; color: ${isDark ? '#CBD5E1' : '#475569'};
        font-size: 11px; font-weight: 600; cursor: pointer;
      }
      .fallback-btn:hover { border-color: #0A66FF; color: #0A66FF; }
    `;

    const displayUser = params.userName || params.userDisplayName || params.rpId;
    const defaultItemName = params.rpName || params.rpId;

    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `
      <div class="head">
        <div class="brand">
          <svg width="22" height="22" viewBox="0 0 64 64" fill="none">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#1D63F2"/>
            <g stroke="white" stroke-width="7.2" stroke-linecap="round">
              <line x1="32" y1="15" x2="32" y2="49"/>
              <line x1="17.3" y1="23.5" x2="46.7" y2="40.5"/>
              <line x1="46.7" y1="23.5" x2="17.3" y2="40.5"/>
            </g>
          </svg>
          <div>
            <div class="title">保存通行密钥到 Aster Warden</div>
            <div class="sub">${escapeHtml(params.rpId)}</div>
          </div>
        </div>
        <button id="aw-pkc-close" class="close" type="button" title="取消">×</button>
      </div>
      <div class="body">
        <div class="acct-pill">
          <span>通行密钥账号：</span>
          <strong>${escapeHtml(displayUser)}</strong>
        </div>
        ${
          params.alreadyExists
            ? `<div class="warn">密码库中已存在此站点的通行密钥。您仍可继续新增一个，或点击下方改用系统 / 硬件安全密钥。</div>`
            : ''
        }
        <div id="aw-pkc-err" class="err"></div>
        ${
          params.candidates.length > 0
            ? `<div class="sec-label">保存到现有登录项目</div><div id="aw-pkc-list" class="list"></div>`
            : ''
        }
        <div class="new-box">
          <div class="sec-label" style="padding:0">${params.candidates.length > 0 ? '或新建登录项目保存' : '新建登录项目名称'}</div>
          <input id="aw-pkc-name" class="name-input" type="text" value="${escapeHtml(defaultItemName)}" placeholder="项目名称" />
          <button id="aw-pkc-create" class="primary-btn" type="button">新建项目并保存通行密钥</button>
        </div>
        <button id="aw-pkc-fallback" class="fallback-btn" type="button">改用浏览器 / 系统通行密钥</button>
      </div>
    `;

    const errEl = card.querySelector('#aw-pkc-err') as HTMLDivElement;
    const listEl = card.querySelector('#aw-pkc-list') as HTMLDivElement | null;
    const nameInput = card.querySelector('#aw-pkc-name') as HTMLInputElement;
    const createBtn = card.querySelector('#aw-pkc-create') as HTMLButtonElement;

    const setBusy = (busy: boolean) => {
      createBtn.disabled = busy;
      nameInput.disabled = busy;
      listEl?.querySelectorAll<HTMLButtonElement>('button').forEach((b) => {
        b.disabled = busy;
      });
    };

    const doSave = async (targetItemId: string | null, label: string, restoreText?: () => void) => {
      setBusy(true);
      errEl.style.display = 'none';
      const saveRes = await sendMsg<CreatedPasskeyAttestation>({
        type: 'CONTENT_PASSKEY_CREATE_SAVE',
        payload: {
          targetItemId,
          itemName: targetItemId ? undefined : nameInput.value.trim() || defaultItemName,
          rpId: params.rpId,
          rpName: params.rpName,
          userIdB64Url: params.userIdB64Url,
          userName: params.userName,
          userDisplayName: params.userDisplayName,
          challengeB64Url: params.challengeB64Url,
          origin: params.origin,
          crossOrigin: params.crossOrigin,
          discoverable: params.discoverable,
        },
      });
      if (saveRes.ok) {
        showInlineToast(`已保存「${label}」的通行密钥到 Aster Warden`);
        closeAndResolve({ action: 'created', attestation: saveRes.data });
      } else {
        setBusy(false);
        restoreText?.();
        errEl.style.display = 'block';
        errEl.textContent = saveRes.error || '保存通行密钥失败';
      }
    };

    if (listEl) {
      params.candidates.forEach((c) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'pk-row';
        const subText = [c.username || '无用户名', c.hasPasskey ? '已有通行密钥' : '']
          .filter(Boolean)
          .join(' · ');
        btn.innerHTML = `
          <div class="pk-icon">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z"/>
              <circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>
            </svg>
          </div>
          <div class="pk-meta">
            <div class="pk-name">${escapeHtml(c.itemName)}</div>
            <div class="pk-user">${escapeHtml(subText)}</div>
          </div>
          <span class="pk-cta">保存到此项</span>
        `;
        btn.addEventListener('click', () => {
          const cta = btn.querySelector('.pk-cta');
          if (cta) cta.textContent = '保存中...';
          void doSave(c.itemId, c.itemName, () => {
            if (cta) cta.textContent = '保存到此项';
          });
        });
        listEl.appendChild(btn);
      });
    }

    createBtn.addEventListener('click', () => {
      createBtn.textContent = '正在生成并保存...';
      void doSave(null, nameInput.value.trim() || defaultItemName, () => {
        createBtn.textContent = '新建项目并保存通行密钥';
      });
    });

    card.querySelector('#aw-pkc-close')?.addEventListener('click', () => {
      closeAndResolve({ action: 'cancel' });
    });
    card.querySelector('#aw-pkc-fallback')?.addEventListener('click', () => {
      closeAndResolve({ action: 'fallback' });
    });

    shadow.appendChild(style);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    passkeyModalHost = host;
  }

  function showPasskeyCreateUnlockModal(params: {
    rpId: string;
    rpName: string;
    userIdB64Url: string;
    userName: string;
    userDisplayName: string;
    challengeB64Url: string;
    excludeCredentialIds: string[];
    origin: string;
    crossOrigin?: boolean;
    discoverable?: boolean;
    onResolved: (
      result:
        | { action: 'created'; attestation: CreatedPasskeyAttestation }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => void;
  }): void {
    removeEl(passkeyModalHost);
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:336px;';
    const shadow = host.attachShadow({ mode: 'closed' });
    const isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    let finished = false;
    let pollTimer: number | null = null;

    const cleanup = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      host.remove();
      if (passkeyModalHost === host) passkeyModalHost = null;
    };

    const closeAndResolve = (
      res:
        | { action: 'created'; attestation: CreatedPasskeyAttestation }
        | { action: 'fallback' }
        | { action: 'cancel' }
    ) => {
      if (finished) return;
      finished = true;
      cleanup();
      params.onResolved(res);
    };

    const checkIfUnlocked = async () => {
      if (finished) return;
      const qRes = await sendMsg<PasskeyCreateQueryResult>({
        type: 'CONTENT_PASSKEY_CREATE_QUERY',
        payload: {
          rpId: params.rpId,
          excludeCredentialIds: params.excludeCredentialIds,
        },
      });
      if (finished || !qRes.ok) return;
      if (qRes.data.status === 'unlocked') {
        cleanup();
        finished = true;
        if (!qRes.data.enabled) {
          params.onResolved({ action: 'fallback' });
          return;
        }
        showPasskeyCreateModal({
          candidates: qRes.data.candidates,
          alreadyExists: qRes.data.alreadyExists,
          rpId: params.rpId,
          rpName: params.rpName,
          userIdB64Url: params.userIdB64Url,
          userName: params.userName,
          userDisplayName: params.userDisplayName,
          challengeB64Url: params.challengeB64Url,
          origin: params.origin,
          crossOrigin: params.crossOrigin,
          discoverable: params.discoverable,
          onResolved: params.onResolved,
        });
      }
    };

    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
      .card {
        background: ${isDark ? '#181C26' : '#FFFFFF'};
        color: ${isDark ? '#F1F5F9' : '#0F172A'};
        border: 1px solid ${isDark ? '#2B3345' : '#E2E8F0'};
        border-radius: 18px;
        box-shadow: 0 20px 50px rgba(15, 23, 42, ${isDark ? '0.55' : '0.22'});
        overflow: hidden;
        animation: awSlide 160ms cubic-bezier(0.16, 1, 0.3, 1);
      }
      @keyframes awSlide { from { opacity: 0; transform: translateY(-8px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
      .head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 12px 14px;
        background: ${isDark ? '#131720' : '#F8FAFC'};
        border-bottom: 1px solid ${isDark ? '#252B3B' : '#EEF2F6'};
      }
      .brand { display: flex; align-items: center; gap: 9px; }
      .title { font-size: 13px; font-weight: 700; }
      .sub { font-size: 11px; color: ${isDark ? '#94A3B8' : '#64748B'}; }
      .close {
        border: none; background: transparent; color: #94A3B8; font-size: 16px;
        cursor: pointer; padding: 2px 6px; border-radius: 6px;
      }
      .close:hover { background: ${isDark ? '#252C3C' : '#E2E8F0'}; color: inherit; }
      .body { padding: 12px; display: flex; flex-direction: column; gap: 8px; }
      .desc { font-size: 12px; line-height: 1.5; color: ${isDark ? '#CBD5E1' : '#475569'}; }
      .primary-btn {
        width: 100%; padding: 9px 12px; border-radius: 11px; border: none;
        background: #0A66FF; color: #fff; font-size: 12.5px; font-weight: 600;
        cursor: pointer; transition: background 120ms ease;
      }
      .primary-btn:hover { background: #0052D6; }
      .bio-btn {
        width: 100%; padding: 8px 12px; border-radius: 11px;
        border: 1px solid ${isDark ? 'rgba(96, 165, 250, 0.4)' : '#BFDBFE'};
        background: ${isDark ? 'rgba(59, 130, 246, 0.18)' : '#EFF6FF'};
        color: ${isDark ? '#BFDBFE' : '#1D4ED8'};
        font-size: 12px; font-weight: 600; cursor: pointer;
      }
      .bio-btn:hover { background: ${isDark ? 'rgba(59, 130, 246, 0.28)' : '#DBEAFE'}; }
      .bio-btn:disabled { opacity: 0.6; cursor: wait; }
      .err {
        padding: 7px 10px; border-radius: 9px; font-size: 11px;
        background: rgba(244, 63, 94, 0.12); color: #F43F5E; display: none;
      }
      .fallback-btn {
        width: 100%; padding: 7px 10px; border-radius: 10px;
        border: 1px solid ${isDark ? '#334155' : '#CBD5E1'};
        background: transparent; color: ${isDark ? '#CBD5E1' : '#475569'};
        font-size: 11px; font-weight: 600; cursor: pointer;
      }
      .fallback-btn:hover { border-color: #0A66FF; color: #0A66FF; }
    `;

    const card = document.createElement('div');
    card.className = 'card';
    const bioLabel = getDesktopBiometricLabel(detectOsFromNavigator());
    card.innerHTML = `
      <div class="head">
        <div class="brand">
          <svg width="22" height="22" viewBox="0 0 64 64" fill="none">
            <rect x="2" y="2" width="60" height="60" rx="16" fill="#1D63F2"/>
            <g stroke="white" stroke-width="7.2" stroke-linecap="round">
              <line x1="32" y1="15" x2="32" y2="49"/>
              <line x1="17.3" y1="23.5" x2="46.7" y2="40.5"/>
              <line x1="46.7" y1="23.5" x2="17.3" y2="40.5"/>
            </g>
          </svg>
          <div>
            <div class="title">解锁 Aster Warden 保存通行密钥</div>
            <div class="sub">${escapeHtml(params.rpId)}</div>
          </div>
        </div>
        <button id="aw-pkcu-close" class="close" type="button" title="取消">×</button>
      </div>
      <div class="body">
        <div class="desc">插件当前已锁定，解锁后即可将此网站的通行密钥保存到 Aster Warden。</div>
        <div id="aw-pkcu-err" class="err"></div>
        <button id="aw-pkcu-open" class="primary-btn" type="button">打开 Aster Warden 解锁</button>
        ${bioLabel ? `<button id="aw-pkcu-bio" class="bio-btn" type="button">使用 ${escapeHtml(bioLabel)} / 桌面端解锁</button>` : ''}
        <button id="aw-pkcu-fallback" class="fallback-btn" type="button">改用浏览器 / 系统通行密钥</button>
      </div>
    `;

    const errEl = card.querySelector('#aw-pkcu-err') as HTMLDivElement;
    const openBtn = card.querySelector('#aw-pkcu-open') as HTMLButtonElement;
    const bioBtn = card.querySelector('#aw-pkcu-bio') as HTMLButtonElement | null;

    openBtn.addEventListener('click', () => {
      void sendMsg({ type: 'CONTENT_OPEN_POPUP' });
    });

    if (bioBtn && bioLabel) {
      bioBtn.addEventListener('click', async () => {
        bioBtn.disabled = true;
        bioBtn.textContent = `正在等待 ${bioLabel} 验证...`;
        errEl.style.display = 'none';
        const res = await sendMsg<{ unlocked: boolean }>({ type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' });
        if (res.ok && res.data?.unlocked) {
          await checkIfUnlocked();
        } else {
          bioBtn.disabled = false;
          bioBtn.textContent = `使用 ${bioLabel} / 桌面端解锁`;
          errEl.style.display = 'block';
          errEl.textContent =
            (!res.ok && res.error) || '生物识别解锁失败，请点击上方按钮打开插件解锁';
        }
      });
    }

    card.querySelector('#aw-pkcu-close')?.addEventListener('click', () => {
      closeAndResolve({ action: 'cancel' });
    });
    card.querySelector('#aw-pkcu-fallback')?.addEventListener('click', () => {
      closeAndResolve({ action: 'fallback' });
    });

    shadow.appendChild(style);
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    passkeyModalHost = host;

    pollTimer = window.setInterval(() => {
      void checkIfUnlocked();
    }, 600);
  }

  // Bridge MAIN-world `passkey-main.js` Passkey requests -> Background Service Worker
  // Uses a single-use private `MessageChannel` port transferred at `document_start` so page
  // scripts cannot spoof responses or eavesdrop on Passkey requests/assertions.
  let passkeyBridgePort: MessagePort | null = null;

  const handlePasskeyPortMessage = async (ev: MessageEvent) => {
    const msg = ev.data;
    if (!msg || !msg.requestId || !passkeyBridgePort) return;

    if (msg.type === 'AW_PASSKEY_CREATE_REQUEST') {
      const reply = (payload: Record<string, unknown>) => {
        passkeyBridgePort?.postMessage({
          type: 'AW_PASSKEY_CREATE_RESPONSE',
          requestId: msg.requestId,
          ...payload,
        });
      };

      const rpId = String(msg.rpId || window.location.hostname);
      const rpName = String(msg.rpName || rpId);
      const userIdB64Url = String(msg.userIdB64Url || '');
      const userName = String(msg.userName || '');
      const userDisplayName = String(msg.userDisplayName || userName);
      const challengeB64Url = String(msg.challengeB64Url || '');
      const excludeCredentialIds = Array.isArray(msg.excludeCredentialIds)
        ? msg.excludeCredentialIds
        : [];
      const origin = String(msg.origin || window.location.origin);
      const crossOrigin = Boolean(msg.crossOrigin);
      const discoverable = msg.discoverable !== false;

      const queryRes = await sendMsg<PasskeyCreateQueryResult>({
        type: 'CONTENT_PASSKEY_CREATE_QUERY',
        payload: { rpId, excludeCredentialIds },
      });

      if (!queryRes.ok || !queryRes.data.enabled || queryRes.data.status === 'logged_out') {
        reply({ action: 'fallback' });
        return;
      }

      if (queryRes.data.status === 'locked') {
        showPasskeyCreateUnlockModal({
          rpId,
          rpName,
          userIdB64Url,
          userName,
          userDisplayName,
          challengeB64Url,
          excludeCredentialIds,
          origin,
          crossOrigin,
          discoverable,
          onResolved: (res) => {
            reply(res);
          },
        });
        return;
      }

      showPasskeyCreateModal({
        candidates: queryRes.data.candidates,
        alreadyExists: queryRes.data.alreadyExists,
        rpId,
        rpName,
        userIdB64Url,
        userName,
        userDisplayName,
        challengeB64Url,
        origin,
        crossOrigin,
        discoverable,
        onResolved: (res) => {
          reply(res);
        },
      });
      return;
    }

    if (msg.type !== 'AW_PASSKEY_GET_REQUEST') return;

    const reply = (payload: Record<string, unknown>) => {
      passkeyBridgePort?.postMessage({
        type: 'AW_PASSKEY_GET_RESPONSE',
        requestId: msg.requestId,
        ...payload,
      });
    };

    const rpId = String(msg.rpId || window.location.hostname);
    const allowCredentialIds = Array.isArray(msg.allowCredentialIds) ? msg.allowCredentialIds : [];
    const challengeB64Url = String(msg.challengeB64Url || '');
    const origin = String(msg.origin || window.location.origin);
    const crossOrigin = Boolean(msg.crossOrigin);

    const queryRes = await sendMsg<PasskeyQueryResult>({
      type: 'CONTENT_PASSKEY_QUERY',
      payload: {
        rpId,
        allowCredentialIds,
      },
    });

    if (!queryRes.ok || !queryRes.data.enabled) {
      reply({ action: 'fallback' });
      return;
    }

    if (queryRes.data.status === 'locked') {
      if (msg.hardwareOnlyHint) {
        reply({ action: 'fallback' });
        return;
      }
      showPasskeyUnlockModal({
        rpId,
        allowCredentialIds,
        challengeB64Url,
        origin,
        crossOrigin,
        onResolved: (res) => {
          reply(res);
        },
      });
      return;
    }

    if (queryRes.data.status !== 'unlocked' || queryRes.data.matches.length === 0) {
      reply({ action: 'fallback' });
      return;
    }

    showPasskeyAuthorizationModal({
      matches: queryRes.data.matches,
      rpId,
      challengeB64Url,
      origin,
      crossOrigin,
      onResolved: (res) => {
        reply(res);
      },
    });
  };

  const onPasskeyPortInit = (ev: MessageEvent) => {
    if (ev.source !== window || ev.origin !== window.location.origin) return;
    const msg = ev.data;
    if (!msg || typeof msg !== 'object' || msg.type !== 'AW_PASSKEY_PORT_INIT') return;
    const port = ev.ports?.[0];
    if (!port) return;
    ev.stopImmediatePropagation?.();
    window.removeEventListener?.('message', onPasskeyPortInit, true);
    if (passkeyBridgePort) return;
    passkeyBridgePort = port;
    if (typeof port.addEventListener === 'function' && typeof port.start === 'function') {
      port.addEventListener('message', (portEv) => {
        void handlePasskeyPortMessage(portEv);
      });
      port.start();
    } else {
      port.onmessage = (portEv) => {
        void handlePasskeyPortMessage(portEv);
      };
    }
    try {
      port.postMessage({ type: 'AW_PASSKEY_PORT_READY' });
    } catch {
      // ignore if port already closed
    }
  };
  if (isTopFrame) {
    window.addEventListener('message', onPasskeyPortInit, true);
  }

  // Listen for direct Autofill commands from Popup, Context Menu, or Keyboard Shortcut
  function fillMatchingInputs(pairs: Array<[RegExp, string]>): number {
    const inputs = Array.from(
      document.querySelectorAll<HTMLInputElement | HTMLSelectElement>('input, select')
    ).filter((el) => !el.disabled && !('readOnly' in el && el.readOnly) && isVisible(el));

    let count = 0;
    for (const [pattern, value] of pairs) {
      if (!value) continue;
      const target = inputs.find((el) => {
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        const hint = `${ac} ${el.name} ${el.id} ${el.getAttribute('placeholder') || ''} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
        return pattern.test(hint);
      });
      if (target) {
        if (target instanceof HTMLInputElement) {
          setNativeValue(target, value);
        } else {
          target.value = value;
          target.dispatchEvent(new Event('change', { bubbles: true }));
        }
        count++;
      }
    }
    return count;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'PERFORM_AUTOFILL' && message.payload) {
      const ok = performFill(message.payload as FillPayload);
      sendResponse({ ok });
      return true;
    }
    if (message?.type === 'PERFORM_CARD_AUTOFILL' && message.payload) {
      const c = message.payload as {
        name: string;
        cardholderName: string;
        number: string;
        expMonth: string;
        expYear: string;
        code: string;
      };
      const filled = fillMatchingInputs([
        [/cc-name|card.?holder|name.?on.?card|持卡人/, c.cardholderName],
        [/cc-number|card.?num|卡号/, c.number],
        [/cc-exp-month|exp.?month|月/, c.expMonth],
        [/cc-exp-year|exp.?year|年/, c.expYear],
        [/cc-exp$|expiry|expiration|有效期/, c.expMonth && c.expYear ? `${c.expMonth}/${c.expYear.slice(-2)}` : ''],
        [/cc-csc|cvv|cvc|security.?code|安全码/, c.code],
      ]);
      if (filled > 0) showInlineToast(`已自动填充银行卡「${c.name}」`);
      sendResponse({ ok: filled > 0 });
      return true;
    }
    if (message?.type === 'PERFORM_IDENTITY_AUTOFILL' && message.payload) {
      const id = message.payload as {
        name: string;
        firstName: string;
        lastName: string;
        email: string;
        phone: string;
        company: string;
        address1: string;
        city: string;
        state: string;
        postalCode: string;
        country: string;
      };
      const fullName = `${id.firstName} ${id.lastName}`.trim();
      const filled = fillMatchingInputs([
        [/given-name|first.?name/, id.firstName],
        [/family-name|last.?name/, id.lastName],
        [/^name$|full.?name|姓名/, fullName],
        [/email|邮箱/, id.email],
        [/tel|phone|mobile|手机|电话/, id.phone],
        [/organization|company|公司/, id.company],
        [/street-address|address-line1|address|地址/, id.address1],
        [/address-level2|city|城市/, id.city],
        [/address-level1|state|province|省/, id.state],
        [/postal-code|zip|邮编/, id.postalCode],
        [/country|国家/, id.country],
      ]);
      if (filled > 0) showInlineToast(`已自动填充身份资料「${id.name}」`);
      sendResponse({ ok: filled > 0 });
      return true;
    }
    if (message?.type === 'AW_SHOW_TOAST' && typeof message.message === 'string') {
      showInlineToast(message.message);
      sendResponse({ ok: true });
      return true;
    }
    return false;
  });
})();
