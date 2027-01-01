/**
 * AsterWarden MAIN-World Passkey (FIDO2 / WebAuthn) Interceptor
 *
 * Runs at `document_start` in `world: "MAIN"` so sites like Cloudflare, GitHub, etc.
 * can seamlessly register (`credentials.create`) and authenticate (`credentials.get`)
 * with Passkeys stored in the user's Bitwarden / Vaultwarden vault.
 *
 * Security & Compatibility Guarantees:
 * - Zero properties or symbols attached to `window` (closure-only guard)
 * - Snapshots intrinsic globals/prototypes immediately at `document_start`
 * - Uses a private `MessageChannel` (`port1`/`port2`) handshake with the ISOLATED content script
 *   so page scripts cannot spoof or eavesdrop on Passkey requests/responses
 * - Never intercepts `/webauthn-connector.html` (preserves native OS/hardware 2FA for Bitwarden login)
 * - Ignores silent `mediation: "conditional"` calls on page load; only prompts on active Passkey flows
 * - Preserves hardware security key flows (`authenticatorAttachment: "cross-platform"` / non-internal transports)
 * - Falls back seamlessly to native `navigator.credentials.get` / `create` when logged out, disabled,
 *   or user chooses "改用浏览器 / 系统通行密钥"
 * - Private keys NEVER leave the Background Service Worker
 */

const initAsterWardenPasskeyMain = (() => {
  let hooked = false;

  return () => {
    if (hooked) return;
    hooked = true;

    if (typeof window === 'undefined' || typeof navigator === 'undefined') return;
    const creds = navigator.credentials;
    if (!creds || typeof creds.get !== 'function') return;

    // Snapshot intrinsic globals & prototype methods immediately at `document_start`
    const win = window;
    const doc = document;
    const pageOrigin = win.location.origin;
    const pageHostname = win.location.hostname;
    const pagePathname = win.location.pathname;
    const pageHash = win.location.hash;

    const originalGet = creds.get.bind(creds);
    const originalCreate = typeof creds.create === 'function' ? creds.create.bind(creds) : null;

    const SnapPromise = Promise;
    const SnapArrayFrom = Array.from;
    const SnapArrayIsArray = Array.isArray;
    const snapArrayEvery = Array.prototype.every;
    const snapArraySome = Array.prototype.some;
    const snapArrayMap = Array.prototype.map;
    const snapArrayIncludes = Array.prototype.includes;
    const SnapUint8Array = Uint8Array;
    const snapIsView = ArrayBuffer.isView;
    const snapBufferSlice = ArrayBuffer.prototype.slice;
    const snapBtoa = btoa;
    const snapAtob = atob;
    const snapFromCharCode = String.fromCharCode;
    const snapJsonStringify = JSON.stringify;
    const snapJsonParse = JSON.parse;
    const SnapTextDecoder = TextDecoder;
    const SnapDOMException = DOMException;
    const snapSetTimeout = setTimeout.bind(globalThis);
    const snapClearTimeout = clearTimeout.bind(globalThis);
    const snapSetPrototypeOf = Object.setPrototypeOf;
    const snapMathRandom = Math.random;
    const snapDateNow = Date.now;
    const snapRandomUUID =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID.bind(crypto)
        : null;

    const SnapPublicKeyCredential =
      typeof PublicKeyCredential !== 'undefined' ? PublicKeyCredential : undefined;
    const SnapAssertionResponse =
      typeof AuthenticatorAssertionResponse !== 'undefined'
        ? AuthenticatorAssertionResponse
        : undefined;
    const SnapAttestationResponse =
      typeof AuthenticatorAttestationResponse !== 'undefined'
        ? AuthenticatorAttestationResponse
        : undefined;

    const snapWindowPostMessage =
      typeof win.postMessage === 'function' ? win.postMessage.bind(win) : null;
    const snapWindowAddListener =
      typeof win.addEventListener === 'function' ? win.addEventListener.bind(win) : null;
    const snapWindowRemoveListener =
      typeof win.removeEventListener === 'function' ? win.removeEventListener.bind(win) : null;

    const msgEventProto = typeof MessageEvent !== 'undefined' ? MessageEvent.prototype : undefined;
    const getMsgData = msgEventProto
      ? Object.getOwnPropertyDescriptor(msgEventProto, 'data')?.get
      : undefined;
    const getMsgOrigin = msgEventProto
      ? Object.getOwnPropertyDescriptor(msgEventProto, 'origin')?.get
      : undefined;
    const getMsgSource = msgEventProto
      ? Object.getOwnPropertyDescriptor(msgEventProto, 'source')?.get
      : undefined;

    const SnapMessageChannel =
      typeof MessageChannel !== 'undefined' ? MessageChannel : undefined;
    const msgPortProto = typeof MessagePort !== 'undefined' ? MessagePort.prototype : undefined;
    const snapPortPostMessage = msgPortProto?.postMessage;
    const snapPortAddListener = msgPortProto?.addEventListener;
    const snapPortStart = msgPortProto?.start;

    const abortSignalProto =
      typeof AbortSignal !== 'undefined' ? AbortSignal.prototype : undefined;
    const snapAbortAddListener = abortSignalProto?.addEventListener;
    const snapAbortRemoveListener = abortSignalProto?.removeEventListener;

    // Handle AsterWarden Desktop Top-Level HTTPS Passkey Bridge (`#aw_desktop=...`)
    // Runs natively in genuine HTTPS top-level context on the user's Bitwarden/Vaultwarden origin,
    // avoiding Chromium's HTTP-parent iframe TLS errors and Windows 11 webauthn.dll hybrid quirks.
    if (pagePathname.includes('webauthn-connector')) {
      if (pageHash.startsWith('#aw_desktop=')) {
        const mountDesktopBridge = () => {
          if (doc.getElementById('aw-desktop-passkey-root')) return;
          const encoded = pageHash.slice('#aw_desktop='.length);
          let cfg: { port: number; nonce: string; data: Record<string, unknown> };
          try {
            let b64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
            const pad = b64.length % 4;
            if (pad === 2) b64 += '==';
            else if (pad === 3) b64 += '=';
            const bytes = SnapArrayFrom(snapAtob(b64), (c) => c.charCodeAt(0));
            cfg = snapJsonParse(new SnapTextDecoder().decode(new SnapUint8Array(bytes)));
          } catch {
            return;
          }
          if (!cfg || !Number.isInteger(cfg.port) || !cfg.nonce || !cfg.data) return;

          // Scrub hash from URL bar & stop any default connector logic
          try {
            history.replaceState(null, '', pagePathname);
          } catch {
            // ignore
          }

          const b64UrlToBytes = (input: unknown): Uint8Array => {
            let b64 = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/');
            const pad = b64.length % 4;
            if (pad === 2) b64 += '==';
            else if (pad === 3) b64 += '=';
            const bin = snapAtob(b64);
            const out = new SnapUint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
          };

          const bytesToB64Url = (input: ArrayBuffer | Uint8Array): string => {
            const bytes = input instanceof SnapUint8Array ? input : new SnapUint8Array(input);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += snapFromCharCode(bytes[i]);
            return snapBtoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
          };

          const relayToDesktop = (
            action: 'complete' | 'cancel',
            payload: { assertionJson?: string; reason?: string }
          ): Promise<{ ok: boolean; error?: string }> =>
            new SnapPromise((resolve) => {
              const reqId = snapMathRandom().toString(36).slice(2);
              const timer = snapSetTimeout(() => {
                snapWindowRemoveListener?.('message', onRes);
                resolve({ ok: false, error: '与桌面端通信超时（可能已取消或关闭）' });
              }, 6000);
              const onRes = (ev: MessageEvent) => {
                const src = getMsgSource ? getMsgSource.call(ev) : ev.source;
                const origin = getMsgOrigin ? getMsgOrigin.call(ev) : ev.origin;
                const data = (getMsgData ? getMsgData.call(ev) : ev.data) as Record<string, unknown> | null;
                if (
                  src !== win ||
                  origin !== pageOrigin ||
                  data?.type !== 'AW_DESKTOP_RELAY_RES' ||
                  data?.reqId !== reqId
                ) {
                  return;
                }
                snapClearTimeout(timer);
                snapWindowRemoveListener?.('message', onRes);
                resolve({
                  ok: Boolean(data.ok),
                  error: typeof data.error === 'string' ? data.error : undefined,
                });
              };
              snapWindowAddListener?.('message', onRes);
              snapWindowPostMessage?.(
                {
                  type: 'AW_DESKTOP_RELAY_REQ',
                  reqId,
                  port: cfg.port,
                  nonce: cfg.nonce,
                  action,
                  ...payload,
                },
                pageOrigin
              );
            });

          doc.body.innerHTML = '';
          doc.body.style.cssText =
            'margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0e1117;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;';

          const root = doc.createElement('div');
          root.id = 'aw-desktop-passkey-root';
          root.style.cssText =
            'width:440px;max-width:92vw;background:#181d27;border:1px solid #2b3345;border-radius:20px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,0.45);text-align:center;';

          const badge = doc.createElement('div');
          badge.textContent = '✦';
          badge.style.cssText =
            'width:52px;height:52px;margin:0 auto 14px;border-radius:16px;background:#2563eb;display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:700;color:#fff;';

          const title = doc.createElement('h1');
          title.textContent = 'Aster Warden 桌面端 · Passkey 验证';
          title.style.cssText = 'margin:0 0 6px;font-size:19px;font-weight:700;';

          const originPill = doc.createElement('div');
          originPill.textContent = pageOrigin;
          originPill.style.cssText =
            'display:inline-block;padding:4px 12px;border-radius:999px;background:#1b2b48;color:#60a5fa;font-size:12px;margin:8px 0 18px;';

          const status = doc.createElement('div');
          status.textContent = '点击下方按钮唤起浏览器原生 Passkey / 手机扫码授权';
          status.style.cssText =
            'padding:10px 14px;border-radius:10px;font-size:13px;background:#1b2b48;color:#93c5fd;margin-bottom:16px;';

          const btnRow = doc.createElement('div');
          btnRow.style.cssText = 'display:flex;gap:10px;';

          const cancelBtn = doc.createElement('button');
          cancelBtn.type = 'button';
          cancelBtn.textContent = '取消';
          cancelBtn.style.cssText =
            'padding:11px 16px;border-radius:12px;border:1px solid #2b3345;background:#1f2533;color:#cbd5e1;font-size:14px;font-weight:600;cursor:pointer;';

          const goBtn = doc.createElement('button');
          goBtn.type = 'button';
          goBtn.textContent = '开始 Passkey / 手机扫码验证';
          goBtn.style.cssText =
            'flex:1;padding:11px 16px;border-radius:12px;border:none;background:#2563eb;color:#ffffff;font-size:14px;font-weight:600;cursor:pointer;';

          const foot = doc.createElement('div');
          foot.textContent = '在您的服务器原生 HTTPS 域名执行 WebAuthn 签名 · 主密码永不离开桌面端';
          foot.style.cssText = 'margin-top:16px;font-size:11px;color:#64748b;';

          btnRow.appendChild(cancelBtn);
          btnRow.appendChild(goBtn);
          root.appendChild(badge);
          root.appendChild(title);
          root.appendChild(originPill);
          root.appendChild(status);
          root.appendChild(btnRow);
          root.appendChild(foot);
          doc.body.appendChild(root);

          let running = false;
          const runCeremony = async () => {
            if (running) return;
            running = true;
            goBtn.disabled = true;
            goBtn.textContent = '等待 Passkey / 手机扫码授权...';
            status.style.background = '#1b2b48';
            status.style.color = '#93c5fd';
            status.textContent = '请在浏览器或手机弹出的 Passkey 对话框中完成授权...';
            try {
              const raw = cfg.data;
              const rawCreds = SnapArrayIsArray(raw.allowCredentials) ? raw.allowCredentials : [];
              const allowCredentials = snapArrayMap.call(
                rawCreds,
                (item: unknown): PublicKeyCredentialDescriptor => {
                  const c = item as Record<string, unknown>;
                  return {
                    type: (c.type as PublicKeyCredentialType) || 'public-key',
                    id: b64UrlToBytes(c.id).buffer as ArrayBuffer,
                  };
                }
              ) as PublicKeyCredentialDescriptor[];
              const publicKey: PublicKeyCredentialRequestOptions = {
                challenge: b64UrlToBytes(raw.challenge).buffer as ArrayBuffer,
                rpId: typeof raw.rpId === 'string' && raw.rpId ? raw.rpId : pageHostname,
                timeout: 180000,
                userVerification: 'preferred',
                allowCredentials,
              };
              const cred = (await originalGet({ publicKey })) as PublicKeyCredential | null;
              if (!cred) throw new Error('未收到 Passkey 响应');
              const resp = cred.response as AuthenticatorAssertionResponse;
              const respObj: Record<string, unknown> = {
                authenticatorData: bytesToB64Url(resp.authenticatorData),
                clientDataJson: bytesToB64Url(resp.clientDataJSON),
                signature: bytesToB64Url(resp.signature),
              };
              if (resp.userHandle && resp.userHandle.byteLength > 0) {
                respObj.userHandle = bytesToB64Url(resp.userHandle);
              }
              const assertionJson = snapJsonStringify({
                id: cred.id,
                rawId: bytesToB64Url(cred.rawId),
                type: cred.type || 'public-key',
                extensions: cred.getClientExtensionResults?.() ?? {},
                response: respObj,
              });
              status.style.background = '#132e27';
              status.style.color = '#34d399';
              status.textContent = '授权成功！正在安全回传给 Aster Warden 桌面端...';
              const relay = await relayToDesktop('complete', { assertionJson });
              if (relay.ok) {
                status.textContent = '✓ 已完成验证并解锁桌面端！您可以关闭此标签页。';
                goBtn.textContent = '已完成';
                snapSetTimeout(() => win.close(), 1200);
              } else {
                throw new Error(relay.error || '桌面端已取消或超时，请重新在桌面端发起验证');
              }
            } catch (err) {
              running = false;
              goBtn.disabled = false;
              goBtn.textContent = '重试 Passkey 验证';
              status.style.background = '#34181b';
              status.style.color = '#f87171';
              status.textContent = err instanceof Error ? err.message : String(err);
            }
          };

          goBtn.addEventListener('click', () => {
            void runCeremony();
          });
          cancelBtn.addEventListener('click', async () => {
            await relayToDesktop('cancel', { reason: '用户已在浏览器页面取消 Passkey 验证' });
            status.style.background = '#34181b';
            status.style.color = '#f87171';
            status.textContent = '已取消本次验证，您可以关闭此标签页。';
            snapSetTimeout(() => win.close(), 600);
          });

          // Auto-start once DOM is painted
          snapSetTimeout(() => {
            void runCeremony();
          }, 250);
        };

        if (doc.readyState === 'loading') {
          doc.addEventListener('DOMContentLoaded', mountDesktopBridge, { once: true });
        } else {
          mountDesktopBridge();
        }
      }
      return;
    }

    // Establish private MessageChannel (`port1`/`port2`) handshake with ISOLATED-world `autofill.ts`
    // immediately at `document_start`. `port1` remains strictly inside this closure; `port2` is
    // transferred once to `autofill.ts`. Page scripts cannot intercept, spoof, or eavesdrop on it.
    const pendingRequests = new Map<string, (msg: Record<string, unknown>) => void>();
    let bridgePort: MessagePort | null = null;
    let bridgeAcked = false;
    let bridgeAckWaiters: Array<() => void> = [];

    function establishBridgePort(): void {
      if (!(SnapMessageChannel && snapPortPostMessage && snapWindowPostMessage && pageOrigin && pageOrigin !== 'null')) {
        return;
      }
      const channel = new SnapMessageChannel();
      bridgePort = channel.port1;
      bridgeAcked = false;
      const onPortMessage = (ev: MessageEvent) => {
        const msg = (getMsgData ? getMsgData.call(ev) : ev.data) as Record<string, unknown> | null;
        if (!msg) return;
        if (msg.type === 'AW_PASSKEY_PORT_READY') {
          bridgeAcked = true;
          const waiters = bridgeAckWaiters;
          bridgeAckWaiters = [];
          for (const w of waiters) w();
          return;
        }
        if (typeof msg.requestId !== 'string') return;
        const resolver = pendingRequests.get(msg.requestId);
        if (resolver) {
          resolver(msg);
        }
      };
      if (snapPortAddListener && snapPortStart) {
        snapPortAddListener.call(bridgePort, 'message', onPortMessage as EventListener);
        snapPortStart.call(bridgePort);
      } else {
        bridgePort.onmessage = onPortMessage;
      }
      snapWindowPostMessage({ type: 'AW_PASSKEY_PORT_INIT' }, pageOrigin, [channel.port2]);
    }

    establishBridgePort();

    function nextRequestId(prefix: string): string {
      if (snapRandomUUID) {
        return `${prefix}-${snapRandomUUID()}`;
      }
      return `${prefix}-${snapDateNow()}-${snapMathRandom().toString(36).slice(2, 10)}`;
    }

    function toBytes(input: BufferSource): Uint8Array {
      if (input instanceof SnapUint8Array) return input;
      if (snapIsView(input)) {
        return new SnapUint8Array(input.buffer, input.byteOffset, input.byteLength);
      }
      return new SnapUint8Array(input);
    }

    function bytesToBase64Url(input: BufferSource): string {
      const bytes = toBytes(input);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += snapFromCharCode(bytes[i]);
      return snapBtoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function base64UrlToArrayBuffer(b64Url: string): ArrayBuffer {
      let b64 = b64Url.replace(/-/g, '+').replace(/_/g, '/');
      const pad = b64.length % 4;
      if (pad === 2) b64 += '==';
      else if (pad === 3) b64 += '=';
      const bin = snapAtob(b64);
      const out = new SnapUint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    }

    function buildPublicKeyCredential(signed: {
      id: string;
      rawIdB64Url: string;
      authenticatorDataB64Url: string;
      clientDataJSONB64Url: string;
      signatureB64Url: string;
      userHandleB64Url: string;
    }): PublicKeyCredential {
      const rawId = base64UrlToArrayBuffer(signed.rawIdB64Url);
      const authenticatorData = base64UrlToArrayBuffer(signed.authenticatorDataB64Url);
      const clientDataJSON = base64UrlToArrayBuffer(signed.clientDataJSONB64Url);
      const signature = base64UrlToArrayBuffer(signed.signatureB64Url);
      const userHandle = signed.userHandleB64Url
        ? base64UrlToArrayBuffer(signed.userHandleB64Url)
        : new ArrayBuffer(0);

      const responseObj = {
        clientDataJSON,
        authenticatorData,
        signature,
        userHandle,
      } as AuthenticatorAssertionResponse;

      if (SnapAssertionResponse) {
        snapSetPrototypeOf(responseObj, SnapAssertionResponse.prototype);
      }

      const credObj = {
        id: signed.id,
        rawId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: responseObj,
        getClientExtensionResults: () => ({}),
        toJSON: () => ({
          id: signed.id,
          rawId: signed.rawIdB64Url,
          type: 'public-key',
          authenticatorAttachment: 'platform',
          clientExtensionResults: {},
          response: {
            clientDataJSON: signed.clientDataJSONB64Url,
            authenticatorData: signed.authenticatorDataB64Url,
            signature: signed.signatureB64Url,
            ...(signed.userHandleB64Url ? { userHandle: signed.userHandleB64Url } : {}),
          },
        }),
      } as unknown as PublicKeyCredential;

      if (SnapPublicKeyCredential) {
        snapSetPrototypeOf(credObj, SnapPublicKeyCredential.prototype);
      }

      return credObj;
    }

    function buildAttestationCredential(
      created: {
        id: string;
        rawIdB64Url: string;
        clientDataJSONB64Url: string;
        attestationObjectB64Url: string;
        authenticatorDataB64Url: string;
        publicKeySpkiB64Url: string;
        publicKeyAlgorithm: number;
        transports: string[];
      },
      wantCredProps: boolean,
      discoverable: boolean
    ): PublicKeyCredential {
      const rawId = base64UrlToArrayBuffer(created.rawIdB64Url);
      const clientDataJSON = base64UrlToArrayBuffer(created.clientDataJSONB64Url);
      const attestationObject = base64UrlToArrayBuffer(created.attestationObjectB64Url);
      const authenticatorData = base64UrlToArrayBuffer(created.authenticatorDataB64Url);
      const publicKey = base64UrlToArrayBuffer(created.publicKeySpkiB64Url);
      const transports =
        SnapArrayIsArray(created.transports) && created.transports.length > 0
          ? [...created.transports]
          : ['internal', 'hybrid'];

      const responseObj = {
        clientDataJSON,
        attestationObject,
        getTransports: () => [...transports],
        getAuthenticatorData: () => snapBufferSlice.call(authenticatorData, 0),
        getPublicKey: () => snapBufferSlice.call(publicKey, 0),
        getPublicKeyAlgorithm: () => created.publicKeyAlgorithm ?? -7,
      } as unknown as AuthenticatorAttestationResponse;

      if (SnapAttestationResponse) {
        snapSetPrototypeOf(responseObj, SnapAttestationResponse.prototype);
      }

      const clientExtensionResults: AuthenticationExtensionsClientOutputs = wantCredProps
        ? { credProps: { rk: discoverable } }
        : {};

      const credObj = {
        id: created.id,
        rawId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: responseObj,
        getClientExtensionResults: () => clientExtensionResults,
        toJSON: () => ({
          id: created.id,
          rawId: created.rawIdB64Url,
          type: 'public-key',
          authenticatorAttachment: 'platform',
          clientExtensionResults,
          response: {
            clientDataJSON: created.clientDataJSONB64Url,
            attestationObject: created.attestationObjectB64Url,
            authenticatorData: created.authenticatorDataB64Url,
            publicKey: created.publicKeySpkiB64Url,
            publicKeyAlgorithm: created.publicKeyAlgorithm ?? -7,
            transports: [...transports],
          },
        }),
      } as unknown as PublicKeyCredential;

      if (SnapPublicKeyCredential) {
        snapSetPrototypeOf(credObj, SnapPublicKeyCredential.prototype);
      }

      return credObj;
    }

    function sendBridgeRequest<TResponse>(
      requestId: string,
      expectedResponseType: string,
      payload: Record<string, unknown>,
      parseResponse: (msg: Record<string, unknown>) => TResponse,
      fallbackValue: TResponse,
      cancelValue: TResponse,
      signal?: AbortSignal
    ): Promise<TResponse> {
      return new SnapPromise((resolve) => {
        if (!bridgePort || !snapPortPostMessage) {
          resolve(fallbackValue);
          return;
        }
        if (signal?.aborted) {
          resolve(cancelValue);
          return;
        }

        const sendOverPort = () => {
          if (!bridgePort || !snapPortPostMessage) {
            resolve(fallbackValue);
            return;
          }
          if (signal?.aborted) {
            resolve(cancelValue);
            return;
          }

          const cleanup = () => {
            pendingRequests.delete(requestId);
            if (signal && snapAbortRemoveListener) {
              snapAbortRemoveListener.call(signal, 'abort', onAbort);
            } else {
              signal?.removeEventListener('abort', onAbort);
            }
            snapClearTimeout(timer);
          };

          const onAbort = () => {
            cleanup();
            resolve(cancelValue);
          };

          const onReply = (msg: Record<string, unknown>) => {
            if (msg.type !== expectedResponseType || msg.requestId !== requestId) return;
            cleanup();
            resolve(parseResponse(msg));
          };

          // Allow up to 5 minutes so users have plenty of time to unlock a locked vault
          const timer = snapSetTimeout(() => {
            cleanup();
            resolve(fallbackValue);
          }, 300_000);

          pendingRequests.set(requestId, onReply);
          if (signal && snapAbortAddListener) {
            snapAbortAddListener.call(signal, 'abort', onAbort);
          } else {
            signal?.addEventListener('abort', onAbort);
          }

          snapPortPostMessage.call(bridgePort, payload);
        };

        if (bridgeAcked) {
          sendOverPort();
          return;
        }

        // If `content.js` had not attached its handshake listener yet when `document_start` fired,
        // wait briefly for the initial ACK or retry handshake once before sending.
        let dispatched = false;
        const proceed = () => {
          if (dispatched) return;
          dispatched = true;
          snapClearTimeout(retryTimer);
          sendOverPort();
        };
        bridgeAckWaiters.push(proceed);
        const retryTimer = snapSetTimeout(() => {
          if (bridgeAcked || dispatched) {
            proceed();
            return;
          }
          establishBridgePort();
          bridgeAckWaiters.push(proceed);
          snapSetTimeout(() => {
            if (!dispatched) {
              dispatched = true;
              if (bridgeAcked) {
                sendOverPort();
              } else {
                resolve(fallbackValue);
              }
            }
          }, 180);
        }, 40);
      });
    }

    function requestAsterWardenPasskeyCreate(
      publicKey: PublicKeyCredentialCreationOptions,
      discoverable: boolean,
      signal?: AbortSignal
    ): Promise<
      | { action: 'created'; attestation: Parameters<typeof buildAttestationCredential>[0] }
      | { action: 'fallback' }
      | { action: 'cancel' }
    > {
      const requestId = nextRequestId('aw-pkc');
      const excludeCredentialIds = snapArrayMap.call(
        publicKey.excludeCredentials || [],
        (c: PublicKeyCredentialDescriptor) => bytesToBase64Url(c.id)
      );

      return sendBridgeRequest(
        requestId,
        'AW_PASSKEY_CREATE_RESPONSE',
        {
          type: 'AW_PASSKEY_CREATE_REQUEST',
          requestId,
          rpId: publicKey.rp?.id || pageHostname,
          rpName: publicKey.rp?.name || publicKey.rp?.id || pageHostname,
          userIdB64Url: bytesToBase64Url(publicKey.user.id),
          userName: publicKey.user?.name || '',
          userDisplayName: publicKey.user?.displayName || publicKey.user?.name || '',
          challengeB64Url: bytesToBase64Url(publicKey.challenge),
          excludeCredentialIds,
          origin: pageOrigin,
          crossOrigin: win.top !== win,
          discoverable,
        },
        (msg) => {
          if (msg.action === 'created' && msg.attestation) {
            return {
              action: 'created',
              attestation: msg.attestation as Parameters<typeof buildAttestationCredential>[0],
            };
          }
          if (msg.action === 'cancel') return { action: 'cancel' };
          return { action: 'fallback' };
        },
        { action: 'fallback' },
        { action: 'cancel' },
        signal
      );
    }

    function requestAsterWardenPasskey(
      publicKey: PublicKeyCredentialRequestOptions,
      signal?: AbortSignal,
      hardwareOnlyHint = false
    ): Promise<
      | { action: 'signed'; assertion: Parameters<typeof buildPublicKeyCredential>[0] }
      | { action: 'fallback' }
      | { action: 'cancel' }
    > {
      const requestId = nextRequestId('aw-pk');
      const allowCredentialIds = snapArrayMap.call(
        publicKey.allowCredentials || [],
        (c: PublicKeyCredentialDescriptor) => bytesToBase64Url(c.id)
      );

      return sendBridgeRequest(
        requestId,
        'AW_PASSKEY_GET_RESPONSE',
        {
          type: 'AW_PASSKEY_GET_REQUEST',
          requestId,
          rpId: publicKey.rpId || pageHostname,
          challengeB64Url: bytesToBase64Url(publicKey.challenge),
          allowCredentialIds,
          hardwareOnlyHint,
          origin: pageOrigin,
          crossOrigin: win.top !== win,
        },
        (msg) => {
          if (msg.action === 'signed' && msg.assertion) {
            return {
              action: 'signed',
              assertion: msg.assertion as Parameters<typeof buildPublicKeyCredential>[0],
            };
          }
          if (msg.action === 'cancel') return { action: 'cancel' };
          return { action: 'fallback' };
        },
        { action: 'fallback' },
        { action: 'cancel' },
        signal
      );
    }

    creds.get = async function patchedCredentialsGet(
      options?: CredentialRequestOptions
    ): Promise<Credential | null> {
      if (!options || !options.publicKey || options.mediation === 'conditional') {
        return originalGet(options);
      }

      // Check vault first even when allowCredentials lists only `hybrid` or non-internal transports
      // (Google & other RPs frequently tag synced/mobile passkeys with `transports: ["hybrid"]`).
      // Only hint hardware-only when every entry specifies strictly physical transports (no internal/hybrid),
      // so a locked vault won't nag YubiKey users while an unlocked vault still signs any stored credentialId.
      const allowCreds = options.publicKey.allowCredentials || [];
      const hardwareOnlyHint =
        allowCreds.length > 0 &&
        snapArrayEvery.call(
          allowCreds,
          (c: PublicKeyCredentialDescriptor) =>
            SnapArrayIsArray(c.transports) &&
            c.transports.length > 0 &&
            !snapArrayIncludes.call(c.transports, 'internal') &&
            !snapArrayIncludes.call(c.transports, 'hybrid')
        );

      try {
        const result = await requestAsterWardenPasskey(
          options.publicKey,
          options.signal,
          hardwareOnlyHint
        );
        if (result.action === 'signed') {
          return buildPublicKeyCredential(result.assertion);
        }
        if (result.action === 'cancel') {
          throw new SnapDOMException('The operation was cancelled by the user.', 'NotAllowedError');
        }
      } catch (err) {
        if (err instanceof SnapDOMException && err.name === 'NotAllowedError') {
          throw err;
        }
        // On any unexpected bridge error, fall through to native browser WebAuthn
      }

      return originalGet(options);
    };

    if (originalCreate) {
      creds.create = async function patchedCredentialsCreate(
        options?: CredentialCreationOptions
      ): Promise<Credential | null> {
        const pk = options?.publicKey;
        if (!options || !pk) {
          return originalCreate(options);
        }

        // Preserve explicit hardware security key registration flows (USB/NFC/BLE)
        if (pk.authenticatorSelection?.authenticatorAttachment === 'cross-platform') {
          return originalCreate(options);
        }

        // Aster Warden creates ES256 (COSE alg -7) keys; fall back if RP strictly forbids -7
        const paramsList = pk.pubKeyCredParams;
        if (
          SnapArrayIsArray(paramsList) &&
          paramsList.length > 0 &&
          !snapArraySome.call(
            paramsList,
            (p: PublicKeyCredentialParameters) => p.type === 'public-key' && p.alg === -7
          )
        ) {
          return originalCreate(options);
        }

        const discoverable =
          pk.authenticatorSelection?.residentKey !== 'discouraged' &&
          pk.authenticatorSelection?.requireResidentKey !== false;
        const wantCredProps = Boolean(
          (pk.extensions as { credProps?: boolean } | undefined)?.credProps
        );

        try {
          const result = await requestAsterWardenPasskeyCreate(pk, discoverable, options.signal);
          if (result.action === 'created') {
            return buildAttestationCredential(result.attestation, wantCredProps, discoverable);
          }
          if (result.action === 'cancel') {
            throw new SnapDOMException('The operation was cancelled by the user.', 'NotAllowedError');
          }
        } catch (err) {
          if (err instanceof SnapDOMException && err.name === 'NotAllowedError') {
            throw err;
          }
          // On any unexpected bridge error, fall through to native browser WebAuthn
        }

        return originalCreate(options);
      };
    }
  };
})();

initAsterWardenPasskeyMain();
