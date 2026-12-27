/**
 * AsterWarden MAIN-World Passkey (FIDO2 / WebAuthn) Interceptor
 *
 * Runs at `document_start` in `world: "MAIN"` so sites like Cloudflare, GitHub, etc.
 * can seamlessly register (`credentials.create`) and authenticate (`credentials.get`)
 * with Passkeys stored in the user's Bitwarden / Vaultwarden vault.
 *
 * Security & Compatibility Guarantees:
 * - Never intercepts `/webauthn-connector.html` (preserves native OS/hardware 2FA for Bitwarden login)
 * - Ignores silent `mediation: "conditional"` calls on page load; only prompts on active Passkey flows
 * - Preserves hardware security key flows (`authenticatorAttachment: "cross-platform"` / non-internal transports)
 * - Falls back seamlessly to native `navigator.credentials.get` / `create` when logged out, disabled,
 *   or user chooses "改用浏览器 / 系统通行密钥"
 * - Private keys NEVER leave the Background Service Worker
 */

(function initAsterWardenPasskeyMain() {
  if (typeof navigator === 'undefined' || !navigator.credentials?.get) return;

  // Handle AsterWarden Desktop Top-Level HTTPS Passkey Bridge (`#aw_desktop=...`)
  // Runs natively in genuine HTTPS top-level context on the user's Bitwarden/Vaultwarden origin,
  // avoiding Chromium's HTTP-parent iframe TLS errors and Windows 11 webauthn.dll hybrid quirks.
  if (window.location.pathname.includes('webauthn-connector')) {
    if (window.location.hash.startsWith('#aw_desktop=')) {
      const mountDesktopBridge = () => {
        if (document.getElementById('aw-desktop-passkey-root')) return;
        const encoded = window.location.hash.slice('#aw_desktop='.length);
        let cfg: { port: number; nonce: string; data: Record<string, unknown> };
        try {
          let b64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
          const pad = b64.length % 4;
          if (pad === 2) b64 += '==';
          else if (pad === 3) b64 += '=';
          const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          cfg = JSON.parse(new TextDecoder().decode(bytes));
        } catch {
          return;
        }
        if (!cfg || !Number.isInteger(cfg.port) || !cfg.nonce || !cfg.data) return;

        // Scrub hash from URL bar & stop any default connector logic
        try {
          history.replaceState(null, '', window.location.pathname);
        } catch {
          // ignore
        }

        const b64UrlToBytes = (input: unknown): Uint8Array => {
          let b64 = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/');
          const pad = b64.length % 4;
          if (pad === 2) b64 += '==';
          else if (pad === 3) b64 += '=';
          const bin = atob(b64);
          const out = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
          return out;
        };

        const bytesToB64Url = (input: ArrayBuffer | Uint8Array): string => {
          const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
          let bin = '';
          for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
          return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
        };

        const relayToDesktop = (
          action: 'complete' | 'cancel',
          payload: { assertionJson?: string; reason?: string }
        ): Promise<{ ok: boolean; error?: string }> =>
          new Promise((resolve) => {
            const reqId = Math.random().toString(36).slice(2);
            const timer = window.setTimeout(() => {
              window.removeEventListener('message', onRes);
              resolve({ ok: false, error: '与桌面端通信超时（可能已取消或关闭）' });
            }, 6000);
            const onRes = (ev: MessageEvent) => {
              if (ev.source !== window || ev.data?.type !== 'AW_DESKTOP_RELAY_RES' || ev.data?.reqId !== reqId) return;
              window.clearTimeout(timer);
              window.removeEventListener('message', onRes);
              resolve({ ok: Boolean(ev.data.ok), error: ev.data.error });
            };
            window.addEventListener('message', onRes);
            window.postMessage(
              {
                type: 'AW_DESKTOP_RELAY_REQ',
                reqId,
                port: cfg.port,
                nonce: cfg.nonce,
                action,
                ...payload,
              },
              window.location.origin
            );
          });

        document.body.innerHTML = '';
        document.body.style.cssText =
          'margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0e1117;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;';

        const root = document.createElement('div');
        root.id = 'aw-desktop-passkey-root';
        root.style.cssText =
          'width:440px;max-width:92vw;background:#181d27;border:1px solid #2b3345;border-radius:20px;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,0.45);text-align:center;';

        const badge = document.createElement('div');
        badge.textContent = '✦';
        badge.style.cssText =
          'width:52px;height:52px;margin:0 auto 14px;border-radius:16px;background:#2563eb;display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:700;color:#fff;';

        const title = document.createElement('h1');
        title.textContent = 'Aster Warden 桌面端 · Passkey 验证';
        title.style.cssText = 'margin:0 0 6px;font-size:19px;font-weight:700;';

        const originPill = document.createElement('div');
        originPill.textContent = window.location.origin;
        originPill.style.cssText =
          'display:inline-block;padding:4px 12px;border-radius:999px;background:#1b2b48;color:#60a5fa;font-size:12px;margin:8px 0 18px;';

        const status = document.createElement('div');
        status.textContent = '点击下方按钮唤起浏览器原生 Passkey / 手机扫码授权';
        status.style.cssText =
          'padding:10px 14px;border-radius:10px;font-size:13px;background:#1b2b48;color:#93c5fd;margin-bottom:16px;';

        const btnRow = document.createElement('div');
        btnRow.style.cssText = 'display:flex;gap:10px;';

        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.textContent = '取消';
        cancelBtn.style.cssText =
          'padding:11px 16px;border-radius:12px;border:1px solid #2b3345;background:#1f2533;color:#cbd5e1;font-size:14px;font-weight:600;cursor:pointer;';

        const goBtn = document.createElement('button');
        goBtn.type = 'button';
        goBtn.textContent = '开始 Passkey / 手机扫码验证';
        goBtn.style.cssText =
          'flex:1;padding:11px 16px;border-radius:12px;border:none;background:#2563eb;color:#ffffff;font-size:14px;font-weight:600;cursor:pointer;';

        const foot = document.createElement('div');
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
        document.body.appendChild(root);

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
            const rawCreds = Array.isArray(raw.allowCredentials) ? raw.allowCredentials : [];
            const allowCredentials: PublicKeyCredentialDescriptor[] = rawCreds.map((item) => {
              const c = item as Record<string, unknown>;
              return {
                type: (c.type as PublicKeyCredentialType) || 'public-key',
                id: b64UrlToBytes(c.id).buffer as ArrayBuffer,
              };
            });
            const publicKey: PublicKeyCredentialRequestOptions = {
              challenge: b64UrlToBytes(raw.challenge).buffer as ArrayBuffer,
              rpId: typeof raw.rpId === 'string' && raw.rpId ? raw.rpId : window.location.hostname,
              timeout: 180000,
              userVerification: 'preferred',
              allowCredentials,
            };
            const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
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
            const assertionJson = JSON.stringify({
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
              setTimeout(() => window.close(), 1200);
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
          setTimeout(() => window.close(), 600);
        });

        // Auto-start once DOM is painted
        setTimeout(() => {
          void runCeremony();
        }, 250);
      };

      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mountDesktopBridge, { once: true });
      } else {
        mountDesktopBridge();
      }
    }
    return;
  }

  if ((window as unknown as { __awPasskeyHooked?: boolean }).__awPasskeyHooked) return;
  (window as unknown as { __awPasskeyHooked?: boolean }).__awPasskeyHooked = true;

  const originalGet = navigator.credentials.get.bind(navigator.credentials);
  const originalCreate = navigator.credentials.create
    ? navigator.credentials.create.bind(navigator.credentials)
    : null;

  function toBytes(input: BufferSource): Uint8Array {
    if (input instanceof Uint8Array) return input;
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    return new Uint8Array(input);
  }

  function bytesToBase64Url(input: BufferSource): string {
    const bytes = toBytes(input);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToArrayBuffer(b64Url: string): ArrayBuffer {
    let b64 = b64Url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4;
    if (pad === 2) b64 += '==';
    else if (pad === 3) b64 += '=';
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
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

    if (typeof AuthenticatorAssertionResponse !== 'undefined') {
      Object.setPrototypeOf(responseObj, AuthenticatorAssertionResponse.prototype);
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

    if (typeof PublicKeyCredential !== 'undefined') {
      Object.setPrototypeOf(credObj, PublicKeyCredential.prototype);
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
    const transports = Array.isArray(created.transports) && created.transports.length > 0
      ? [...created.transports]
      : ['internal', 'hybrid'];

    const responseObj = {
      clientDataJSON,
      attestationObject,
      getTransports: () => [...transports],
      getAuthenticatorData: () => authenticatorData.slice(0),
      getPublicKey: () => publicKey.slice(0),
      getPublicKeyAlgorithm: () => created.publicKeyAlgorithm ?? -7,
    } as unknown as AuthenticatorAttestationResponse;

    if (typeof AuthenticatorAttestationResponse !== 'undefined') {
      Object.setPrototypeOf(responseObj, AuthenticatorAttestationResponse.prototype);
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

    if (typeof PublicKeyCredential !== 'undefined') {
      Object.setPrototypeOf(credObj, PublicKeyCredential.prototype);
    }

    return credObj;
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
    return new Promise((resolve) => {
      const requestId = `aw-pkc-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const origin = window.location.origin;

      const cleanup = () => {
        window.removeEventListener('message', onReply);
        signal?.removeEventListener('abort', onAbort);
        clearTimeout(timer);
      };

      const onAbort = () => {
        cleanup();
        resolve({ action: 'cancel' });
      };

      const onReply = (ev: MessageEvent) => {
        if (ev.source !== window || ev.origin !== origin) return;
        const msg = ev.data;
        if (!msg || msg.type !== 'AW_PASSKEY_CREATE_RESPONSE' || msg.requestId !== requestId) return;
        cleanup();
        if (msg.action === 'created' && msg.attestation) {
          resolve({ action: 'created', attestation: msg.attestation });
        } else if (msg.action === 'cancel') {
          resolve({ action: 'cancel' });
        } else {
          resolve({ action: 'fallback' });
        }
      };

      const timer = setTimeout(() => {
        cleanup();
        resolve({ action: 'fallback' });
      }, 300_000);

      signal?.addEventListener('abort', onAbort);
      window.addEventListener('message', onReply);

      const excludeCredentialIds = (publicKey.excludeCredentials || []).map((c) =>
        bytesToBase64Url(c.id)
      );

      window.postMessage(
        {
          type: 'AW_PASSKEY_CREATE_REQUEST',
          requestId,
          rpId: publicKey.rp?.id || window.location.hostname,
          rpName: publicKey.rp?.name || publicKey.rp?.id || window.location.hostname,
          userIdB64Url: bytesToBase64Url(publicKey.user.id),
          userName: publicKey.user?.name || '',
          userDisplayName: publicKey.user?.displayName || publicKey.user?.name || '',
          challengeB64Url: bytesToBase64Url(publicKey.challenge),
          excludeCredentialIds,
          origin,
          crossOrigin: window.top !== window,
          discoverable,
        },
        origin
      );
    });
  }

  function requestAsterWardenPasskey(
    publicKey: PublicKeyCredentialRequestOptions,
    signal?: AbortSignal
  ): Promise<
    | { action: 'signed'; assertion: Parameters<typeof buildPublicKeyCredential>[0] }
    | { action: 'fallback' }
    | { action: 'cancel' }
  > {
    return new Promise((resolve) => {
      const requestId = `aw-pk-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const origin = window.location.origin;

      const cleanup = () => {
        window.removeEventListener('message', onReply);
        signal?.removeEventListener('abort', onAbort);
        clearTimeout(timer);
      };

      const onAbort = () => {
        cleanup();
        resolve({ action: 'cancel' });
      };

      const onReply = (ev: MessageEvent) => {
        if (ev.source !== window || ev.origin !== origin) return;
        const msg = ev.data;
        if (!msg || msg.type !== 'AW_PASSKEY_GET_RESPONSE' || msg.requestId !== requestId) return;
        cleanup();
        if (msg.action === 'signed' && msg.assertion) {
          resolve({ action: 'signed', assertion: msg.assertion });
        } else if (msg.action === 'cancel') {
          resolve({ action: 'cancel' });
        } else {
          resolve({ action: 'fallback' });
        }
      };

      // Allow up to 5 minutes so users have plenty of time to unlock a locked vault
      const timer = setTimeout(() => {
        cleanup();
        resolve({ action: 'fallback' });
      }, 300_000);

      signal?.addEventListener('abort', onAbort);
      window.addEventListener('message', onReply);

      const allowCredentialIds = (publicKey.allowCredentials || []).map((c) =>
        bytesToBase64Url(c.id)
      );

      window.postMessage(
        {
          type: 'AW_PASSKEY_GET_REQUEST',
          requestId,
          rpId: publicKey.rpId || window.location.hostname,
          challengeB64Url: bytesToBase64Url(publicKey.challenge),
          allowCredentialIds,
          origin,
          crossOrigin: window.top !== window,
        },
        origin
      );
    });
  }

  navigator.credentials.get = async function patchedCredentialsGet(
    options?: CredentialRequestOptions
  ): Promise<Credential | null> {
    if (
      !options ||
      !options.publicKey ||
      options.mediation === 'conditional'
    ) {
      return originalGet(options);
    }

    // Per W3C WebAuthn & Bitwarden: if every allowCredentials entry specifies ONLY
    // non-internal transports (e.g. usb/nfc/ble hardware key), fall back to native browser.
    const allowCreds = options.publicKey.allowCredentials || [];
    if (
      allowCreds.length > 0 &&
      allowCreds.every(
        (c) =>
          Array.isArray(c.transports) &&
          c.transports.length > 0 &&
          !c.transports.includes('internal')
      )
    ) {
      return originalGet(options);
    }

    try {
      const result = await requestAsterWardenPasskey(options.publicKey, options.signal);
      if (result.action === 'signed') {
        return buildPublicKeyCredential(result.assertion);
      }
      if (result.action === 'cancel') {
        throw new DOMException('The operation was cancelled by the user.', 'NotAllowedError');
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'NotAllowedError') {
        throw err;
      }
      // On any unexpected bridge error, fall through to native browser WebAuthn
    }

    return originalGet(options);
  };

  if (originalCreate) {
    navigator.credentials.create = async function patchedCredentialsCreate(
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
        Array.isArray(paramsList) &&
        paramsList.length > 0 &&
        !paramsList.some((p) => p.type === 'public-key' && p.alg === -7)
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
          throw new DOMException('The operation was cancelled by the user.', 'NotAllowedError');
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'NotAllowedError') {
          throw err;
        }
        // On any unexpected bridge error, fall through to native browser WebAuthn
      }

      return originalCreate(options);
    };
  }
})();
