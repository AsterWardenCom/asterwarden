/**
 * Bitwarden / Vaultwarden WebAuthn (FIDO2 / Passkey) 2FA Helpers
 *
 * Strictly compatible with:
 * - bitwarden/clients `apps/web/src/connectors/common-webauthn.ts`
 * - dani-garcia/vaultwarden `src/api/core/two_factor/webauthn.rs` (`PublicKeyCredentialCopy`)
 */

export function base64UrlToUint8Array(input: string | Uint8Array | number[]): Uint8Array {
  if (input instanceof Uint8Array) return input;
  if (Array.isArray(input)) return new Uint8Array(input);
  let b64 = String(input).trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4;
  if (pad === 2) b64 += '==';
  else if (pad === 3) b64 += '=';
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function uint8ArrayToBase64Url(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Convert Bitwarden / Vaultwarden `TwoFactorProviders2["7"]` JSON payload into
 * browser-ready `PublicKeyCredentialRequestOptions` (sanitizing null extensions).
 */
export function parseBitwardenWebAuthnOptions(
  raw: Record<string, unknown> | string
): PublicKeyCredentialRequestOptions {
  const src: Record<string, unknown> =
    typeof raw === 'string' ? JSON.parse(raw) : structuredClone(raw);

  // Some server builds wrap options inside `{ data: "..." }` or `{ publicKey: {...} }`
  const payload: Record<string, unknown> =
    typeof src.data === 'string'
      ? JSON.parse(src.data)
      : src.publicKey && typeof src.publicKey === 'object'
        ? (src.publicKey as Record<string, unknown>)
        : src;

  if (!payload.challenge) {
    throw new Error('服务器返回的 WebAuthn 挑战缺少 challenge 字段');
  }

  const challenge = base64UrlToUint8Array(payload.challenge as string);
  const rawCreds = Array.isArray(payload.allowCredentials) ? payload.allowCredentials : [];
  const allowCredentials: PublicKeyCredentialDescriptor[] = rawCreds.map((item) => {
    const c = item as Record<string, unknown>;
    const desc: PublicKeyCredentialDescriptor = {
      type: (c.type as PublicKeyCredentialType) || 'public-key',
      id: base64UrlToUint8Array(c.id as string).buffer as ArrayBuffer,
    };
    if (Array.isArray(c.transports) && c.transports.length > 0) {
      desc.transports = c.transports.filter(
        (t): t is AuthenticatorTransport => typeof t === 'string' && t.length > 0
      );
    }
    return desc;
  });

  const options: PublicKeyCredentialRequestOptions = {
    challenge: challenge.buffer as ArrayBuffer,
    allowCredentials,
  };

  if (typeof payload.timeout === 'number' && payload.timeout > 0) {
    options.timeout = payload.timeout;
  }
  if (typeof payload.rpId === 'string' && payload.rpId.length > 0) {
    options.rpId = payload.rpId;
  }
  if (
    payload.userVerification === 'required' ||
    payload.userVerification === 'preferred' ||
    payload.userVerification === 'discouraged'
  ) {
    options.userVerification = payload.userVerification;
  }

  // Sanitize extensions: Chrome throws TypeError if optional extension fields are explicitly `null`
  if (payload.extensions && typeof payload.extensions === 'object') {
    const cleanExt: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(payload.extensions as Record<string, unknown>)) {
      if (v !== null && v !== undefined && v !== '') {
        cleanExt[k] = v;
      }
    }
    if (Object.keys(cleanExt).length > 0) {
      options.extensions = cleanExt as AuthenticationExtensionsClientInputs;
    }
  }

  return options;
}

/**
 * Serialize a browser `PublicKeyCredential` into the exact JSON string accepted as
 * `twoFactorToken` (provider = 7) by both official Bitwarden Server and Vaultwarden.
 */
export function serializeBitwardenWebAuthnAssertion(credential: {
  id: string;
  rawId: ArrayBuffer | Uint8Array;
  type: string;
  getClientExtensionResults?: () => AuthenticationExtensionsClientOutputs;
  response: {
    authenticatorData: ArrayBuffer | Uint8Array;
    clientDataJSON: ArrayBuffer | Uint8Array;
    signature: ArrayBuffer | Uint8Array;
    userHandle?: ArrayBuffer | Uint8Array | null;
  };
}): string {
  const resp: Record<string, unknown> = {
    authenticatorData: uint8ArrayToBase64Url(credential.response.authenticatorData),
    clientDataJson: uint8ArrayToBase64Url(credential.response.clientDataJSON),
    signature: uint8ArrayToBase64Url(credential.response.signature),
  };

  if (credential.response.userHandle) {
    const uh = uint8ArrayToBase64Url(credential.response.userHandle);
    if (uh) resp.userHandle = uh;
  }

  const data = {
    id: credential.id,
    rawId: uint8ArrayToBase64Url(credential.rawId),
    type: credential.type || 'public-key',
    extensions: credential.getClientExtensionResults?.() ?? {},
    response: resp,
  };

  return JSON.stringify(data);
}
