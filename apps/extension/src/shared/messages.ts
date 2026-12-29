import {
  NewDeviceVerificationError,
  ServerConfig,
  TwoFactorProviderType,
  TwoFactorRequiredError,
  UserSettings,
  VaultItem,
  VaultStateSnapshot,
} from '../core/types';

export interface InlineMatchSummary {
  id: string;
  name: string;
  username: string;
  domain: string;
  hasTotp: boolean;
  favorite: boolean;
}

export interface FillPayload {
  username: string;
  password: string;
  totp?: string;
  name: string;
}

export interface CardFillPayload {
  name: string;
  cardholderName: string;
  number: string;
  expMonth: string;
  expYear: string;
  code: string;
}

export interface IdentityFillPayload {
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
}

export interface PasskeyMatchSummary {
  itemId: string;
  itemName: string;
  credentialId: string;
  userName: string;
  userDisplayName: string;
  rpId: string;
  rpName: string;
}

export interface PasskeyQueryResult {
  status: 'logged_out' | 'locked' | 'unlocked';
  enabled: boolean;
  matches: PasskeyMatchSummary[];
}

export interface PasskeyCreateCandidate {
  itemId: string;
  itemName: string;
  username: string;
  hasPasskey: boolean;
}

export interface PasskeyCreateQueryResult {
  status: 'logged_out' | 'locked' | 'unlocked';
  enabled: boolean;
  alreadyExists: boolean;
  candidates: PasskeyCreateCandidate[];
}

export interface CreateTextSendPayload {
  name: string;
  text: string;
  notes?: string;
  hidden?: boolean;
  deletionHours: number;
  maxAccessCount?: number | null;
  password?: string;
  hideEmail?: boolean;
}

export interface CreateFileSendPayload {
  name: string;
  fileName: string;
  fileBase64: string;
  notes?: string;
  deletionHours: number;
  maxAccessCount?: number | null;
  password?: string;
  hideEmail?: boolean;
}

export type RuntimeRequest =
  | { type: 'GET_STATE' }
  | { type: 'GET_POPUP_SYNC_STATUS' }
  | { type: 'POLL_DESKTOP_SYNC' }
  | { type: 'GET_ITEM_DETAIL'; payload: { itemId: string } }
  | { type: 'AUTHORIZE_ITEM_REPROMPT'; payload: { itemId: string; masterPassword: string } }
  | { type: 'DISMISS_UNCONFIRMED_OP'; payload: { opId: string } }
  | {
      type: 'LOGIN';
      payload: {
        server: ServerConfig;
        email: string;
        masterPassword: string;
        twoFactor?: {
          provider: TwoFactorProviderType;
          token: string;
          remember?: boolean;
        };
        newDeviceOtp?: string;
      };
    }
  | {
      type: 'SEND_EMAIL_2FA';
      payload: {
        server: ServerConfig;
        email: string;
        masterPassword: string;
      };
    }
  | {
      type: 'START_WEBAUTHN_2FA';
      payload: {
        server: ServerConfig;
        email: string;
        masterPassword: string;
        challengeOptions: Record<string, unknown>;
        remember?: boolean;
      };
    }
  | {
      type: 'WEBAUTHN_2FA_SUBMIT';
      payload: {
        sessionId: string;
        assertionJson: string;
      };
    }
  | {
      type: 'DESKTOP_WEBAUTHN_RELAY';
      payload: {
        port: number;
        nonce: string;
        action: 'complete' | 'cancel';
        assertionJson?: string;
        reason?: string;
      };
    }
  | { type: 'UNLOCK'; payload: { masterPassword: string } }
  | { type: 'UNLOCK_PIN'; payload: { pin: string } }
  | { type: 'ENABLE_PIN'; payload: { pin: string } }
  | { type: 'DISABLE_PIN' }
  | { type: 'UNLOCK_WITH_DESKTOP' }
  | { type: 'AUTOFILL_CARD_OR_IDENTITY'; payload: { itemId: string } }
  | { type: 'LOCK' }
  | { type: 'LOGOUT' }
  | { type: 'SWITCH_ACCOUNT'; payload: { accountId: string; server?: ServerConfig } }
  | { type: 'SYNC' }
  | { type: 'CHECK_REVISION_SYNC' }
  | {
      type: 'SAVE_ITEM';
      payload: {
        id?: string;
        item: Omit<VaultItem, 'id' | 'edit' | 'viewPassword'>;
        expectedRevisionDate?: string | null;
        expectedAccountKey?: string | null;
      };
    }
  | { type: 'SET_ARCHIVED'; payload: { id: string; archived: boolean } }
  | { type: 'DELETE_ITEM'; payload: { id: string } }
  | { type: 'RESTORE_ITEM'; payload: { id: string } }
  | { type: 'TOGGLE_FAVORITE'; payload: { id: string } }
  | { type: 'UPLOAD_ATTACHMENT'; payload: { cipherId: string; fileName: string; fileBase64: string } }
  | { type: 'DOWNLOAD_ATTACHMENT'; payload: { cipherId: string; attachmentId: string } }
  | { type: 'DELETE_ATTACHMENT'; payload: { cipherId: string; attachmentId: string } }
  | { type: 'CREATE_FOLDER'; payload: { name: string } }
  | { type: 'RENAME_FOLDER'; payload: { id: string; name: string } }
  | { type: 'DELETE_FOLDER'; payload: { id: string } }
  | { type: 'SHARE_ITEM_TO_ORG'; payload: { itemId: string; organizationId: string; collectionIds: string[] } }
  | { type: 'UPDATE_ITEM_COLLECTIONS'; payload: { itemId: string; collectionIds: string[] } }
  | { type: 'REFRESH_SENDS' }
  | { type: 'CREATE_TEXT_SEND'; payload: CreateTextSendPayload }
  | { type: 'CREATE_FILE_SEND'; payload: CreateFileSendPayload }
  | { type: 'DELETE_SEND'; payload: { id: string } }
  | { type: 'LIST_PENDING_AUTH_REQUESTS' }
  | {
      type: 'RESPOND_AUTH_REQUEST';
      payload: { requestId: string; publicKey: string; approved: boolean };
    }
  | { type: 'CLEAR_REMEMBERED_2FA' }
  | { type: 'UPDATE_SETTINGS'; payload: Partial<UserSettings> }
  | { type: 'SCHEDULE_CLIPBOARD_CLEAR'; payload: { seconds: number } }
  | { type: 'AUTOFILL_ACTIVE_TAB'; payload: { itemId: string } }
  | { type: 'SAVE_CAPTURED_LOGIN'; payload: { url: string; title: string; username: string; password: string } }
  // Content-script restricted endpoints (URL always verified against sender.tab.url!)
  | { type: 'CONTENT_GET_MATCHES' }
  | { type: 'CONTENT_REQUEST_FILL'; payload: { itemId: string } }
  | { type: 'CONTENT_OPEN_POPUP' }
  | { type: 'CONTENT_COPY_SECRET' }
  | {
      type: 'CONTENT_PASSKEY_QUERY';
      payload: {
        rpId: string;
        allowCredentialIds: string[]; // base64url strings
      };
    }
  | {
      type: 'CONTENT_PASSKEY_SIGN';
      payload: {
        itemId: string;
        credentialId: string;
        rpId: string;
        challengeB64Url: string;
        origin: string;
        crossOrigin?: boolean;
      };
    }
  | {
      type: 'CONTENT_PASSKEY_CREATE_QUERY';
      payload: {
        rpId: string;
        excludeCredentialIds: string[];
      };
    }
  | {
      type: 'CONTENT_PASSKEY_CREATE_SAVE';
      payload: {
        targetItemId?: string | null; // null/undefined = create new login item
        itemName?: string;
        rpId: string;
        rpName: string;
        userIdB64Url: string;
        userName: string;
        userDisplayName: string;
        challengeB64Url: string;
        origin: string;
        crossOrigin?: boolean;
        discoverable?: boolean;
      };
    }
  | { type: 'CONTENT_PASSKEY_UNLOCK_DESKTOP' };

export type RuntimeResponse<T = unknown> =
  | { ok: true; data: T }
  | {
      ok: false;
      error: string;
      challenge?: TwoFactorRequiredError | NewDeviceVerificationError;
    };

export interface ContentMatchesResult {
  status: 'logged_out' | 'locked' | 'unlocked';
  inlineAutofill: boolean;
  saveLoginPrompt: boolean;
  matches: InlineMatchSummary[];
}

export interface SaveCapturedLoginResult {
  saved: true;
}

export interface WebAuthn2faSubmitResult {
  unlocked: true;
}

export type StateResponse = VaultStateSnapshot;
