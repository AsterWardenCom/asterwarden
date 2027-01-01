/**
 * Bitwarden-inspired form field detection, semantic label extraction,
 * open Shadow DOM traversal, and scored username/password pairing.
 *
 * Designed as a pure DOM module so every heuristic can be thoroughly unit-tested.
 */

export type VisibilityFn = (el: HTMLElement) => boolean;

export interface FieldSignals {
  type: string;
  autocompleteTokens: string[];
  ownText: string;
  labelText: string;
  nearbyText: string;
  allText: string;
}

export interface FormPairResult {
  userInput: HTMLInputElement | null;
  passInput: HTMLInputElement | null;
}

const MAX_TRAVERSAL_NODES = 4000;
const MAX_LABEL_LEN = 120;
const MAX_NEARBY_LEN = 48;

const NON_TEXT_INPUT_TYPES = new Set([
  'hidden',
  'checkbox',
  'radio',
  'submit',
  'button',
  'reset',
  'file',
  'image',
  'range',
  'color',
  'date',
  'datetime-local',
  'month',
  'week',
  'time',
  'search',
]);

const USERNAME_ALLOWED_TYPES = new Set(['text', 'email', 'tel', '']);

const STRONG_USERNAME_OWN_RE =
  /(?:fm-login-id|login[-_]?id|user[-_]?id|user[-_]?name|username|userid|sign[-_]?in[-_]?id|account[-_]?id|login[-_]?email|login[-_]?name|login[-_]?account|j_username|member[-_]?id|(?:^|[\s_\-.])identifier(?:$|[\s_\-.]))/i;

const STRONG_USERNAME_PROMPT_RE =
  /(?:输入邮箱|请输入邮箱|邮箱地址|电子邮箱|输入账号|请输入账号|输入帐号|请输入帐号|输入用户名|请输入用户名|输入手机号|请输入手机号|手机号\s*[/／、或]\s*邮箱|邮箱\s*[/／、或]\s*手机|账号\s*[/／、或]\s*邮箱|账号\s*[/／、或]\s*手机|用户名\s*[/／、或]\s*邮箱|登录名|登录账号|通行证账号|enter\s+(?:your\s+)?(?:email|username|user\s*name|phone|account|login\s*id)|email\s+address|phone\s+or\s+email|email\s+or\s+(?:phone|username)|メールアドレス|ユーザー名|ログイン\s*id|이메일|아이디)/i;

const STANDARD_USERNAME_RE =
  /(?:user|email|e-mail|mail|login|logon|signin|account|acct|phone|mobile|tel|uid|handle|nick|member|账号|帐号|邮箱|用户名|手机|工号|学号|会員|アカウント|계정|휴대폰)/i;

const PASSWORD_OWN_RE = /(?:^|[\s_\-.])(pass(?:word|wd)?|pwd)(?:$|[\s_\-.])|密码|パスワード|비밀번호/i;

const NEW_PASSWORD_RE =
  /(?:new|confirm|repeat|retype|signup|sign[-_]?up|register|create|reset|新密码|确认密码|重复密码|设置密码)/i;

const CAPTCHA_RE =
  /(?:captcha|img[-_]?code|pic[-_]?code|vcode|verify[-_]?img|check[-_]?code|rand[-_]?code|图形验证码|图片验证码|图形校验|校验码)/i;

const COUNTRY_CODE_RE =
  /(?:country[-_]?code|dial[-_]?code|area[-_]?code|phone[-_]?prefix|intl[-_]?code|idd|区号|国家代码|国际区号)/i;

const NON_LOGIN_SEARCH_RE =
  /(?:^|[\s_\-.])(search|query|keyword|filter|find|lookup)(?:$|[\s_\-.])|搜索|查找|筛选|检索|検索|검색/i;

const NON_LOGIN_MISC_RE =
  /(?:newsletter|subscrib|mailing[-_]?list|coupon|promo[-_]?code|voucher|discount|gift[-_]?card|invite[-_]?code|referral|comment|reply|feedback|subject|bio|description|cc-number|cc-csc|cc-exp|card[-_]?num|cvv|cvc|postal|zip[-_]?code|street[-_]?address|shipping|billing|订阅|邮件列表|优惠码|折扣码|邀请码|推荐码|评论|留言|回复|反馈|简介|卡号|安全码|邮编|收货地址)/i;

const TOTP_EXCLUDE_RE =
  /(?:captcha|图形|图片|phone|mobile|zip|postal|card|cvv|year|month|day|search|email|user|区号)/i;

const TOTP_POSITIVE_RE =
  /(?:totp|2fa|two[-_.]?factor|otp|one[-_.]?time|auth[-_.]?code|verif(?:y|ication)[-_.]?code|security[-_.]?code|mfa|passcode|dynamic[-_.]?code|6[-_.]?digit|验证码|动态码|令牌|两步验证|二次验证|認証コード|인증번호)/i;

const LOGIN_URL_RE =
  /(?:login|log[-_]?in|signin|sign[-_]?in|auth|oauth|sso|passport|account|session|identif|register|signup|sign[-_]?up|ulogin|mlogin)/i;

const LOGIN_CONTAINER_HINT_RE =
  /(?:login|log[-_]?in|signin|sign[-_]?in|auth|passport|fm-login|account[-_]?form|sign[-_]?up|register)/i;

const LOGIN_ACTION_BUTTON_RE =
  /(?:登录|登陆|立即登录|下一步|继续|注册|验证并登录|sign\s*in|log\s*in|next|continue|sign\s*up|register|ログイン|次へ|로그인|다음)/i;

const knownPasswordInputs = new WeakSet<HTMLInputElement>();

export function rememberPasswordInput(el: HTMLInputElement): void {
  if (el.type === 'password') {
    knownPasswordInputs.add(el);
    return;
  }
  const ac = parseAutocompleteTokens(el);
  if (ac.includes('current-password') || ac.includes('new-password')) {
    knownPasswordInputs.add(el);
  }
}

export function getComposedEventTarget(ev: Event): EventTarget | null {
  if (typeof ev.composedPath === 'function') {
    const path = ev.composedPath();
    if (path && path.length > 0) {
      return path[0];
    }
  }
  return ev.target;
}

export function getDeepActiveElement(root: Document | ShadowRoot = document): Element | null {
  let active: Element | null = root.activeElement || null;
  let guard = 0;
  while (active && 'shadowRoot' in active && (active as HTMLElement).shadowRoot && guard < 16) {
    const next = (active as HTMLElement).shadowRoot!.activeElement;
    if (!next || next === active) break;
    active = next;
    guard++;
  }
  return active;
}

/**
 * Recursively collects `<input>` elements across Light DOM and open Shadow DOM roots.
 */
export function collectInputsDeep(
  root: ParentNode,
  isVisibleFn?: VisibilityFn,
  maxNodes = MAX_TRAVERSAL_NODES
): HTMLInputElement[] {
  const results: HTMLInputElement[] = [];
  const visited = new Set<Node>();
  const stack: Node[] = [];
  const hasHtmlElementCtor = typeof HTMLElement !== 'undefined';

  const pushChildren = (parent: ParentNode) => {
    const children = parent.children;
    if (!children) return;
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push(children[i]);
    }
  };

  if (root instanceof HTMLInputElement) {
    stack.push(root);
  } else if (!root.children && typeof root.querySelectorAll === 'function') {
    for (const node of Array.from(root.querySelectorAll('input'))) {
      if (node instanceof HTMLInputElement) {
        rememberPasswordInput(node);
        if (!node.disabled && !node.readOnly && (!isVisibleFn || isVisibleFn(node))) {
          results.push(node);
        }
      }
    }
    return results;
  } else {
    pushChildren(root);
    if (hasHtmlElementCtor && root instanceof HTMLElement && root.shadowRoot) {
      pushChildren(root.shadowRoot);
    }
  }

  let visitedCount = 0;
  while (stack.length > 0 && visitedCount < maxNodes) {
    const node = stack.pop()!;
    if (visited.has(node)) continue;
    visited.add(node);
    visitedCount++;

    if (node instanceof HTMLInputElement) {
      rememberPasswordInput(node);
      if (!node.disabled && !node.readOnly && (!isVisibleFn || isVisibleFn(node))) {
        results.push(node);
      }
      continue;
    }

    if (hasHtmlElementCtor && node instanceof HTMLElement) {
      if (node.shadowRoot) {
        pushChildren(node.shadowRoot);
      }
      pushChildren(node);
    }
  }

  return results;
}

function parseAutocompleteTokens(el: HTMLInputElement): string[] {
  const raw = (el.getAttribute('autocomplete') || '').trim().toLowerCase();
  if (!raw) return [];
  return raw.split(/\s+/).filter(Boolean);
}

function cleanShortText(raw: string | null | undefined, maxLen: number): string {
  if (!raw) return '';
  const text = raw.replace(/\s+/g, ' ').trim();
  if (!text || text.length > maxLen) return '';
  return text;
}

function extractLabelText(el: HTMLInputElement): string {
  const parts: string[] = [];

  // 1. Native HTMLInputElement.labels
  if (el.labels && el.labels.length > 0) {
    for (const lbl of Array.from(el.labels)) {
      const txt = cleanShortText(lbl.textContent, MAX_LABEL_LEN);
      if (txt) parts.push(txt);
    }
  }

  const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : document;
  const queryRoot: ParentNode =
    (typeof Document !== 'undefined' && rootNode instanceof Document) ||
    (typeof ShadowRoot !== 'undefined' && rootNode instanceof ShadowRoot)
      ? rootNode
      : document;

  // 2. Explicit <label for="id"> fallback (useful in Shadow DOM or jsdom/mocks)
  if (parts.length === 0 && el.id) {
    try {
      const escaped =
        typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
          ? CSS.escape(el.id)
          : el.id.replace(/["\\]/g, '\\$&');
      const lbl = queryRoot.querySelector(`label[for="${escaped}"]`);
      const txt = cleanShortText(lbl?.textContent, MAX_LABEL_LEN);
      if (txt) parts.push(txt);
    } catch {
      // ignore invalid selector
    }
  }

  // 3. Ancestor <label>
  if (parts.length === 0 && typeof el.closest === 'function') {
    const ancestorLabel = el.closest('label');
    if (ancestorLabel) {
      const txt = cleanShortText(ancestorLabel.textContent, MAX_LABEL_LEN);
      if (txt) parts.push(txt);
    }
  }

  // 4. aria-labelledby / aria-describedby
  for (const attr of ['aria-labelledby', 'aria-describedby'] as const) {
    const ids = (el.getAttribute(attr) || '').trim().split(/\s+/).filter(Boolean);
    for (const id of ids) {
      const ref =
        'getElementById' in queryRoot && typeof queryRoot.getElementById === 'function'
          ? queryRoot.getElementById(id)
          : null;
      const txt = cleanShortText(ref?.textContent, MAX_LABEL_LEN);
      if (txt) parts.push(txt);
    }
  }

  return parts.join(' ');
}

function getElementOwnLabelLikeText(node: Element | null): string {
  if (!node) return '';
  const tag = node.tagName.toLowerCase();
  if (['input', 'select', 'textarea', 'script', 'style', 'svg', 'button'].includes(tag)) {
    return '';
  }
  return cleanShortText(node.textContent, MAX_NEARBY_LEN);
}

function extractNearbyText(el: HTMLInputElement): string {
  const parts: string[] = [];

  // Previous element sibling (label-left / label-top in same wrapper)
  const prevSib = el.previousElementSibling;
  const prevSibText = getElementOwnLabelLikeText(prevSib);
  if (prevSibText) parts.push(prevSibText);

  // Parent's previous sibling (e.g. <div><span>账号</span></div><div><input/></div>)
  const parent = el.parentElement;
  if (parent) {
    const parentPrevText = getElementOwnLabelLikeText(parent.previousElementSibling);
    if (parentPrevText) parts.push(parentPrevText);

    // Table cell previous <td>
    if (parent.tagName.toLowerCase() === 'td') {
      const tdPrev = getElementOwnLabelLikeText(parent.previousElementSibling);
      if (tdPrev && !parts.includes(tdPrev)) parts.push(tdPrev);
    }
  }

  return parts.join(' ');
}

export function extractFieldSignals(el: HTMLInputElement): FieldSignals {
  const type = (el.type || 'text').toLowerCase();
  const autocompleteTokens = parseAutocompleteTokens(el);
  const ownParts = [
    el.name || '',
    el.id || '',
    el.placeholder || '',
    el.getAttribute('aria-label') || '',
    el.getAttribute('data-testid') || '',
    el.getAttribute('data-test') || '',
    el.title || '',
  ].filter(Boolean);
  const ownText = ownParts.join(' ');
  const labelText = extractLabelText(el);
  const nearbyText = extractNearbyText(el);
  const allText = `${autocompleteTokens.join(' ')} ${ownText} ${labelText} ${nearbyText}`.toLowerCase();

  return {
    type,
    autocompleteTokens,
    ownText,
    labelText,
    nearbyText,
    allText,
  };
}

export function findSegmentedOtpGroup(
  el: HTMLInputElement,
  isVisibleFn: VisibilityFn
): HTMLInputElement[] | null {
  if (el.maxLength !== 1) return null;
  const container = el.form || el.parentElement?.parentElement || el.parentElement;
  if (!container) return null;
  const boxes = collectInputsDeep(container, isVisibleFn).filter(
    (i) => i.maxLength === 1 && ['text', 'tel', 'number', 'password', ''].includes(i.type)
  );
  if (boxes.length >= 6 && boxes.length <= 8 && boxes.includes(el)) {
    return boxes;
  }
  return null;
}

export function isTotpInput(el: HTMLInputElement, isVisibleFn: VisibilityFn): boolean {
  const type = (el.type || 'text').toLowerCase();
  if (NON_TEXT_INPUT_TYPES.has(type) || type === 'email') {
    return false;
  }
  const ac = parseAutocompleteTokens(el);
  if (ac.includes('one-time-code')) return true;
  if (findSegmentedOtpGroup(el, isVisibleFn)) return true;

  if (!['text', 'tel', 'number', ''].includes(type)) return false;
  const signals = extractFieldSignals(el);
  const hint = `${signals.ownText} ${signals.labelText}`.toLowerCase();
  if (TOTP_EXCLUDE_RE.test(hint)) {
    return false;
  }
  if (TOTP_POSITIVE_RE.test(hint)) {
    return true;
  }
  if ((el.inputMode === 'numeric' || el.maxLength === 6) && /(code|token|pin|码)/i.test(hint)) {
    return true;
  }
  return false;
}

export function isPasswordInput(el: HTMLInputElement, isVisibleFn?: VisibilityFn): boolean {
  if (el.type === 'password') {
    knownPasswordInputs.add(el);
    return true;
  }
  const ac = parseAutocompleteTokens(el);
  if (ac.includes('current-password') || ac.includes('new-password')) {
    knownPasswordInputs.add(el);
    return true;
  }
  if (el.type === 'text' && knownPasswordInputs.has(el)) {
    return true;
  }
  // Custom obfuscated password input (-webkit-text-security: disc/circle/square)
  if (el.type === 'text' && typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    try {
      const style = window.getComputedStyle(el) as CSSStyleDeclaration & {
        webkitTextSecurity?: string;
      };
      const sec = (
        style.webkitTextSecurity ||
        style.getPropertyValue?.('-webkit-text-security') ||
        ''
      )
        .trim()
        .toLowerCase();
      if (sec === 'disc' || sec === 'circle' || sec === 'square') {
        knownPasswordInputs.add(el);
        return true;
      }
    } catch {
      // ignore
    }
  }
  // Revealed password input (e.g. user clicked show-password toggle before focus)
  if (el.type === 'text') {
    const signals = extractFieldSignals(el);
    if (
      PASSWORD_OWN_RE.test(signals.ownText) &&
      !STRONG_USERNAME_OWN_RE.test(signals.ownText) &&
      !CAPTCHA_RE.test(signals.ownText) &&
      (!isVisibleFn || !isTotpInput(el, isVisibleFn))
    ) {
      return true;
    }
  }
  return false;
}

export function isNewPasswordInput(el: HTMLInputElement, isVisibleFn?: VisibilityFn): boolean {
  const ac = parseAutocompleteTokens(el);
  if (ac.includes('new-password')) return true;
  if (!isPasswordInput(el, isVisibleFn)) return false;
  const signals = extractFieldSignals(el);
  return NEW_PASSWORD_RE.test(`${signals.ownText} ${signals.labelText}`);
}

export function isNonLoginField(el: HTMLInputElement, signals: FieldSignals): boolean {
  if (NON_TEXT_INPUT_TYPES.has(signals.type)) return true;

  const role = (el.getAttribute('role') || '').toLowerCase();
  if (role === 'searchbox') return true;
  if (typeof el.closest === 'function' && el.closest('[role="search"]')) return true;

  if (
    signals.autocompleteTokens.some((tok) =>
      [
        'cc-name',
        'cc-number',
        'cc-exp',
        'cc-exp-month',
        'cc-exp-year',
        'cc-csc',
        'street-address',
        'postal-code',
        'country',
        'country-name',
        'tel-country-code',
      ].includes(tok)
    )
  ) {
    return true;
  }

  const primaryText = `${signals.ownText} ${signals.labelText}`;
  if (CAPTCHA_RE.test(primaryText)) return true;
  if (COUNTRY_CODE_RE.test(primaryText)) return true;

  // Narrow country dial code box like "+86" or maxLength <= 4 with "+" value
  if (
    (el.maxLength > 0 && el.maxLength <= 4) ||
    /^\+\d{1,4}$/.test((el.value || '').trim())
  ) {
    if (!STRONG_USERNAME_OWN_RE.test(primaryText) && !STRONG_USERNAME_PROMPT_RE.test(primaryText)) {
      return true;
    }
  }

  const hasExplicitLoginOwn =
    signals.autocompleteTokens.includes('username') ||
    signals.autocompleteTokens.includes('email') ||
    STRONG_USERNAME_OWN_RE.test(signals.ownText) ||
    STRONG_USERNAME_PROMPT_RE.test(primaryText);

  if (!hasExplicitLoginOwn) {
    if (NON_LOGIN_SEARCH_RE.test(primaryText)) return true;
    if (NON_LOGIN_MISC_RE.test(primaryText)) return true;
  }

  return false;
}

/**
 * Scores how strongly an input represents a login username/identifier field.
 * Returns:
 * - 0: excluded / not a candidate
 * - 15: generic text/tel fallback (only used when paired before a password input)
 * - 45..79: standard username/email signal (qualifies with login context or password input)
 * - 80..100: strong unambiguous login identifier (qualifies even on two-step pages without password input)
 */
export function scoreUsernameInput(
  el: HTMLInputElement,
  isVisibleFn: VisibilityFn,
  signalsInput?: FieldSignals
): number {
  const signals = signalsInput || extractFieldSignals(el);
  if (!USERNAME_ALLOWED_TYPES.has(signals.type)) return 0;
  if (isPasswordInput(el, isVisibleFn)) return 0;
  if (isTotpInput(el, isVisibleFn)) return 0;
  if (isNonLoginField(el, signals)) return 0;

  let score = 0;

  if (signals.autocompleteTokens.includes('username')) {
    score = Math.max(score, 100);
  }
  if (signals.autocompleteTokens.includes('email')) {
    score = Math.max(score, 90);
  }
  if (STRONG_USERNAME_OWN_RE.test(signals.ownText)) {
    score = Math.max(score, 95);
  }
  if (STRONG_USERNAME_PROMPT_RE.test(`${signals.ownText} ${signals.labelText}`)) {
    score = Math.max(score, 90);
  }
  if (signals.type === 'email') {
    score = Math.max(score, 75);
  }
  if (STANDARD_USERNAME_RE.test(signals.ownText)) {
    score = Math.max(score, 62);
  }
  if (STANDARD_USERNAME_RE.test(signals.labelText)) {
    score = Math.max(score, 58);
  }
  if (STANDARD_USERNAME_RE.test(signals.nearbyText)) {
    score = Math.max(score, 48);
  }

  if (score === 0) {
    // Generic fallback candidate for pairing before a password box
    score = 15;
  }

  return score;
}

export function isUsernameInput(el: HTMLInputElement, isVisibleFn: VisibilityFn): boolean {
  return scoreUsernameInput(el, isVisibleFn) >= 45;
}

function getSearchScope(el: HTMLInputElement): ParentNode {
  if (el.form) return el.form;
  const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : document;
  if (typeof ShadowRoot !== 'undefined' && rootNode instanceof ShadowRoot) return rootNode;
  return document;
}

function findNearestLoginContainer(el: HTMLInputElement): HTMLElement | null {
  if (el.form) return el.form;
  let cur: HTMLElement | null = el.parentElement;
  let depth = 0;
  let fallback: HTMLElement | null = null;
  while (cur && depth < 8 && cur !== document.body && cur !== document.documentElement) {
    const tag = cur.tagName.toLowerCase();
    const hint = `${cur.id || ''} ${typeof cur.className === 'string' ? cur.className : ''} ${cur.getAttribute('role') || ''}`;
    if (LOGIN_CONTAINER_HINT_RE.test(hint) || cur.getAttribute('role') === 'dialog') {
      return cur;
    }
    if (!fallback && (tag === 'form' || tag === 'section' || tag === 'main')) {
      fallback = cur;
    }
    if (cur.querySelector('button, input[type="submit"], [role="button"]')) {
      fallback = cur;
    }
    cur = cur.parentElement;
    depth++;
  }
  return fallback || el.parentElement;
}

export function hasLoginContext(
  el: HTMLInputElement,
  isVisibleFn: VisibilityFn,
  scopeInputs?: HTMLInputElement[]
): boolean {
  const scope = getSearchScope(el);
  const inputs = scopeInputs || collectInputsDeep(scope, isVisibleFn);

  // 1. Any visible password input in the same form/root (or hidden/present password input in same form)
  if (inputs.some((i) => isPasswordInput(i, isVisibleFn))) {
    return true;
  }
  if (el.form && el.form.querySelector('input[type="password"]')) {
    return true;
  }

  // 2. URL indicates login / auth / account flow
  if (typeof window !== 'undefined' && window.location) {
    const locStr = `${window.location.pathname || ''} ${window.location.hash || ''} ${window.location.search || ''}`;
    if (LOGIN_URL_RE.test(locStr)) {
      return true;
    }
  }

  // 3. Form / container attributes or action button text indicate login / next step
  const container = findNearestLoginContainer(el);
  if (container) {
    const containerHint = `${container.id || ''} ${container.getAttribute('name') || ''} ${container.getAttribute('action') || ''} ${typeof container.className === 'string' ? container.className : ''}`;
    if (LOGIN_CONTAINER_HINT_RE.test(containerHint)) {
      return true;
    }
    const buttons = container.querySelectorAll('button, input[type="submit"], a[role="button"], [role="button"]');
    for (const btn of Array.from(buttons).slice(0, 12)) {
      const btnText =
        btn instanceof HTMLInputElement ? btn.value : cleanShortText(btn.textContent, 60);
      if (btnText && LOGIN_ACTION_BUTTON_RE.test(btnText)) {
        return true;
      }
    }
  }

  return false;
}

export function isLoginRelevantInput(
  el: EventTarget | null,
  isVisibleFn: VisibilityFn
): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement)) return false;
  if (el.disabled || el.readOnly || !isVisibleFn(el)) return false;

  if (isTotpInput(el, isVisibleFn)) return true;
  if (isPasswordInput(el, isVisibleFn)) return true;

  const signals = extractFieldSignals(el);
  const score = scoreUsernameInput(el, isVisibleFn, signals);
  if (score === 0) return false;

  // Strong unambiguous username/login identifiers qualify even on two-step pages without password input
  if (score >= 80) {
    return true;
  }

  const scope = getSearchScope(el);
  const scopeInputs = collectInputsDeep(scope, isVisibleFn);

  // Standard username signals qualify whenever login context exists (password box, login URL, or login form/button)
  if (score >= 45) {
    return hasLoginContext(el, isVisibleFn, scopeInputs);
  }

  // Generic unlabeled text box: only qualify if there is a visible password input in scope
  // AND this input is selected as the paired username field for that password input!
  const hasVisiblePass = scopeInputs.some((i) => isPasswordInput(i, isVisibleFn));
  if (hasVisiblePass) {
    const pair = findFormPair(null, isVisibleFn, scope);
    return pair.userInput === el;
  }

  return false;
}

export function findFormPair(
  anchor: HTMLInputElement | null | undefined,
  isVisibleFn: VisibilityFn,
  explicitRoot?: ParentNode
): FormPairResult {
  const root: ParentNode = explicitRoot || (anchor ? getSearchScope(anchor) : document);
  let inputs = collectInputsDeep(root, isVisibleFn);

  // If anchor lives inside a ShadowRoot with only 1 input (e.g., custom <aw-input> web component),
  // expand search to document deep so sibling web component password/username inputs can pair!
  if (
    !explicitRoot &&
    anchor &&
    root !== document &&
    inputs.length <= 1 &&
    !anchor.form
  ) {
    inputs = collectInputsDeep(document, isVisibleFn);
  }

  let passInput: HTMLInputElement | null = null;
  if (anchor && isPasswordInput(anchor, isVisibleFn)) {
    passInput = anchor;
  } else {
    const passCandidates = inputs.filter((i) => isPasswordInput(i, isVisibleFn));
    if (passCandidates.length > 0) {
      // Prefer current-password / non-confirm password if multiple password boxes exist
      passInput =
        passCandidates.find((i) => !isNewPasswordInput(i, isVisibleFn)) || passCandidates[0];
    }
  }

  let userInput: HTMLInputElement | null = null;
  if (
    anchor &&
    !isPasswordInput(anchor, isVisibleFn) &&
    !isTotpInput(anchor, isVisibleFn) &&
    scoreUsernameInput(anchor, isVisibleFn) > 0
  ) {
    userInput = anchor;
  } else if (passInput) {
    const passIdx = inputs.indexOf(passInput);
    const startIdx = Math.max(0, passIdx - 12);
    let bestScore = -1;
    let bestEl: HTMLInputElement | null = null;

    for (let i = passIdx - 1; i >= startIdx; i--) {
      const candidate = inputs[i];
      const baseScore = scoreUsernameInput(candidate, isVisibleFn);
      if (baseScore <= 0) continue;
      // Same form gets strong preference when searching whole document
      const sameFormBonus =
        passInput.form && candidate.form && passInput.form === candidate.form ? 25 : 0;
      const distance = passIdx - i;
      const proximityBonus = Math.max(0, 16 - distance * 2);
      const total = baseScore + sameFormBonus + proximityBonus;
      if (total > bestScore) {
        bestScore = total;
        bestEl = candidate;
      }
    }
    userInput = bestEl;
  } else {
    // Two-step login without password field: pick highest-scoring username candidate (>= 45)
    let bestScore = 44;
    let bestEl: HTMLInputElement | null = null;
    for (const candidate of inputs) {
      const s = scoreUsernameInput(candidate, isVisibleFn);
      if (s > bestScore) {
        bestScore = s;
        bestEl = candidate;
      }
    }
    userInput = bestEl;
  }

  return { userInput, passInput };
}
