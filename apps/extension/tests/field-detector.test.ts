import { afterEach, describe, expect, it } from 'vitest';
import {
  collectInputsDeep,
  findFormPair,
  isLoginRelevantInput,
  isPasswordInput,
  rememberPasswordInput,
  scoreUsernameInput,
} from '../src/content/field-detector';

const alwaysVisible = () => true;

/**
 * Minimal lightweight DOM shims for testing field-detector in Node Vitest
 * without requiring jsdom/happy-dom.
 */
class MockElement {
  tagName: string;
  id = '';
  name = '';
  className = '';
  private _textContent = '';
  children: MockElement[] = [];
  parentElement: MockElement | null = null;
  shadowRoot: MockShadowRoot | null = null;
  attrs = new Map<string, string>();
  ownerRoot: MockDocument | MockShadowRoot;

  get textContent(): string {
    if (this._textContent) return this._textContent;
    return this.children.map((c) => c.textContent).join(' ');
  }

  set textContent(v: string) {
    this._textContent = v;
  }

  constructor(tagName: string, root: MockDocument | MockShadowRoot) {
    this.tagName = tagName.toUpperCase();
    this.ownerRoot = root;
  }

  appendChild<T extends MockElement>(child: T): T {
    child.parentElement = this;
    this.children.push(child);
    return child;
  }

  setAttribute(k: string, v: string): void {
    const key = k.toLowerCase();
    this.attrs.set(key, v);
    if (key === 'id') this.id = v;
    if (key === 'name') this.name = v;
    if (key === 'class') this.className = v;
  }

  getAttribute(k: string): string | null {
    return this.attrs.get(k.toLowerCase()) ?? null;
  }

  get previousElementSibling(): MockElement | null {
    if (!this.parentElement) return null;
    const idx = this.parentElement.children.indexOf(this);
    return idx > 0 ? this.parentElement.children[idx - 1] : null;
  }

  getRootNode(): MockDocument | MockShadowRoot {
    return this.ownerRoot;
  }

  closest(selector: string): MockElement | null {
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    let cur: MockElement | null = this;
    while (cur) {
      for (const p of parts) {
        if (p.startsWith('[role="') && p.endsWith('"]')) {
          const val = p.slice(7, -2);
          if ((cur.getAttribute('role') || '').toLowerCase() === val) return cur;
        } else if (cur.tagName.toLowerCase() === p) {
          return cur;
        }
      }
      cur = cur.parentElement;
    }
    return null;
  }

  querySelectorAll(selector: string): MockElement[] {
    const out: MockElement[] = [];
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    const walk = (node: MockElement) => {
      for (const child of node.children) {
        const matched = parts.some((p) => {
          if (p === 'input[type="password"]') {
            return child instanceof MockInputElement && child.type === 'password';
          }
          if (p === 'input[type="submit"]') {
            return child instanceof MockInputElement && child.type === 'submit';
          }
          if (p === '[role="button"]' || p === 'a[role="button"]') {
            return (child.getAttribute('role') || '').toLowerCase() === 'button';
          }
          if (p.startsWith('label[for="') && p.endsWith('"]')) {
            const targetId = p.slice(11, -2);
            return child.tagName === 'LABEL' && child.getAttribute('for') === targetId;
          }
          return child.tagName.toLowerCase() === p;
        });
        if (matched) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector: string): MockElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

class MockInputElement extends MockElement {
  type = 'text';
  placeholder = '';
  value = '';
  disabled = false;
  readOnly = false;
  maxLength = -1;
  inputMode = '';
  title = '';
  form: MockElement | null = null;
  labels: MockElement[] | null = null;

  constructor(root: MockDocument | MockShadowRoot) {
    super('input', root);
  }

  override setAttribute(k: string, v: string): void {
    super.setAttribute(k, v);
    const key = k.toLowerCase();
    if (key === 'type') this.type = v;
    if (key === 'placeholder') this.placeholder = v;
    if (key === 'maxlength') this.maxLength = Number(v);
    if (key === 'inputmode') this.inputMode = v;
    if (key === 'title') this.title = v;
  }
}

class MockShadowRoot {
  children: MockElement[] = [];
  host: MockElement;
  constructor(host: MockElement) {
    this.host = host;
  }
  appendChild<T extends MockElement>(child: T): T {
    this.children.push(child);
    return child;
  }
  querySelector(selector: string): MockElement | null {
    for (const c of this.children) {
      if (selector.startsWith('label[for="') && c.tagName === 'LABEL') {
        const targetId = selector.slice(11, -2);
        if (c.getAttribute('for') === targetId) return c;
      }
      const found = c.querySelector(selector);
      if (found) return found;
    }
    return null;
  }
  getElementById(id: string): MockElement | null {
    const walk = (nodes: MockElement[]): MockElement | null => {
      for (const n of nodes) {
        if (n.id === id) return n;
        const hit = walk(n.children);
        if (hit) return hit;
      }
      return null;
    };
    return walk(this.children);
  }
}

class MockDocument {
  body: MockElement;
  documentElement: MockElement;
  children: MockElement[];
  constructor() {
    this.documentElement = new MockElement('html', this);
    this.body = new MockElement('body', this);
    this.documentElement.appendChild(this.body);
    this.children = [this.documentElement];
  }
  querySelector(selector: string): MockElement | null {
    return this.documentElement.querySelector(selector);
  }
  getElementById(id: string): MockElement | null {
    const walk = (n: MockElement): MockElement | null => {
      if (n.id === id) return n;
      for (const c of n.children) {
        const hit = walk(c);
        if (hit) return hit;
      }
      return null;
    };
    return walk(this.documentElement);
  }
}

const origGlobals = {
  HTMLElement: globalThis.HTMLElement,
  HTMLInputElement: globalThis.HTMLInputElement,
  ShadowRoot: globalThis.ShadowRoot,
  Document: globalThis.Document,
  document: globalThis.document,
  window: globalThis.window,
};

function installMockDom(pathname = '/'): MockDocument {
  const doc = new MockDocument();
  (globalThis as Record<string, unknown>).HTMLElement = MockElement;
  (globalThis as Record<string, unknown>).HTMLInputElement = MockInputElement;
  (globalThis as Record<string, unknown>).ShadowRoot = MockShadowRoot;
  (globalThis as Record<string, unknown>).Document = MockDocument;
  (globalThis as Record<string, unknown>).document = doc;
  (globalThis as Record<string, unknown>).window = {
    location: { pathname, hash: '', search: '', href: `https://example.com${pathname}` },
    getComputedStyle: () => ({ webkitTextSecurity: '' }),
  };
  return doc;
}

afterEach(() => {
  (globalThis as Record<string, unknown>).HTMLElement = origGlobals.HTMLElement;
  (globalThis as Record<string, unknown>).HTMLInputElement = origGlobals.HTMLInputElement;
  (globalThis as Record<string, unknown>).ShadowRoot = origGlobals.ShadowRoot;
  (globalThis as Record<string, unknown>).Document = origGlobals.Document;
  (globalThis as Record<string, unknown>).document = origGlobals.document;
  (globalThis as Record<string, unknown>).window = origGlobals.window;
});

describe('Bitwarden-style field-detector heuristics', () => {
  it('detects user Example 1 (placeholder="输入邮箱", no name/id/autocomplete, two-step without password box)', () => {
    const doc = installMockDom('/app');
    const input = new MockInputElement(doc);
    input.setAttribute('maxlength', '50');
    input.setAttribute('placeholder', '输入邮箱');
    input.setAttribute('type', 'text');
    doc.body.appendChild(input);

    expect(scoreUsernameInput(input as unknown as HTMLInputElement, alwaysVisible)).toBeGreaterThanOrEqual(80);
    expect(isLoginRelevantInput(input as unknown as EventTarget, alwaysVisible)).toBe(true);

    const pair = findFormPair(null, alwaysVisible);
    expect(pair.userInput).toBe(input);
    expect(pair.passInput).toBeNull();
  });

  it('detects user Example 2 (Alibaba/Taobao fm-login-id with placeholder="请输入", even without password box)', () => {
    const doc = installMockDom('/mini_login.htm');
    const input = new MockInputElement(doc);
    input.setAttribute('name', 'fm-login-id');
    input.setAttribute('id', 'fm-login-id');
    input.setAttribute('type', 'text');
    input.setAttribute('aria-label', '请输入');
    input.setAttribute('placeholder', '请输入');
    doc.body.appendChild(input);

    expect(scoreUsernameInput(input as unknown as HTMLInputElement, alwaysVisible)).toBeGreaterThanOrEqual(90);
    expect(isLoginRelevantInput(input as unknown as EventTarget, alwaysVisible)).toBe(true);

    const pair = findFormPair(null, alwaysVisible);
    expect(pair.userInput).toBe(input);
  });

  it('extracts external <label for>, aria-labelledby, and sibling label text for generic placeholder="请输入"', () => {
    const doc = installMockDom('/login');

    // Case A: <label for="x_99">账号</label><input id="x_99" placeholder="请输入">
    const label = new MockElement('label', doc);
    label.setAttribute('for', 'x_99');
    label.textContent = '账号';
    const inputA = new MockInputElement(doc);
    inputA.setAttribute('id', 'x_99');
    inputA.setAttribute('placeholder', '请输入');
    doc.body.appendChild(label);
    doc.body.appendChild(inputA);

    expect(scoreUsernameInput(inputA as unknown as HTMLInputElement, alwaysVisible)).toBeGreaterThanOrEqual(55);
    expect(isLoginRelevantInput(inputA as unknown as EventTarget, alwaysVisible)).toBe(true);

    // Case B: <div><span>邮箱</span></div><div><input placeholder="请输入"></div>
    const wrap1 = new MockElement('div', doc);
    const span = new MockElement('span', doc);
    span.textContent = '邮箱';
    wrap1.appendChild(span);
    const wrap2 = new MockElement('div', doc);
    const inputB = new MockInputElement(doc);
    inputB.setAttribute('placeholder', '请输入');
    wrap2.appendChild(inputB);
    doc.body.appendChild(wrap1);
    doc.body.appendChild(wrap2);

    expect(scoreUsernameInput(inputB as unknown as HTMLInputElement, alwaysVisible)).toBeGreaterThanOrEqual(45);
    expect(isLoginRelevantInput(inputB as unknown as EventTarget, alwaysVisible)).toBe(true);
  });

  it('excludes search, newsletter, captcha, and +86 country dial code, and pairs real username over captcha', () => {
    const doc = installMockDom('/');
    const form = new MockElement('form', doc);
    doc.body.appendChild(form);

    const search = new MockInputElement(doc);
    search.setAttribute('placeholder', '搜索文章');
    search.form = form;
    form.appendChild(search);

    const newsletter = new MockInputElement(doc);
    newsletter.setAttribute('name', 'newsletter_email');
    newsletter.setAttribute('placeholder', '订阅每周资讯');
    newsletter.form = form;
    form.appendChild(newsletter);

    const dialCode = new MockInputElement(doc);
    dialCode.setAttribute('name', 'country-code');
    dialCode.setAttribute('maxlength', '4');
    dialCode.value = '+86';
    dialCode.form = form;
    form.appendChild(dialCode);

    const user = new MockInputElement(doc);
    user.setAttribute('name', 'account');
    user.setAttribute('placeholder', '请输入账号');
    user.form = form;
    form.appendChild(user);

    const captcha = new MockInputElement(doc);
    captcha.setAttribute('name', 'img_captcha');
    captcha.setAttribute('placeholder', '图形验证码');
    captcha.form = form;
    form.appendChild(captcha);

    const pass = new MockInputElement(doc);
    pass.setAttribute('type', 'password');
    pass.setAttribute('name', 'password');
    pass.form = form;
    form.appendChild(pass);

    expect(scoreUsernameInput(search as unknown as HTMLInputElement, alwaysVisible)).toBe(0);
    expect(scoreUsernameInput(newsletter as unknown as HTMLInputElement, alwaysVisible)).toBe(0);
    expect(scoreUsernameInput(dialCode as unknown as HTMLInputElement, alwaysVisible)).toBe(0);
    expect(scoreUsernameInput(captcha as unknown as HTMLInputElement, alwaysVisible)).toBe(0);

    // Focusing password box must pair with `user`, skipping `captcha` directly before it!
    const pair = findFormPair(pass as unknown as HTMLInputElement, alwaysVisible);
    expect(pair.passInput).toBe(pass);
    expect(pair.userInput).toBe(user);
  });

  it('traverses open Shadow DOM and pairs sibling Web Component inputs', () => {
    const doc = installMockDom('/signin');

    const userHost = new MockElement('aw-user-field', doc);
    const userShadow = new MockShadowRoot(userHost);
    userHost.shadowRoot = userShadow;
    const userInput = new MockInputElement(userShadow);
    userInput.setAttribute('autocomplete', 'username');
    userShadow.appendChild(userInput);
    doc.body.appendChild(userHost);

    const passHost = new MockElement('aw-pass-field', doc);
    const passShadow = new MockShadowRoot(passHost);
    passHost.shadowRoot = passShadow;
    const passInput = new MockInputElement(passShadow);
    passInput.setAttribute('type', 'password');
    passShadow.appendChild(passInput);
    doc.body.appendChild(passHost);

    const all = collectInputsDeep(doc as unknown as ParentNode, alwaysVisible);
    expect(all).toHaveLength(2);

    const pair = findFormPair(passInput as unknown as HTMLInputElement, alwaysVisible);
    expect(pair.passInput).toBe(passInput);
    expect(pair.userInput).toBe(userInput);
  });

  it('still recognizes password inputs toggled to type="text" via show-password eye button', () => {
    const doc = installMockDom('/login');
    const pass = new MockInputElement(doc);
    pass.setAttribute('type', 'password');
    pass.setAttribute('name', 'secret');
    doc.body.appendChild(pass);

    rememberPasswordInput(pass as unknown as HTMLInputElement);
    // Simulate clicking "show password" eye icon
    pass.type = 'text';
    expect(isPasswordInput(pass as unknown as HTMLInputElement, alwaysVisible)).toBe(true);
  });

  it('renders inline trigger icon without box-shadow and cleans up on SPA navigation / Escape / DOM removal', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const src = fs.readFileSync(
      path.resolve(process.cwd(), 'src/content/autofill.ts'),
      'utf8'
    );
    // Inline trigger icon must have no drop shadow
    const triggerStart = src.indexOf('function showTriggerForInput(');
    const triggerEnd = src.indexOf('function escapeHtml(', triggerStart);
    const triggerBlock = src.slice(triggerStart, triggerEnd);
    expect(triggerBlock).toContain('box-shadow: none');
    expect(triggerBlock).not.toContain('rgba(10,102,255');
    // SPA / route / unmount cleanup hooks must be wired
    expect(src).toContain('window.location.href !== activeUrl');
    expect(src).toContain("window.addEventListener('popstate'");
    expect(src).toContain("window.addEventListener('hashchange'");
    expect(src).toContain("e.key === 'Escape'");
  });
});
