// @ts-check
/**
 * WeldID progressive enhancement. Every page works without this file; it only
 * adds conveniences:
 *
 * - show/hide toggles on password fields;
 * - code fields: digits only, pasted codes cleaned up, submit on the 6th digit;
 * - the live "at least N characters" check under new passwords;
 * - submit buttons disabled (with a spinner) while their form is sent;
 * - timestamps get the visitor's local time as a tooltip;
 * - copy buttons (the authenticator key, recovery codes);
 * - the account pages' sidebar can be folded away, and stays that way;
 * - Save and Cancel float at the bottom of the screen while a form of
 *   `data-save-bar` has unsaved changes;
 * - passkeys (WebAuthn), which can't work without script: a passkey form asks
 *   its `data-options` URL for the options (JSON POST, the CSRF token in
 *   `X-CSRF-Token`, `connect-src 'self'`), runs the browser's ceremony and
 *   submits the answer as an ordinary form field. The server answers that
 *   POST with a page or a redirect; no script navigates.
 *
 * Loaded with the page's CSP nonce. No inline handlers, no inline styles: state
 * lives in attributes and classes the stylesheet knows. Plain modern JS, no
 * build step; `// @ts-check` + JSDoc keep it typed for editors and `tsc`.
 */
(() => {
  'use strict';

  /**
   * @template {Element} T
   * @param {string} selector
   * @param {new (...args: any[]) => T} type
   * @param {ParentNode} [root]
   * @returns {T[]}
   */
  function all(selector, type, root = document) {
    return Array.from(root.querySelectorAll(selector)).filter(
      /** @returns {element is T} */ (element) => element instanceof type,
    );
  }

  /** Password fields: a button that switches between dots and text. */
  function passwordToggles() {
    for (const button of all('button[data-toggle-password]', HTMLButtonElement)) {
      const input = document.getElementById(button.dataset.togglePassword ?? '');
      if (!(input instanceof HTMLInputElement)) continue;
      const show = button.dataset.labelShow ?? '';
      const hide = button.dataset.labelHide ?? '';
      button.hidden = false;
      input.classList.add('has-reveal');
      button.addEventListener('click', () => {
        const reveal = input.type === 'password';
        input.type = reveal ? 'text' : 'password';
        button.setAttribute('aria-pressed', String(reveal));
        button.setAttribute('aria-label', reveal ? hide : show);
        const end = input.value.length;
        input.focus();
        input.setSelectionRange(end, end);
      });
    }
  }

  /** Code fields: keep digits, accept "123 456" pasted, submit when complete. */
  function codeFields() {
    for (const input of all('input[data-code]', HTMLInputElement)) {
      const length = Number(input.dataset.code) || 6;
      const autosubmit = input.hasAttribute('data-autosubmit');
      let sent = false;

      const tidy = () => {
        const digits = input.value.replace(/\D+/g, '').slice(0, length);
        if (digits !== input.value) input.value = digits;
        if (digits.length < length) sent = false;
        if (autosubmit && !sent && digits.length === length && input.form) {
          sent = true;
          input.form.requestSubmit();
        }
      };

      input.addEventListener('input', tidy);
      input.addEventListener('paste', (event) => {
        const text = event.clipboardData?.getData('text') ?? '';
        const digits = text.replace(/\D+/g, '');
        if (!digits) return;
        event.preventDefault();
        input.value = digits.slice(0, length);
        tidy();
      });
    }
  }

  /** "At least N characters": ticks green once the new password is long enough. */
  function passwordRules() {
    for (const input of all('input[data-min-length]', HTMLInputElement)) {
      const rule = document.getElementById(input.dataset.rule ?? '');
      const min = Number(input.dataset.minLength) || 0;
      if (!rule || min <= 0) continue;
      const update = () => rule.classList.toggle('is-met', Array.from(input.value).length >= min);
      input.addEventListener('input', update);
      update();
    }
  }

  /** One submit per form: buttons disabled and the clicked one shows a spinner. */
  function submitGuard() {
    document.addEventListener('submit', (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || event.defaultPrevented) return;
      if (form.dataset.sending === 'true') {
        event.preventDefault();
        return;
      }
      form.dataset.sending = 'true';
      // Revealed passwords go back to dots, so the page never sits in the
      // history with a password on screen.
      for (const input of all('input.has-reveal', HTMLInputElement, form)) input.type = 'password';
      for (const button of all('button[data-toggle-password]', HTMLButtonElement, form)) {
        button.setAttribute('aria-pressed', 'false');
      }
      const submitter = /** @type {SubmitEvent} */ (event).submitter;
      // After this task: disabling the submitter now would drop it from the
      // form data.
      setTimeout(() => {
        for (const button of all('button[type="submit"]', HTMLButtonElement, form)) button.disabled = true;
        const busy = submitter instanceof HTMLButtonElement ? submitter : form.querySelector('button[type="submit"]');
        busy?.setAttribute('aria-busy', 'true');
      }, 0);
    });

    // Back/forward cache: a restored page gets working buttons again.
    window.addEventListener('pageshow', (event) => {
      if (!event.persisted) return;
      for (const form of Array.from(document.forms)) {
        delete form.dataset.sending;
        for (const button of all('button[type="submit"]', HTMLButtonElement, form)) {
          button.disabled = false;
          button.removeAttribute('aria-busy');
        }
      }
    });
  }

  /** `<time data-local-time>`: the exact moment in the visitor's own time zone. */
  function localTimes() {
    const lang = document.documentElement.lang || undefined;
    for (const element of all('time[data-local-time]', HTMLTimeElement)) {
      const moment = new Date(element.dateTime);
      if (Number.isNaN(moment.getTime())) continue;
      element.title = moment.toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' });
    }
  }

  /** `<button data-copy="id">`: copies the element's text, says so briefly. */
  function copyButtons() {
    if (!navigator.clipboard) return;
    for (const button of all('button[data-copy]', HTMLButtonElement)) {
      const source = document.getElementById(button.dataset.copy ?? '');
      const label = button.querySelector('span');
      if (!source || !label) continue;
      const original = label.textContent ?? '';
      button.hidden = false;
      button.addEventListener('click', async () => {
        const items = Array.from(source.querySelectorAll('code'));
        const text = items.length ? items.map((item) => item.textContent ?? '').join('\n') : source.textContent ?? '';
        try {
          await navigator.clipboard.writeText(text.trim() + (items.length ? '\n' : ''));
          label.textContent = button.dataset.copied ?? original;
          setTimeout(() => {
            label.textContent = original;
          }, 2000);
        } catch {
          // Clipboard refused: the text is on screen to select by hand.
        }
      });
    }
  }

  /** The button in the account pages' bar that folds the sidebar away. */
  function sidebarToggle() {
    const box = document.querySelector('[data-sidebar-toggle]');
    const button = box?.querySelector('button');
    if (!(box instanceof HTMLElement) || !(button instanceof HTMLButtonElement)) return;
    const KEY = 'weldid-sidebar';
    const show = (/** @type {boolean} */ open) => {
      document.body.classList.toggle('sidebar-collapsed', !open);
      button.setAttribute('aria-expanded', String(open));
    };
    let stored = null;
    try {
      stored = localStorage.getItem(KEY);
    } catch {
      // Storage refused: the sidebar starts open on every page.
    }
    if (stored === 'closed') show(false);
    box.hidden = false;
    button.addEventListener('click', () => {
      const open = document.body.classList.contains('sidebar-collapsed');
      document.body.classList.add('sidebar-moves');
      show(open);
      try {
        localStorage.setItem(KEY, open ? 'open' : 'closed');
      } catch {
        // As above.
      }
    });
  }

  /** `<form data-save-bar>`: its Save and Cancel show only with changes. */
  function saveBars() {
    for (const form of all('form[data-save-bar]', HTMLFormElement)) {
      const inputs = all('input:not([type="hidden"])', HTMLInputElement, form);
      const cancel = form.querySelector('[data-save-bar-cancel]');
      // Sent back with an error: what the fields hold isn't saved yet, and
      // Cancel loads the page again.
      const refused = form.hasAttribute('data-unsaved');
      const update = () => {
        const changed = refused || inputs.some((input) => input.value !== input.defaultValue);
        form.classList.toggle('is-unsaved', changed);
      };
      form.classList.add('has-save-bar');
      form.addEventListener('input', update);
      if (!refused) {
        cancel?.addEventListener('click', (event) => {
          event.preventDefault();
          form.reset();
          update();
        });
      }
      update();
    }
  }

  /** A dialog opened from a row's menu: focus its field, and close both together. */
  function dialogs() {
    for (const dialog of all('.dialog[popover]', HTMLElement)) {
      dialog.addEventListener('toggle', (event) => {
        if (/** @type {ToggleEvent} */ (event).newState === 'open') {
          const input = dialog.querySelector('input:not([type="hidden"])');
          if (input instanceof HTMLInputElement) input.select();
          return;
        }
        for (const menu of all('.menu[popover]:popover-open', HTMLElement)) menu.hidePopover();
      });
    }
  }

  /** base64url (no padding) to bytes. */
  function fromBase64url(/** @type {string} */ value) {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  /** Bytes to base64url without padding, as the server reads them. */
  function toBase64url(/** @type {ArrayBuffer | null | undefined} */ buffer) {
    if (!buffer) return null;
    let binary = '';
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  const TRANSPORTS = ['usb', 'nfc', 'ble', 'internal', 'hybrid'];

  /** The server refused to start a ceremony (the step isn't allowed now). */
  class OptionsRefused extends Error {
    constructor(/** @type {number} */ status) {
      super('options refused');
      this.status = status;
    }
  }

  /**
   * The options of a ceremony from the form's `data-options` (a JSON POST with
   * the session's CSRF token in a header; nothing else is sent).
   * @param {HTMLFormElement} form
   */
  async function ceremonyOptions(form) {
    const csrf = form.querySelector('input[name="csrf"]');
    const response = await fetch(form.dataset.options ?? '', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf instanceof HTMLInputElement ? csrf.value : '',
      },
      body: '{}',
    });
    if (!response.ok) throw new OptionsRefused(response.status);
    return response.json();
  }

  /**
   * Registration: the server's options in, the new credential out (JSON).
   * @param {any} options
   */
  async function createCredential(options) {
    const publicKey = options.publicKey;
    publicKey.challenge = fromBase64url(publicKey.challenge);
    publicKey.user.id = fromBase64url(publicKey.user.id);
    for (const item of publicKey.excludeCredentials ?? []) item.id = fromBase64url(item.id);
    const credential = await navigator.credentials.create({ publicKey });
    if (!(credential instanceof PublicKeyCredential)) throw new Error('no credential');
    const response = /** @type {AuthenticatorAttestationResponse} */ (credential.response);
    const transports = typeof response.getTransports === 'function' ? response.getTransports() : [];
    const results = credential.getClientExtensionResults();
    return {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: toBase64url(response.attestationObject),
        clientDataJSON: toBase64url(response.clientDataJSON),
        transports: transports.filter((transport) => TRANSPORTS.includes(transport)),
      },
      extensions: results.credProps ? { credProps: results.credProps } : {},
    };
  }

  /**
   * Authentication: the server's options in, the assertion out (JSON).
   * @param {any} options
   * @param {CredentialMediationRequirement | undefined} mediation
   * @param {AbortSignal | undefined} signal
   */
  async function getCredential(options, mediation, signal) {
    const publicKey = options.publicKey;
    publicKey.challenge = fromBase64url(publicKey.challenge);
    for (const item of publicKey.allowCredentials ?? []) item.id = fromBase64url(item.id);
    /** @type {CredentialRequestOptions} */
    const request = { publicKey };
    if (mediation) request.mediation = mediation;
    if (signal) request.signal = signal;
    const credential = await navigator.credentials.get(request);
    if (!(credential instanceof PublicKeyCredential)) throw new Error('no credential');
    const response = /** @type {AuthenticatorAssertionResponse} */ (credential.response);
    return {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: toBase64url(response.authenticatorData),
        clientDataJSON: toBase64url(response.clientDataJSON),
        signature: toBase64url(response.signature),
        userHandle: toBase64url(response.userHandle),
      },
      extensions: {},
    };
  }

  /** A guess at a name for a new passkey: the device it was made on. */
  function deviceName() {
    const agent = navigator.userAgent;
    const os = /iPhone|iPad/.test(agent)
      ? 'iPhone'
      : /Android/.test(agent)
        ? 'Android'
        : /Mac OS X/.test(agent)
          ? 'Mac'
          : /Windows/.test(agent)
            ? 'Windows'
            : /Linux|CrOS/.test(agent)
              ? 'Linux'
              : '';
    const browser = /Edg\//.test(agent)
      ? 'Edge'
      : /Firefox\//.test(agent)
        ? 'Firefox'
        : /Chrome\//.test(agent)
          ? 'Chrome'
          : /Safari\//.test(agent)
            ? 'Safari'
            : '';
    return [browser, os].filter(Boolean).join(' · ');
  }

  /**
   * Fills the form's `credential` with the browser's answer and submits it,
   * so the server answers with a page or a redirect like every other step.
   * @param {HTMLFormElement} form
   * @param {unknown} answer
   */
  function submitAnswer(form, answer) {
    const field = form.querySelector('input[name="credential"]');
    if (!(field instanceof HTMLInputElement)) return;
    field.value = JSON.stringify(answer);
    const name = form.querySelector('input[name="name"]');
    if (name instanceof HTMLInputElement && !name.value) name.value = deviceName();
    form.dataset.ready = 'true';
    form.requestSubmit();
  }

  /**
   * Passkey forms (`data-passkey="create|get"`): shown when the browser has
   * WebAuthn; a submit runs the ceremony first. With `data-conditional`, the
   * page's `username webauthn` field also offers passkeys in its autofill.
   */
  function passkeys() {
    if (typeof PublicKeyCredential === 'undefined' || !navigator.credentials) return;
    /** @type {AbortController | null} */
    let conditional = null;

    for (const box of all('[data-passkey-box]', HTMLElement)) {
      const form = box.querySelector('form[data-passkey]');
      if (!(form instanceof HTMLFormElement)) continue;
      form.hidden = false;
      for (const note of all('[data-passkey-unsupported]', HTMLElement, box)) note.hidden = true;
      const error = form.querySelector('[data-passkey-error]');

      form.addEventListener('submit', async (event) => {
        if (form.dataset.ready === 'true') return;
        event.preventDefault();
        if (form.dataset.busy === 'true') return;
        form.dataset.busy = 'true';
        if (error instanceof HTMLElement) error.hidden = true;
        const buttons = all('button[type="submit"]', HTMLButtonElement, form);
        for (const button of buttons) {
          button.disabled = true;
          button.setAttribute('aria-busy', 'true');
        }
        conditional?.abort();
        try {
          const options = await ceremonyOptions(form);
          const answer =
            form.dataset.passkey === 'create'
              ? await createCredential(options)
              : await getCredential(options, undefined, undefined);
          submitAnswer(form, answer);
        } catch (problem) {
          if (problem instanceof OptionsRefused && problem.status === 403) {
            // Not allowed now (signed out, or the last sign-in is too old):
            // post the form as it is and let the server say where to go.
            form.dataset.ready = 'true';
            form.requestSubmit();
            return;
          }
          if (error instanceof HTMLElement) error.hidden = false;
          for (const button of buttons) {
            button.disabled = false;
            button.removeAttribute('aria-busy');
          }
        } finally {
          delete form.dataset.busy;
        }
      });
    }

    // Autofill: passkeys offered in the email field's suggestions.
    const form = document.querySelector('form[data-passkey][data-conditional]');
    const field = document.querySelector('input[autocomplete~="webauthn"]');
    if (!(form instanceof HTMLFormElement) || !field) return;
    const available = PublicKeyCredential.isConditionalMediationAvailable?.();
    if (!available) return;
    available
      .then(async (yes) => {
        if (!yes) return;
        conditional = new AbortController();
        const options = await ceremonyOptions(form);
        const answer = await getCredential(options, 'conditional', conditional.signal);
        submitAnswer(form, answer);
      })
      .catch(() => {
        // Dismissed, aborted for the button, or not offered: nothing to do.
      });
  }

  passwordToggles();
  codeFields();
  passwordRules();
  submitGuard();
  localTimes();
  copyButtons();
  sidebarToggle();
  saveBars();
  dialogs();
  passkeys();
})();
