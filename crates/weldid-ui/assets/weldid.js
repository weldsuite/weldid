// @ts-check
/**
 * WeldID progressive enhancement. Every page works without this file; it only
 * adds conveniences:
 *
 * - show/hide toggles on password fields;
 * - code fields: digits only, pasted codes cleaned up, submit on the 6th digit;
 * - the live "at least N characters" check under new passwords;
 * - submit buttons disabled (with a spinner) while their form is sent;
 * - timestamps get the visitor's local time as a tooltip.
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

  // Passkeys (WebAuthn) will hook in here: `autocomplete="username webauthn"`
  // on the email field plus a conditional `navigator.credentials.get()`.

  passwordToggles();
  codeFields();
  passwordRules();
  submitGuard();
  localTimes();
})();
