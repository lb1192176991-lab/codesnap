// Pure redirector unwrapper shared between the webmail content script and
// the codesnap-otp library.
//
// This file is a CLASSIC script (no import/export syntax) on purpose: it is
// loaded as a content script before src/webmail.js (see manifest.json), where
// it exposes itself on globalThis.CodeSnapUnwrapLink, and lib/index.js imports
// it for its side effect and reads the same global. Keeping it syntax-free for
// both environments means the logic exists exactly once.
(function () {
  'use strict';

  /**
   * Unwrap a known email redirector URL into its real https target.
   *
   * Handles Google /url, Microsoft SafeLinks, Yahoo Mail, and GMX / Mail.com
   * redirectors. Only https targets are ever returned; non-http(s) input and
   * unsafe (non-https) targets return null.
   *
   * @param {string} rawUrl
   * @returns {string | null}
   */
  function unwrapLink(rawUrl) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    const host = parsed.hostname.toLowerCase();
    let candidate = rawUrl;
    if ((host === 'www.google.com' || host === 'google.com') && parsed.pathname === '/url') {
      candidate = parsed.searchParams.get('q') || parsed.searchParams.get('url') || rawUrl;
    } else if (host.endsWith('.safelinks.protection.outlook.com')) {
      candidate = parsed.searchParams.get('url') || rawUrl;
    } else if (host.endsWith('mail.yahoo.com') || host.endsWith('deref-gmx.com') || host.endsWith('deref-mail.com')) {
      candidate =
        parsed.searchParams.get('redirectUrl') ||
        parsed.searchParams.get('url') ||
        parsed.searchParams.get('u') ||
        rawUrl;
    }
    try {
      const resolved = new URL(candidate);
      return resolved.protocol === 'https:' ? resolved.href : null;
    } catch {
      return null;
    }
  }

  globalThis.CodeSnapUnwrapLink = { unwrapLink };
})();
