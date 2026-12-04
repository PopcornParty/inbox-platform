/**
 * Pure helpers used by the Worker and by tests.
 */

export const MAX_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_MS = 15 * 60 * 1000;

/**
 * Decide what to do with a login_attempts row.
 * When a lock has expired, always reset the attempt count so the user
 * gets a fresh set of attempts instead of being immediately re-locked.
 */
export function evaluateLockout(row, now = Date.now(), maxAttempts = MAX_LOGIN_ATTEMPTS, lockoutMs = LOCKOUT_MS) {
  if (!row) return { action: 'allow', attempts: 0 };
  const attempts = Number(row.attempts) || 0;
  const lockedUntil = Number(row.locked_until) || 0;

  // Active lock: still denied.
  if (lockedUntil > now) {
    return {
      action: 'deny',
      retryAfter: Math.ceil((lockedUntil - now) / 1000)
    };
  }

  // Lock timestamp is in the past (expired). Reset the counter regardless
  // of the stored attempt count so the next failures start from zero.
  if (lockedUntil > 0 && lockedUntil <= now) {
    return { action: 'reset_and_allow', attempts: 0 };
  }

  // No lock timestamp, but attempts already at the limit: start a lock.
  if (attempts >= maxAttempts) {
    return {
      action: 'lock',
      lockedUntil: now + lockoutMs,
      retryAfter: Math.ceil(lockoutMs / 1000)
    };
  }

  return { action: 'allow', attempts };
}

/**
 * Validate a single recipient address and return the local part, or null if invalid.
 * Rejects multi-address strings, display-name forms, wrong domains, and malformed locals.
 */
export function parseRecipient(rawTo, domain) {
  if (typeof rawTo !== 'string' || typeof domain !== 'string' || !domain) return null;

  let to = rawTo.trim().toLowerCase();
  if (!to) return null;

  // Accept only a single bare address or a single angle-bracket address.
  if (to.startsWith('<') && to.endsWith('>') && to.indexOf('<') === 0 && to.lastIndexOf('>') === to.length - 1) {
    to = to.slice(1, -1).trim();
  }

  // Reject multi-value, whitespace, leftover brackets, or quoted strings.
  if (/[\s,;<>"]/.test(to)) return null;

  const at = to.indexOf('@');
  if (at <= 0 || at !== to.lastIndexOf('@')) return null;

  const local = to.slice(0, at);
  const dom = to.slice(at + 1);

  // Domain must match exactly (no subdomains, no trailing dots, no ports).
  if (dom !== domain.toLowerCase()) return null;
  if (dom.includes('/') || dom.includes(':') || dom.includes('\\')) return null;

  if (local.length < 1 || local.length > 64) return null;
  if (local.includes('..') || local.startsWith('.') || local.endsWith('.') || local.startsWith('-') || local.endsWith('-')) return null;
  if (!/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/.test(local)) return null;

  return local;
}

function stripTags(html, tag) {
  const open = new RegExp('<' + tag + '\\b[\\s\\S]*?<\\/' + tag + '>', 'gi');
  const openOnly = new RegExp('<' + tag + '\\b[^>]*>', 'gi');
  return html.replace(open, '').replace(openOnly, '');
}

function isExternalUrl(value) {
  if (!value) return false;
  const v = value.trim().toLowerCase();
  return v.startsWith('http:') || v.startsWith('https:') || v.startsWith('//') || v.startsWith('javascript:');
}

/**
 * Isolate HTML email content so it cannot load remote resources or run scripts.
 * Returns a full document with a restrictive CSP suitable for a sandboxed srcdoc iframe.
 * Inline text and data: images remain readable; external trackers do not load.
 */
export function isolateEmailHtml(html) {
  let s = typeof html === 'string' ? html : '';

  // Drop elements that can load resources or execute code.
  for (const tag of ['script', 'iframe', 'object', 'embed', 'form', 'link', 'meta', 'base', 'style']) {
    s = stripTags(s, tag);
  }
  s = s.replace(/<\/script>/gi, '');

  // Prevent breakout from our wrapper.
  s = s.replace(/<\/(?:head|body|html)>/gi, '');

  // Strip event handlers.
  s = s.replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');

  // Neutralize external and dangerous URLs in common attributes. Preserve data: images.
  s = s.replace(/\s(src|href|background|poster|action|formaction)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/gi, (m, attr, _q, dquoted, squoted, bare) => {
    const value = dquoted ?? squoted ?? bare ?? '';
    if (isExternalUrl(value)) return ' ' + attr + '="about:blank"';
    return m;
  });

  // srcset can contain multiple external URLs; drop it entirely.
  s = s.replace(/\ssrcset\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, ' srcset=""');

  // CSS url() and @import pointing at external resources.
  s = s.replace(/url\(\s*['"]?(?:https?:)?\/\/[^)'"]+['"]?\s*\)/gi, 'url(about:blank)');
  s = s.replace(/@import\s+(?:url\()?['"]?(?:https?:)?\/\/[^)'";]+['"]?\)?/gi, '');

  const csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base href="about:blank"></head><body>${s}</body></html>`;
}
