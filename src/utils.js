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
  // Single char or safe local: letters, digits, and interior . _ -
  if (!/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/.test(local)) return null;

  return local;
}

/**
 * Isolate HTML email content so it cannot load remote resources or run scripts.
 * Returns a full document with a restrictive CSP suitable for a sandboxed srcdoc iframe.
 * Inline text and data: images remain readable; external trackers do not load.
 */
export function isolateEmailHtml(html) {
  const raw = typeof html === 'string' ? html : '';

  let s = raw
    // Drop elements that can load resources or execute code.
    .replace(/<script\b[\s\S]*?<\/script>/gi, '')
    .replace(/<script\b[^>]*>/gi, '')
    .replace(/<\/script>/gi, '')
    .replace(/<iframe\b[\s\S]*?<\/iframe>/gi, '')
    .replace(/<iframe\b[^>]*>/gi, '')
    .replace(/<object\b[\s\S]*?<\/object>/gi, '')
    .replace(/<object\b[^>]*>/gi, '')
    .replace(/<embed\b[^>]*>/gi, '')
    .replace(/<form\b[\s\S]*?<\/form>/gi, '')
    .replace(/<form\b[^>]*>/gi, '')
    .replace(/<link\b[^>]*>/gi, '')
    .replace(/<meta\b[^>]*>/gi, '')
    .replace(/<base\b[^>]*>/gi, '')
    .replace(/<style\b[\s\S]*?<\/style>/gi, '')
    // Prevent breakout from our wrapper.
    .replace(/<\/(?:head|body|html)>/gi, '')
    // Strip event handlers.
    .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    // Neutralize javascript: and other dangerous schemes in href/src/etc.
    .replace(/\s(src|href|background|poster|action|formaction|data)\s*=\s*(?:"javascript:[^"]*"|'javascript:[^']*'|javascript:[^\s>]+)/gi, ' $1="about:blank"')
    // External http(s) and protocol-relative URLs in common resource attributes -> about:blank.
    // data: is preserved so inline images still render.
    .replace(/\s(src|href|background|poster|action|formaction)\s*=\s*(?:"(?:https?:)?\/\/[^"]]*"]"|'(?:https?:)?\/\/[^']*'|(?:https?:)?\/\/[^\s>]+)/gi, ' $1="about:blank"')
    // srcset can contain multiple external URLs.
    .replace(/\ssrcset\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, ' srcset=""')
    // CSS url() pointing at external resources (http, https, protocol-relative).
    .replace(/url\(\s*['"]?(?:https?:)?\/\/[^)'"]+['"]?\s*\)/gi, 'url(about:blank)')
    // @import of external stylesheets.
    .replace(/@import\s+(?:url\()?['"]?(?:https?:)?\/\/[^)'";]+['"]?\)?/gi, '');

  const csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base href="about:blank"></head><body>${s}</body></html>`;
}
