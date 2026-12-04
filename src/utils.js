/**
 * Pure helpers used by the Worker and by tests.
 */

export const MAX_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_MS = 15 * 60 * 1000;

/**
 * Decide what to do with a login_attempts row.
 * When a lock has expired, returns reset_and_allow so the caller clears the counter.
 */
export function evaluateLockout(row, now = Date.now(), maxAttempts = MAX_LOGIN_ATTEMPTS, lockoutMs = LOCKOUT_MS) {
  if (!row) return { action: 'allow', attempts: 0 };
  const attempts = Number(row.attempts) || 0;
  const lockedUntil = Number(row.locked_until) || 0;

  if (lockedUntil > now) {
    return {
      action: 'deny',
      retryAfter: Math.ceil((lockedUntil - now) / 1000)
    };
  }

  // Lock has expired (or was never set) while attempts are at the limit:
  // reset so the user gets a fresh set of attempts.
  if (lockedUntil > 0 && lockedUntil <= now && attempts >= maxAttempts) {
    return { action: 'reset_and_allow', attempts: 0 };
  }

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
 * Rejects multi-address strings, angle-bracket display forms that are malformed,
 * wrong domains, and local parts that could collide or be ambiguous.
 */
export function parseRecipient(rawTo, domain) {
  if (typeof rawTo !== 'string' || typeof domain !== 'string' || !domain) return null;

  let to = rawTo.trim().toLowerCase();
  if (!to) return null;

  // Accept a single angle-bracket form: <user@domain>
  if (to.startsWith('<') && to.endsWith('>') && to.indexOf('<') === 0 && to.lastIndexOf('>') === to.length - 1) {
    to = to.slice(1, -1).trim();
  }

  // Reject multi-value, whitespace, or leftover brackets
  if (/[\s,;<>]/.test(to)) return null;

  const at = to.indexOf('@');
  if (at <= 0 || at !== to.lastIndexOf('@')) return null;

  const local = to.slice(0, at);
  const dom = to.slice(at + 1);
  if (dom !== domain.toLowerCase()) return null;
  if (local.length < 1 || local.length > 64) return null;
  if (local.includes('..') || local.startsWith('.') || local.endsWith('.') || local.startsWith('-') || local.endsWith('-')) return null;
  if (!/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/.test(local) && !/^[a-z0-9]$/.test(local)) return null;
  if (local.length === 1 && !/^[a-z0-9]$/.test(local)) return null;

  return local;
}

/**
 * Isolate HTML email content so it cannot load remote resources or run scripts.
 * Returns a full document with a restrictive CSP suitable for srcdoc.
 */
export function isolateEmailHtml(html) {
  const raw = typeof html === 'string' ? html : '';
  let s = raw
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<script\b[^>]*>/gi, '')
    .replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/\s(src|href|background|poster|srcset|action|formaction)\s*=\s*(?:"https?:[^"]*"|'https?:[^']*'|https?:[^\s>]+)/gi, ' $1="about:blank"')
    .replace(/url\(\s*['"]?https?:[^)'"]+['"]?\s*\)/gi, 'url(about:blank)');

  const csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:;";
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base href="about:blank"></head><body>${s}</body></html>`;
}
