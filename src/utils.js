import DOMPurify from 'purify-edge';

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

const FORBIDDEN_TAGS = [
  'script', 'iframe', 'object', 'embed', 'form', 'style', 'link',
  'meta', 'base', 'svg', 'math', 'audio', 'video', 'source', 'track',
  'applet', 'frame', 'frameset', 'noscript', 'template'
];

function isSafeDataImage(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim().toLowerCase();
  // Only allow data:image/ raster types. Block SVG data URIs (scriptable).
  if (!v.startsWith('data:image/')) return false;
  if (v.startsWith('data:image/svg')) return false;
  if (v.includes('<') || v.includes('script') || v.includes('javascript')) return false;
  return true;
}

// Configure once. Hooks run after DOMPurify has parsed and cleaned the tree.
DOMPurify.addHook('afterSanitizeAttributes', (node) => {
  if (!node || typeof node.getAttribute !== 'function') return;

  if (node.hasAttribute('src')) {
    const src = node.getAttribute('src') || '';
    if (!isSafeDataImage(src)) node.removeAttribute('src');
  }
  if (node.hasAttribute('srcset')) node.removeAttribute('srcset');
  if (node.hasAttribute('poster')) node.removeAttribute('poster');
  if (node.hasAttribute('background')) node.removeAttribute('background');

  if (node.hasAttribute('style')) {
    let style = node.getAttribute('style') || '';
    style = style.replace(/url\s*\([^)]*\)/gi, 'none');
    style = style.replace(/@import[^;]*/gi, '');
    style = style.replace(/expression\s*\([^)]*\)/gi, '');
    node.setAttribute('style', style);
  }

  // Keep link text readable but do not allow the href to load or navigate.
  const tag = (node.tagName || '').toLowerCase();
  if (tag === 'a') {
    node.removeAttribute('href');
    node.removeAttribute('target');
    node.removeAttribute('rel');
  }
});

/**
 * Isolate HTML email content using DOMPurify (via purify-edge, parse5-based).
 * Removes scripts, event handlers, forms, frames, and external resources.
 * Safe formatting and data: raster images are preserved. Links keep their text
 * but do not load. Result is wrapped with a restrictive CSP for the sandboxed iframe.
 */
export function isolateEmailHtml(html) {
  const raw = typeof html === 'string' ? html : '';
  const clean = DOMPurify.sanitize(raw, {
    FORBID_TAGS: FORBIDDEN_TAGS,
    FORBID_ATTR: ['srcset', 'poster', 'formaction'],
    ALLOW_DATA_ATTR: false,
    ADD_ATTR: [],
  });

  const csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><base href="about:blank"></head><body>${clean}</body></html>`;
}
