import { evaluateLockout, isolateEmailHtml, MAX_LOGIN_ATTEMPTS, LOCKOUT_MS } from './utils.js';

const COOKIE_NAME = 'inbox_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const MAILTM_API = 'https://api.mail.tm';

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders }
  });
}

function getClientIp(request) {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() || 'unknown';
}

async function isAuthenticated(request, env) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.split('; ').find(c => c.startsWith(COOKIE_NAME + '='));
  if (!match) return false;
  const token = match.split('=')[1];
  if (!token || token.length < 32) return false;
  const session = await env.DB.prepare('SELECT expires_at FROM sessions WHERE token = ?').bind(token).first();
  if (!session || session.expires_at < Date.now()) {
    if (session) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
    return false;
  }
  return true;
}

async function checkRateLimit(env, ip) {
  const row = await env.DB.prepare('SELECT attempts, locked_until FROM login_attempts WHERE ip = ?').bind(ip).first();
  const decision = evaluateLockout(row, Date.now(), MAX_LOGIN_ATTEMPTS, LOCKOUT_MS);

  if (decision.action === 'reset_and_allow') {
    await env.DB.prepare('UPDATE login_attempts SET attempts = 0, locked_until = 0 WHERE ip = ?').bind(ip).run();
    return { allowed: true, attempts: 0 };
  }
  if (decision.action === 'deny') {
    return { allowed: false, retryAfter: decision.retryAfter };
  }
  if (decision.action === 'lock') {
    await env.DB.prepare('UPDATE login_attempts SET locked_until = ? WHERE ip = ?').bind(decision.lockedUntil, ip).run();
    return { allowed: false, retryAfter: decision.retryAfter };
  }
  return { allowed: true, attempts: decision.attempts };
}

async function recordFailedAttempt(env, ip) {
  const row = await env.DB.prepare('SELECT attempts FROM login_attempts WHERE ip = ?').bind(ip).first();
  const attempts = (row?.attempts || 0) + 1;
  if (attempts >= MAX_LOGIN_ATTEMPTS) {
    const lockedUntil = Date.now() + LOCKOUT_MS;
    await env.DB.prepare(
      'INSERT INTO login_attempts (ip, attempts, locked_until) VALUES (?, ?, ?) ON CONFLICT(ip) DO UPDATE SET attempts = ?, locked_until = ?'
    ).bind(ip, attempts, lockedUntil, attempts, lockedUntil).run();
  } else {
    await env.DB.prepare(
      'INSERT INTO login_attempts (ip, attempts, locked_until) VALUES (?, ?, 0) ON CONFLICT(ip) DO UPDATE SET attempts = ?, locked_until = 0'
    ).bind(ip, attempts, attempts).run();
  }
}

async function clearFailedAttempts(env, ip) {
  await env.DB.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
}

async function getMailtmDomain() {
  let res;
  try {
    res = await fetch(`${MAILTM_API}/domains`, {
      headers: {
        Accept: 'application/ld+json, application/json',
        'User-Agent': 'PopcornInbox/1.0 (mail.tm API client)',
        Referer: 'https://mail.tm/',
        Origin: 'https://mail.tm'
      }
    });
  } catch (err) {
    throw new Error(`Email provider could not be reached: ${String(err?.message || err).slice(0, 180)}`);
  }
  if (!res.ok) {
    const detail = (await res.text().catch(() => '')).slice(0, 240);
    throw new Error(`Email provider returned HTTP ${res.status}${detail ? `: ${detail}` : ''}`);
  }
  let data;
  try {
    data = await res.json();
  } catch {
    throw new Error('Email provider returned an unreadable domain list');
  }
  const domain = data['hydra:member']?.find(item => item?.isActive !== false)?.domain;
  if (!domain) throw new Error('Email provider currently has no active domains');
  return domain;
}

async function createMailtmAccount(local, domain) {
  const address = `${local}@${domain}`;
  const password = crypto.randomUUID() + crypto.randomUUID();
  const createRes = await fetch(`${MAILTM_API}/accounts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, password })
  });
  if (!createRes.ok) {
    const err = await createRes.text();
    throw new Error(`Create account failed: ${createRes.status} ${err}`);
  }
  const account = await createRes.json();

  const tokenRes = await fetch(`${MAILTM_API}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, password })
  });
  if (!tokenRes.ok) throw new Error('Failed to get token');
  const tokenData = await tokenRes.json();

  return { address, password, token: tokenData.token, id: account.id };
}

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function refreshMailtmToken(addressRow) {
  const tokenRes = await fetch(`${MAILTM_API}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address: addressRow.full_address, password: addressRow.password })
  });
  if (!tokenRes.ok) throw new Error(`Token refresh failed: ${tokenRes.status}`);
  const tokenData = await tokenRes.json();
  return tokenData.token;
}

async function syncMessages(env, addressRow, options = {}) {
  if (!addressRow.token && !addressRow.password) return { success: false, reason: 'no credentials' };
  let token = addressRow.token;
  let retries = 0;
  const maxRetries = 3;

  while (retries < maxRetries) {
    try {
      const res = await fetch(`${MAILTM_API}/messages`, {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.status === 401 && addressRow.password) {
        // Token expired, refresh once
        token = await refreshMailtmToken(addressRow);
        await env.DB.prepare('UPDATE addresses SET token = ? WHERE id = ?').bind(token, addressRow.id).run();
        addressRow.token = token;
        retries++;
        continue;
      }

      if (res.status === 429) {
        const retryAfter = parseInt(res.headers.get('Retry-After') || '2', 10);
        await sleep(Math.min(retryAfter * 1000, 5000));
        retries++;
        continue;
      }

      if (!res.ok) {
        console.error(`Sync list failed for ${addressRow.full_address}: ${res.status}`);
        retries++;
        await sleep(1000 * retries);
        continue;
      }

      const data = await res.json();
      const msgs = data['hydra:member'] || [];
      let newCount = 0;

      for (const m of msgs) {
        const exists = await env.DB.prepare('SELECT id FROM messages WHERE external_id = ?').bind(m.id).first();
        if (exists) continue;

        // Fetch full message with small delay
        await sleep(120);
        const fullRes = await fetch(`${MAILTM_API}/messages/${m.id}`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        if (!fullRes.ok) {
          if (fullRes.status === 429) await sleep(2000);
          continue;
        }
        const full = await fullRes.json();
        const fromAddr = (full.from?.address || m.from?.address || '').slice(0, 320);
        const fromName = (full.from?.name || m.from?.name || '').slice(0, 200);
        const subject = (full.subject || m.subject || '(no subject)').slice(0, 500);
        const text = (full.text || full.intro || '').slice(0, 100000);
        const html = (full.html || '').slice(0, 200000);
        const received = new Date(full.createdAt || m.createdAt || Date.now()).getTime();

        await env.DB.prepare(
          `INSERT INTO messages (address_id, external_id, from_addr, from_name, subject, text_body, html_body, received_at, is_read)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`
        ).bind(addressRow.id, m.id, fromAddr, fromName, subject, text, html, received).run();
        newCount++;
      }

      // Mark successful sync only after messages are stored
      const now = Date.now();
      await env.DB.prepare('UPDATE addresses SET last_synced_at = ? WHERE id = ?').bind(now, addressRow.id).run();
      return { success: true, newCount, syncedAt: now };
    } catch (err) {
      console.error('Sync error for', addressRow.full_address, err);
      retries++;
      await sleep(1500 * retries);
    }
  }
  return { success: false, reason: 'max retries' };
}

async function syncAllAddresses(env) {
  const { results: addresses } = await env.DB.prepare(
    'SELECT id, full_address, password, token, last_synced_at FROM addresses WHERE token IS NOT NULL OR password IS NOT NULL ORDER BY last_synced_at ASC NULLS FIRST LIMIT 50'
  ).all();

  let successCount = 0;
  let failCount = 0;

  for (const addr of addresses) {
    try {
      const result = await syncMessages(env, addr);
      if (result.success) successCount++;
      else failCount++;
      // Respect rate limits: delay between addresses
      await sleep(200);
    } catch (e) {
      console.error('Address sync failed:', addr.full_address, e);
      failCount++;
    }
  }

  console.log(`Background sync complete: ${successCount} ok, ${failCount} failed`);
  return { successCount, failCount, total: addresses.length };
}

export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(syncAllAddresses(env));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      if (path === '/api/config' && request.method === 'GET') {
        // No longer needs domain config; frontend uses full addresses
        return json({ provider: 'mail.tm' });
      }

      if (path === '/api/login' && request.method === 'POST') {
        const ip = getClientIp(request);
        const limit = await checkRateLimit(env, ip);
        if (!limit.allowed) {
          return json({ error: 'Too many attempts. Try again later.', retryAfter: limit.retryAfter }, 429);
        }

        const body = await request.json().catch(() => ({}));
        const password = typeof body.password === 'string' ? body.password : '';
        if (!password || password.length > 200) {
          return json({ error: 'Invalid request' }, 400);
        }

        if (password === env.PASSWORD) {
          await clearFailedAttempts(env, ip);
          const token = crypto.randomUUID() + crypto.randomUUID().replace(/-/g, '');
          const expiresAt = Date.now() + SESSION_MS;
          await env.DB.prepare('INSERT INTO sessions (token, expires_at) VALUES (?, ?)').bind(token, expiresAt).run();
          const expires = new Date(expiresAt).toUTCString();
          return json({ success: true }, 200, {
            'Set-Cookie': `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Expires=${expires}`
          });
        }

        await recordFailedAttempt(env, ip);
        return json({ error: 'Invalid password' }, 401);
      }

      if (path === '/api/logout' && request.method === 'POST') {
        const cookie = request.headers.get('Cookie') || '';
        const match = cookie.split('; ').find(c => c.startsWith(COOKIE_NAME + '='));
        if (match) {
          const token = match.split('=')[1];
          await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
        }
        return json({ success: true }, 200, {
          'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`
        });
      }

      if (!(await isAuthenticated(request, env))) {
        return json({ error: 'Unauthorized' }, 401);
      }

      if (Math.random() < 0.05) {
        ctx.waitUntil(env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(Date.now()).run());
      }

      if (path === '/api/addresses' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT id, local, full_address, created_at, last_synced_at FROM addresses ORDER BY created_at DESC'
        ).all();
        return json(results);
      }

      if (path === '/api/addresses' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        let local = '';
        if (body.random === true) {
          local = 'inbox' + crypto.randomUUID().slice(0, 10);
        } else if (typeof body.local === 'string') {
          local = body.local.toLowerCase().trim().replace(/[^a-z0-9._-]/g, '');
        }
        if (!local || local.length < 1 || local.length > 64) {
          return json({ error: 'Invalid username' }, 400);
        }

        try {
          const domain = await getMailtmDomain();
          const created = await createMailtmAccount(local, domain);
          const result = await env.DB.prepare(
            'INSERT INTO addresses (local, full_address, password, token, account_external_id, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id, local, full_address, created_at'
          ).bind(local, created.address, created.password, created.token, created.id, Date.now()).first();
          return json(result);
        } catch (e) {
          console.error(e);
          return json({ error: e.message || 'Failed to create address' }, 500);
        }
      }

      if (path.startsWith('/api/addresses/') && request.method === 'DELETE') {
        const id = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid ID' }, 400);
        // Optionally delete on mail.tm too
        const addr = await env.DB.prepare('SELECT token, account_external_id FROM addresses WHERE id = ?').bind(id).first();
        if (addr?.token && addr.account_external_id) {
          try {
            await fetch(`${MAILTM_API}/accounts/${addr.account_external_id}`, {
              method: 'DELETE',
              headers: { Authorization: `Bearer ${addr.token}` }
            });
          } catch {}
        }
        await env.DB.prepare('DELETE FROM messages WHERE address_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM addresses WHERE id = ?').bind(id).run();
        return json({ success: true });
      }

      if (path.startsWith('/api/messages/') && request.method === 'GET') {
        const addressId = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(addressId) || addressId <= 0) return json({ error: 'Invalid ID' }, 400);
        const addr = await env.DB.prepare('SELECT * FROM addresses WHERE id = ?').bind(addressId).first();
        if (!addr) return json({ error: 'Not found' }, 404);
        // Sync new messages from provider
        await syncMessages(env, addr);
        const search = (url.searchParams.get('q') || '').slice(0, 200);
        let query = 'SELECT id, from_addr, from_name, subject, received_at, is_read FROM messages WHERE address_id = ?';
        const binds = [addressId];
        if (search) {
          query += ' AND (subject LIKE ? OR from_addr LIKE ? OR text_body LIKE ?)';
          const like = `%${search}%`;
          binds.push(like, like, like);
        }
        query += ' ORDER BY received_at DESC LIMIT 100';
        const { results } = await env.DB.prepare(query).bind(...binds).all();
        // Include latest sync time so frontend can show it
        const addrFresh = await env.DB.prepare('SELECT last_synced_at FROM addresses WHERE id = ?').bind(addressId).first();
        return json({ messages: results, last_synced_at: addrFresh?.last_synced_at || null });
      }

      if (path.startsWith('/api/message/') && request.method === 'GET' && !path.endsWith('/read')) {
        const id = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid ID' }, 400);
        const msg = await env.DB.prepare('SELECT * FROM messages WHERE id = ?').bind(id).first();
        if (!msg) return json({ error: 'Not found' }, 404);
        await env.DB.prepare('UPDATE messages SET is_read = 1 WHERE id = ?').bind(id).run();
        if (msg.html_body) {
          msg.html_body = isolateEmailHtml(msg.html_body);
        }
        return json(msg);
      }

      if (path.startsWith('/api/message/') && request.method === 'DELETE') {
        const id = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid ID' }, 400);
        await env.DB.prepare('DELETE FROM messages WHERE id = ?').bind(id).run();
        return json({ success: true });
      }

      if (path.startsWith('/api/message/') && path.endsWith('/read') && request.method === 'POST') {
        const parts = path.split('/');
        const id = parseInt(parts[3], 10);
        if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid ID' }, 400);
        const body = await request.json().catch(() => ({}));
        const isRead = body.is_read === true || body.is_read === 1 ? 1 : 0;
        await env.DB.prepare('UPDATE messages SET is_read = ? WHERE id = ?').bind(isRead, id).run();
        return json({ success: true, is_read: isRead });
      }

      return json({ error: 'Not found' }, 404);
    } catch (err) {
      console.error('API error:', err);
      return json({ error: 'Internal error' }, 500);
    }
  }
};
