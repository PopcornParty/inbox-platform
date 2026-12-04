import { evaluateLockout, isolateEmailHtml, MAX_LOGIN_ATTEMPTS, LOCKOUT_MS } from './utils.js';

const COOKIE_NAME = 'inbox_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const GRABMAIL_API = 'https://grabmail.io/api/v1';
const CATCHMAIL_API = 'https://api.catchmail.io/api/v1';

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

async function createCatchmailAddress(local) {
  // Catchmail creates public-domain inboxes on first use; no mailbox setup call is needed.
  const address = `${local}@catchmail.io`;
  return { address, providerAddress: address };
}

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function fetchCatchmail(env, url) {
  // Catchmail documents a maximum of one anonymous request per second per IP.
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS provider_rate_limits (provider TEXT PRIMARY KEY, next_allowed_at INTEGER NOT NULL)'
  ).run();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT OR IGNORE INTO provider_rate_limits (provider, next_allowed_at) VALUES ('catchmail', 0)"
  ).run();
  const reservation = await env.DB.prepare(
    "UPDATE provider_rate_limits SET next_allowed_at = ? WHERE provider = 'catchmail' AND next_allowed_at <= ? RETURNING next_allowed_at"
  ).bind(now + 1100, now).first();
  if (!reservation) {
    throw new Error('Catchmail rate limit: wait at least one second before refreshing again.');
  }
  return fetch(url, { headers: { Accept: 'application/json' } });
}

async function syncMessages(env, addressRow) {
  const isCatchmail = addressRow.token === 'catchmail';
  const providerAddress = isCatchmail ? addressRow.password : addressRow.password;
  if (!providerAddress || !providerAddress.includes('@')) {
    return { success: false, reason: 'missing provider address' };
  }

  try {
    const attemptAt = Date.now();
    const mailboxUrl = new URL(isCatchmail ? `${CATCHMAIL_API}/mailbox` : `${GRABMAIL_API}/mailbox`);
    mailboxUrl.searchParams.set('address', providerAddress);
    const res = isCatchmail
      ? await fetchCatchmail(env, mailboxUrl.toString())
      : await fetch(mailboxUrl.toString(), { headers: { Accept: 'application/json' } });
    await env.DB.prepare('UPDATE addresses SET last_synced_at = ? WHERE id = ?').bind(attemptAt, addressRow.id).run();
    if (!res.ok) {
      console.error(`${isCatchmail ? 'Catchmail' : 'GrabMail'} list failed for address ${addressRow.id}: ${res.status}`);
      return { success: false, reason: `provider HTTP ${res.status}` };
    }

    const data = await res.json();
    const msgs = Array.isArray(data.messages) ? data.messages : [];
    let newCount = 0;

    for (const m of msgs) {
      if (!m?.id) continue;
      const exists = await env.DB.prepare('SELECT id FROM messages WHERE external_id = ? AND address_id = ?')
        .bind(String(m.id), addressRow.id).first();
      if (exists) continue;

      if (isCatchmail) await sleep(1100);
      const messageUrl = new URL(
        `${isCatchmail ? CATCHMAIL_API : GRABMAIL_API}/message/${encodeURIComponent(m.id)}`
      );
      messageUrl.searchParams.set('mailbox', providerAddress);
      const fullRes = isCatchmail
        ? await fetchCatchmail(env, messageUrl.toString())
        : await fetch(messageUrl.toString(), { headers: { Accept: 'application/json' } });
      if (!fullRes.ok) {
        console.error(`${isCatchmail ? 'Catchmail' : 'GrabMail'} message fetch failed: ${fullRes.status}`);
        continue;
      }
      const full = await fullRes.json();
      const fromValue = full.from || m.from || '';
      const fromAddr = (typeof fromValue === 'string' ? fromValue : (fromValue.address || '')).slice(0, 320);
      const fromName = (typeof fromValue === 'object' && fromValue ? (fromValue.name || '') : '').slice(0, 200);
      const subject = (full.subject || m.subject || '(no subject)').slice(0, 500);
      const body = full.body && typeof full.body === 'object' ? full.body : full;
      const text = (body.text || full.intro || '').slice(0, 100000);
      const htmlValue = body.html;
      const html = (typeof htmlValue === 'string' ? htmlValue : '').slice(0, 200000);
      const received = new Date(full.date || m.date || Date.now()).getTime();

      await env.DB.prepare(
        `INSERT INTO messages (address_id, external_id, from_addr, from_name, subject, text_body, html_body, received_at, is_read)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`
      ).bind(addressRow.id, String(m.id), fromAddr, fromName, subject, text, html, Number.isFinite(received) ? received : Date.now()).run();
      newCount++;
    }

    const now = Date.now();
    await env.DB.prepare('UPDATE addresses SET last_synced_at = ? WHERE id = ?').bind(now, addressRow.id).run();
    await env.DB.prepare('DELETE FROM messages WHERE received_at < ?').bind(now - 7 * 24 * 60 * 60 * 1000).run();
    return { success: true, newCount, syncedAt: now };
  } catch (err) {
    console.error(`${isCatchmail ? 'Catchmail' : 'GrabMail'} sync error for address`, addressRow.id, err);
    return { success: false, reason: err.message || 'provider request failed' };
  }
}

async function syncAllAddresses(env) {
  const { results: addresses } = await env.DB.prepare(
    'SELECT id, full_address, password, token, last_synced_at FROM addresses WHERE token IS NOT NULL OR password IS NOT NULL ORDER BY last_synced_at ASC NULLS FIRST LIMIT 10'
  ).all();

  let successCount = 0;
  let failCount = 0;

  for (const addr of addresses) {
    try {
      const result = const refreshResult = await syncMessages(env, addr);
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
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      if (path === '/api/config' && request.method === 'GET') {
        // No longer needs domain config; frontend uses full addresses
        return json({ provider: 'Catchmail', domain: 'catchmail.io' });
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
          local = 'inbox' + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
        } else if (typeof body.local === 'string') {
          const requested = body.local.toLowerCase().trim().replace(/[^a-z0-9._-]/g, '').slice(0, 40);
          local = requested ? requested + '-' + crypto.randomUUID().replace(/-/g, '').slice(0, 10) : '';
        }
        if (!local || local.length < 1 || local.length > 64) {
          return json({ error: 'Invalid username' }, 400);
        }

        try {
          const created = await createCatchmailAddress(local);
          const result = await env.DB.prepare(
            'INSERT INTO addresses (local, full_address, password, token, account_external_id, created_at) VALUES (?, ?, ?, \'catchmail\', NULL, ?) RETURNING id, local, full_address, created_at'
          ).bind(local, created.address, created.providerAddress, Date.now()).first();
          return json(result);
        } catch (e) {
          console.error(e);
          return json({ error: e.message || 'Failed to create address' }, 500);
        }
      }

      if (path.startsWith('/api/addresses/') && request.method === 'DELETE') {
        const id = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(id) || id <= 0) return json({ error: 'Invalid ID' }, 400);
        await env.DB.prepare('DELETE FROM messages WHERE address_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM addresses WHERE id = ?').bind(id).run();
        return json({ success: true });
      }

      if (path.startsWith('/api/messages/') && request.method === 'GET') {
        const addressId = parseInt(path.split('/')[3], 10);
        if (!Number.isInteger(addressId) || addressId <= 0) return json({ error: 'Invalid ID' }, 400);
        const addr = await env.DB.prepare('SELECT * FROM addresses WHERE id = ?').bind(addressId).first();
        if (!addr) return json({ error: 'Not found' }, 404);
        // Only the user's manual Refresh action contacts the provider. No background polling.
        const forceRefresh = url.searchParams.get('refresh') === '1';
        let refreshResult = null;
        if (forceRefresh) {
          refreshResult = await syncMessages(env, addr);
        }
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
        return json({ messages: results, last_synced_at: addrFresh?.last_synced_at || null, refresh_result: forceRefresh ? refreshResult : null });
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
