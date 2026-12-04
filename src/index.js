import PostalMime from 'postal-mime';

const COOKIE_NAME = 'inbox_session';

async function isAuthenticated(request, env) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.split('; ').find(c => c.startsWith(COOKIE_NAME + '='));
  if (!match) return false;
  const token = match.split('=')[1];
  const session = await env.DB.prepare('SELECT expires_at FROM sessions WHERE token = ?').bind(token).first();
  if (!session || session.expires_at < Date.now()) return false;
  return true;
}

export default {
  async email(message, env, ctx) {
    try {
      const to = message.to.toLowerCase();
      const domain = (env.DOMAIN || '').toLowerCase();
      if (!to.endsWith('@' + domain)) return;

      const local = to.split('@')[0];

      let addr = await env.DB.prepare('SELECT id FROM addresses WHERE local = ?').bind(local).first();
      if (!addr) {
        const result = await env.DB.prepare(
          'INSERT INTO addresses (local, created_at) VALUES (?, ?) RETURNING id'
        ).bind(local, Date.now()).first();
        addr = result;
      }

      const parsed = await PostalMime.parse(message.raw);

      const fromAddr = parsed.from?.address || message.from;
      const fromName = parsed.from?.name || '';
      const subject = parsed.subject || '(no subject)';
      const text = parsed.text || '';
      const html = parsed.html || '';

      await env.DB.prepare(
        `INSERT INTO messages (address_id, from_addr, from_name, subject, text_body, html_body, received_at, is_read)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)`
      ).bind(addr.id, fromAddr, fromName, subject, text, html, Date.now()).run();
    } catch (err) {
      console.error('Email processing error:', err);
    }
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    if (path === '/api/config' && request.method === 'GET') {
      return Response.json({ domain: env.DOMAIN });
    }

    if (path === '/api/login' && request.method === 'POST') {
      const body = await request.json().catch(() => ({}));
      if (body.password === env.PASSWORD) {
        const token = crypto.randomUUID();
        const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000;
        await env.DB.prepare('INSERT INTO sessions (token, expires_at) VALUES (?, ?)').bind(token, expiresAt).run();
        const expires = new Date(expiresAt).toUTCString();
        return new Response(JSON.stringify({ success: true }), {
          headers: {
            'Content-Type': 'application/json',
            'Set-Cookie': `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Expires=${expires}`
          }
        });
      }
      return new Response(JSON.stringify({ error: 'Invalid password' }), { status: 401 });
    }

    if (path === '/api/logout' && request.method === 'POST') {
      const cookie = request.headers.get('Cookie') || '';
      const match = cookie.split('; ').find(c => c.startsWith(COOKIE_NAME + '='));
      if (match) {
        const token = match.split('=')[1];
        await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
      }
      return new Response(JSON.stringify({ success: true }), {
        headers: {
          'Content-Type': 'application/json',
          'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`
        }
      });
    }

    if (!(await isAuthenticated(request, env))) {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
    }

    if (path === '/api/addresses' && request.method === 'GET') {
      const { results } = await env.DB.prepare(
        'SELECT id, local, created_at FROM addresses ORDER BY created_at DESC'
      ).all();
      return Response.json(results);
    }

    if (path === '/api/addresses' && request.method === 'POST') {
      const body = await request.json().catch(() => ({}));
      let local = (body.local || '').toLowerCase().trim();
      if (body.random) {
        local = crypto.randomUUID().slice(0, 8);
      }
      local = local.replace(/[^a-z0-9._-]/g, '');
      if (!local || local.length < 1 || local.length > 64) {
        return Response.json({ error: 'Invalid username' }, { status: 400 });
      }
      try {
        const result = await env.DB.prepare(
          'INSERT INTO addresses (local, created_at) VALUES (?, ?) RETURNING id, local, created_at'
        ).bind(local, Date.now()).first();
        return Response.json(result);
      } catch (e) {
        return Response.json({ error: 'Address already exists' }, { status: 409 });
      }
    }

    if (path.startsWith('/api/addresses/') && request.method === 'DELETE') {
      const id = path.split('/')[3];
      await env.DB.prepare('DELETE FROM addresses WHERE id = ?').bind(id).run();
      return Response.json({ success: true });
    }

    if (path.startsWith('/api/messages/') && request.method === 'GET') {
      const addressId = path.split('/')[3];
      const search = url.searchParams.get('q') || '';
      let query = 'SELECT id, from_addr, from_name, subject, received_at, is_read FROM messages WHERE address_id = ?';
      const binds = [addressId];
      if (search) {
        query += ' AND (subject LIKE ? OR from_addr LIKE ? OR text_body LIKE ?)';
        binds.push(`%${search}%`, `%${search}%`, `%${search}%`);
      }
      query += ' ORDER BY received_at DESC LIMIT 100';
      const { results } = await env.DB.prepare(query).bind(...binds).all();
      return Response.json(results);
    }

    if (path.startsWith('/api/message/') && request.method === 'GET') {
      const id = path.split('/')[3];
      const msg = await env.DB.prepare('SELECT * FROM messages WHERE id = ?').bind(id).first();
      if (msg) {
        await env.DB.prepare('UPDATE messages SET is_read = 1 WHERE id = ?').bind(id).run();
      }
      return Response.json(msg || { error: 'Not found' });
    }

    if (path.startsWith('/api/message/') && request.method === 'DELETE') {
      const id = path.split('/')[3];
      await env.DB.prepare('DELETE FROM messages WHERE id = ?').bind(id).run();
      return Response.json({ success: true });
    }

    return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
  }
};
