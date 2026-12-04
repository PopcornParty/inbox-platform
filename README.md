# INBOX

Premium permanent email platform. Create unlimited email addresses on your own domain, each with a persistent inbox that receives real external emails.

**All source files are complete and committed.**

Built for Cloudflare Workers + D1 + Email Routing. Free tier compatible.

## Features

- Create random or custom email addresses
- Each address has its own permanent inbox
- Receive real emails from any external sender via Cloudflare Email Routing catch-all
- Messages are parsed with postal-mime and stored permanently in D1
- Search, mark read/unread, delete messages and addresses
- Secure password-protected dashboard (sessions in D1)
- Dark charcoal interface with red accents
- Responsive design (including mobile)
- Works while the site is closed (emails stored server-side)

## Security improvements (this version)

- **XSS protection**: All untrusted content (sender names, subjects, addresses, bodies) is inserted via `textContent` or properly escaped. HTML emails are rendered only inside a sandboxed iframe (`sandbox=""`, no scripts).
- **Login rate limiting**: 5 failed attempts per IP locks the account for 15 minutes (stored in D1).
- **Session security**: Longer random tokens, expiry enforced, expired sessions cleaned up.
- **Unread/read controls**: Viewing a message marks it read; explicit toggle available.
- **Safe deletion**: Deleting an address explicitly deletes its messages first.
- **API validation**: Integer ID checks, length limits, proper error responses.
- Single-user model (one password protects all addresses under your control).

## Project Structure

- `src/index.js` — Worker with `email()` handler + full API
- `public/index.html` — Frontend SPA
- `schema.sql` — D1 tables (addresses, messages, sessions, login_attempts)
- `wrangler.toml` — Configuration
- `package.json` — Dependencies (postal-mime)

## Requirements

- Cloudflare account (free)
- A domain name with DNS managed by Cloudflare
- Node.js (for Wrangler)

## Deployment Steps

1. **Clone this repository.**

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Create D1 database:**
   ```bash
   npx wrangler d1 create inbox-db
   ```
   Copy the `database_id` into `wrangler.toml` (replace `REPLACE_WITH_YOUR_D1_DATABASE_ID`).

4. **Apply schema** (includes the new `login_attempts` table):
   ```bash
   npx wrangler d1 execute inbox-db --file=schema.sql
   ```
   If you already have a database, re-run this to add the new table.

5. **Set secrets and vars:**
   - Edit `wrangler.toml` and set `DOMAIN = "yourdomain.com"`
   - Set the password secret:
     ```bash
     npx wrangler secret put PASSWORD
     ```
     Enter a strong password when prompted.

6. **Deploy:**
   ```bash
   npx wrangler deploy
   ```
   Note the workers.dev URL or set a custom domain.

7. **Configure Email Routing (critical for receiving mail):**
   - In Cloudflare Dashboard → your domain → Email → Email Routing
   - Enable Email Routing (Cloudflare will set MX records)
   - Go to Routing Rules → Catch-all address → Edit
   - Action: **Send to a Worker**
   - Select the `inbox` worker
   - Save

8. **Optional: Custom domain for the website**
   - Workers & Pages → your worker → Settings → Domains → Add custom domain

## Usage

- Visit the deployed URL
- Sign in with the password you set
- Create addresses (e.g. `random-abc123@yourdomain.com` or custom)
- Send a test email from Gmail/Outlook/etc. to the address
- Refresh the inbox to see it

## Limitations (Free Tier)

- D1 storage: ~500 MB (thousands of emails)
- Workers requests: 100,000/day
- Incoming message size: 25 MB
- Addresses are permanent until you delete them
- No automatic expiration
- Sending email is not included (receive-only). Use a separate provider if needed.
- Requires your own domain on Cloudflare DNS

## Security notes

- Password-protected (set via Wrangler secret)
- Sessions stored in D1 with 7-day expiry
- HTML emails rendered in a strict sandboxed iframe
- Login brute-force protection by IP
- All data stays in your Cloudflare account
- This is a single-user system. Anyone with the password can access all addresses.

## Testing (after you deploy)

1. Create an address
2. Send email from an external account
3. Confirm it appears in the inbox
4. Close browser, reopen, confirm data persists
5. Test delete address and message
6. Test mark unread / mark read
7. Confirm HTML emails render safely (no script execution)

**Note:** Actual email receiving and live testing require your Cloudflare account + domain. The code is complete and ready to deploy. No live email tests were performed in this audit.

Enjoy your permanent INBOX.


## Recent security fixes

- **Expired lockout reset**: when a 15-minute lockout expires, the failed-attempt count is cleared so the user gets a fresh five attempts (not immediately re-locked).
- **HTML email isolation**: HTML is sanitised with DOMPurify via purify-edge (parse5-based, Cloudflare Workers compatible) before display in a sandboxed iframe (`sandbox=""`, no scripts or same-origin, `referrerpolicy=no-referrer`, restrictive CSP). Scripts, event handlers, forms, frames, SVG, external images/CSS/fonts/media are removed. Safe formatting and data: raster images are kept; links remain as non-loading text.
- **Recipient validation**: only a single well-formed `local@domain` matching the configured domain is accepted. Malformed, multi-address, or wrong-domain recipients are rejected.

Run `npm test` to execute the security unit tests.
