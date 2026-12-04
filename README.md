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
- Responsive design
- Works while the site is closed (emails stored server-side)

## Project Structure

- `src/index.js` — Worker with `email()` handler + full API
- `public/index.html` — Frontend SPA
- `schema.sql` — D1 tables (addresses, messages, sessions)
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

4. **Apply schema:**
   ```bash
   npx wrangler d1 execute inbox-db --file=schema.sql
   ```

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

## Security

- Password-protected (set via Wrangler secret)
- Sessions stored in D1 with 7-day expiry
- HTML emails rendered in sandboxed iframe
- All data stays in your Cloudflare account

## Testing (after you deploy)

1. Create an address
2. Send email from an external account
3. Confirm it appears in the inbox
4. Close browser, reopen, confirm data persists
5. Test delete address and message

**Note:** Actual email receiving and live testing require your Cloudflare account + domain. The code is complete and ready to deploy.

Enjoy your permanent INBOX.
