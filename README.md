# INBOX

Premium permanent email platform. Create unlimited email addresses that receive real external emails, each with its own persistent inbox.

**Now powered by the free mail.tm API** — no domain ownership required by users or the operator. Completely free.

## Features

- Create random or custom email addresses instantly on available free domains
- Each address has its own permanent inbox
- Receive real emails from any external sender (Gmail, Outlook, etc.)
- Messages are automatically synced from the provider into D1 every 5 minutes (background cron) and on manual refresh. Once stored in D1 they remain permanently accessible even after the provider's 7-day retention window.
- Search, mark read/unread, delete messages and addresses
- Secure password-protected dashboard (sessions in D1)
- Dark charcoal interface with red accents
- Responsive design (including mobile)
- Works while the site is closed (emails stored server-side after sync)

## How it works

This version uses the free [mail.tm](https://mail.tm) temporary email service API:

- Addresses are created on their domains (currently rotating, e.g. euploading.com)
- Mailboxes themselves remain valid until you delete them
- Incoming messages are stored by the provider for 7 days
- Our Worker automatically syncs messages into your D1 database every 5 minutes via a cron trigger (and on manual refresh). Messages are only considered permanently saved after they have been written to D1.
- No domain purchase or Cloudflare Email Routing setup needed

## Security improvements

- **XSS protection**: HTML emails are sanitised with DOMPurify via purify-edge and rendered only inside a sandboxed iframe.
- **Login rate limiting**: 5 failed attempts per IP locks for 15 minutes.
- **Session security**: Long random tokens with expiry.
- All other previous security features retained.

## Project Structure

- `src/index.js` — Worker API that creates addresses via mail.tm and syncs messages into D1
- `public/index.html` — Frontend SPA
- `schema.sql` — D1 tables
- `wrangler.toml` — Configuration
- `package.json` — Dependencies

## Requirements

- Cloudflare account (free) for hosting the Worker + D1
- Node.js (for Wrangler)
- **No domain required**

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
   (If upgrading an existing database, also run: `ALTER TABLE addresses ADD COLUMN last_synced_at INTEGER;` )

5. **Set the password secret:**
   ```bash
   npx wrangler secret put PASSWORD
   ```
   Enter a strong password when prompted.

6. **Deploy:**
   ```bash
   npx wrangler deploy
   ```
   Note the workers.dev URL.

## Usage

- Visit the deployed URL
- Sign in with the password you set
- Create addresses (random or custom)
- Send a test email from any external account to the generated address
- Open the inbox and refresh — the message will appear and be stored permanently

## Limitations (Free Tier)

- Provider stores new messages for 7 days; once you view/refresh the inbox they are copied to your D1 and kept forever
- D1 storage: ~500 MB
- Workers requests: 100,000/day
- Rate limits on the mail.tm API (8 QPS per IP)
- No sending email (receive-only)
- Domains are provided by mail.tm and may rotate over time

## Testing

The mail.tm API was tested successfully for:
- Listing available domains
- Creating a new account/address
- Obtaining an authentication token
- Listing messages (empty inbox confirmed)

Full end-to-end receive testing requires sending a real email from an external provider to a generated address after deployment.

Run `npm test` for unit tests.

Enjoy your permanent free INBOX.


## Background syncing

A Cloudflare Cron Trigger runs every 5 minutes (`*/5 * * * *`) and syncs all addresses. This keeps messages in D1 even if no one visits the site. The UI shows the last successful sync time for each address. Manual refresh still works and forces an immediate sync.
