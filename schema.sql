CREATE TABLE IF NOT EXISTS addresses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  local TEXT UNIQUE NOT NULL,
  full_address TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  token TEXT,
  account_external_id TEXT,
  created_at INTEGER NOT NULL,
  last_synced_at INTEGER
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  address_id INTEGER NOT NULL,
  external_id TEXT UNIQUE,
  from_addr TEXT,
  from_name TEXT,
  subject TEXT,
  text_body TEXT,
  html_body TEXT,
  received_at INTEGER NOT NULL,
  is_read INTEGER DEFAULT 0,
  FOREIGN KEY(address_id) REFERENCES addresses(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
  ip TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_messages_address ON messages(address_id);
CREATE INDEX IF NOT EXISTS idx_messages_received ON messages(received_at);
CREATE INDEX IF NOT EXISTS idx_messages_external ON messages(external_id);
CREATE INDEX IF NOT EXISTS idx_addresses_last_synced ON addresses(last_synced_at);
