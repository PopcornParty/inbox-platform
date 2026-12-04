import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateLockout, parseRecipient, isolateEmailHtml, MAX_LOGIN_ATTEMPTS, LOCKOUT_MS } from '../src/utils.js';

test('expired lockout is reset instead of permanently re-locking', () => {
  const now = 1_700_000_000_000;
  const row = { attempts: 5, locked_until: now - 1000 }; // lock expired 1s ago
  const result = evaluateLockout(row, now);
  assert.equal(result.action, 'reset_and_allow');
  assert.equal(result.attempts, 0);
});

test('expired lockout with attempts still at limit does not return lock', () => {
  const now = Date.now();
  const row = { attempts: MAX_LOGIN_ATTEMPTS, locked_until: now - LOCKOUT_MS };
  const result = evaluateLockout(row, now);
  assert.equal(result.action, 'reset_and_allow');
  assert.notEqual(result.action, 'lock');
  assert.notEqual(result.action, 'deny');
});

test('expired lockout with higher attempt count is still reset', () => {
  const now = 1_700_000_000_000;
  const row = { attempts: 12, locked_until: now - 1 };
  const result = evaluateLockout(row, now);
  assert.equal(result.action, 'reset_and_allow');
  assert.equal(result.attempts, 0);
});

test('active lockout is still denied', () => {
  const now = 1_700_000_000_000;
  const row = { attempts: 5, locked_until: now + 60_000 };
  const result = evaluateLockout(row, now);
  assert.equal(result.action, 'deny');
  assert.ok(result.retryAfter > 0);
});

test('under the limit is allowed', () => {
  const result = evaluateLockout({ attempts: 2, locked_until: 0 }, Date.now());
  assert.equal(result.action, 'allow');
  assert.equal(result.attempts, 2);
});

test('no row is allowed', () => {
  assert.equal(evaluateLockout(null).action, 'allow');
});

test('reaching the limit without a lock timestamp locks', () => {
  const now = Date.now();
  const result = evaluateLockout({ attempts: MAX_LOGIN_ATTEMPTS, locked_until: 0 }, now);
  assert.equal(result.action, 'lock');
  assert.equal(result.lockedUntil, now + LOCKOUT_MS);
});

test('valid recipient local part is extracted', () => {
  assert.equal(parseRecipient('user@example.com', 'example.com'), 'user');
  assert.equal(parseRecipient('<user@example.com>', 'example.com'), 'user');
  assert.equal(parseRecipient('  Hello@Example.com  ', 'example.com'), 'hello');
  assert.equal(parseRecipient('a.b-c_d@example.com', 'example.com'), 'a.b-c_d');
});

test('malformed or wrong-domain recipients are rejected', () => {
  assert.equal(parseRecipient('user@other.com', 'example.com'), null);
  assert.equal(parseRecipient('user@example.com, evil@example.com', 'example.com'), null);
  assert.equal(parseRecipient('Name <user@example.com>', 'example.com'), null);
  assert.equal(parseRecipient('user@', 'example.com'), null);
  assert.equal(parseRecipient('@example.com', 'example.com'), null);
  assert.equal(parseRecipient('user..name@example.com', 'example.com'), null);
  assert.equal(parseRecipient('.user@example.com', 'example.com'), null);
  assert.equal(parseRecipient('user.@example.com', 'example.com'), null);
  assert.equal(parseRecipient('user@example.com@evil.com', 'example.com'), null);
  assert.equal(parseRecipient('user@example.com.evil.com', 'example.com'), null);
  assert.equal(parseRecipient('user@example.com:25', 'example.com'), null);
  assert.equal(parseRecipient('"user"@example.com', 'example.com'), null);
  assert.equal(parseRecipient('user name@example.com', 'example.com'), null);
  assert.equal(parseRecipient('', 'example.com'), null);
  assert.equal(parseRecipient(null, 'example.com'), null);
  assert.equal(parseRecipient('user@example.com', ''), null);
  assert.equal(parseRecipient(123, 'example.com'), null);
});

test('HTML email isolation blocks external resources and adds CSP', () => {
  const html = `<html><body>
    <img src="https://tracker.example/pixel.gif">
    <img src="//tracker.example/pixel2.gif">
    <img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=">
    <a href="https://evil.example">link</a>
    <div style="background:url(https://evil.example/bg.png)">text</div>
    <div style="background:url(//evil.example/bg2.png)">text2</div>
    <script>alert(1)</script>
    <p onclick="alert(1)">click</p>
    <iframe src="https://evil.example"></iframe>
    <link rel="stylesheet" href="https://evil.example/x.css">
    <p>Hello readable text</p>
  </body></html>`;
  const out = isolateEmailHtml(html);
  assert.match(out, /Content-Security-Policy/);
  assert.match(out, /default-src 'none'/);
  assert.match(out, /img-src data:/);
  assert.match(out, /connect-src 'none'/);
  assert.doesNotMatch(out, /https:\/\/tracker\.example/);
  assert.doesNotMatch(out, /https:\/\/evil\.example/);
  assert.doesNotMatch(out, /\/\/tracker\.example/);
  assert.doesNotMatch(out, /\/\/evil\.example/);
  assert.doesNotMatch(out, /<script/i);
  assert.doesNotMatch(out, /onclick/i);
  assert.doesNotMatch(out, /<iframe/i);
  assert.doesNotMatch(out, /<link/i);
  assert.match(out, /Hello readable text/);
  assert.match(out, /data:image\/gif/);
});

test('isolateEmailHtml prevents wrapper breakout', () => {
  const html = '</body></html><script>alert(1)</script><p>still here</p>';
  const out = isolateEmailHtml(html);
  assert.doesNotMatch(out, /<script/i);
  assert.match(out, /still here/);
  // Our closing tags should appear exactly once at the end.
  assert.equal((out.match(/<\/body>/gi) || []).length, 1);
  assert.equal((out.match(/<\/html>/gi) || []).length, 1);
});

test('isolateEmailHtml handles empty input', () => {
  const out = isolateEmailHtml('');
  assert.match(out, /Content-Security-Policy/);
  assert.match(out, /<body><\/body>/);
});

test('isolateEmailHtml handles non-string input', () => {
  const out = isolateEmailHtml(null);
  assert.match(out, /Content-Security-Policy/);
});
