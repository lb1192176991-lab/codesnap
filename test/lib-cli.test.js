import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  extractVerification,
  extractCodes,
  checkPhishingRisk,
  parseTotpInput,
  generateTotpCode,
  unwrapLink
} from '../lib/index.js';

const cliPath = fileURLToPath(new URL('../bin/codesnap-otp.js', import.meta.url));

test('lib/index.js extractVerification extracts OTP codes and activation links in pure Node.js', async () => {
  const now = Date.now();
  const res = extractVerification(
    {
      from: 'GitHub <noreply@github.com>',
      subject: 'Your GitHub verification code',
      body: 'Enter this verification code to sign in: 482913. Order #998877.',
      timestamp: now - 1000
    },
    { origin: 'https://github.com', now }
  );
  assert.equal(res.code, '482913');
  assert.deepEqual(extractCodes('Your code is 739104'), ['739104']);
  assert.equal(res.ranked?.status, 'found');

  const linkRes = extractVerification(
    {
      from: 'Linear <notifications@mail.linear.app>',
      subject: 'Confirm your email',
      html: '<a href="https://linear.app/auth/confirm?token=abc123def456">Confirm email</a>',
      timestamp: now - 1000
    },
    { origin: 'https://linear.app', now }
  );
  assert.equal(linkRes.link?.url, 'https://linear.app/auth/confirm?token=abc123def456');

  const entry = parseTotpInput('otpauth://totp/GitHub:dev@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub');
  const totp = await generateTotpCode(entry, 1_700_000_000_000);
  assert.equal(totp.code, '324550');
  assert.equal(checkPhishingRisk('https://github.com').suspicious, false);
});

test('codesnap-otp CLI extracts codes, generates TOTP, and checks phishing risk', () => {
  const extract = spawnSync(process.execPath, [cliPath, 'extract'], {
    input: 'Your verification code is 619204',
    encoding: 'utf8'
  });
  assert.equal(extract.status, 0, extract.stderr);
  assert.equal(extract.stdout.trim(), '619204');

  const extractJson = spawnSync(process.execPath, [cliPath, 'extract', '--origin', 'https://github.com', '--from', 'noreply@github.com', '--json'], {
    input: 'GitHub verification code: 554433',
    encoding: 'utf8'
  });
  assert.equal(extractJson.status, 0, extractJson.stderr);
  assert.equal(JSON.parse(extractJson.stdout).code, '554433');

  const totp = spawnSync(process.execPath, [cliPath, 'totp', 'JBSWY3DPEHPK3PXP', '--json'], {
    encoding: 'utf8'
  });
  assert.equal(totp.status, 0, totp.stderr);
  const parsedTotp = JSON.parse(totp.stdout);
  assert.match(parsedTotp.code, /^\d{6}$/);

  const safe = spawnSync(process.execPath, [cliPath, 'phishing', 'https://github.com', '--json'], {
    encoding: 'utf8'
  });
  assert.equal(safe.status, 0, safe.stderr);
  assert.equal(JSON.parse(safe.stdout).suspicious, false);
});

test('lib/index.js unwrapLink resolves redirectors and rejects unsafe targets', () => {
  assert.equal(
    unwrapLink('https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fverify%3Ftoken%3Dabc'),
    'https://example.com/verify?token=abc'
  );
  assert.equal(
    unwrapLink('https://google.com/url?url=https%3A%2F%2Fexample.com%2Fverify'),
    'https://example.com/verify'
  );
  assert.equal(
    unwrapLink('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Flinear.app%2Fverify&data=05'),
    'https://linear.app/verify'
  );
  assert.equal(
    unwrapLink('https://mail.yahoo.com/d/folders/1?redirectUrl=https%3A%2F%2Fexample.com%2Fyahoo-target'),
    'https://example.com/yahoo-target'
  );
  assert.equal(
    unwrapLink('https://deref-gmx.com/mail/client/link?url=https%3A%2F%2Fexample.com%2Fgmx-target'),
    'https://example.com/gmx-target'
  );
  assert.equal(unwrapLink('https://example.com/plain'), 'https://example.com/plain');
  assert.equal(unwrapLink('https://www.google.com/url?q=http%3A%2F%2Finsecure.example.com%2F'), null);
  assert.equal(unwrapLink('javascript:alert(1)'), null);
  assert.equal(unwrapLink('not a url'), null);
});
