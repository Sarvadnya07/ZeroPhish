import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildAuthHeaders,
  buildWebFallbackContext,
  isScannableTabUrl,
  normalizeBaseUrl,
  resolveVerdictState,
} from './lib.js';
import { analyzeTier1 } from './tier1.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('isScannableTabUrl blocks browser internal and non-http schemes', () => {
  for (const bad of ['chrome://extensions', 'edge://settings', 'about:blank', 'file:///etc/passwd', '', null]) {
    const res = isScannableTabUrl(bad);
    assert.equal(res.allowed, false, `Expected ${bad} to be rejected`);
  }
  assert.equal(isScannableTabUrl('https://mail.google.com/mail/u/0/#inbox').allowed, true);
  assert.equal(isScannableTabUrl('http://127.0.0.1:8001/').allowed, true);
});

test('buildWebFallbackContext handles http/https and throws on chrome://', () => {
  assert.throws(() => buildWebFallbackContext({ url: 'chrome://settings', title: 'Settings' }));
  const ctx = buildWebFallbackContext({ url: 'https://login.example.com/auth', title: 'Portal' });
  assert.equal(ctx.sender, 'web-session@login.example.com');
  assert.deepEqual(ctx.links, ['https://login.example.com/auth']);
});

test('buildAuthHeaders includes Bearer token only when non-empty', () => {
  assert.deepEqual(buildAuthHeaders('', { 'Content-Type': 'application/json' }), {
    'Content-Type': 'application/json',
  });
  assert.deepEqual(buildAuthHeaders('tok_123', { 'Content-Type': 'application/json' }), {
    'Content-Type': 'application/json',
    Authorization: 'Bearer tok_123',
  });
});

test('normalizeBaseUrl strips trailing slash and rejects javascript: URLs', () => {
  assert.equal(normalizeBaseUrl('https://api.zerophish.io///', 'http://127.0.0.1:8001'), 'https://api.zerophish.io');
  assert.equal(normalizeBaseUrl('javascript:alert(1)', 'http://127.0.0.1:8001'), 'http://127.0.0.1:8001');
});

test('resolveVerdictState never renders unrecognized or incomplete verdicts as SAFE', () => {
  assert.equal(resolveVerdictState('UNKNOWN', 0).label, 'UNKNOWN');
  assert.notEqual(resolveVerdictState('UNEXPECTED', 0).cssClass, 'safe');
  assert.equal(resolveVerdictState('PHISHING', 85).label, 'CRITICAL');
  assert.equal(resolveVerdictState('SAFE', 10).label, 'SAFE');
  assert.equal(resolveVerdictState('OFFLINE', 0).label, 'OFFLINE');
});

test('analyzeTier1 detects suspicious urgency and credential cues locally', () => {
  const res = analyzeTier1({
    sender: 'security@paypa1-support.com',
    subject: 'URGENT: Verify your account suspended immediately',
    body: 'Click https://paypa1-support.com/login to verify your password now.',
    links: ['https://paypa1-support.com/login'],
  });
  assert.ok(res.t1_score > 0);
  assert.notEqual(res.t1_category, 'safe');
});

test('MV3 manifest, icons, CSP, and offline assets are valid', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'manifest.json'), 'utf-8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.description && manifest.description.length > 10);
  assert.ok(manifest.icons && manifest.icons['16'] && manifest.icons['48'] && manifest.icons['128']);
  for (const rel of Object.values(manifest.icons)) {
    assert.ok(fs.existsSync(path.join(__dirname, rel)), `Missing icon file ${rel}`);
  }
  assert.ok(!JSON.stringify(manifest.host_permissions).includes('<all_urls>'));

  const html = fs.readFileSync(path.join(__dirname, 'sidepanel.html'), 'utf-8');
  assert.ok(!html.includes('fonts.googleapis.com'), 'External Google Fonts link violates offline MV3 hardening');
  assert.ok(!html.includes('ML Model v2.1'), 'Fake hardcoded telemetry must not be present');
});
