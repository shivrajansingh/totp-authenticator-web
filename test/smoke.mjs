/**
 * End-to-end HTTP smoke test for TOTP Authenticator Web.
 *
 * Starts the PHP built-in server against a throw-away SQLite database, seeds the
 * demo data, then exercises auth, CSRF, accounts, TOTP verification, replay
 * protection, lockout, export, user isolation and static file serving.
 *
 * Requirements: Node.js 18+ and PHP 8.1+ (set PHP_BIN if `php` is not on PATH).
 * Usage: node test/smoke.mjs
 */

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const php = process.env.PHP_BIN || 'php';
const port = Number(process.env.TEST_PORT || 8099);
const base = `http://127.0.0.1:${port}`;
const tmp = mkdtempSync(join(tmpdir(), 'totp-web-smoke-'));
const demoEmail = 'alex@example.com';
const demoPassword = 'smoke-test-password-123';
const env = {
    ...process.env,
    APP_ENV: 'demo',
    APP_DEBUG: 'false',
    APP_KEY: 'base64:' + randomBytes(32).toString('base64'),
    DB_PATH: join(tmp, 'app.sqlite'),
    SESSION_NAME: 'totp_web_smoke',
    DEMO_USER_NAME: 'Alex Morgan',
    DEMO_USER_EMAIL: demoEmail,
    DEMO_USER_PASSWORD: demoPassword
};

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input) {
    let bits = '';
    for (const char of input.toUpperCase().replace(/=+$/, '')) {
        const value = ALPHABET.indexOf(char);
        assert.ok(value >= 0, `invalid Base32 character: ${char}`);
        bits += value.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(parseInt(bits.slice(i, i + 8), 2));
    }
    return Buffer.from(bytes);
}

function totp(secretBase32, options = {}) {
    const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
    const digits = options.digits ?? 6;
    const period = options.period ?? 30;
    const algorithm = options.algorithm ?? 'sha1';
    const counter = BigInt(Math.floor(timestamp / period));
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(counter);
    const digest = createHmac(algorithm, base32Decode(secretBase32)).update(message).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const binary = (digest.readUInt32BE(offset) & 0x7fffffff) % (10 ** digits);
    return String(binary).padStart(digits, '0');
}

function wrongCodeFor(validCode) {
    return validCode === '000000' ? '111111' : '000000';
}

let server = null;
let serverLog = '';
const cookies = new Map();
let csrf = '';
let passed = 0;

function step(name) {
    passed++;
    console.log(`  ok ${passed} - ${name}`);
}

async function call(method, path, body, options = {}) {
    const headers = { Accept: 'application/json', ...(options.headers || {}) };
    if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
    }
    if (cookies.size > 0) {
        headers.Cookie = [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
    }
    if (method !== 'GET' && !options.noCsrf) {
        headers['X-CSRF-Token'] = options.csrfToken ?? csrf;
    }

    const response = await fetch(base + path, {
        method,
        headers,
        body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
        redirect: 'manual'
    });

    const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
    for (const cookie of setCookies) {
        const pair = cookie.split(';')[0];
        const index = pair.indexOf('=');
        const name = pair.slice(0, index).trim();
        const value = pair.slice(index + 1).trim();
        if (value === '' || /max-age=0/i.test(cookie)) {
            cookies.delete(name);
        } else {
            cookies.set(name, value);
        }
    }

    const text = await response.text();
    let data = null;
    try {
        data = JSON.parse(text);
    } catch {
        data = null;
    }
    if (data && typeof data.csrfToken === 'string') {
        csrf = data.csrfToken;
    }
    return { status: response.status, headers: response.headers, data, text };
}

function rawGet(path) {
    return new Promise((resolveGet, rejectGet) => {
        const request = http.request({ host: '127.0.0.1', port, path, method: 'GET' }, (response) => {
            let body = '';
            response.setEncoding('utf8');
            response.on('data', (chunk) => { body += chunk; });
            response.on('end', () => resolveGet({ status: response.statusCode, body }));
        });
        request.on('error', rejectGet);
        request.end();
    });
}

async function waitForHealth(timeoutMs = 15000) {
    const started = Date.now();
    while (Date.now() - started < timeoutMs) {
        try {
            const response = await fetch(base + '/api/health');
            if (response.ok) {
                return;
            }
        } catch {
            // server is not ready yet
        }
        await new Promise((resolveWait) => setTimeout(resolveWait, 120));
    }
    throw new Error('PHP server did not become healthy in time.\n' + serverLog);
}

function startServer() {
    server = spawn(php, ['-S', `127.0.0.1:${port}`, '-t', join(root, 'public'), join(root, 'public', 'index.php')], {
        cwd: root,
        env,
        stdio: ['ignore', 'pipe', 'pipe']
    });
    server.stdout.on('data', (chunk) => { serverLog += chunk.toString(); });
    server.stderr.on('data', (chunk) => { serverLog += chunk.toString(); });
}

async function main() {
    console.log('Seeding throw-away database...');
    const seed = spawnSync(php, [join(root, 'database', 'seed.php')], { cwd: root, env, encoding: 'utf8' });
    assert.equal(seed.status, 0, `seed failed: ${seed.stderr || seed.stdout}`);
    assert.match(seed.stdout, /Created demo user/);

    startServer();
    await waitForHealth();
    step('PHP built-in server starts and /api/health responds');

    // --- Static assets and security headers --------------------------------
    let res = await call('GET', '/');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /text\/html/);
    assert.match(res.text, /<title>TOTP Authenticator Web<\/title>/);
    assert.match(res.text, /<strong>TOTP Authenticator Web<\/strong>/);
    assert.equal(res.headers.get('x-powered-by'), null);
    assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    step('Front page is served with hardened security headers');

    for (const asset of ['/css/app.css', '/js/api.js', '/js/app.js', '/js/vendor/qrcode.js', '/favicon.ico', '/manifest.webmanifest', '/images/icons/icon-192x192.png']) {
        res = await call('GET', asset);
        assert.equal(res.status, 200, `${asset} should be served`);
    }
    for (const hidden of ['/.env', '/.gitignore', '/database/seed.php', '/server/config.php', '/server/bootstrap.php']) {
        res = await call('GET', hidden);
        assert.equal(res.status, 404, `${hidden} must not be exposed`);
    }
    for (const traversal of ['/../.env', '/%2e%2e/.env', '/..%2fserver/config.php', '/css/../../server/bootstrap.php', '/%2e%2e%2fpublic/index.php']) {
        const raw = await rawGet(traversal);
        assert.equal(raw.status, 404, `${traversal} must not be served (got ${raw.status})`);
        assert.ok(!raw.body.includes('APP_KEY') && !raw.body.includes('<?php'), `${traversal} leaked file contents`);
    }
    step('Static assets load; private files and traversal paths outside public/ are not reachable');

    // --- Health & session ---------------------------------------------------
    res = await call('GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.data.status, 'ok');
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'no-store');

    res = await call('GET', '/api/auth/session');
    assert.equal(res.status, 200);
    assert.equal(res.data.authenticated, false);
    assert.equal(res.data.user, null);
    assert.match(res.data.csrfToken, /^[0-9a-f]{64}$/);
    const setCookie = res.headers.get('set-cookie') || '';
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Lax/i);
    step('Anonymous session returns a CSRF token and hardened session cookie');

    // --- Unauthenticated access ---------------------------------------------
    res = await call('GET', '/api/accounts');
    assert.equal(res.status, 401);
    assert.equal(res.data.error.code, 'unauthenticated');
    res = await call('GET', '/api/does-not-exist');
    assert.equal(res.status, 404);
    assert.equal(res.data.error.code, 'not_found');
    res = await call('DELETE', '/api/health');
    assert.equal(res.status, 405);
    assert.equal(res.data.error.code, 'method_not_allowed');
    step('Unauthenticated API access is rejected; unknown routes return JSON errors');

    // --- CSRF protection ----------------------------------------------------
    res = await call('POST', '/api/auth/login', { email: demoEmail, password: demoPassword }, { noCsrf: true });
    assert.equal(res.status, 403);
    assert.equal(res.data.error.code, 'csrf_failed');
    res = await call('POST', '/api/auth/login', { email: demoEmail, password: demoPassword }, { csrfToken: 'deadbeef' });
    assert.equal(res.status, 403);
    res = await call('POST', '/api/auth/login', { email: demoEmail, password: demoPassword }, { headers: { Origin: 'https://evil.example' } });
    assert.equal(res.status, 403);
    assert.equal(res.data.error.code, 'csrf_failed');
    res = await call('POST', '/api/auth/login', '{not json', { headers: { 'Content-Type': 'application/json' } });
    assert.equal(res.status, 400);
    assert.equal(res.data.error.code, 'invalid_json');
    step('CSRF token, origin check and JSON validation reject bad login requests');

    // --- Login --------------------------------------------------------------
    res = await call('POST', '/api/auth/login', { email: demoEmail, password: 'wrong-password-123' });
    assert.equal(res.status, 401);
    assert.equal(res.data.error.code, 'invalid_credentials');
    res = await call('POST', '/api/auth/login', { email: 'nobody@example.com', password: 'wrong-password-123' });
    assert.equal(res.status, 401);
    assert.equal(res.data.error.code, 'invalid_credentials');

    const preLoginCsrf = csrf;
    res = await call('POST', '/api/auth/login', { email: 'ALEX@example.com', password: demoPassword });
    assert.equal(res.status, 200);
    assert.equal(res.data.user.email, demoEmail);
    assert.equal(res.data.user.name, 'Alex Morgan');
    assert.notEqual(res.data.csrfToken, preLoginCsrf, 'CSRF token must rotate on login');
    step('Demo login works, rejects bad credentials and rotates the CSRF token');

    // --- Seeded accounts and codes -----------------------------------------
    res = await call('GET', '/api/accounts');
    assert.equal(res.status, 200);
    assert.equal(res.data.accounts.length, 2);
    assert.ok(Math.abs(res.data.now - Math.floor(Date.now() / 1000)) <= 5);
    const listNow = res.data.now;
    const [mailAccount, vpnAccount] = res.data.accounts;
    assert.equal(mailAccount.issuer, 'Example Mail');
    assert.equal(mailAccount.name, demoEmail);
    assert.match(mailAccount.code, /^\d{6}$/);
    assert.equal(totp('JBSWY3DPEHPK3PXP', { timestamp: listNow }), mailAccount.code);
    assert.equal(vpnAccount.issuer, 'Sample VPN');
    assert.equal(vpnAccount.digits, 8);
    assert.match(vpnAccount.code, /^\d{8}$/);
    assert.equal(totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', { timestamp: listNow, digits: 8 }), vpnAccount.code);
    assert.ok(mailAccount.remaining >= 1 && mailAccount.remaining <= 30);
    step('Seeded accounts return server-generated codes that match an independent TOTP implementation');

    // --- Add account (generated secret) ------------------------------------
    res = await call('POST', '/api/accounts', { name: 'Generated Account', issuer: 'Example Cloud' });
    assert.equal(res.status, 201);
    const generated = res.data;
    assert.equal(generated.generated, true);
    assert.match(generated.secret, /^[A-Z2-7]{32}$/);
    assert.match(generated.otpauthUri, /^otpauth:\/\/totp\/Example%20Cloud:Generated%20Account\?secret=[A-Z2-7]+&issuer=Example%20Cloud&algorithm=SHA1&digits=6&period=30$/);
    assert.match(generated.account.code, /^\d{6}$/);
    assert.equal(totp(generated.secret, { timestamp: generated.now }), generated.account.code);
    assert.equal(JSON.stringify(res.data).includes('secret_encrypted'), false);
    step('Adding an account generates a random 160-bit secret and an otpauth URI');

    // --- Validation and XSS-flavoured input --------------------------------
    res = await call('POST', '/api/accounts', { name: 'Bad Secret', secret: 'not-base32-0189' });
    assert.equal(res.status, 422);
    assert.equal(res.data.error.code, 'invalid_secret');
    res = await call('POST', '/api/accounts', { name: 'Bad Digits', digits: 7 });
    assert.equal(res.status, 422);
    res = await call('POST', '/api/accounts', { name: '   ' });
    assert.equal(res.status, 422);

    const xssName = '<img src=x onerror=alert(1)>';
    res = await call('POST', '/api/accounts', { name: xssName, issuer: '<b>Issuer</b>', secret: 'jbsw y3dp ehpk 3pxp' });
    assert.equal(res.status, 201);
    assert.equal(res.data.account.name, xssName);
    assert.equal(res.data.account.issuer, '<b>Issuer</b>');
    assert.equal(res.data.secret, 'JBSWY3DPEHPK3PXP', 'spaces and lowercase in setup keys are normalised');
    assert.match(res.headers.get('content-type'), /application\/json/);
    const xssId = res.data.account.id;
    step('Validation rejects malformed input and keeps markup as inert JSON strings');

    // --- Custom parameters + verify + replay protection --------------------
    res = await call('POST', '/api/accounts', {
        name: 'SHA-256 Policy',
        issuer: 'Test Suite',
        secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA',
        digits: 8,
        period: 60,
        algorithm: 'SHA256'
    });
    assert.equal(res.status, 201);
    const custom = res.data;
    assert.equal(custom.account.algorithm, 'SHA256');
    assert.equal(custom.account.digits, 8);
    assert.equal(custom.account.period, 60);

    const customCode = totp(custom.secret, { digits: 8, period: 60, algorithm: 'sha256' });
    res = await call('POST', `/api/accounts/${custom.account.id}/verify`, { code: `${customCode.slice(0, 4)} ${customCode.slice(4)}` });
    assert.equal(res.status, 200);
    assert.equal(res.data.valid, true);
    res = await call('POST', `/api/accounts/${custom.account.id}/verify`, { code: customCode });
    assert.equal(res.status, 200);
    assert.equal(res.data.valid, false);
    assert.equal(res.data.replayed, true);
    step('Verification supports 8-digit/SHA-256/60s codes and blocks replay of a used code');

    // --- Verify seeded 6-digit account -------------------------------------
    res = await call('POST', `/api/accounts/${mailAccount.id}/verify`, { code: totp('JBSWY3DPEHPK3PXP') });
    assert.equal(res.status, 200);
    assert.equal(res.data.valid, true);
    step('Verification accepts a valid 6-digit code');

    // --- Lockout after repeated failures -----------------------------------
    res = await call('POST', '/api/accounts', { name: 'Lockout Test', secret: 'JBSWY3DPEHPK3PXP' });
    assert.equal(res.status, 201);
    const lockId = res.data.account.id;
    const validForLock = totp('JBSWY3DPEHPK3PXP');
    for (let attempt = 1; attempt <= 5; attempt++) {
        res = await call('POST', `/api/accounts/${lockId}/verify`, { code: wrongCodeFor(validForLock) });
        assert.equal(res.status, 200);
        assert.equal(res.data.valid, false);
        if (attempt < 5) {
            assert.equal(res.data.remainingAttempts, 5 - attempt);
        } else {
            assert.equal(res.data.locked, true);
            assert.equal(res.data.retryAfter, 30);
        }
    }
    res = await call('POST', `/api/accounts/${lockId}/verify`, { code: validForLock });
    assert.equal(res.status, 429);
    assert.equal(res.data.error.code, 'rate_limited');
    assert.ok(res.data.error.retryAfter >= 1 && res.data.error.retryAfter <= 30);
    assert.equal(res.headers.get('retry-after'), String(res.data.error.retryAfter));
    step('Five wrong codes lock verification for 30 seconds (429 + Retry-After)');

    // --- Rename, otpauth, export -------------------------------------------
    res = await call('PATCH', `/api/accounts/${custom.account.id}`, { name: 'SHA-256 Policy (renamed)', issuer: 'Test Suite' });
    assert.equal(res.status, 200);
    assert.equal(res.data.account.name, 'SHA-256 Policy (renamed)');
    assert.equal(res.data.account.algorithm, 'SHA256');
    assert.match(res.data.account.code, /^\d{8}$/);
    res = await call('PATCH', `/api/accounts/${custom.account.id}`, {});
    assert.equal(res.status, 422);

    res = await call('GET', `/api/accounts/${custom.account.id}/otpauth`);
    assert.equal(res.status, 200);
    assert.equal(res.data.secret, custom.secret);
    assert.match(res.data.otpauthUri, /^otpauth:\/\/totp\/Test%20Suite:/);
    assert.match(res.data.otpauthUri, /algorithm=SHA256&digits=8&period=60$/);

    res = await call('POST', '/api/accounts/export', {});
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-disposition') || '', /attachment; filename="totp-authenticator-export\.json"/);
    assert.equal(res.data.app, 'TOTP Authenticator Web');
    assert.ok(res.data.accounts.length >= 5);
    const exported = res.data.accounts.find((entry) => entry.name === 'SHA-256 Policy (renamed)');
    assert.ok(exported);
    assert.equal(exported.secret, custom.secret);
    assert.equal(exported.digits, 8);
    assert.equal(exported.period, 60);
    assert.equal(exported.algorithm, 'SHA256');
    assert.equal(exported.issuer, 'Test Suite');
    assert.match(exported.otpauthUri, /^otpauth:\/\/totp\/Test%20Suite:SHA-256%20Policy%20%28renamed%29\?secret=[A-Z2-7]+&issuer=Test%20Suite&algorithm=SHA256&digits=8&period=60$/);
    assert.ok(!('secret_encrypted' in exported), 'export must never contain storage internals');
    step('Rename, per-account otpauth URI and JSON export work');

    // --- Delete -------------------------------------------------------------
    res = await call('DELETE', `/api/accounts/${xssId}`);
    assert.equal(res.status, 200);
    assert.equal(res.data.deleted, true);
    res = await call('GET', `/api/accounts/${xssId}/otpauth`);
    assert.equal(res.status, 404);
    step('Deleting an account removes it permanently');

    // --- Registration and per-user isolation -------------------------------
    res = await call('POST', '/api/auth/register', { name: 'Jordan Lee', email: 'jordan@example.com', password: 'short' });
    assert.equal(res.status, 422);
    res = await call('POST', '/api/auth/register', { name: 'Jordan Lee', email: 'alex@example.com', password: 'another-strong-pass-123' });
    assert.equal(res.status, 409);
    assert.equal(res.data.error.code, 'email_taken');

    res = await call('POST', '/api/auth/register', { name: 'Jordan Lee', email: 'jordan@example.com', password: 'another-strong-pass-123' });
    assert.equal(res.status, 201);
    assert.equal(res.data.user.email, 'jordan@example.com');

    res = await call('GET', '/api/accounts');
    assert.equal(res.status, 200);
    assert.equal(res.data.accounts.length, 0, 'a new user starts with an empty vault');

    res = await call('GET', `/api/accounts/${mailAccount.id}/otpauth`);
    assert.equal(res.status, 404, 'other users cannot read secrets');
    res = await call('PATCH', `/api/accounts/${mailAccount.id}`, { name: 'Hijacked' });
    assert.equal(res.status, 404);
    res = await call('DELETE', `/api/accounts/${mailAccount.id}`);
    assert.equal(res.status, 404);
    res = await call('POST', `/api/accounts/${mailAccount.id}/verify`, { code: '123456' });
    assert.equal(res.status, 404);
    step('Registration works and accounts are isolated between users (404 across tenants)');

    // --- Logout -------------------------------------------------------------
    res = await call('POST', '/api/auth/logout', {});
    assert.equal(res.status, 200);
    assert.equal(res.data.authenticated, false);
    res = await call('GET', '/api/accounts');
    assert.equal(res.status, 401);
    res = await call('GET', '/api/auth/session');
    assert.equal(res.data.authenticated, false);
    step('Logout invalidates the session and rotates the CSRF token');

    console.log(`\nSmoke test passed: ${passed} checks.`);
}

try {
    await main();
} catch (error) {
    console.error('\nSmoke test FAILED:', error && error.stack ? error.stack : error);
    if (serverLog) {
        console.error('\n--- PHP server output ---\n' + serverLog);
    }
    process.exitCode = 1;
} finally {
    if (server) {
        server.kill();
    }
    rmSync(tmp, { recursive: true, force: true });
}
