# TOTP Authenticator Web

A self-hosted, browser-based authenticator for RFC 6238 time-based one-time passwords (TOTP). Create an account, add TOTP entries with an existing setup key or a freshly generated secret, enroll a phone by scanning a QR code, read live codes with a countdown, and verify codes with replay protection.

The app is deliberately small: PHP 8 on the server, vanilla JavaScript and CSS in the browser, and a single SQLite file for storage. There are no Composer or npm dependencies, no external CDNs, and no build step.

> **Demo project:** TOTP Authenticator Web is a functional demo and teaching reference. Review the [Security notes](#security-notes) and [Limitations](#limitations) before using it with accounts you actually depend on.

## Features

- **TOTP vault:** 6- or 8-digit codes, 15/30/60-second periods, and SHA-1, SHA-256 or SHA-512 (HMAC-based, RFC 4226 / RFC 6238).
- **Enrollment:** add an existing Base32 setup key or let the server generate a random 160-bit secret; a QR code (`otpauth://` Key URI) and the manual setup key are shown for any TOTP-compatible app.
- **Verification demo:** submit a code for an account and see whether it is valid. Adjacent time steps (±1) are accepted for clock drift, each time step can be used only once, and five wrong codes lock verification for 30 seconds.
- **Multi-user accounts:** registration and login with hashed passwords, per-user vaults, and ownership checks on every account operation.
- **Encrypted secrets at rest:** shared secrets are encrypted with libsodium authenticated encryption (`crypto_secretbox`) using a key that lives only in `.env`.
- **Export:** download an authenticated JSON backup of your accounts (contains the plaintext secrets by design — keep it private).
- **Hardened web layer:** prepared statements, CSRF tokens, session regeneration, `HttpOnly`/`SameSite` cookies, a strict Content Security Policy, and DOM rendering through `textContent` so account names cannot inject markup.
- **Offline-friendly front end:** all assets are served locally; no third-party scripts, fonts or trackers.
- **Tests:** a dependency-free PHP unit suite and a Node.js end-to-end HTTP smoke test.

## Tech stack

| Layer | Choice |
| --- | --- |
| Runtime | PHP 8.1+ (tested on PHP 8.4) with `pdo_sqlite` and `sodium` extensions |
| Database | SQLite (schema applied automatically on first run) |
| Backend | Small core-PHP MVC (controllers, repositories, services) |
| Front end | Vanilla JavaScript (classic scripts + `fetch`), hand-written CSS, `<dialog>` UI |
| QR codes | [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4 by Kazuhiko Arase (MIT), vendored in `public/js/vendor/qrcode.js` |
| Tests | `test/run.php` (PHP), `test/smoke.mjs` (Node.js 18+) |

## Project structure

```text
totp-authenticator-web/
├── .env.example              # configuration template (copy to .env)
├── .gitignore
├── LICENSE                   # GPL-3.0 (see License and attribution)
├── README.md
├── database/
│   ├── schema.sql            # SQLite tables: users, accounts
│   └── seed.php              # demo user + example accounts (APP_ENV=demo only)
├── public/                   # web root (point Apache/nginx here)
│   ├── .htaccess             # Apache rewrite + headers
│   ├── index.php             # front controller / router for `php -S`
│   ├── index.html            # single-page app shell
│   ├── manifest.webmanifest
│   ├── favicon.ico
│   ├── css/app.css
│   ├── js/api.js             # fetch wrapper, CSRF header handling
│   ├── js/app.js             # UI state, countdowns, dialogs, QR rendering
│   ├── js/vendor/qrcode.js   # MIT QR encoder (vendored)
│   └── images/icons/         # PWA icons
├── server/
│   ├── bootstrap.php         # autoloader, config, error handler
│   ├── config.php            # Config class (.env loader)
│   ├── Helper.php            # security headers, JSON responses, request body parsing
│   ├── App.php               # route table, dispatch, error handling
│   ├── ApiException.php
│   ├── ConfigException.php
│   ├── Controller/           # AccountController, AuthController, HealthController
│   ├── Model/                # Database, AccountRepository, UserRepository
│   └── Service/              # Auth, Base32, Crypto, Totp
└── test/
    ├── run.php               # unit tests (Base32, TOTP/HOTP vectors, Crypto, repositories)
    └── smoke.mjs             # end-to-end HTTP test against a throw-away database
```

## How it works

1. **Registration / login** creates a user with a `password_hash()` hash and starts a hardened PHP session.
2. **Adding an account** validates or generates a Base32 secret, encrypts the decoded bytes with `sodium_crypto_secretbox`, and stores the ciphertext in SQLite. The plaintext secret is returned once in the creation response so the UI can render the QR code.
3. **Viewing the vault** asks the server for the current code (`/api/accounts`). The server decrypts each secret, computes `HMAC(algorithm, counter, secret)` with dynamic truncation, and returns the code and remaining seconds. The browser only counts down; it never receives the stored secrets while browsing.
4. **Verification** recomputes codes for the current, previous and next time step, compares them with `hash_equals()`, records the matched step so the same code cannot be replayed, and locks the account for 30 seconds after five consecutive failures.
5. **Export** returns an `otpauth://` JSON backup for the signed-in user as a file download.

## Requirements

- PHP **8.1 or newer** with the `pdo_sqlite` and `sodium` extensions (both are enabled by default in most distributions and in the official Windows builds).
- A writable directory for the SQLite file (default: `database/app.sqlite`) and PHP session storage.
- Node.js **18 or newer** only if you want to run the HTTP smoke test.

Check your PHP setup:

```bash
php -v
php -m
```

Look for `pdo_sqlite`, `sqlite3` and `sodium` in the module list.

## Getting started

### 1. Configure the environment

```bash
cp .env.example .env
```

Generate a 32-byte encryption key and put it in `.env` as `APP_KEY`:

```bash
php -r "echo 'base64:'.base64_encode(random_bytes(32)), PHP_EOL;"
```

PowerShell equivalent that writes the key into `.env` for you:

```powershell
$key = php -r "echo 'base64:'.base64_encode(random_bytes(32));"
(Get-Content .env) -replace '^APP_KEY=.*', "APP_KEY=$key" | Set-Content -Encoding ascii .env
```

On Linux/macOS you can do the same with:

```bash
key="base64:$(php -r "echo base64_encode(random_bytes(32));")"
sed -i "s|^APP_KEY=.*|APP_KEY=${key}|" .env
```

Keep the generated key safe. If `APP_KEY` changes or is lost, existing encrypted secrets can no longer be read and those accounts must be re-enrolled.

### 2. Create the database and demo data

```bash
php database/seed.php
```

This creates `database/app.sqlite` from `database/schema.sql` and, only when `APP_ENV=demo`, adds the demo user and two example accounts. The demo login comes from `.env` (`.env.example` uses `alex@example.com` / `demo-password-change-me`). Change `DEMO_USER_PASSWORD` before seeding if you share your screen.

The example accounts use public test secrets — the widely published demo key `JBSWY3DPEHPK3PXP` and the RFC 6238 test key — and are not real credentials.

You can also skip seeding and register a fresh account in the UI; the schema is created automatically on the first request.

### 3. Run the app

```bash
php -S 127.0.0.1:8080 -t public public/index.php
```

Open <http://127.0.0.1:8080>. The built-in server is fine for local use. For Apache or nginx, set the document root to `public/` (see [Deployment notes](#deployment-notes)).

## Demo flow

With `APP_ENV=demo` and the `.env.example` credentials:

1. Sign in as `alex@example.com` with `demo-password-change-me`.
2. The vault lists **Example Mail / alex@example.com** (6 digits, 30 s) and **Sample VPN / Jordan Lee** (8 digits, 30 s), each with a live code, a countdown bar and a "Refreshes in …" timer. Click a code to copy it.
3. Click **Add account**. Enter a name and optional issuer, leave the setup key empty (or paste a Base32 key such as `jbsw y3dp ehpk 3pxp`), then choose digits, period and algorithm. Submitting opens the enrollment dialog with a QR code, the grouped setup key and the full `otpauth://` URI.
4. Scan the QR code with any TOTP-compatible app (for example Google Authenticator, Aegis, 1Password or a hardware token), or enter the setup key manually.
5. Click **Verify** on the card and enter the current code from your app. A valid code is accepted once; submitting the same code again reports that it was already used. Five wrong codes lock verification for 30 seconds.
6. **Rename** updates the label and issuer; **Delete** removes the account after confirmation; **QR** shows the enrollment details again; **Export JSON** downloads a backup file.
7. **Sign out**, then try **Create account** to register a second user. New users start with an empty vault and cannot read or modify anyone else's accounts.

To open the enrollment URI in a local authenticator app, copy it from the QR dialog.

## Configuration

All settings are environment variables. Real environment variables take precedence over `.env`, and `.env` is never committed.

| Variable | Default | Description |
| --- | --- | --- |
| `APP_ENV` | `production` | `demo` allows `database/seed.php` to run. Use `production` for real deployments. |
| `APP_DEBUG` | `false` | When `true`, API 500 responses include the exception message. Never enable in production. |
| `APP_KEY` | — (required) | `base64:` followed by 32 random bytes in Base64. Encrypts TOTP secrets at rest. Example placeholder: `base64:REPLACE_WITH_YOUR_OWN_GENERATED_KEY`. |
| `DB_PATH` | `database/app.sqlite` | SQLite file path, relative to the project root or absolute. |
| `SESSION_NAME` | `totp_web_session` | Name of the session cookie. |
| `SESSION_IDLE_TIMEOUT` | `7200` | Seconds of inactivity before a signed-in session is cleared (`0` disables the check). |
| `SESSION_COOKIE_SECURE` | `auto` | `auto` sets the cookie `Secure` flag when PHP sees HTTPS; `true`/`false` forces it (useful behind a TLS-terminating proxy). |
| `DEMO_USER_NAME` | `Alex Morgan` | Display name used by the seed script. |
| `DEMO_USER_EMAIL` | `alex@example.com` | Login email used by the seed script. |
| `DEMO_USER_PASSWORD` | — | Password for the seeded demo user (10–72 characters). Required by `seed.php`; the example file uses `demo-password-change-me`. |

## API reference

All API responses are JSON with `Cache-Control: no-store`. State-changing requests (`POST`, `PATCH`, `DELETE`) must send the session's CSRF token in the `X-CSRF-Token` header (the token is returned by `/api/auth/session`, login, register and logout). Errors use the shape `{"error": {"code": "...", "message": "..."}}`.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | none | Liveness probe: `{"status":"ok","time":...}` |
| `GET` | `/api/auth/session` | none | Current user (or `null`) and CSRF token; starts a session |
| `POST` | `/api/auth/register` | CSRF | Create an account: `{name, email, password}` (password 10–72 characters) |
| `POST` | `/api/auth/login` | CSRF | Sign in: `{email, password}` |
| `POST` | `/api/auth/logout` | CSRF | Clear the session and rotate the CSRF token |
| `GET` | `/api/accounts` | session | List accounts with the current `code`, `remaining` seconds and server time `now` |
| `POST` | `/api/accounts` | session | Add an account: `{name, issuer?, secret?, digits?, period?, algorithm?}`; returns the account, `secret`, `otpauthUri` |
| `GET` | `/api/accounts/{id}/otpauth` | session | Setup key and `otpauthUri` for the QR dialog |
| `PATCH` | `/api/accounts/{id}` | session | Rename: `{name?, issuer?}` |
| `DELETE` | `/api/accounts/{id}` | session | Delete the account |
| `POST` | `/api/accounts/{id}/verify` | session | Verify `{code}`; returns `{valid, message, replayed?, locked?, remainingAttempts?}`; `429` while locked |
| `POST` | `/api/accounts/export` | session | Download a JSON backup (`Content-Disposition: attachment`) |

Account fields: `digits` ∈ {6, 8}, `period` ∈ {15, 30, 60}, `algorithm` ∈ {SHA1, SHA256, SHA512}. Setup keys are Base32 (A–Z, 2–7), 16–128 characters after whitespace and `=` padding are removed. Up to 50 accounts per user are allowed.

## Testing

Run the unit tests (no dependencies, uses an in-memory SQLite database):

```bash
php test/run.php
```

The suite covers Base32 (RFC 4648 vectors, padding and normalisation), HOTP (RFC 4226 appendix D), TOTP (RFC 6238 appendix B for SHA-1/SHA-256/SHA-512, plus the 6-digit 1981 demo vector), verification windows, `otpauth://` URIs, secretbox encryption/key validation, and repository ownership rules.

Run the end-to-end HTTP smoke test (starts its own PHP server on port 8099 against a temporary database, seeds it, and removes it afterwards):

```bash
node test/smoke.mjs
```

If `php` is not on your `PATH`, pass the binary explicitly, for example on PowerShell:

```powershell
$env:PHP_BIN = "C:\php\php.exe"; node test/smoke.mjs
```

The smoke test asserts health/static files/security headers, private-file and path-traversal isolation, session cookie flags, CSRF/origin/JSON validation, login and registration, seeded code values against an independent Node TOTP implementation, generated and manually entered secrets, 8-digit/SHA-256/60-second codes, replay rejection, lockout (`429` + `Retry-After`), rename, `otpauth` retrieval, export, deletion, cross-user isolation (`404`) and logout. Set `TEST_PORT` to use a different port.

Syntax checks and a secrets/branding sweep:

```bash
# PHP lint (bash)
find server database public test -name '*.php' -exec php -l {} \;

# PHP lint (PowerShell)
Get-ChildItem server,database,public,test -Recurse -Filter *.php | ForEach-Object { php -l $_.FullName }

# JavaScript syntax
node --check public/js/api.js
node --check public/js/app.js
```

## Security notes

Implemented:

- **Password storage:** `password_hash()` with `PASSWORD_DEFAULT` (bcrypt on current PHP releases); `password_verify()` with a dummy-hash check for unknown emails to reduce timing differences, and automatic rehash when the default cost changes. Passwords are limited to 72 bytes to stay within bcrypt's input limit.
- **SQL injection:** every query uses PDO prepared statements with bound parameters and `ATTR_EMULATE_PREPARES = false`; table and column names are hard-coded.
- **XSS:** the API only returns JSON, the front end builds DOM via `textContent` and attributes, and a strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'`) blocks inline and third-party scripts. Account names containing `<script>`-style markup are stored and displayed as plain text.
- **CSRF:** state-changing API calls require a per-session random token in `X-CSRF-Token`, compared with `hash_equals()`, with an `Origin`/`Host` check when an `Origin` header is present. The token rotates on login and logout.
- **Sessions:** `HttpOnly`, `SameSite=Lax`, `Secure` when served over HTTPS, strict mode, cookies only, ID regenerated on login/logout, two-hour idle timeout by default.
- **Secrets at rest:** TOTP secrets are encrypted with `sodium_crypto_secretbox` (XSalsa20-Poly1305), a fresh random nonce per record, and an `APP_KEY` that is never stored in the database or repository.
- **TOTP verification:** constant-time code comparison, ±1 time-step window, per-account last-used-step tracking to block replays, and a five-attempt/30-second lockout.
- **Randomness:** `random_bytes()` for secrets, keys, nonces, CSRF tokens and session IDs.
- **Error handling:** `display_errors` stays off; unexpected exceptions return a generic JSON error and are written to the PHP error log without request bodies or secrets. `X-Powered-By` is removed.
- **Route safety:** the front controller only dispatches to a fixed route table; there is no dynamic controller or method name from user input. `server/`, `database/`, `.env` and tests live outside the `public/` document root.
- **Demo guard:** `database/seed.php` refuses to run unless `APP_ENV=demo`, and is CLI-only when reached through a web server.

Worth knowing:

- The configured `APP_KEY` protects secrets if the SQLite file leaks, but anyone who can read `.env` and the database can decrypt them. Protect file permissions and back up the key separately.
- Export and the QR dialog intentionally reveal plaintext secrets to an authenticated session. They are not separately password-confirmed, and the exported JSON is unencrypted.
- There is no login rate limiting, email verification, password reset or account lockout for repeated failed logins. Put the app behind HTTPS and, if exposed publicly, a reverse proxy with rate limiting.
- Registration is open to anyone who can reach the app. There is no admin UI to disable it; remove the register route or restrict access at the proxy if you need a closed instance.
- The seeded demo credentials are public. Never run `seed.php` on a public deployment, and use `APP_ENV=production` there.
- Account secrets and keys cannot be edited in place; delete the account and add it again. Changing a password, email or display name is not exposed in the UI.

## Deployment notes

TOTP Authenticator Web is a stateful PHP + SQLite application.

- **GitHub / static hosting (GitHub Pages):** the PHP API cannot run on GitHub Pages. The repository is published as source code; run it locally or on a PHP host.
- **Vercel (including Hobby): not suitable as-is.** Vercel does not provide a PHP runtime for this app, and serverless function filesystems are ephemeral/read-only, so the SQLite database, PHP session files and persistent `APP_KEY` storage would not work without rewriting the backend for a hosted database and stateless sessions/edge runtime. Nothing in this repository deploys to Vercel.
- **Apache:** set `DocumentRoot` to `public/`, enable `mod_rewrite`, and allow `.htaccess` overrides so the bundled rules rewrite unknown paths to `index.php`.
- **nginx:** set `root` to `public/` and route requests with `try_files $uri /index.php?$query_string;` to the PHP-FPM pool.
- **Local demo:** `php -S 127.0.0.1:8080 -t public public/index.php` as shown above. The built-in server is single-threaded and intended for development only.
- Make `database/` (or the directory holding `DB_PATH`) writable by the web server user and keep `.env` readable only by that user. Ensure the `private` project root is not served directly.

## Limitations

- Single-node SQLite storage with no replication; fine for a demo or a small personal instance, not for horizontal scaling.
- Codes are computed server-side on every vault refresh, so the browser needs a live connection; there is no offline/PWA mode (the web manifest only provides an installable icon and name).
- No encrypted backups, no per-account tags/folders/search, and a 50-account limit per user.
- No push notifications, no password change/reset flow, no email verification, and no two-factor protection for the vault itself.
- No Docker/Compose file, CI workflow or Vercel configuration is included.
- No front-end browser test is committed; UI flows were verified during development against the same API covered by `test/smoke.mjs`.

## License and attribution

- Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE). This repository had no license file in its original snapshot; GPL-3.0 was added because the original browser client and page concept carried a GPL-3.0 notice and attribution to Gerard Braad's GAuth project. Confirm this choice before relicensing.
- QR encoding: [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4, Copyright (c) 2009 Kazuhiko Arase, MIT License (header retained in `public/js/vendor/qrcode.js`).
- TOTP/HOTP: RFC 6238 (TOTP) and RFC 4226 (HOTP); Base32 per RFC 4648; `otpauth://` Key URI format as used by common authenticator apps. Names of third-party authenticator products are mentioned only to describe compatibility.
- Interface concept inspired by GAuth by Gerard Braad (GPL-3.0); the PHP backend, front end and tests in this repository are a rewrite.
