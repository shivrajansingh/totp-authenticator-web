<?php
declare(strict_types=1);

final class AccountController
{
    private const MAX_ACCOUNTS = 50;
    private const MAX_VERIFY_ATTEMPTS = 5;
    private const VERIFY_LOCK_SECONDS = 30;

    private AccountRepository $accounts;

    public function __construct()
    {
        $this->accounts = new AccountRepository(Database::connection());
    }

    public function index(): never
    {
        $user = Auth::requireUser();
        $now = time();
        $accounts = [];

        foreach ($this->accounts->allForUser($user['id']) as $row) {
            $accounts[] = $this->present($row, $now);
        }

        json_response(200, ['accounts' => $accounts, 'now' => $now]);
    }

    public function store(): never
    {
        $user = Auth::requireUser();
        $userId = $user['id'];
        $body = read_json_body();

        $name = self::validName($body['name'] ?? null);
        $issuer = self::validIssuer($body['issuer'] ?? '');
        $digits = self::choice($body['digits'] ?? 6, Totp::DIGITS, 'digits');
        $period = self::choice($body['period'] ?? 30, Totp::PERIODS, 'period');

        $algorithm = strtoupper(is_string($body['algorithm'] ?? null) ? $body['algorithm'] : 'SHA1');
        if (!isset(Totp::ALGORITHMS[$algorithm])) {
            throw new ApiException(422, 'validation_failed', 'Invalid algorithm. Allowed: SHA1, SHA256, SHA512.');
        }

        $rawSecret = $body['secret'] ?? '';
        if (!is_string($rawSecret)) {
            throw new ApiException(422, 'validation_failed', 'Secret must be a string.');
        }

        $secret = Base32::normalize($rawSecret);
        $generated = false;
        if ($secret === '') {
            $secret = Base32::generateSecret(20);
            $generated = true;
        } elseif (!Base32::isValidSecret($secret)) {
            throw new ApiException(
                422,
                'invalid_secret',
                'Secret must be 16-128 Base32 characters (A-Z and 2-7) with valid padding.'
            );
        }

        if ($this->accounts->countForUser($userId) >= self::MAX_ACCOUNTS) {
            throw new ApiException(422, 'account_limit', 'You have reached the limit of ' . self::MAX_ACCOUNTS . ' accounts.');
        }

        $secretBytes = Base32::decode($secret);
        $id = $this->accounts->create($userId, [
            'name' => $name,
            'issuer' => $issuer,
            'secret_encrypted' => Crypto::encrypt($secretBytes, Config::appKey()),
            'digits' => $digits,
            'period' => $period,
            'algorithm' => $algorithm,
        ]);

        $row = $this->findOwned($id, $userId);
        $now = time();

        json_response(201, [
            'account' => $this->present($row, $now),
            'secret' => Base32::encode($secretBytes),
            'generated' => $generated,
            'otpauthUri' => Totp::otpauthUri($secret, $name, $issuer, $digits, $period, $algorithm),
            'now' => $now,
        ]);
    }

    public function otpauth(int $id): never
    {
        $user = Auth::requireUser();
        $row = $this->findOwned($id, $user['id']);
        $secretBytes = $this->decryptRow($row);
        $secret = Base32::encode($secretBytes);

        json_response(200, [
            'account' => [
                'id' => (int) $row['id'],
                'name' => (string) $row['name'],
                'issuer' => (string) $row['issuer'],
            ],
            'secret' => $secret,
            'otpauthUri' => Totp::otpauthUri(
                $secret,
                (string) $row['name'],
                (string) $row['issuer'],
                (int) $row['digits'],
                (int) $row['period'],
                (string) $row['algorithm']
            ),
        ]);
    }

    public function update(int $id): never
    {
        $user = Auth::requireUser();
        $row = $this->findOwned($id, $user['id']);
        $body = read_json_body();

        $hasName = array_key_exists('name', $body);
        $hasIssuer = array_key_exists('issuer', $body);
        if (!$hasName && !$hasIssuer) {
            throw new ApiException(422, 'validation_failed', 'Provide a name or issuer to update.');
        }

        $name = $hasName ? self::validName($body['name']) : (string) $row['name'];
        $issuer = $hasIssuer ? self::validIssuer($body['issuer']) : (string) $row['issuer'];

        $this->accounts->updateMeta($id, $user['id'], $name, $issuer);
        $updated = $this->findOwned($id, $user['id']);
        $now = time();

        json_response(200, ['account' => $this->present($updated, $now), 'now' => $now]);
    }

    public function destroy(int $id): never
    {
        $user = Auth::requireUser();
        $this->findOwned($id, $user['id']);
        $this->accounts->delete($id, $user['id']);

        json_response(200, ['deleted' => true, 'id' => $id]);
    }

    public function verify(int $id): never
    {
        $user = Auth::requireUser();
        $row = $this->findOwned($id, $user['id']);
        $body = read_json_body();
        $now = time();

        $lockedUntil = $row['locked_until'] !== null ? (int) $row['locked_until'] : null;
        if ($lockedUntil !== null && $lockedUntil > $now) {
            $retryAfter = $lockedUntil - $now;
            throw new ApiException(
                429,
                'rate_limited',
                'Too many incorrect codes. Try again in ' . $retryAfter . ' second' . ($retryAfter === 1 ? '' : 's') . '.',
                ['retryAfter' => $retryAfter],
                ['Retry-After: ' . $retryAfter]
            );
        }

        $digits = (int) $row['digits'];
        $period = (int) $row['period'];
        $algorithm = (string) $row['algorithm'];
        $secret = $this->decryptRow($row);

        $rawCode = $body['code'] ?? null;
        $code = is_string($rawCode) ? (preg_replace('/[\s-]+/', '', $rawCode) ?? '') : '';
        $matchedStep = null;
        if (preg_match('/^\d{' . $digits . '}$/', $code)) {
            $matchedStep = Totp::verify($secret, $code, $now, $digits, $period, $algorithm, 1);
        }

        if ($matchedStep !== null) {
            $lastUsed = $row['last_used_step'] !== null ? (int) $row['last_used_step'] : null;
            if ($lastUsed !== null && $matchedStep <= $lastUsed) {
                json_response(200, [
                    'valid' => false,
                    'replayed' => true,
                    'message' => 'This code has already been used. Wait for the next code and try again.',
                ]);
            }

            $this->accounts->recordSuccess($id, $user['id'], $matchedStep);
            json_response(200, [
                'valid' => true,
                'message' => 'Code verified successfully. It cannot be reused.',
            ]);
        }

        $failed = ((int) $row['failed_attempts']) + 1;
        if ($failed >= self::MAX_VERIFY_ATTEMPTS) {
            $this->accounts->recordFailure($id, $user['id'], 0, $now + self::VERIFY_LOCK_SECONDS);
            json_response(200, [
                'valid' => false,
                'locked' => true,
                'retryAfter' => self::VERIFY_LOCK_SECONDS,
                'message' => 'Too many incorrect codes. Verification is locked for ' . self::VERIFY_LOCK_SECONDS . ' seconds.',
            ]);
        }

        $this->accounts->recordFailure($id, $user['id'], $failed, null);
        json_response(200, [
            'valid' => false,
            'message' => 'That code is not valid. Check that your device clock is accurate and try again.',
            'remainingAttempts' => self::MAX_VERIFY_ATTEMPTS - $failed,
        ]);
    }

    public function export(): never
    {
        $user = Auth::requireUser();
        $now = time();
        $accounts = [];
        $skipped = 0;

        foreach ($this->accounts->allForUser($user['id']) as $row) {
            try {
                $secretBytes = $this->decryptRow($row);
            } catch (ApiException) {
                $skipped++;
                continue;
            }

            $secret = Base32::encode($secretBytes);
            $accounts[] = [
                'name' => (string) $row['name'],
                'issuer' => (string) $row['issuer'],
                'secret' => $secret,
                'digits' => (int) $row['digits'],
                'period' => (int) $row['period'],
                'algorithm' => (string) $row['algorithm'],
                'otpauthUri' => Totp::otpauthUri(
                    $secret,
                    (string) $row['name'],
                    (string) $row['issuer'],
                    (int) $row['digits'],
                    (int) $row['period'],
                    (string) $row['algorithm']
                ),
            ];
        }

        $payload = [
            'app' => 'TOTP Authenticator Web',
            'format' => 1,
            'exportedAt' => gmdate('Y-m-d\TH:i:s\Z', $now),
            'accounts' => $accounts,
        ];
        if ($skipped > 0) {
            $payload['skipped'] = $skipped;
        }

        json_response(200, $payload, [
            'Content-Disposition: attachment; filename="totp-authenticator-export.json"',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function findOwned(int $id, int $userId): array
    {
        $row = $this->accounts->findForUser($id, $userId);
        if ($row === null) {
            throw new ApiException(404, 'not_found', 'Account not found.');
        }

        return $row;
    }

    /**
     * @param array<string, mixed> $row
     */
    private function decryptRow(array $row): string
    {
        try {
            return Crypto::decrypt((string) $row['secret_encrypted'], Config::appKey());
        } catch (ConfigException $e) {
            throw $e;
        } catch (RuntimeException) {
            throw new ApiException(
                500,
                'secret_unreadable',
                'This secret cannot be decrypted with the current APP_KEY.'
            );
        }
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function present(array $row, int $now): array
    {
        $digits = (int) $row['digits'];
        $period = (int) $row['period'];
        $algorithm = (string) $row['algorithm'];

        $account = [
            'id' => (int) $row['id'],
            'name' => (string) $row['name'],
            'issuer' => (string) $row['issuer'],
            'digits' => $digits,
            'period' => $period,
            'algorithm' => $algorithm,
            'code' => null,
            'remaining' => $period - ($now % $period),
            'createdAt' => (string) $row['created_at'],
        ];

        try {
            $secret = Crypto::decrypt((string) $row['secret_encrypted'], Config::appKey());
            $account['code'] = Totp::code($secret, $now, $digits, $period, $algorithm);
        } catch (ConfigException $e) {
            throw $e;
        } catch (RuntimeException $e) {
            error_log('[totp-authenticator-web] Unable to read secret for account ' . $row['id'] . ': ' . $e->getMessage());
            $account['error'] = 'This secret cannot be decrypted with the current APP_KEY.';
        }

        return $account;
    }

    private static function validName(mixed $value): string
    {
        if (!is_string($value)) {
            throw new ApiException(422, 'validation_failed', 'Account name is required.');
        }

        $name = trim($value);
        if ($name === '' || strlen($name) > 80 || !preg_match('//u', $name) || preg_match('/[\x00-\x1F\x7F]/', $name)) {
            throw new ApiException(422, 'validation_failed', 'Account name must be between 1 and 80 characters.');
        }

        return $name;
    }

    private static function validIssuer(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (!is_string($value)) {
            throw new ApiException(422, 'validation_failed', 'Issuer must be a string.');
        }

        $issuer = trim($value);
        if (strlen($issuer) > 80 || ($issuer !== '' && (!preg_match('//u', $issuer) || preg_match('/[\x00-\x1F\x7F]/', $issuer)))) {
            throw new ApiException(422, 'validation_failed', 'Issuer must be at most 80 characters.');
        }

        return $issuer;
    }

    /**
     * @param list<int> $allowed
     */
    private static function choice(mixed $value, array $allowed, string $field): int
    {
        if (is_string($value) && preg_match('/^\d+$/', $value)) {
            $value = (int) $value;
        }
        if (!is_int($value) || !in_array($value, $allowed, true)) {
            throw new ApiException(
                422,
                'validation_failed',
                'Invalid ' . $field . ' value. Allowed: ' . implode(', ', $allowed) . '.'
            );
        }

        return $value;
    }
}
