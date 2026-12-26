<?php
declare(strict_types=1);

/**
 * Unit tests for TOTP Authenticator Web (no external dependencies).
 *
 * Usage: php test/run.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$root = dirname(__DIR__);

// Isolated test configuration. Environment variables win over any local .env file.
putenv('APP_ENV=test');
putenv('APP_DEBUG=false');
putenv('DB_PATH=:memory:');
putenv('APP_KEY=base64:' . base64_encode(random_bytes(32)));
putenv('DEMO_USER_PASSWORD=');
putenv('SESSION_NAME=totp_web_test');

require $root . '/server/bootstrap.php';

final class TestRunner
{
    private int $passed = 0;
    /** @var list<array{0: string, 1: string}> */
    private array $failures = [];

    public function test(string $name, callable $test): void
    {
        try {
            $test();
            $this->passed++;
            echo '.';
        } catch (Throwable $e) {
            $this->failures[] = [$name, $e->getMessage()];
            echo 'F';
        }
    }

    public function finish(): int
    {
        echo PHP_EOL . PHP_EOL;
        foreach ($this->failures as [$name, $message]) {
            echo 'FAIL: ' . $name . PHP_EOL . '      ' . $message . PHP_EOL;
        }
        $failed = count($this->failures);
        echo sprintf('%d passed, %d failed', $this->passed, $failed) . PHP_EOL;

        return $failed === 0 ? 0 : 1;
    }
}

function assert_same(mixed $expected, mixed $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        throw new RuntimeException(
            ($message !== '' ? $message . ': ' : '')
            . 'expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true)
        );
    }
}

function assert_true(bool $condition, string $message = 'assertion failed'): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function assert_throws(string $expectedClass, callable $callback, string $messageContains = ''): void
{
    try {
        $callback();
    } catch (Throwable $e) {
        if (!$e instanceof $expectedClass) {
            throw new RuntimeException('expected ' . $expectedClass . ', got ' . get_class($e) . ': ' . $e->getMessage());
        }
        if ($messageContains !== '' && stripos($e->getMessage(), $messageContains) === false) {
            throw new RuntimeException('expected exception message to contain "' . $messageContains . '", got "' . $e->getMessage() . '"');
        }
        return;
    }

    throw new RuntimeException('expected ' . $expectedClass . ' to be thrown');
}

$runner = new TestRunner();

// ---------------------------------------------------------------------------
// Base32 (RFC 4648)
// ---------------------------------------------------------------------------

$runner->test('Base32 encodes RFC 4648 vectors without padding', function (): void {
    $vectors = ['' => '', 'f' => 'MY', 'fo' => 'MZXQ', 'foo' => 'MZXW6', 'foob' => 'MZXW6YQ', 'fooba' => 'MZXW6YTB', 'foobar' => 'MZXW6YTBOI'];
    foreach ($vectors as $plain => $encoded) {
        assert_same($encoded, Base32::encode((string) $plain), 'encode ' . var_export($plain, true));
        assert_same((string) $plain, Base32::decode($encoded), 'decode ' . $encoded);
    }
});

$runner->test('Base32 decodes padded, lowercase and spaced input', function (): void {
    assert_same('f', Base32::decode('MY======'));
    assert_same('foobar', Base32::decode('MZXW6YTBOI======'));
    assert_same('foobar', Base32::decode("mzxw 6ytb oi"));
    assert_same("Hello!\xDE\xAD\xBE\xEF", Base32::decode('JBSWY3DPEHPK3PXP'));
    assert_same('JBSWY3DPEHPK3PXP', Base32::encode("Hello!\xDE\xAD\xBE\xEF"));
});

$runner->test('Base32 rejects invalid characters and padding', function (): void {
    assert_throws(InvalidArgumentException::class, fn () => Base32::decode('JBSWY3DP1HPK3PXP'), 'not valid Base32');
    assert_throws(InvalidArgumentException::class, fn () => Base32::decode('MZ'), 'padding');
    assert_same('', Base32::decode(''), 'empty input decodes to empty bytes');
});

$runner->test('Base32 secret validation and random secret generation', function (): void {
    assert_true(Base32::isValidSecret('JBSWY3DPEHPK3PXP'));
    assert_true(Base32::isValidSecret(Base32::generateSecret(20)));
    assert_true(!Base32::isValidSecret('SHORT'));
    assert_true(!Base32::isValidSecret('JBSWY3DP1HPK3PXP'));
    assert_true(!Base32::isValidSecret(str_repeat('A', 129)));

    $first = Base32::generateSecret(20);
    $second = Base32::generateSecret(20);
    assert_true($first !== $second, 'random secrets must differ');
    assert_same(32, strlen($first), '20 random bytes encode to 32 Base32 characters');
    assert_same(20, strlen(Base32::decode($first)), 'generated secret decodes to 20 bytes');
});

// ---------------------------------------------------------------------------
// HOTP (RFC 4226) and TOTP (RFC 6238)
// ---------------------------------------------------------------------------

$runner->test('HOTP matches RFC 4226 appendix D vectors', function (): void {
    $expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    foreach ($expected as $counter => $code) {
        assert_same($code, Totp::hotp('12345678901234567890', $counter, 6, 'SHA1'), 'counter ' . $counter);
    }
});

$runner->test('TOTP matches RFC 6238 appendix B vectors for SHA1/SHA256/SHA512', function (): void {
    $secrets = [
        'SHA1' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        'SHA256' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA',
        'SHA512' => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA',
    ];
    $times = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];
    $expected = [
        'SHA1' => ['94287082', '07081804', '14050471', '89005924', '69279037', '65353130'],
        'SHA256' => ['46119246', '68084774', '67062674', '91819424', '90698825', '77737706'],
        'SHA512' => ['90693936', '25091201', '99943326', '93441116', '38618901', '47863826'],
    ];

    foreach ($secrets as $algorithm => $base32Secret) {
        $key = Base32::decode($base32Secret);
        foreach ($times as $index => $time) {
            assert_same(
                $expected[$algorithm][$index],
                Totp::code($key, $time, 8, 30, $algorithm),
                $algorithm . ' at T=' . $time
            );
        }
    }
});

$runner->test('TOTP reproduces the original demo vector (JBSWY3DPEHPK3PXP, 1981-02-01 UTC)', function (): void {
    $key = Base32::decode('JBSWY3DPEHPK3PXP');
    assert_same('684675', Totp::code($key, 349833600, 6, 30, 'SHA1'));
});

$runner->test('TOTP verify accepts the current and adjacent steps within the window only', function (): void {
    $key = Base32::decode('JBSWY3DPEHPK3PXP');
    $now = 1_700_000_015; // step 56_666_667, 15 seconds into the period
    $step = Totp::timeStep($now, 30);

    $current = Totp::code($key, $now, 6, 30, 'SHA1');
    $previous = Totp::hotp($key, $step - 1, 6, 'SHA1');
    $next = Totp::hotp($key, $step + 1, 6, 'SHA1');
    $tooOld = Totp::hotp($key, $step - 2, 6, 'SHA1');

    assert_same($step, Totp::verify($key, $current, $now, 6, 30, 'SHA1', 1));
    assert_same($step - 1, Totp::verify($key, $previous, $now, 6, 30, 'SHA1', 1));
    assert_same($step + 1, Totp::verify($key, $next, $now, 6, 30, 'SHA1', 1));
    assert_same(null, Totp::verify($key, $tooOld, $now, 6, 30, 'SHA1', 1));
    assert_same(null, Totp::verify($key, $previous, $now, 6, 30, 'SHA1', 0), 'window 0 rejects the previous step');
    assert_same(null, Totp::verify($key, 'abcdef', $now, 6, 30, 'SHA1', 1), 'non-numeric codes are rejected');
    assert_same(null, Totp::verify($key, substr($current, 0, 5), $now, 6, 30, 'SHA1', 1), 'short codes are rejected');
    assert_same(null, Totp::verify($key, '000000' === $current ? '111111' : '000000', $now, 6, 30, 'SHA1', 1), 'wrong codes are rejected');
});

$runner->test('TOTP supports custom period, digits and algorithm', function (): void {
    $key = random_bytes(32);
    $now = 1_700_000_000;
    $code = Totp::code($key, $now, 8, 60, 'SHA512');
    assert_same(8, strlen($code));
    assert_true(ctype_digit($code));
    assert_same(intdiv($now, 60), Totp::verify($key, $code, $now + 30, 8, 60, 'SHA512', 1));
    assert_same(null, Totp::verify($key, $code, $now + 30, 8, 60, 'SHA1', 1));
    assert_throws(InvalidArgumentException::class, fn () => Totp::code($key, $now, 7, 30, 'SHA1'));
    assert_throws(InvalidArgumentException::class, fn () => Totp::code($key, $now, 6, 30, 'MD5'));
});

$runner->test('otpauth URI follows the Key URI format', function (): void {
    assert_same(
        'otpauth://totp/Example%20Mail:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Mail&algorithm=SHA1&digits=6&period=30',
        Totp::otpauthUri('JBSWY3DPEHPK3PXP', 'alex@example.com', 'Example Mail', 6, 30, 'SHA1')
    );
    assert_same(
        'otpauth://totp/Jordan%20Lee?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60',
        Totp::otpauthUri('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'Jordan Lee', '', 8, 60, 'SHA256')
    );
});

// ---------------------------------------------------------------------------
// Crypto
// ---------------------------------------------------------------------------

$runner->test('Crypto encrypts and decrypts secrets with authenticated encryption', function (): void {
    $key = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    $secret = Base32::decode('JBSWY3DPEHPK3PXP');
    $encrypted = Crypto::encrypt($secret, $key);
    $encryptedAgain = Crypto::encrypt($secret, $key);

    assert_true($encrypted !== $encryptedAgain, 'a fresh nonce must be used for every encryption');
    assert_true(!str_contains($encrypted, $secret), 'ciphertext must not contain the plaintext');
    assert_same($secret, Crypto::decrypt($encrypted, $key));
    assert_throws(RuntimeException::class, fn () => Crypto::decrypt($encrypted, random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES)), 'APP_KEY');
    assert_throws(RuntimeException::class, fn () => Crypto::decrypt('not-base64!!', $key), 'corrupted');
    assert_throws(RuntimeException::class, fn () => Crypto::decrypt('AAAA', $key), 'corrupted');

    $raw = base64_decode($encrypted, true);
    $raw[strlen($raw) - 1] = chr(ord($raw[strlen($raw) - 1]) ^ 0x01);
    assert_throws(RuntimeException::class, fn () => Crypto::decrypt(base64_encode($raw), $key), 'APP_KEY');
});

$runner->test('Crypto key decoding validates the APP_KEY format', function (): void {
    $valid = 'base64:' . base64_encode(random_bytes(32));
    assert_same(32, strlen(Crypto::decodeKey($valid)));
    assert_throws(ConfigException::class, fn () => Crypto::decodeKey(''), 'APP_KEY');
    assert_throws(ConfigException::class, fn () => Crypto::decodeKey('plain-text-key'), 'base64:');
    assert_throws(ConfigException::class, fn () => Crypto::decodeKey('base64:' . base64_encode('too-short')), '32 bytes');
    assert_throws(ConfigException::class, fn () => Crypto::decodeKey('base64:not-valid-base64!!'), '32 bytes');
});

// ---------------------------------------------------------------------------
// Storage layer (in-memory SQLite)
// ---------------------------------------------------------------------------

$runner->test('Database schema is created automatically and users are persisted safely', function (): void {
    $pdo = Database::connection();
    $users = new UserRepository($pdo);

    $hash = password_hash('correct horse battery staple', PASSWORD_DEFAULT);
    $userId = $users->create('Alex Morgan', 'alex@example.com', $hash);
    assert_true($userId > 0);

    $stored = $users->findByEmail('ALEX@EXAMPLE.COM');
    assert_true($stored !== null, 'email lookup must be case-insensitive');
    assert_same('Alex Morgan', $stored['name']);
    assert_true($stored['password_hash'] !== 'correct horse battery staple', 'password must be hashed');
    assert_true(password_verify('correct horse battery staple', $stored['password_hash']));

    assert_throws(PDOException::class, fn () => $users->create('Someone Else', 'alex@example.com', $hash));

    $injected = $users->findByEmail("alex@example.com' OR '1'='1");
    assert_same(null, $injected, 'prepared statements must neutralise SQL injection attempts');
});

$runner->test('Accounts are scoped to their owner and verify state is tracked', function (): void {
    $pdo = Database::connection();
    $users = new UserRepository($pdo);
    $accounts = new AccountRepository($pdo);

    $alex = $users->create('Alex Morgan', 'alex.two@example.com', password_hash('long-enough-password', PASSWORD_DEFAULT));
    $jordan = $users->create('Jordan Lee', 'jordan@example.com', password_hash('long-enough-password', PASSWORD_DEFAULT));

    $secret = Base32::decode('JBSWY3DPEHPK3PXP');
    $id = $accounts->create($alex, [
        'name' => 'Example Mail',
        'issuer' => 'Example',
        'secret_encrypted' => Crypto::encrypt($secret, Config::appKey()),
        'digits' => 6,
        'period' => 30,
        'algorithm' => 'SHA1',
    ]);

    $row = $accounts->findForUser($id, $alex);
    assert_true($row !== null);
    assert_same($secret, Crypto::decrypt($row['secret_encrypted'], Config::appKey()));
    assert_same(null, $accounts->findForUser($id, $jordan), 'another user must not see the account');
    assert_same(0, $accounts->countForUser($jordan));
    assert_same(1, $accounts->countForUser($alex));
    assert_same(false, $accounts->delete($id, $jordan), 'another user must not delete the account');

    assert_true($accounts->updateMeta($id, $alex, 'Renamed Account', 'New Issuer'));
    $renamed = $accounts->findForUser($id, $alex);
    assert_same('Renamed Account', $renamed['name']);
    assert_same('New Issuer', $renamed['issuer']);
    assert_same(false, $accounts->updateMeta($id, $jordan, 'Hijacked', ''));

    $accounts->recordFailure($id, $alex, 3, 1234567890);
    $failed = $accounts->findForUser($id, $alex);
    assert_same(3, (int) $failed['failed_attempts']);
    assert_same(1234567890, (int) $failed['locked_until']);

    $accounts->recordSuccess($id, $alex, 4242);
    $used = $accounts->findForUser($id, $alex);
    assert_same(4242, (int) $used['last_used_step']);
    assert_same(0, (int) $used['failed_attempts']);
    assert_same(null, $used['locked_until']);

    assert_true($accounts->delete($id, $alex));
    assert_same(null, $accounts->findForUser($id, $alex));
});

exit($runner->finish());
