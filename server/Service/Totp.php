<?php
declare(strict_types=1);

/**
 * HMAC-based one-time passwords (RFC 4226) and time-based one-time passwords (RFC 6238).
 */
final class Totp
{
    /** @var array<string, string> */
    public const ALGORITHMS = [
        'SHA1' => 'sha1',
        'SHA256' => 'sha256',
        'SHA512' => 'sha512',
    ];

    /** @var list<int> */
    public const DIGITS = [6, 8];

    /** @var list<int> */
    public const PERIODS = [15, 30, 60];

    public static function hotp(string $keyBytes, int $counter, int $digits = 6, string $algorithm = 'SHA1'): string
    {
        if ($keyBytes === '') {
            throw new InvalidArgumentException('TOTP key must not be empty.');
        }
        if ($counter < 0) {
            throw new InvalidArgumentException('Counter must not be negative.');
        }
        if (!in_array($digits, self::DIGITS, true)) {
            throw new InvalidArgumentException('Unsupported number of digits.');
        }

        $algorithm = strtoupper($algorithm);
        if (!isset(self::ALGORITHMS[$algorithm])) {
            throw new InvalidArgumentException('Unsupported hashing algorithm.');
        }

        $message = pack('N2', intdiv($counter, 4294967296), $counter % 4294967296);
        $hash = hash_hmac(self::ALGORITHMS[$algorithm], $message, $keyBytes, true);

        $offset = ord($hash[strlen($hash) - 1]) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);

        return str_pad((string) ($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }

    public static function timeStep(int $timestamp, int $period = 30): int
    {
        if ($period <= 0) {
            throw new InvalidArgumentException('Period must be positive.');
        }
        if ($timestamp < 0) {
            throw new InvalidArgumentException('Timestamp must not be negative.');
        }

        return intdiv($timestamp, $period);
    }

    public static function code(
        string $keyBytes,
        int $timestamp,
        int $digits = 6,
        int $period = 30,
        string $algorithm = 'SHA1'
    ): string {
        return self::hotp($keyBytes, self::timeStep($timestamp, $period), $digits, $algorithm);
    }

    /**
     * Checks a code against the steps within +/- $window of the current time step.
     *
     * @return int|null the matching time step, or null when the code is not valid
     */
    public static function verify(
        string $keyBytes,
        string $code,
        int $timestamp,
        int $digits = 6,
        int $period = 30,
        string $algorithm = 'SHA1',
        int $window = 1
    ): ?int {
        if (!preg_match('/^\d{' . $digits . '}$/', $code)) {
            return null;
        }

        $currentStep = self::timeStep($timestamp, $period);
        $window = max(0, $window);

        for ($offset = $window; $offset >= -$window; $offset--) {
            $step = $currentStep + $offset;
            if ($step < 0) {
                continue;
            }
            $expected = self::hotp($keyBytes, $step, $digits, $algorithm);
            if (hash_equals($expected, $code)) {
                return $step;
            }
        }

        return null;
    }

    /**
     * Builds a Key URI (otpauth://) understood by common authenticator apps.
     */
    public static function otpauthUri(
        string $secretBase32,
        string $accountName,
        string $issuer = '',
        int $digits = 6,
        int $period = 30,
        string $algorithm = 'SHA1'
    ): string {
        $issuer = trim($issuer);
        $label = $issuer !== ''
            ? rawurlencode($issuer) . ':' . rawurlencode($accountName)
            : rawurlencode($accountName);

        $params = ['secret' => $secretBase32];
        if ($issuer !== '') {
            $params['issuer'] = $issuer;
        }
        $params['algorithm'] = strtoupper($algorithm);
        $params['digits'] = (string) $digits;
        $params['period'] = (string) $period;

        return 'otpauth://totp/' . $label . '?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }
}
