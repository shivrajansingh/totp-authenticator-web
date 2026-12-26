<?php
declare(strict_types=1);

/**
 * Authenticated encryption for TOTP secrets at rest (libsodium secretbox, XSalsa20-Poly1305).
 */
final class Crypto
{
    public static function decodeKey(string $appKey): string
    {
        if ($appKey === '') {
            throw new ConfigException('APP_KEY is not configured. Copy .env.example to .env and set a generated key.');
        }
        if (!str_starts_with($appKey, 'base64:')) {
            throw new ConfigException('APP_KEY must use the format base64:<32 random bytes in base64>.');
        }

        $raw = base64_decode(substr($appKey, 7), true);
        if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new ConfigException(
                'APP_KEY must decode to exactly 32 bytes. Generate one with: '
                . 'php -r "echo \'base64:\'.base64_encode(random_bytes(32)), PHP_EOL;"'
            );
        }

        return $raw;
    }

    public static function encrypt(string $plaintext, string $key): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox($plaintext, $nonce, $key);

        return base64_encode($nonce . $ciphertext);
    }

    public static function decrypt(string $encoded, string $key): string
    {
        $raw = base64_decode($encoded, true);
        if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw new RuntimeException('Stored secret is corrupted.');
        }

        $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plaintext = sodium_crypto_secretbox_open($ciphertext, $nonce, $key);

        if ($plaintext === false) {
            throw new RuntimeException('Stored secret could not be decrypted (was APP_KEY changed?).');
        }

        return $plaintext;
    }
}
