<?php
declare(strict_types=1);

/**
 * RFC 4648 Base32 codec used for TOTP shared secrets (unpadded, uppercase).
 */
final class Base32
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function encode(string $bytes): string
    {
        $output = '';
        $buffer = 0;
        $bitsLeft = 0;

        $length = strlen($bytes);
        for ($i = 0; $i < $length; $i++) {
            $buffer = ($buffer << 8) | ord($bytes[$i]);
            $bitsLeft += 8;

            while ($bitsLeft >= 5) {
                $bitsLeft -= 5;
                $output .= self::ALPHABET[($buffer >> $bitsLeft) & 0x1F];
            }
            $buffer &= (1 << $bitsLeft) - 1;
        }

        if ($bitsLeft > 0) {
            $output .= self::ALPHABET[($buffer << (5 - $bitsLeft)) & 0x1F];
        }

        return $output;
    }

    /**
     * @throws InvalidArgumentException when the input is not valid Base32
     */
    public static function decode(string $input): string
    {
        $clean = self::normalize($input);
        if ($clean === '') {
            return '';
        }

        $output = '';
        $buffer = 0;
        $bitsLeft = 0;
        $length = strlen($clean);

        for ($i = 0; $i < $length; $i++) {
            $value = strpos(self::ALPHABET, $clean[$i]);
            if ($value === false) {
                throw new InvalidArgumentException('Secret contains characters that are not valid Base32 (use A-Z and 2-7).');
            }

            $buffer = ($buffer << 5) | $value;
            $bitsLeft += 5;

            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $output .= chr(($buffer >> $bitsLeft) & 0xFF);
            }
            $buffer &= (1 << $bitsLeft) - 1;
        }

        if ($bitsLeft > 0 && $buffer !== 0) {
            throw new InvalidArgumentException('Secret has invalid Base32 padding.');
        }

        return $output;
    }

    /**
     * Uppercases the input and removes whitespace and trailing "=" padding.
     */
    public static function normalize(string $input): string
    {
        $clean = preg_replace('/\s+/', '', $input) ?? '';
        $clean = strtoupper($clean);

        return rtrim($clean, '=');
    }

    /**
     * Returns true when the secret is 16-128 Base32 characters and decodes cleanly.
     */
    public static function isValidSecret(string $normalized): bool
    {
        if (!preg_match('/^[A-Z2-7]{16,128}$/', $normalized)) {
            return false;
        }

        try {
            self::decode($normalized);
        } catch (InvalidArgumentException) {
            return false;
        }

        return true;
    }

    /**
     * Generates a cryptographically random secret (20 bytes = 160 bits by default).
     */
    public static function generateSecret(int $bytes = 20): string
    {
        if ($bytes < 10 || $bytes > 64) {
            throw new InvalidArgumentException('Secret length must be between 10 and 64 bytes.');
        }

        return self::encode(random_bytes($bytes));
    }
}
