<?php
declare(strict_types=1);

final class Config
{
    private static string $baseDir = '';
    private static bool $initialized = false;

    public static function init(string $baseDir): void
    {
        self::$baseDir = rtrim($baseDir, '/\\');
        date_default_timezone_set('UTC');
        self::loadEnvFile(self::$baseDir . '/.env');
        self::$initialized = true;
    }

    private static function loadEnvFile(string $file): void
    {
        if (!is_file($file) || !is_readable($file)) {
            return;
        }

        $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            if (str_starts_with($line, 'export ')) {
                $line = trim(substr($line, 7));
            }

            $position = strpos($line, '=');
            if ($position === false) {
                continue;
            }

            $key = trim(substr($line, 0, $position));
            $value = trim(substr($line, $position + 1));
            if (!preg_match('/^[A-Z_][A-Z0-9_]*$/', $key)) {
                continue;
            }

            $length = strlen($value);
            if ($length >= 2) {
                $first = $value[0];
                $last = $value[$length - 1];
                if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                    $value = substr($value, 1, -1);
                }
            }

            if (getenv($key) === false) {
                putenv($key . '=' . $value);
                $_ENV[$key] = $value;
            }
        }
    }

    public static function get(string $key, ?string $default = null): ?string
    {
        $value = getenv($key);
        if ($value === false || $value === '') {
            return $default;
        }

        return $value;
    }

    public static function bool(string $key, bool $default = false): bool
    {
        $value = self::get($key);
        if ($value === null) {
            return $default;
        }

        return in_array(strtolower($value), ['1', 'true', 'yes', 'on'], true);
    }

    public static function int(string $key, int $default): int
    {
        $value = self::get($key);
        if ($value === null || !preg_match('/^-?\d+$/', $value)) {
            return $default;
        }

        return (int) $value;
    }

    public static function baseDir(): string
    {
        return self::$baseDir;
    }

    public static function dbPath(): string
    {
        $path = (string) self::get('DB_PATH', 'database/app.sqlite');
        if ($path === ':memory:' || preg_match('#^(?:[A-Za-z]:[\\\\/]|/)#', $path)) {
            return $path;
        }

        return self::$baseDir . DIRECTORY_SEPARATOR . $path;
    }

    public static function appKey(): string
    {
        return Crypto::decodeKey((string) self::get('APP_KEY', ''));
    }

    public static function isDemo(): bool
    {
        return self::get('APP_ENV', 'production') === 'demo';
    }
}
