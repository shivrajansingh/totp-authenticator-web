<?php
declare(strict_types=1);

if (!defined('APP_ROOT')) {
    define('APP_ROOT', dirname(__DIR__));
}

require_once __DIR__ . '/ConfigException.php';
require_once __DIR__ . '/ApiException.php';
require_once __DIR__ . '/Helper.php';
require_once __DIR__ . '/config.php';

spl_autoload_register(static function (string $class): void {
    $candidates = [
        __DIR__ . '/' . $class . '.php',
        __DIR__ . '/Controller/' . $class . '.php',
        __DIR__ . '/Model/' . $class . '.php',
        __DIR__ . '/Service/' . $class . '.php',
    ];

    foreach ($candidates as $file) {
        if (is_file($file)) {
            require_once $file;
            return;
        }
    }
});

Config::init(APP_ROOT);

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    throw new ErrorException($message, 0, $severity, $file, $line);
});
