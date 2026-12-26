<?php
declare(strict_types=1);

if (PHP_SAPI === 'cli-server') {
    $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
    $path = is_string($path) ? rawurldecode($path) : '/';
    $isApi = $path === '/api' || str_starts_with($path, '/api/');

    if (!$isApi && $path !== '/' && !str_contains($path, "\0") && !str_contains($path, '..')) {
        $file = realpath(__DIR__ . $path);
        $publicRoot = __DIR__ . DIRECTORY_SEPARATOR;
        if ($file !== false && str_starts_with($file, $publicRoot) && is_file($file) && pathinfo($file, PATHINFO_EXTENSION) !== 'php') {
            return false;
        }
    }
}

require dirname(__DIR__) . '/server/bootstrap.php';

App::run();
