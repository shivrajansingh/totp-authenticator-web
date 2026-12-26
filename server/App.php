<?php
declare(strict_types=1);

final class App
{
    /**
     * Route table: [HTTP method, path pattern, [controller class, action]].
     *
     * @var list<array{0: string, 1: string, 2: array{0: class-string, 1: string}}>
     */
    private const ROUTES = [
        ['GET', '#^/api/health$#', [HealthController::class, 'index']],
        ['GET', '#^/api/auth/session$#', [AuthController::class, 'session']],
        ['POST', '#^/api/auth/register$#', [AuthController::class, 'register']],
        ['POST', '#^/api/auth/login$#', [AuthController::class, 'login']],
        ['POST', '#^/api/auth/logout$#', [AuthController::class, 'logout']],
        ['GET', '#^/api/accounts$#', [AccountController::class, 'index']],
        ['POST', '#^/api/accounts$#', [AccountController::class, 'store']],
        ['POST', '#^/api/accounts/export$#', [AccountController::class, 'export']],
        ['GET', '#^/api/accounts/(\d+)/otpauth$#', [AccountController::class, 'otpauth']],
        ['POST', '#^/api/accounts/(\d+)/verify$#', [AccountController::class, 'verify']],
        ['PATCH', '#^/api/accounts/(\d+)$#', [AccountController::class, 'update']],
        ['DELETE', '#^/api/accounts/(\d+)$#', [AccountController::class, 'destroy']],
    ];

    public static function run(): void
    {
        security_headers();
        set_exception_handler([self::class, 'handleException']);

        try {
            $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
            $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
            $path = is_string($path) && $path !== '' ? $path : '/';

            if (!str_starts_with($path, '/api/') && $path !== '/api') {
                self::serveFrontController($method, $path);
                return;
            }

            if ($path !== '/api/health') {
                Config::appKey();
                Auth::startSession();
            }

            self::dispatch($method, $path);
        } catch (ApiException $e) {
            $error = ['code' => $e->errorCode, 'message' => $e->getMessage()];
            if ($e->extra !== []) {
                $error += $e->extra;
            }
            json_response($e->status, ['error' => $error], $e->headers);
        } catch (ConfigException $e) {
            json_response(500, ['error' => ['code' => 'server_misconfigured', 'message' => $e->getMessage()]]);
        } catch (Throwable $e) {
            self::logThrowable($e);
            $error = ['code' => 'server_error', 'message' => 'An unexpected error occurred. Please try again.'];
            if (Config::bool('APP_DEBUG')) {
                $error['debug'] = $e->getMessage();
            }
            json_response(500, ['error' => $error]);
        }
    }

    public static function handleException(Throwable $e): void
    {
        self::logThrowable($e);
        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store');
        }
        echo json_encode(['error' => ['code' => 'server_error', 'message' => 'An unexpected error occurred.']]);
    }

    private static function logThrowable(Throwable $e): void
    {
        error_log(sprintf(
            '[totp-authenticator-web] %s: %s in %s:%d',
            get_class($e),
            $e->getMessage(),
            $e->getFile(),
            $e->getLine()
        ));
    }

    private static function serveFrontController(string $method, string $path): void
    {
        if ($path !== '/' && $path !== '/index.html') {
            http_response_code(404);
            header('Content-Type: text/plain; charset=utf-8');
            header('Cache-Control: no-store');
            echo "Not found\n";
            return;
        }

        if ($method !== 'GET' && $method !== 'HEAD') {
            http_response_code(405);
            header('Allow: GET, HEAD');
            header('Content-Type: text/plain; charset=utf-8');
            echo "Method not allowed\n";
            return;
        }

        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-cache');
        $html = file_get_contents(APP_ROOT . '/public/index.html');
        if ($html === false) {
            throw new RuntimeException('Front-end entry file is missing.');
        }
        echo $html;
    }

    private static function dispatch(string $method, string $path): void
    {
        $allowed = [];

        foreach (self::ROUTES as [$routeMethod, $pattern, $handler]) {
            if (!preg_match($pattern, $path, $matches)) {
                continue;
            }

            $allowed[] = $routeMethod;
            if ($routeMethod !== $method) {
                continue;
            }

            Auth::requireCsrf();
            array_shift($matches);
            $args = array_map('intval', $matches);

            [$class, $action] = $handler;
            $controller = new $class();
            $controller->$action(...$args);
            return;
        }

        if ($allowed !== []) {
            $allowed = array_values(array_unique($allowed));
            sort($allowed);
            throw new ApiException(
                405,
                'method_not_allowed',
                'Method not allowed for this endpoint.',
                ['allowed' => $allowed],
                ['Allow: ' . implode(', ', $allowed)]
            );
        }

        throw new ApiException(404, 'not_found', 'Endpoint not found.');
    }
}
