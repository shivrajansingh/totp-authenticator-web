<?php
declare(strict_types=1);

/**
 * Session, CSRF and authentication helpers.
 */
final class Auth
{
    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        $secureSetting = strtolower((string) Config::get('SESSION_COOKIE_SECURE', 'auto'));
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
        $secure = $secureSetting === 'auto' ? $isHttps : in_array($secureSetting, ['1', 'true', 'yes', 'on'], true);

        session_name((string) Config::get('SESSION_NAME', 'totp_web_session'));
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');

        session_start();

        if (isset($_SESSION['user_id'])) {
            $timeout = Config::int('SESSION_IDLE_TIMEOUT', 7200);
            $lastSeen = (int) ($_SESSION['last_seen'] ?? 0);
            if ($timeout > 0 && time() - $lastSeen > $timeout) {
                self::logout();
            } else {
                $_SESSION['last_seen'] = time();
            }
        }

        if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
    }

    public static function csrfToken(): string
    {
        return (string) ($_SESSION['csrf_token'] ?? '');
    }

    /**
     * Rejects state-changing requests that lack a matching CSRF token or come from another origin.
     */
    public static function requireCsrf(): void
    {
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            return;
        }

        $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
        if ($origin !== '') {
            $originHost = parse_url($origin, PHP_URL_HOST);
            $originPort = parse_url($origin, PHP_URL_PORT);
            $expected = is_string($originHost) ? $originHost . ($originPort !== null ? ':' . $originPort : '') : '';
            $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
            if ($expected === '' || $host === '' || !hash_equals(strtolower($host), strtolower($expected))) {
                throw new ApiException(403, 'csrf_failed', 'Cross-origin request rejected.');
            }
        }

        $provided = (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
        $expectedToken = (string) ($_SESSION['csrf_token'] ?? '');
        if ($expectedToken === '' || $provided === '' || !hash_equals($expectedToken, $provided)) {
            throw new ApiException(403, 'csrf_failed', 'Your security token is missing or expired. Refresh the page and try again.');
        }
    }

    public static function login(int $userId): void
    {
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['last_seen'] = time();
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    public static function logout(): void
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    /**
     * @return array{id: int, name: string, email: string}|null
     */
    public static function user(): ?array
    {
        $userId = $_SESSION['user_id'] ?? null;
        if (!is_int($userId) && !(is_string($userId) && ctype_digit($userId))) {
            return null;
        }

        $users = new UserRepository(Database::connection());
        $user = $users->findById((int) $userId);
        if ($user === null) {
            self::logout();
            return null;
        }

        return [
            'id' => (int) $user['id'],
            'name' => (string) $user['name'],
            'email' => (string) $user['email'],
        ];
    }

    /**
     * @return array{id: int, name: string, email: string}
     */
    public static function requireUser(): array
    {
        $user = self::user();
        if ($user === null) {
            throw new ApiException(401, 'unauthenticated', 'Please sign in to continue.');
        }

        return $user;
    }
}
