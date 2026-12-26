<?php
declare(strict_types=1);

final class AuthController
{
    private const MIN_PASSWORD_LENGTH = 10;
    private const MAX_PASSWORD_BYTES = 72;
    /** Valid bcrypt hash used to equalise timing when an email is unknown. */
    private const DUMMY_HASH = '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi';

    public function session(): never
    {
        $user = Auth::user();

        json_response(200, [
            'authenticated' => $user !== null,
            'user' => $user === null ? null : ['name' => $user['name'], 'email' => $user['email']],
            'csrfToken' => Auth::csrfToken(),
        ]);
    }

    public function register(): never
    {
        $body = read_json_body();
        $name = self::validName($body['name'] ?? null);
        $email = self::validEmail($body['email'] ?? null);
        $password = self::validPassword($body['password'] ?? null);
        $users = new UserRepository(Database::connection());

        if ($users->findByEmail($email) !== null) {
            throw new ApiException(409, 'email_taken', 'An account with this email already exists.');
        }

        try {
            $userId = $users->create($name, $email, password_hash($password, PASSWORD_DEFAULT));
        } catch (PDOException $e) {
            if ($e->getCode() === '23000') {
                throw new ApiException(409, 'email_taken', 'An account with this email already exists.');
            }
            throw $e;
        }

        Auth::login($userId);

        json_response(201, [
            'user' => ['name' => $name, 'email' => $email],
            'csrfToken' => Auth::csrfToken(),
        ]);
    }

    public function login(): never
    {
        $body = read_json_body();
        $email = $body['email'] ?? null;
        $password = $body['password'] ?? null;

        if (!is_string($email) || !is_string($password) || trim($email) === '' || $password === '') {
            throw new ApiException(422, 'validation_failed', 'Email and password are required.');
        }
        if (strlen($password) > 4096) {
            throw new ApiException(401, 'invalid_credentials', 'Incorrect email or password.');
        }

        $users = new UserRepository(Database::connection());
        $user = $users->findByEmail(strtolower(trim($email)));
        $hash = $user !== null ? (string) $user['password_hash'] : self::DUMMY_HASH;
        $verified = password_verify($password, $hash);

        if ($user === null || !$verified) {
            throw new ApiException(401, 'invalid_credentials', 'Incorrect email or password.');
        }

        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $users->updatePasswordHash((int) $user['id'], password_hash($password, PASSWORD_DEFAULT));
        }

        Auth::login((int) $user['id']);

        json_response(200, [
            'user' => ['name' => (string) $user['name'], 'email' => (string) $user['email']],
            'csrfToken' => Auth::csrfToken(),
        ]);
    }

    public function logout(): never
    {
        Auth::logout();

        json_response(200, [
            'authenticated' => false,
            'user' => null,
            'csrfToken' => Auth::csrfToken(),
        ]);
    }

    private static function validName(mixed $value): string
    {
        if (!is_string($value)) {
            throw new ApiException(422, 'validation_failed', 'Name is required.');
        }

        $name = trim($value);
        if ($name === '' || strlen($name) > 80 || !preg_match('//u', $name) || preg_match('/[\x00-\x1F\x7F]/', $name)) {
            throw new ApiException(422, 'validation_failed', 'Name must be between 1 and 80 characters.');
        }

        return $name;
    }

    private static function validEmail(mixed $value): string
    {
        if (!is_string($value)) {
            throw new ApiException(422, 'validation_failed', 'A valid email address is required.');
        }

        $email = strtolower(trim($value));
        if ($email === '' || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new ApiException(422, 'validation_failed', 'A valid email address is required.');
        }

        return $email;
    }

    private static function validPassword(mixed $value): string
    {
        if (!is_string($value)) {
            throw new ApiException(422, 'validation_failed', 'Password is required.');
        }

        $length = strlen($value);
        if ($length < self::MIN_PASSWORD_LENGTH) {
            throw new ApiException(422, 'validation_failed', 'Password must be at least ' . self::MIN_PASSWORD_LENGTH . ' characters long.');
        }
        if ($length > self::MAX_PASSWORD_BYTES) {
            throw new ApiException(422, 'validation_failed', 'Password must be at most ' . self::MAX_PASSWORD_BYTES . ' characters long.');
        }
        if (trim($value) === '') {
            throw new ApiException(422, 'validation_failed', 'Password must not consist of whitespace only.');
        }

        return $value;
    }
}
